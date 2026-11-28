#!/usr/bin/env bash
#
# make_isf.sh - build a Volatility ISF for a specific Microsoft WSL2 kernel release.
#
# Chains the whole recipe (run it INSIDE WSL, on WSL's own filesystem):
#   clone the matching kernel source  ->  build a debug-info vmlinux (build_wsl2_vmlinux.sh)
#   ->  dwarf2json  ->  repair the symbol addresses from the real deployed kernel
#   ->  patch in the guest's real banner  ->  <out>/wsl2-<version>-microsoft-standard-WSL2.json.xz
#
# Usage:
#   make_isf.sh --tag linux-msft-wsl-6.18.58.1 \
#       --deployed-kernel "/mnt/c/Program Files/WSL/tools/kernel" \
#       --banner "$(cat /proc/version)"                # or: --from-dump GUEST.dmp
#
# What you must provide (the script cannot invent these):
#   --tag              the Microsoft source tag of the kernel in your capture, e.g.
#                      linux-msft-wsl-6.18.58.1  (`uname -r` inside the guest shows the version)
#   --deployed-kernel  Microsoft's own kernel binary for that release (on a Windows host:
#                      C:\Program Files\WSL\tools\kernel, as seen from the machine whose WSL
#                      runs that release). Its symbol addresses are what the ISF must match.
#      or --deployed-nm  a symbol list of it you already made (`nm deployed.elf`)
#   --banner / --banner-file / --from-dump
#                      the guest's real linux_banner: the text of `cat /proc/version` run
#                      inside the guest, or a guest memory image to find it in.
#
# Optional:
#   --workdir DIR      where to build (default ~/isf-build/<version>); must be on WSL's own
#                      ext4 filesystem, NOT /mnt/c (case-insensitive: corrupts the kernel tree)
#   --out DIR          where to put the finished ISF (default: ./)
#   --dwarf2json PATH  default: `dwarf2json` on PATH, else ~/dwarf2json/dwarf2json
#
# Re-running with the same --workdir reuses finished steps (it says so); delete a step's
# output to redo it. Nothing outside --workdir and --out is written or deleted.
# `vmlinux-to-elf` (pip install vmlinux-to-elf) is needed only with --deployed-kernel.
# The ISF still has to be validated against a real guest capture:
#   python3 isf_tools.py validate --dump GUEST.dmp --isf <the finished ISF>

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAG="" DEPLOYED_KERNEL="" DEPLOYED_NM="" BANNER="" BANNER_FILE="" FROM_DUMP=""
WORKDIR="" OUT="$PWD" D2J=""

die()  { echo "ERROR: $*" >&2; exit 1; }
step() { echo; echo "==> [$(date +%H:%M:%S)] $*"; }
usage() { sed -n '2,/^set -uo/p' "$0" | sed 's/^# \{0,1\}//' | sed '$d'; exit "${1:-0}"; }

winpath() {  # accept C:\... paths as well as /mnt/c/... ones
  case "$1" in [A-Za-z]:\\*|[A-Za-z]:/*) wslpath -u "$1" ;; *) printf '%s' "$1" ;; esac
}

while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="$2"; shift 2 ;;
    --deployed-kernel) DEPLOYED_KERNEL="$(winpath "$2")"; shift 2 ;;
    --deployed-nm) DEPLOYED_NM="$(winpath "$2")"; shift 2 ;;
    --banner) BANNER="$2"; shift 2 ;;
    --banner-file) BANNER_FILE="$(winpath "$2")"; shift 2 ;;
    --from-dump) FROM_DUMP="$(winpath "$2")"; shift 2 ;;
    --workdir) WORKDIR="$2"; shift 2 ;;
    --out) OUT="$(winpath "$2")"; shift 2 ;;
    --dwarf2json) D2J="$2"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 1 ;;
  esac
done

# ------------------------------------------------------------------ argument checks
[ -n "$TAG" ] || die "--tag is required (see --help)"
case "$TAG" in linux-msft-wsl-*) ;; *) die "--tag should look like linux-msft-wsl-6.18.58.1, got '$TAG'" ;; esac
VER="${TAG#linux-msft-wsl-}"
[ -n "$DEPLOYED_KERNEL$DEPLOYED_NM" ] || die "give --deployed-kernel or --deployed-nm: the real kernel's addresses are needed"
[ -z "$DEPLOYED_KERNEL" ] || [ -z "$DEPLOYED_NM" ] || die "give only one of --deployed-kernel / --deployed-nm"
[ -z "$DEPLOYED_KERNEL" ] || [ -f "$DEPLOYED_KERNEL" ] || die "no such file: $DEPLOYED_KERNEL"
[ -z "$DEPLOYED_NM" ] || [ -f "$DEPLOYED_NM" ] || die "no such file: $DEPLOYED_NM"
n_banner=0; [ -n "$BANNER" ] && n_banner=$((n_banner+1)); [ -n "$BANNER_FILE" ] && n_banner=$((n_banner+1)); [ -n "$FROM_DUMP" ] && n_banner=$((n_banner+1))
[ "$n_banner" -eq 1 ] || die "give exactly one of --banner / --banner-file / --from-dump"
if [ -n "$BANNER_FILE" ]; then [ -f "$BANNER_FILE" ] || die "no such file: $BANNER_FILE"; BANNER="$(cat "$BANNER_FILE")"; fi
[ -z "$FROM_DUMP" ] || [ -f "$FROM_DUMP" ] || die "no such file: $FROM_DUMP"
if [ -n "$BANNER" ]; then
  case "$BANNER" in "Linux version ${VER}-"*) ;; *) die "the banner is for a different kernel than --tag ($VER): ${BANNER:0:60}..." ;; esac
fi
[ -n "$WORKDIR" ] || WORKDIR="$HOME/isf-build/$VER"
[ -n "$D2J" ] || D2J="$(command -v dwarf2json || true)"
[ -n "$D2J" ] || { [ -x "$HOME/dwarf2json/dwarf2json" ] && D2J="$HOME/dwarf2json/dwarf2json"; }
[ -x "$D2J" ] || die "dwarf2json not found (https://github.com/volatilityfoundation/dwarf2json); pass --dwarf2json PATH"

# ------------------------------------------------------------------ preflight
step "preflight"
for t in git gcc make flex bison bc xz nm python3 readelf strings; do
  command -v "$t" >/dev/null 2>&1 || die "missing build tool: $t (sudo apt install build-essential flex bison bc libssl-dev libelf-dev dwarves xz-utils)"
done
if [ -n "$DEPLOYED_KERNEL" ]; then
  command -v vmlinux-to-elf >/dev/null 2>&1 || die "vmlinux-to-elf not found. Install it, e.g.: python3 -m venv ~/v2e && ~/v2e/bin/pip install vmlinux-to-elf && export PATH=~/v2e/bin:\$PATH"
fi
case "$WORKDIR" in /mnt/*) die "--workdir is on a Windows drive ($WORKDIR); the kernel tree has files that differ only by case and a case-insensitive filesystem corrupts it. Use a path under your Linux home." ;; esac
mkdir -p "$WORKDIR" "$OUT" || die "cannot create $WORKDIR / $OUT"
# prove the filesystem is case-sensitive, whatever it is called
touch "$WORKDIR/.Case" "$WORKDIR/.case" 2>/dev/null; ncase=$(ls -A "$WORKDIR" | grep -ci '^\.case$'); rm -f "$WORKDIR/.Case" "$WORKDIR/.case"
[ "$ncase" -eq 2 ] || die "$WORKDIR is on a case-insensitive filesystem; choose a directory on WSL's ext4 filesystem"
mem_gib=$(free -g | awk '/^Mem:/{print $2}')
[ "$mem_gib" -ge 8 ] || echo "WARNING: WSL has only ${mem_gib} GiB of memory; linking a debug-info kernel can run out. Set memory=12GB in .wslconfig and run 'wsl --shutdown'." >&2
free_gib=$(df -BG --output=avail "$WORKDIR" | tail -1 | tr -dc '0-9')
[ "$free_gib" -ge 15 ] || die "only ${free_gib} GiB free in $WORKDIR; the build needs about 8 GiB plus the clone"
echo "tag=$TAG  workdir=$WORKDIR  out=$OUT  mem=${mem_gib}GiB free=${free_gib}GiB  dwarf2json=$D2J"

SRC="$WORKDIR/src"
# ------------------------------------------------------------------ 1. clone
step "1/6 clone $TAG"
if [ -d "$SRC/.git" ]; then
  [ "$(git -C "$SRC" describe --tags 2>/dev/null)" = "$TAG" ] || die "$SRC exists but is not $TAG; remove it or use another --workdir"
  echo "reusing existing clone"
else
  [ ! -e "$SRC" ] || die "$SRC exists but is not a git clone; remove it or use another --workdir"
  git clone --depth 1 --branch "$TAG" https://github.com/microsoft/WSL2-Linux-Kernel.git "$SRC" > "$WORKDIR/clone.log" 2>&1 \
    || { tail -5 "$WORKDIR/clone.log" >&2; die "git clone failed (does the tag exist? https://github.com/microsoft/WSL2-Linux-Kernel/tags)"; }
fi

# ------------------------------------------------------------------ 2. build
step "2/6 build vmlinux with debug info (about 10-15 minutes on 20 threads)"
if [ -f "$SRC/vmlinux" ] && readelf -S "$SRC/vmlinux" 2>/dev/null | grep -q '\.debug_info'; then
  echo "reusing existing vmlinux"
else
  cp "$HERE/build_wsl2_vmlinux.sh" "$SRC/build_wsl2_vmlinux.sh"
  ( cd "$SRC" && bash build_wsl2_vmlinux.sh > "$WORKDIR/build.log" 2>&1 ) \
    || { tail -25 "$WORKDIR/build.log" >&2; die "kernel build failed (full log: $WORKDIR/build.log)"; }
fi
[ -s "$SRC/kconfig-disables.txt" ] && echo "note: the build script had to disable: $(tr '\n' ' ' < "$SRC/kconfig-disables.txt")"

# ------------------------------------------------------------------ 3. dwarf2json
step "3/6 dwarf2json"
RAW="$WORKDIR/rebuilt.json.xz"
if [ -s "$RAW" ]; then echo "reusing $RAW"; else
  "$D2J" linux --elf "$SRC/vmlinux" > "$WORKDIR/rebuilt.json" 2> "$WORKDIR/dwarf2json.log" \
    || { tail -5 "$WORKDIR/dwarf2json.log" >&2; die "dwarf2json failed"; }
  xz -9 -T0 -f "$WORKDIR/rebuilt.json"
fi

# ------------------------------------------------------------------ 4. deployed symbols
step "4/6 symbols of the real deployed kernel"
if [ -n "$DEPLOYED_NM" ]; then NM="$DEPLOYED_NM"; echo "using $NM"; else
  NM="$WORKDIR/deployed.nm"
  if [ -s "$NM" ]; then echo "reusing $NM"; else
    echo "recovering the symbol table with vmlinux-to-elf (several minutes)"
    vmlinux-to-elf "$DEPLOYED_KERNEL" "$WORKDIR/deployed.elf" > "$WORKDIR/vmlinux-to-elf.log" 2>&1 \
      || { tail -5 "$WORKDIR/vmlinux-to-elf.log" >&2; die "vmlinux-to-elf failed"; }
    nm "$WORKDIR/deployed.elf" > "$NM" || die "nm failed"
  fi
fi
[ -s "$NM" ] || die "$NM is empty"

# ------------------------------------------------------------------ 5. repair addresses
step "5/6 repair the symbol addresses"
python3 "$HERE/isf_tools.py" patch --isf-in "$RAW" --nm-file "$NM" --isf-out "$WORKDIR/repaired.json.xz" || die "address repair failed"

# ------------------------------------------------------------------ 6. banner
step "6/6 patch in the guest's real banner"
FINAL="$OUT/wsl2-${VER}-microsoft-standard-WSL2.json.xz"
if [ -n "$FROM_DUMP" ]; then
  python3 "$HERE/isf_tools.py" banner --isf-in "$WORKDIR/repaired.json.xz" --isf-out "$FINAL" --from-dump "$FROM_DUMP" --release "$VER" || die "banner step failed"
else
  python3 "$HERE/isf_tools.py" banner --isf-in "$WORKDIR/repaired.json.xz" --isf-out "$FINAL" --banner "$BANNER" || die "banner step failed"
fi

echo
echo "DONE: $FINAL"
echo "Not finished until it is validated against a real guest running this kernel:"
echo "  python3 $HERE/isf_tools.py validate --dump GUEST.dmp --isf \"$FINAL\""
echo "then copy it to <volatility3>/volatility3/symbols/linux/ and run a Linux plugin."
