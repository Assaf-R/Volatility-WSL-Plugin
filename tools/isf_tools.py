#!/usr/bin/env python3
"""Check and repair a Linux ISF (Volatility symbol file) built for a WSL2 kernel.

An ISF rebuilt from Microsoft's kernel source can have correct struct layouts but wrong
symbol ADDRESSES if your compiler differs from the one Microsoft used, because the layout
of the kernel image then differs. Every Volatility plugin breaks (psscan finds nothing,
pslist is empty, ...) while the ISF's banner still matches. Separately, Volatility selects an
ISF by the EXACT bytes of the kernel's `linux_banner`, which a local rebuild can never
reproduce (it embeds your user, host, compiler and build time). These steps find and fix both.

    isf_tools.py validate --dump GUEST.dmp --isf kernel.json.xz
    isf_tools.py patch    --isf-in kernel.json.xz --nm-file deployed.nm --isf-out fixed.json.xz
    isf_tools.py banner   --isf-in fixed.json.xz --isf-out final.json.xz --from-dump GUEST.dmp
    isf_tools.py banner   --isf-in fixed.json.xz --isf-out final.json.xz --banner "$(cat /proc/version)"

validate
    A running Linux kernel keeps a VMCOREINFO note in RAM (it starts with "OSRELEASE=")
    listing real runtime symbol addresses (link address + KASLR) and, separately,
    KERNELOFFSET. For a correct ISF, `runtime address - KERNELOFFSET` equals the ISF's
    address. GUEST.dmp is the guest-RAM file written by `windows.wsl.linux_plugins` (or
    any raw Linux memory image). Exit status is 0 only if every compared symbol matches.

patch
    Keeps the ISF's types and replaces each symbol's `address` with the one from the
    kernel that is actually deployed, matched by name. Only names that occur exactly once
    in the deployed kernel's symbol table are patched, so a duplicated static symbol can
    never be pointed at the wrong copy. Get the deployed kernel's symbols with:

        pip install vmlinux-to-elf
        vmlinux-to-elf "C:\\Program Files\\WSL\\tools\\kernel" deployed.elf
        nm deployed.elf > deployed.nm          # run nm inside WSL/Linux

    Run `validate` again on the result before installing it.

banner
    Replaces the ISF's `linux_banner` with the real one, either given with --banner (paste
    the output of `cat /proc/version` from inside the guest) or found inside a guest memory
    image with --from-dump. A dump holds several copies of the banner, some of them damaged
    (partly overwritten or truncated), so candidates must match the exact shape of a Linux
    banner, including a full build date; if more than one distinct candidate survives, the
    command refuses to guess and asks for --banner.
"""
import argparse
import base64
import json
import lzma
import re
import sys
from collections import defaultdict

CHUNK = 128 * 1024 * 1024
NEEDLE = b"OSRELEASE="
# The kernel's own text/data live at or above this; VMCOREINFO also lists a few
# values (e.g. heap pointers) that are not link-time symbol addresses.
KERNEL_TEXT_BASE = 0xFFFFFFFF80000000


def _load_isf(path: str) -> dict:
    opener = lzma.open if path.endswith(".xz") else open
    with opener(path, "rt") as f:
        return json.load(f)


def find_vmcoreinfo(path: str):
    """Scan a memory file for the VMCOREINFO note; return its text, or None."""
    with open(path, "rb") as f:
        tail = b""
        while True:
            data = f.read(CHUNK)
            if not data:
                return None
            buf = tail + data
            i = buf.find(NEEDLE)
            while i != -1:
                blob = buf[i : i + 6000]
                if b"PAGESIZE=" in blob[:400] and b"SYMBOL(" in blob:
                    return blob.split(b"\x00")[0].decode("latin-1")
                i = buf.find(NEEDLE, i + 1)
            tail = buf[-len(NEEDLE) :]


def cmd_validate(args: argparse.Namespace) -> int:
    syms = _load_isf(args.isf)["symbols"]

    note = find_vmcoreinfo(args.dump)
    if note is None:
        print(f"no VMCOREINFO note found in {args.dump}", file=sys.stderr)
        return 2

    lines = note.splitlines()
    kaslr = 0
    for ln in lines:
        for key in ("OSRELEASE", "BUILD-ID", "PAGESIZE", "KERNELOFFSET"):
            if ln.startswith(key + "="):
                print(ln)
        if ln.startswith("KERNELOFFSET="):
            kaslr = int(ln.split("=")[1], 16)

    print(f"\n{'symbol':<24}{'kernel says (runtime-KASLR)':>30}{'ISF says':>24}   match?")
    same = diff = 0
    for ln in lines:
        m = re.match(r"SYMBOL\((\w+)\)=([0-9a-fA-F]+)$", ln)
        if not m or m.group(1) not in syms:
            continue
        name = m.group(1)
        expected = int(m.group(2), 16) - kaslr
        actual = syms[name]["address"]
        if expected < KERNEL_TEXT_BASE:
            # e.g. mem_section: the note publishes a heap pointer's value, not a
            # link-time kernel address, so it can't be compared to the ISF.
            print(f"{name:<24}{expected:>30x}{actual:>24x}   skipped (not a static kernel address)")
            continue
        ok = expected == actual
        same += ok
        diff += not ok
        print(f"{name:<24}{expected:>30x}{actual:>24x}   {'yes' if ok else 'NO (off by %+#x)' % (actual - expected)}")
    print(f"\nsymbols matching: {same}, differing: {diff}")
    return 0 if diff == 0 and same else 1


# A complete linux_banner: "Linux version REL (user@host) (compiler...) #N SMP ... Www Mmm D HH:MM:SS TZ YYYY\n\0"
BANNER_RE = re.compile(
    rb"Linux version \d+\.\d+[^\x00\n]{0,200}? \(\S+@\S+\) \([^\x00\n]{10,200}\) #\d+ [^\x00\n]{0,80}?"
    rb"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d \d\d:\d\d:\d\d [A-Z]{2,5} \d{4}\n\x00"
)


def find_banner_in_dump(path: str, release: str = None) -> bytes:
    """Return the one complete, undamaged linux_banner found in a memory image."""
    found = defaultdict(int)
    with open(path, "rb") as f:
        tail = b""
        while True:
            data = f.read(CHUNK)
            if not data:
                break
            for m in BANNER_RE.finditer(tail + data):
                found[m.group()] += 1
            tail = data[-512:]
    if release:
        found = {b: n for b, n in found.items() if b.startswith(b"Linux version " + release.encode())}
    if not found:
        raise SystemExit("no complete linux_banner found in the dump; pass --banner instead")
    # the same copy found twice across a chunk boundary is one copy, but real copies repeat: rank by count
    ranked = sorted(found.items(), key=lambda kv: -kv[1])
    print(f"{len(ranked)} distinct complete banner(s) found in {path}:")
    for b, n in ranked:
        print(f"  x{n}: {b[:110]!r}...")
    if len(ranked) > 1:
        raise SystemExit("more than one distinct banner; refusing to guess. Pass --banner \"$(cat /proc/version)\"")
    return ranked[0][0]


def cmd_banner(args: argparse.Namespace) -> int:
    if bool(args.banner) == bool(args.from_dump):
        raise SystemExit("give exactly one of --banner or --from-dump")
    if args.banner:
        text = args.banner.rstrip("\r\n")
        if not text.startswith("Linux version "):
            raise SystemExit("--banner must be the text of /proc/version (it starts with 'Linux version ')")
        banner = text.encode() + b"\n\x00"  # the kernel's string ends with a newline and a NUL
    else:
        banner = find_banner_in_dump(args.from_dump, args.release)

    isf = _load_isf(args.isf_in)
    sym = isf["symbols"]["linux_banner"]
    old = base64.b64decode(sym["constant_data"]).split(b"\x00")[0].decode("latin-1")
    sym["constant_data"] = base64.b64encode(banner).decode()
    sym["type"]["count"] = len(banner)
    print(f"banner before: {old[:100]}...")
    print(f"banner after : {banner[:-2].decode('latin-1')[:100]}...")
    with lzma.open(args.isf_out, "wt", preset=9) as f:
        json.dump(isf, f)
    print("wrote", args.isf_out)
    return 0


def cmd_patch(args: argparse.Namespace) -> int:
    isf = _load_isf(args.isf_in)

    # name -> every address the deployed kernel has for that name
    real = defaultdict(list)
    with open(args.nm_file) as f:
        for line in f:
            parts = line.split()
            if len(parts) == 3:
                real[parts[2]].append(int(parts[0], 16))

    changed = same = ambiguous = missing = 0
    for name, sym in isf["symbols"].items():
        cands = real.get(name)
        if not cands:
            missing += 1
        elif len(cands) != 1:
            ambiguous += 1  # duplicated static name: leave as-is
        elif cands[0] == sym["address"]:
            same += 1
        else:
            sym["address"] = cands[0]
            changed += 1

    print(f"symbols in ISF          : {len(isf['symbols']):,}")
    print(f"  already correct       : {same:,}")
    print(f"  corrected             : {changed:,}")
    print(f"  ambiguous (left as-is): {ambiguous:,}")
    print(f"  not in deployed table : {missing:,}")

    with lzma.open(args.isf_out, "wt", preset=9) as f:
        json.dump(isf, f)
    print("wrote", args.isf_out)
    print("Now run `validate` against a guest dump to confirm.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="command", required=True)

    v = sub.add_parser("validate", help="compare an ISF with a guest's own VMCOREINFO")
    v.add_argument("--dump", required=True, help="raw guest memory image")
    v.add_argument("--isf", required=True, help="ISF to check (.json or .json.xz)")
    v.set_defaults(func=cmd_validate)

    p = sub.add_parser("patch", help="replace an ISF's symbol addresses from the deployed kernel")
    p.add_argument("--isf-in", required=True, help="ISF to fix (.json or .json.xz)")
    p.add_argument("--nm-file", required=True, help="`nm` output of the deployed kernel ELF (3 columns: addr type name)")
    p.add_argument("--isf-out", required=True, help="where to write the patched ISF (.json.xz)")
    p.set_defaults(func=cmd_patch)

    b = sub.add_parser("banner", help="replace an ISF's linux_banner with the guest's real one")
    b.add_argument("--isf-in", required=True, help="ISF to fix (.json or .json.xz)")
    b.add_argument("--isf-out", required=True, help="where to write the fixed ISF (.json.xz)")
    b.add_argument("--banner", help='the guest\'s `cat /proc/version` output')
    b.add_argument("--from-dump", help="a guest memory image to find the banner in")
    b.add_argument("--release", help="with --from-dump: only consider banners for this kernel release, e.g. 6.18.58.1")
    b.set_defaults(func=cmd_banner)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
