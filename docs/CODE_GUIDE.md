# Code guide

How `wsl.py` works, how the ISF tooling fits in, and the memory-layer background
you need to follow either. Usage and install are in [../README.md](../README.md).

---

## 1. `wsl.py`

One file, one plugin: `windows.wsl.linux_plugins`. Volatility names a plugin
`module.__name__ + "." + class.__name__` (with `volatility3.plugins.` stripped),
so the class `linux_plugins` in `windows/wsl.py` becomes `windows.wsl.linux_plugins`.
The Linux plugin to run is chosen with `--linux-plugin`, not by a separate class,
so `vol.py -h` shows a single entry for the whole family.

### 1.1 Module-level helpers

| Function | Purpose |
|---|---|
| `_linux_plugin_table()` | `{"pslist.PsList": cls, ...}` for every non-hidden `linux.*` plugin, from `framework.list_plugins()` (nested packages such as `linux.malware.*` included). Computed on demand, so it always reflects what is installed. |
| `_resolve_linux_plugin(name)` | Maps user text to a class. Accepts `linux.ip.Addr`, `ip.Addr`, or a bare module name (`lsmod`, `linux.lsmod`) when the module holds exactly one plugin. Ambiguous (`ip`) or unknown names raise an error that lists the candidates. Case-insensitive. |
| `_linux_plugin_name_from_argv()` | Reads `--linux-plugin X` / `--linux-plugin=X` from `sys.argv`. See §1.2. |

Constants: `WSL_PROCESS_NAMES` (`vmmemwsl`, `vmmem`), `_DUMP_CHUNK_SIZE` (10 MB),
and `_DEFAULT_HOLE_START/_SIZE` (`0xF8000000`, 128 MiB; the fallback if the layout can't be
detected, see §1.4).

### 1.2 `get_requirements()`

Every Volatility plugin declares its options here and the CLI turns each into an
argparse flag:

1. `kernel` — the Windows kernel module (used to walk the process list).
2. `linux_plugin` — the selector (`--linux-plugin`). Its help text lists every
   available Linux plugin, so `windows.wsl.linux_plugins -h` is where you
   discover them.
3. `wsl_process` — optional process-name override.
4. `dump_extra_regions` — optional flag to also write the non-RAM spans.
5. The chosen Linux plugin's own requirements (e.g. `--pid` for `bash`), except
   its `kernel` requirement, which the plugin satisfies itself from the dump.

Volatility builds all argparse options *before* parsing the command line, so the
class cannot yet know which Linux plugin was chosen. `_linux_plugin_name_from_argv()`
therefore peeks at `sys.argv`; if it finds a resolvable name, that plugin's options
are appended. Limitation: this works from the `vol.py` command line only. A caller
that builds the configuration programmatically must set the Linux plugin's options
itself.

### 1.3 `run()`

1. Resolve `--linux-plugin`. A missing, unknown or ambiguous name is logged with
   `vollog.error` and re-raised (Volatility prints only a generic "unexpected
   situation" for a bare `PluginRequirementException`).
2. `_find_wsl_candidates()` — every process named `vmmemWSL`/`vmmem`. A
   recently-exited instance can still sit in the process list with an empty VAD
   tree, so all matches are returned, not just the first.
3. Candidates are tried in order, a process literally named `vmmemWSL` first (plain
   `vmmem` is also used by other lightweight VMs such as Windows Sandbox). For each,
   `_dump_guest_memory()`; a candidate with no usable memory is skipped with a warning.
4. `_run_linux_plugin(dump_path)` on each candidate that dumped. If the memory is not an
   analysable Linux guest (`UnsatisfiedException`: no matching ISF, or not a Linux VM)
   the next candidate is tried. Only when candidates run out is an error logged: the
   ISF problem if any candidate dumped but couldn't be analysed (a later stale process
   can't hide it), otherwise "no candidate had usable guest memory".

### 1.4 `_dump_guest_memory()` and `_dump_span()`

**Which VADs are the guest.** `vmmemWSL` has several VADs, and guest RAM is split
across them: a *low block* (guest-physical 0 up to the MMIO hole; `0xF8000000` bytes on a
guest of 3.875 GiB or more) and a *high block* from 4 GiB up. Neither the biggest VAD
alone nor "VADs that are adjacent in host memory" is reliable. The first version merged
adjacent VADs and took the largest run; that worked on five captures where the two blocks
happened to sit end to end, and silently lost the high block on a 4 GiB guest, where it
was allocated at a *lower* host address (and the e820 check then wrongly agreed). So
`_select_ram_ranges()` picks the VADs by what they are:

1. only VADs with committed pages are candidates (below);
2. VADs of 32 MiB or less are ignored: every `vmmem` process holds one fixed 32 MiB
   private VAD that is not guest RAM (the guest's e820 map has nothing there);
3. the VAD whose size is 3-4 GiB is the low block and goes first; any other remaining
   VAD is higher RAM and follows in host-address order. A guest under 3.875 GiB has just
   the one block.

The chosen `(host start, size)` ranges are streamed back to back in that order, with the
hole's zeros inserted at the low block's end, so the file is laid out by guest-physical
address whatever the host order was.

**Only committed VADs are candidates.** Every `vmmemWSL` process also carries a ~4 GiB
`PAGE_NOACCESS` reservation (`0x10000-0xffffffff`, commit charge 0) that holds no data.
On the 15.5 GiB guests the RAM out-sizes it, but on a 2 GiB guest the reservation is the
"largest span" and was dumped instead (an empty 4 GiB file, then "ISF not satisfied"). So
VADs with a commit charge of 0 are ignored (falling back to all VADs if none is committed).

**The MMIO hole.** Page tables contain *guest-physical* addresses and Volatility's
Intel layer reads the physical layer at that offset, so the dump must be laid out
by guest-physical address. The guest's map is RAM at `0 .. 0xF8000000`, a 128 MiB
device hole, then RAM again from `0x100000000`. The host maps only the RAM, back to
back, so above 4 GiB the span is 128 MiB "short". `_dump_span(layout=...)`
writes that many zeros at the hole's start (`0xF8000000` on the tested guests),
restoring *file offset == guest-physical address*. This was measured, not assumed: a guest page-directory page at
guest-physical `0x1012b7000` was found in the span at `0xF92B7000`
(= gpa − `0x8000000`) and contained valid direct-map entries. Without the hole,
every page-table walk above 4 GiB reads the wrong page (zeros) and every plugin
that translates virtual addresses returns nothing, while `psscan` — which never
translates — still works.

**Where the hole's position comes from.** Not a constant: `_choose_hole_layout()`
reads it from the Windows structures. Hyper-V's worker process allocates the guest's
low-RAM block and high-RAM block as two separate private VADs (not always adjacent in
host address space, see above). In the 15.5 GiB captures (kernels 5.15 and 6.18) the VADs
were `0xf8000000` and `0x2ef600000` bytes, in the 6 GiB ones `0xf8000000` and
`0x88000000`, in the 4 GiB one `0xf8000000` and `0x8000000`, and the low VAD's size equals
the guest's low-RAM top exactly (`BIOS-e820` usable up to `0xf7ffffff`). High RAM then
resumes at 4 GiB, so `hole = 4 GiB − size(first VAD)`. Guard rails: the first VAD must
be between 3 GiB and 4 GiB (otherwise it is not "RAM below an MMIO gap" — e.g. a 2 GiB
guest split in two 1 GiB VADs must *not* get a hole); a single VAD larger than
`0xF8000000` falls back to the default 128 MiB at `0xF8000000` with a warning; a guest
that fits below the gap gets no hole. `--mmio-hole START:SIZE|none` overrides all of it.

The VADs are only what the user-mode worker allocated; the authoritative
guest-physical-to-host-address table lives in the Hyper-V Virtualization
Infrastructure Driver (`vid.sys`), which this plugin does not parse.

**Cross-check (`_E820Scanner`).** While each 10 MB chunk is written, it is also
scanned for the guest kernel's early boot-log lines
`BIOS-e820: [mem 0x...-0x...] usable` (plain text in RAM, so no address translation
is needed; a line split across two chunks is handled). Lines are grouped by proximity,
because stale copies from earlier boots also sit in free memory (52 groups were found in
one capture), and the layout counts as confirmed if *any* group agrees: the highest RAM
address in the group equals our RAM top (so a high block we failed to include is caught,
not ignored), and a low range ends where the hole starts while a high range begins where it
ends. Otherwise the plugin warns, showing the distinct memory maps it did find. The check
is informational only, is skipped when an existing dump is reused, and costs roughly
13–30 s per 16 GiB.

**Dump reuse and provenance.** `vmmemwsl.pid<PID>.dmp` is many GB, so an existing one
is reused - but name and size alone are not proof it came from *this* image: Windows
reuses PIDs, and two captures of a same-sized guest give same-named, same-sized files
with different contents (this silently analysed the wrong guest before the fix). So each
dump gets a sidecar `<dump>.json` holding the Windows image (path, size, mtime), the
process (PID and create time), the span and the hole layout. Reuse requires the file's
size *and* the sidecar to match exactly. The sidecar is deleted before a dump starts and
written only after it finishes, so an interrupted or truncated dump is never trusted; a
dump with no sidecar (older versions) is re-written once; and if the image can't be
fingerprinted (not a local file) nothing is reused.

**Streaming.** The write loop reads 10 MB at a time with
`proc_layer.read(offset, size, pad=True)`, so memory use is flat whatever the guest
size; `pad=True` zero-fills unmapped pages instead of aborting (the same convention
as `windows.vadinfo`/`windows.memmap --dump`). The plugin writes to a path it
chooses with a plain `open()` rather than Volatility's `self.open()`, because it
needs the real filesystem path a moment later to point a new context at the file.

### 1.5 `_run_linux_plugin()`

Creates a **second, independent** `contexts.Context()` whose physical layer is the
dump, then follows the same sequence the CLI performs for `-f <file> <plugin>`:

```python
linux_ctx.config["automagic.LayerStacker.single_location"] = \
    requirements.URIRequirement.location_from_file(dump_path)
chosen = automagic.choose_automagic(automagic.available(linux_ctx), target_cls)
linux_ctx.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(target_cls)
plugin = plugins.construct_plugin(linux_ctx, chosen, target_cls, "plugins", ...)
```

Values the user gave for the Linux plugin's own options are copied into the new
context at the config path that plugin expects. Because this *is* the normal
automagic path, banner-to-ISF matching, KASLR and page-table (DTB) discovery behave
exactly as for any Linux image. An unsatisfied requirement (typically no matching
ISF) is logged with a hint to check `symbols/linux/`, then re-raised.

---

## 2. ISF tooling

An ISF (Intermediate Symbol File) tells Volatility a kernel's **struct layouts**
(types) and **symbol addresses**. Volatility picks the ISF whose `linux_banner`
bytes exactly match the image. Both parts must match the *deployed* binary, and a
locally rebuilt kernel does not guarantee that.

### 2.1 `tools/build_wsl2_vmlinux.sh`

Builds a debug-info `vmlinux` from Microsoft's `WSL2-Linux-Kernel` tree
(dwarf2json needs DWARF, which the shipped kernel lacks). It starts from
Microsoft's `config-wsl`, turns on `CONFIG_DEBUG_INFO`, disables `-Werror`, then
retries the build up to 15 times, healing two failure classes from the log:

- **`No rule to make target`** for an object — comment that object out of its Makefile.
- **A compile error in a legacy netfilter file** (`net/*/netfilter/{ipt,ip6t,xt}_*.c`)
  — find the guarding `CONFIG_` symbol in that directory's Makefile and disable it
  with `scripts/config` instead of patching source. Disabled symbols are recorded
  in `kconfig-disables.txt` and re-applied on every run (the script always restarts
  from the clean base config).

**Build on a native Linux filesystem.** The tree contains files that differ only by
case (`ipt_ECN.h` / `ipt_ecn.h`). On a case-insensitive mount (`/mnt/c`) git
silently collapses them, causing a real compile error and, if "fixed" by disabling
that option, a kernel that is no longer code-identical to the deployed one.

### 2.2 `tools/isf_tools.py validate`

A running Linux kernel publishes a VMCOREINFO note in RAM (starts with
`OSRELEASE=`) listing real runtime symbol addresses and `KERNELOFFSET`. For a
correct ISF, `runtime address − KERNELOFFSET == ISF address`. The script finds the
note in a dump, compares every symbol it shares with the ISF, and exits non-zero on
any mismatch. Values outside the kernel-text range (e.g. `mem_section`, a heap
pointer) are skipped. This is the ground truth check for any new ISF. Exit status:
0 all match, 1 some differ, 2 no VMCOREINFO note found.

### 2.3 `tools/isf_tools.py patch`

Why a rebuilt ISF can be wrong: for 6.18.33.2 the local rebuild (gcc 11.4 /
binutils 2.38) laid the kernel out differently from Microsoft's (gcc 13.2 /
binutils 2.41), so every symbol address was off — `fair_sched_class`, `init_task`
and the rest — and even `psscan` found nothing. (For 5.15.167.4 the layouts
happened to be identical.) The subcommand keeps the rebuilt ISF's types and replaces
each symbol's `address` with the deployed kernel's, matched by name. Symbols whose
name occurs more than once in the deployed kernel are left alone, so a duplicated
static can never be pointed at the wrong copy. The deployed kernel's symbols come
from `vmlinux-to-elf` (recovers the embedded kallsyms) + `nm`.

### 2.4 `tools/isf_tools.py banner`

The banner embeds build host, compiler and timestamp, which a rebuild can never
reproduce, and Volatility selects the ISF by its exact bytes. Patching it only affects ISF
*selection*; layout and addresses are governed by the steps above. The subcommand takes the
text of `cat /proc/version` (`--banner`; it appends the newline and NUL the kernel's string
ends with) or finds the banner in a guest image (`--from-dump`). RAM holds several copies of
the banner and some are damaged (one had `UTC 202626`, another had its date cut off), so
candidates must match the exact shape of a Linux banner, including a complete build date; if
more than one distinct candidate survives it refuses to guess. It also refuses text that
doesn't start with `Linux version `.

### 2.5 `tools/make_isf.sh`

Runs the whole recipe in order: preflight (build tools, `dwarf2json`, WSL memory and disk,
and a real test that the build directory's filesystem is case-sensitive, because the kernel
tree has files that differ only by case) -> shallow clone of the tag -> `build_wsl2_vmlinux.sh`
-> `dwarf2json` -> symbols of the deployed kernel (`vmlinux-to-elf` + `nm`, or a given `nm`
listing) -> `isf_tools.py patch` -> `isf_tools.py banner`. Each step reuses its output if a
re-run finds it in the work directory, and says so. It checks the banner against the tag
before building (a 6.6 banner for a 6.18 tag is rejected in a second, not after 15 minutes),
refuses a `--workdir` under `/mnt`, and never deletes anything. It cannot validate: that needs
a capture of the kernel, so it ends by printing the `isf_tools.py validate` command.

The first end-to-end run of it on a kernel with no ISF (6.18.58.1) took 12 minutes and gave
an ISF identical in symbols, types and addresses to one assembled by hand (only the SHA-256
of the two separately built `vmlinux` files in the metadata differs); validated against a real
guest it matched 13 of 13 VMCOREINFO symbols and every plugin tried returned data. An earlier
attempt to run the same chain failed at its first step (no `python3-venv` in that WSL, which
needs `sudo`), which is why the docs use `pip install --user`.

---

## 3. Memory-layer background

### 3.1 Layers

A Volatility layer implements `read(offset, length)`; what differs is what
"offset" means.

- A **physical layer** (`FileLayer`) treats a raw dump as stored: offset is the
  physical address.
- A **translation layer** (`Intel32e`, ...) sits on a physical layer and turns a
  *virtual* address into a physical one before reading — the same 4-level x86-64
  page walk (PML4 → PDPT → PD → PT) the CPU's MMU does, in software. It needs one
  input beyond the layer below it: the physical address of the top-level table,
  the **DTB** (what the CPU loads into `CR3`), called `page_map_offset`.

Any plugin that follows a pointer (walk `init_task`'s task list, read a module
list) ends up as "translate this virtual address, then read the physical layer".
So if a physical page the walk needs is at the wrong offset in the file, that
pointer fails. This is exactly what the missing MMIO hole caused (§1.4).

### 3.2 How Linux's DTB and KASLR shift are found

`LinuxIntelStacker` scans the physical layer for the bytes of `swapper`'s (PID 0)
`comm`, validates the hit as `init_task` (`pid == 0`, `state == 0`), then derives:

- **`aslr_shift`** — virtual-side KASLR: runtime `init_task->files` versus the ISF's
  `init_files` symbol address.
- **`kaslr_shift`** — physical-side KASLR: where `init_task` was actually found
  versus where the ISF address maps under the fixed (non-KASLR) formula
  `addr − 0xFFFFFFFF80000000`.

The DTB is `virtual_to_physical_address(init_top_pgt + kaslr_shift)`. This is why
ISF symbol *addresses* matter so much: a wrong `init_files` address makes the whole
chain compute a plausible but meaningless number.

### 3.3 Symbol addresses come back masked

`symbol_space.get_symbol(...).address` and `module.get_symbol()` return addresses
masked to 48 bits (`0xffff82e13940`), while the ISF file stores the sign-extended
form (`0xffffffff82e13940`). OR in `0xFFFF000000000000` when bit 47 is set before
comparing them by hand.

### 3.4 Two linear regions, two KASLR bases

x86-64 Linux has a **kernel-text mapping** (`0xffffffff8...`, where `init_task` and
other static symbols live) and a **direct map / physmap** (where slab-allocated
objects such as every `task_struct` live). Both are `virtual = physical + constant`,
but the physmap base is randomized separately (`CONFIG_RANDOMIZE_MEMORY`; e.g.
`0xffff8bb700000000` on one boot). A pointer such as `init_task.tasks.next` is a
physmap address, which is why the first pointer hop is where a wrong physical
layout shows up.

### 3.5 Why `psscan` is the canary

`linux.psscan` scans the *physical* layer for the address of scheduler-class
symbols (`fair_sched_class`, ...) and builds `task_struct` objects directly on the
physical layer. No pointer chasing means no translation. That makes it the fastest
sanity check of a new ISF: if psscan finds processes the ISF's addresses are right;
if `psscan` works but `pslist` is empty or short, suspect (a) the dump layout (the
MMIO hole), (b) a page-table problem, or (c) pages Windows has paged out (§3.6), which
read as zeros and stop any pointer walk at the first one. Telling (a) from (c): walk the
first failing pointer by hand and ask the Windows process layer what state that page's
PTE is in.

### 3.6 The Windows side

The outer context works the same way in miniature: `proc.add_process_layer()` builds
a translation layer over the Windows physical layer using that `EPROCESS`'s own DTB
(found by Windows' self-referential-PML4 automagic), and the VADs live inside that
address space. `_dump_guest_memory()` reads through it to pull guest RAM into a
flat file, which becomes the physical layer of the second, Linux-side context. Two
independent layer stacks are chained only by a file on disk.

**What the Windows page-table entries say about guest RAM.** Reading the span through
the process layer, each page is in one of these states:

| State | Meaning | In the dump |
|---|---|---|
| Valid / transition | resident (transition = trimmed but still in RAM) | readable |
| Zero PTE | never touched, or returned to the host | zeros; normal for unused guest RAM |
| Paged out (`SwappedInvalidAddressException`) | written to a Windows paging file | **missing**, read as zeros by `pad=True` |

Sampling 1 page in 64 across the span gave very different pictures:

| Capture | Zero PTE | Paged out | Readable |
|---|---|---|---|
| 15.5 GiB guest, fresh | ~83% | ~0% | ~17% |
| 6 GiB guest, idle 9 hours | ~67% | ~22% | ~6% |
| 6 GiB guest, fresh, VMware VM running alongside | ~67% | ~5% (+~2% other invalid) | ~27% |

Zero PTEs do not affect in-use kernel structures. Paged-out pages can: on the 6 GiB
capture PID 1's `task_struct` (guest-physical `0x100340000`) was in paging file 2, so
`init_task.tasks.next` led to an all-zero page and `pslist` stopped after 11 tasks
(`psscan`: 394). It is not only a matter of time: with a second VM competing for host
memory, a freshly started guest lost enough pages (a guest page-table page at
guest-physical `0x1058a5000` was non-resident) that the walk stopped after the 134
kernel threads and never reached user processes. The pagefile index is `(PTE >> 1) & 0xF`; Volatility's Windows layer
can resolve such pages from swap layers supplied with `--single-swap-locations`
(`WinSwapLayers` numbers them in the order given, and the `n`-th layer serves paging
file `n`), but whether this plugin's process layer picks them up is untested.
