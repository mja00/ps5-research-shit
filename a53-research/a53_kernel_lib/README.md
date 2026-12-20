# A53 13.60 SRAM read payload library

This is a context-based C refactor of the request/response path in
`dump_1360.c`. It is scoped to the A53 SRAM window `[0, 0xC0000)` and accepts
no address outside that range. Its parser checks response type, sequence,
status, address, memory type, read access, requested length, and transferred
length. A multi-chunk read is staged so the caller's destination is copied
only after every chunk succeeds. The request uses `access_and_type =
0x02010001` (PA_TO_EL3, read), matching the local kernel's MP4 read builder
and the published FW 13.60 read measurements.

Public research on a FW 13.60 PS5 Pro reports successful `0x01040021` reads
inside `[0, 0xC0000)` and failed reads above that window, with success gated
on matching address, zero status, and full transferred length. That is
independent hardware evidence for this packet format, not a test of this
library or of the user's console. Locally, the available `a53_dwarf` reference
image has no `0x01040021 READ_MEMORY` entry and the production `a53.elf` in
`A53_13.60(DRAM+SRAM)` is zero-filled, so those artifacts cannot independently
verify the exact dispatcher.

The kernel's own MP4 coredump startup packet contains a `0x01040021` read
command for six fixed A53 ranges: `(0, 0x1b000)`, `(0x1b000, 0xd000)`,
`(0x62000, 0x3000)`, `(0x68000, 0x1000)`, `(0x85000, 0x31000)`, and
`(0xb6000, 0xa000)`. They all remain inside `[0, 0xC0000)`. The stream also
contains driver-selected NVMe/DMA queue ranges. Static tracing shows that
`a53io_proc_nvme1_attach` maps host queue buffers and supplies their ranges to
the MP4 softc; `mp4_build_sdbgp_read_result` then compresses bytes from the
host kernel virtual source pointer into a `0x02040021` result. The stream may
therefore contain selected host queue-buffer data, but this is not a general
A53-address read and does not demonstrate access to A53-private DRAM.

The kernel also wires `/dev/mp4/dump`'s `read()` callback to a finalized mDBG
coredump buffer. Static tracing now connects `mp4_coredump_entry` to that
buffer handoff. The coredump includes fixed SRAM requests and additional
driver-selected NVMe queue/DMA ranges. This is a real way to retrieve an
already-produced diagnostic stream, but it does not let the caller choose an
arbitrary A53 address. The queue ranges are selected by the kernel A53IO attach
path; whether their returned contents cover any particular DRAM region is
specific to that device configuration and still needs a validated capture.

## Copying the kernel's finalized coredump stream

`a53_dump_stream.c/.h` provides `a53_dump_copy_stream()`. It copies bytes from
an already-published `/dev/mp4/dump` descriptor to a caller-provided output
descriptor, handles interrupted and partial reads/writes, enforces a required
maximum byte count, and reports empty streams instead of treating them as a
successful dump. Static tracing in the local 13.60 kernel shows that the cdev
`read()` callback copies the finalized mDBG buffer to userspace and advances a
cursor. The helper does not start a coredump, issue SDBGP, or accept a memory
address. The resulting stream must be parsed and each SDBGP result validated
before payload bytes are treated as memory.

`a53_write()` is now **evidence-gated**, not permanently unsupported:

- `a53_spec_enum.c/.h` enumerates the *production* SDBGP command-spec table
  through `a53_read()` only (region `[0, 0x28000)`, optional full-window scan).
  The reference image's table lacks `READ_MEMORY` even though reads work on
  hardware, so the production table is the only authority for which commands
  the A53 dispatcher accepts. The report lists every entry (offset, command,
  handler) and flags any `0x0104xxxx` write-family command.
- `a53_write()` fails with `ENOTSUP` until `ctx.write_command_no` and
  `ctx.write_access_and_type` are configured from that evidence. When
  configured it sends the write command mirroring the read lifecycle (same
  mailbox trigger and sequence handling), with the payload inline after the
  memory argument — an unverified placement that only the probe can settle.
- `a53_write_probe()` is the closed-loop verdict: it writes a 16-byte pattern
  at a caller-chosen SRAM scratch address, reads it back with `a53_read()`,
  compares, and restores the original bytes in every path. Only a matching
  read-back confirms the primitive; a transport success without a memory
  change returns `EIO`. The sample `main.c` runs the enumeration and, when a
  write-family command exists, probes the uninitialized SRAM padding zone
  (`0x05f000`) before reporting `WRITE PRIMITIVE CONFIRMED`.

The 13.60 Ghidra analysis also shows that the `a53mm` and `a53mmsys`
character-device operation tables route their ordinary read/write callbacks
to stubs that return `0x13` (`ENODEV`). The read path implemented here is the
existing payload's explicit DECI5S/SDBGP mailbox sequence, not those cdev
callbacks and not a general kernel memory-copy interface.

## Runtime and build scope

This is **not** a generic or portable kernel API. It is a PS5 13.60 payload
implementation that depends on:

- `<ps5/kernel.h>` and `<ps5/payload.h>` from the payload SDK used by the
  existing project;
- `payload_get_args()`, `kernel_copyin()`, `kernel_copyout()`,
  `kernel_get_ucred_authid()`, and `kernel_set_ucred_authid()`;
- the `/dev/mp4/dump` device and its DECI5S/SDBGP event path;
- 13.60 kernel layout assumptions, including `BUS_DATA_OFFSET` and the
  `mp40` device/softc resource offsets.

The read path temporarily changes the current payload process auth ID to the
system-core value used by the existing source, writes request data through the
known MP4 mailbox/BAR2 path, waits for the device event, then sends the finish
ioctl, closes descriptors, and restores the original auth ID on every exit
path. This is a privileged payload operation, not a normal application API.

## Use

Compile with the PS5 payload SDK (not the Sony Prospero SDK alone). On Windows,
`build.ps1` uses the Sony Prospero compiler from `E:\SCE_PS5` and the separate
PS5 payload SDK headers/sysroot. On Linux, the included `Makefile` uses the
payload SDK's `toolchain/prospero.mk`. `main.c` is a sample object and is not
included in the static library; it requests one 4 KiB chunk at SRAM offset `0`
and writes it to `/data/a53-sram-00000000.bin` when linked as a payload.

The current source was compiled to ELF64 relocatable objects with target
`x86_64-sie-ps5` using the Prospero 10.00 compiler and PS5 payload SDK v0.45
headers/sysroot, then archived as `liba53kernel.a`. The archive contains
`a53_kernel_lib.o`, `a53mm_mapper.o`, and `a53_dump_stream.o`; `main.o` is kept
separate. The previous archive is preserved as
`liba53kernel.stale-20261115.a`. This verifies compilation and archive
formation only: it does not verify final payload linking, runtime API
resolution, firmware behavior, or a console run. In particular, `a53_write()`
remains unsupported and `a53_read()` is limited to the 768 KiB SRAM range.
External FW 13.60 Pro measurements validate the read command/window, but not
this library's exact kernel-layout discovery and mailbox lifecycle on the
user's target.

## Verified A53MM buffer-sharing ioctl

`a53mm_mapper.c/.h` is a separate thin wrapper for the callable A53MM
operation whose dispatch and argument layout are visible in the 13.60 kernel:
`/dev/a53mm`, ioctl `0xC030AC02`, six 64-bit slots. The kernel handler maps a
host-process virtual range for the A53 mapper and copies the resulting mapper
offset to the user pointer in slot 5. The wrapper accepts the five input slots
without inventing names for fields whose semantics are not recoverable from
this image, checks the constraints visible in the handler, and returns the
mapped offset.

Those pages are shared: the host retains its virtual mapping, so the CPU can
read or write the same buffer directly while the A53 mapper accesses it using
the returned offset. This is a real x86↔A53 shared-memory path. It is not an
interface for selecting arbitrary A53-private DRAM addresses, so it does not
replace `a53_read()` for A53 SRAM or establish a host alias for A53-private
DRAM. The caller must open `/dev/a53mm` with the target's required
permissions; ioctl availability and behavior on a running console remain
unverified here.

To rebuild on Windows, run `powershell -ExecutionPolicy Bypass -File .\build.ps1`
from this directory. Pass `-SceSdkRoot` and `-PayloadSdkRoot` if the SDKs are
installed elsewhere. On Linux, set `PS5_PAYLOAD_SDK` to the payload SDK root
and run `make`. No complete payload link or hardware result is claimed.
