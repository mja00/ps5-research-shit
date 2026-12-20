# Capturing kstuff's klog trail on 14.00 up to the panic

**Goal:** stream the kernel-log (kstuff's `klog_printf` trail) off-console in real
time so we see the EXACT last step before kstuff panics 14.00 (resume-gate /
core_main / A53 install).

**Verdict:** build and send the custom **`klogtail`** payload (sysctl
`kern.msgbuf` streamer). It is pure userland — no kernel R/W, no `/dev` access,
no socket overlap — so it **cannot panic the kernel**, and it streams each
snapshot to the PC on every change, so the trail persists before the reboot.
A kernel-R/W fallback (`klogtail_krw`) is provided for the (unlikely) case the
sysctl node is gated. **Both are already built and verified to compile.**

Files (all in `elfldr-bootstrap/klogtail/`, built against the same SDK as
`kdump/`):
- `klogtail.c`      → `klogtail.elf`      (Option A, primary)
- `klogtail_krw.c`  → `klogtail_krw.elf`  (Option B, fallback)
- `Makefile`
- `recv_klog.py`    (PC receiver, live tail + final-snapshot file)

---

## Operator runbook (Option A — primary)

1. **Edit the PC IP** in `klogtail.c` (`#define PC_IP "192.168.48.64"`) if yours
   differs, then build (already built, rebuild only if you changed the IP):
   ```bash
   cd elfldr-bootstrap/klogtail
   export PS5_PAYLOAD_SDK=/tmp/ps5sdk/ps5-payload-sdk
   make
   ```
2. **Start the receiver on the PC** (listens :9098, live-tails, keeps the latest
   full snapshot in the OUT file):
   ```bash
   ./recv_klog.py klog_1400.txt
   ```
3. **Send the capturer to the console** (before loading kstuff). `send-payload.sh`
   lives one level up in `elfldr-bootstrap/`:
   ```bash
   ../send-payload.sh klogtail.elf       # -> elfldr :9021
   ```
   The receiver immediately prints the current dmesg and
   `first_sysctl_rc=0`. If it prints `first_sysctl_rc != 0`, the node is gated →
   switch to Option B below.
4. **Now load kstuff** (`send-payload.sh kstuff_1400.elf`, or however you load
   it). Watch the live tail. kstuff logs each step with `kstuff-ng: ...` prefixes
   (`core_main entry`, `r0gdb_init ok`, `kekcall ok`, `fpkg: ...`, A53
   transaction lines). The **last line printed before the console reboots is the
   failing step.** `klog_1400.txt` holds the complete trail.

### Option B — fallback (only if `first_sysctl_rc != 0`)
```bash
# PC:
./recv_klog.py --krw klog_1400.txt
# console:
../send-payload.sh klogtail_krw.elf
# then load kstuff as above
```
`klogtail_krw` scans kdata for the `struct msgbuf` (magic `0x063061`) and reads
the ring with `kernel_copyout` — the exact primitive `kdump.c` already uses
safely (kdata VAs only; never `.text`/XOM/`/dev/dmem`, so no pipe/dmem panic).
If it exits with code 20 it couldn't find the struct (widen `SCAN_SPAN`).

---

## Why this captures kstuff's log (evidence)

kstuff's `klog_printf` is the ps5-payload-sdk one (`<ps5/klog.h>`, impl in
`crt1.o`). Decompiled `klog_puts` (crt1.o `.text.klog_puts`):
- `__crt_syscall(0x14, ...)` → `getpid` (log prefix),
- `__crt_syscall(0x268, ...)` → thread-name for the `[%s]` tag,
- **`__crt_syscall(0x259=601, 7, msg, 0)`** → the PS5 kernel debug-out syscall
  (`sceKernelDebugOutText`, channel 7), which **appends to the kernel message
  buffer (`msgbuf`)**.

`msgbuf` is exactly what `sysctl kern.msgbuf` dumps (Option A) and what `/dev/klog`
reads. So every `kstuff-ng: ...` line (main.c, core_main.c, a53_transport.c) lands
in `msgbuf` and is captured. The `kern.msgbuf` RD node exists on 14.00 — F7 lists
`unprivileged_read_msgbuf` (`0x81d093a0`) as a real "dmesg read" info-leak gate;
our payload runs with the exploit's elevated creds so the read succeeds.

Kernel offsets used by Option B (from `14.22/kernel.elf`, `.text`-identical to
14.00): unslid `DATA_BASE = 0xffffffff80ef0000`; `struct msgbuf` LP64 layout
`+0x00 msg_ptr`, `+0x08 msg_magic(0x063061)`, `+0x0c msg_size`, `+0x10 msg_wseq`,
`+0x14 msg_rseq`. No fragile `msgbufp` offset is needed — it is found by magic.

---

## Why `klogsrv-ps5.elf` never binds :3232 (RE findings)

Disassembled `klogsrv-ps5.elf` vs the working `ftpsrv-ps5.elf`. They are built
from the same `main.c`/`serve_file` template (both have `find_pid`,
`thr_set_name`, `serve_file`, identical DT_NEEDED). Key facts:

- **The "main returns → elfldr unloads it" theory is FALSE.** `main` never
  returns: after setup it enters an infinite `serve_file; sleep(3); goto` loop
  (`main+0x277`). Same shape as ftpsrv.
- **`/dev/klog` is NOT what gates the bind.** `serve_file` does
  `getifaddrs → socket → setsockopt(SO_REUSEADDR) → bind(:3232) → listen` at
  `serve_file+0x3b4` (bind) *before any connection*. The `open("/dev/klog")`
  happens per-connection inside `serve_file_while_connected`, i.e. only AFTER a
  client connects. So "never binds :3232" means the payload died/looped **before**
  reaching `bind` — not a `/dev/klog` permission problem.
- The only pre-bind gates in `serve_file`: (1) `getifaddrs` must return a
  non-loopback, non-`127.` AF_INET interface, else it returns 0 **without
  binding** and main silently re-loops; (2) the `find_pid("klogsrv.elf") + kill`
  self-cleanup loop at `main+0x1af`. Note `thr_set_name` sets `td_name`, not
  `p_comm`, so `find_pid` (which compares `ki_comm`) most likely matches nothing
  and is not the blocker.

Since ftpsrv uses the *same* `serve_file` and binds :2121 on this console, the
interface path is fine — so klogsrv's failure is a klogsrv-specific load-time
fault (embedded reloc/`__klog_init` symbol resolution in the hijacked host, or a
stuck prior instance), which is **not statically decidable without the log we are
trying to capture.** The `klogtail` payload sidesteps all of klogsrv's fragility
(no `getifaddrs`, no `find_pid`/`kill`, no per-connection file serving) — and will
also reveal klogsrv's own failure if you care.

---

## Alternatives considered (and why not)

- **`/dev/klog` via the live `ftpsrv` (RETR /dev/klog):** panic risk is LOW —
  `/dev/klog` is the syslog char-stream device, not memory-mapped like the
  `/dev/dmem` reads that panicked us earlier; reading it is architecturally safe.
  BUT it is unreliable as a transport: ftpsrv serves files with `fstat` +
  `sendfile`, and `sendfile` on a char device returns EINVAL/ENOTSUP (no data),
  and `/dev/klog` is a clone device you can't pre-open persistently through the
  panic. **Not recommended** (low risk, but won't actually deliver the stream).
- **`shsrv-ps5.elf` (remote shell):** it's an `execve`-based telnet shell with no
  `dmesg`/`cat` builtin and no standard coreutils on PS5; a human-driven shell is
  not a streaming-through-panic capture. **Not recommended.**
- **Post-reboot crash log:** PS5 keeps a CoreDump/`SceSysCore` crash record, but
  pulling/parsing it is more work and may not retain the `msgbuf` text. Streaming
  (above) is cleaner and catches the pre-panic step directly. Keep as a last
  resort only if streaming can't be made to work.

---

## Robustness notes
- Poll is 20 ms; the failing `klog_printf` is emitted *before* the fault, so it is
  captured even if the very last poll after the fault never completes.
- Option A sends full snapshots on change; the PC keeps the latest, so the final
  file = complete klog up to the last change before reboot. No circular-buffer
  reconstruction needed.
- If the receiver shows nothing after `kstuff` load but the console reboots, the
  panic happened so fast that no new `klog_printf` ran after the last captured
  line — that last line is still your failing step.
