# probe731 implementation notes — payload_args + multi-segment ELF loader

Implements `poc/payload.probe731.js` per `probe731-build-spec.md` and the authoritative
offsets in `probe731-authoritative-offsets.txt`. All of probe730's phases are untouched;
the new work is a self-contained `elf` phase that runs **after a successful kernel write
(while the forged fake-file table is still live) and before `verify` tears the donor page
down**. `node --check` and `poc/lint.sh` (syntax + no chain-global collisions) both pass.

## What was added

1. **Runtime ELF fetch (sync XHR, not base64-embed).** A top-level IIFE fetches
   `argtest.elf` (const `P731_ELF_NAME`) from the doc root into `globalThis.P731_ELF_BYTES`.
   `poc_prepare` copies it to `q.elfBytes` and parses it (`q.elfInfo`).
2. **dlsym resolution.** `poc_prepare` derives `libkernel_base = errno_fn - impl.lk_errno`
   and resolves `sceKernelDlsym` via the existing global `find_libkernel_symbol` →
   `q.dlsymAddr` (payload_args+0x00).
3. **`elf` phase state machine** (`q.es`): `sock → sockopt → fd1 → fd2 → fp → fp2 → fdata
   → kpipe → pcb → opt → link → linkchk → jcreate → jalias → jmap → xfer(×N) → call → done`.
   - Reuses probe730's GPU-DMA donor-forge primitive: arbitrary **kread** via forged slots
     36–39 + `ioctl(0x4004a101)` (`p731ElfKread`, up to two independent 8-byte words/round),
     arbitrary **kwrite** via forged slot 40 + `fchown` writing `f_data+0x14/+0x18`
     (`p731ElfKwrite`). Both rebuild the page from `q.donorPage` (the R15 forged snapshot),
     so they are immune to `q.srcBuf` being left holding the jit test-ELF bytes.
   - rwpair: `socket(AF_INET6,SOCK_DGRAM)×2` + `setsockopt(IPPROTO_IPV6,IPV6_PKTINFO,20)` each,
     fd-walk to each `pktopts`, one link write `*(master_pktopts+0x10)=victim_pktopts+0x10`,
     read-back check.
   - rwpipe: `pipe2()` + fd-walk to the read fd's `f_data` = `kpipe_addr`.
   - ELF loader: `jitshm_create(size,RWX)` → `jitshm_alias(RW)` → `mmap(RX)`/`mmap(RW)`,
     build the loaded image in JS (segments placed + `R_X86_64_RELATIVE` applied against the
     RX base), transfer it to the RW alias in `P731_SZ` (0x4000) chunks through `xferFd`
     (the exact bounce probe730's jit_exec already proves), then `native_call(rxBase+entry,
     [payload_args*])` and read `*payloadout`.
4. **Entry points into the chain.** `p731AfterKRW(q)` is called from every write-success
   transition (`gpu_copy`, `remap_write`/`thrash_more`, `write`) and from jit_exec's
   `toVerify`. It enters `elf` once (`q.elfAttempted` guard) iff the ELF parsed, the table
   is live (`hitFd`, `twentyTwo`, `readSafe`, slide, canonical `curProc`); otherwise falls
   through to `verify` exactly as before.
5. **Beacons:** `P731ELF0` (prepare: fetch/parse/dlsym), `P731E1..E14` (per step),
   `P731RWPAIR`, `P731RWPIPE`, `P731ELF` (segs/relocs/base/entry), `P731ELF$`
   (`argOk`/`secflags`/`payloadout`/`ret`), and new `elf*`/`secflags` fields on the final
   `P731$` line.
6. `P731_ROUNDS` 90 → **160** (the walk + write + jit + the ~22-round elf chain + cleanup
   exceed 90; extra rounds idle harmlessly after cleanup completes).

## Offsets used (authoritative, from ps5-payload-sdk crt/kernel.c)

```
p_fd     = kread64(curProc + 0x48)
fd_files = kread64(p_fd + 0)
fileptr  = kread64(fd_files + 8 + 0x30*fd)   // struct file*
obj      = kread64(fileptr + 0)              // f_data (socket* or pipe*)   <- NOTE: double deref
socket:  so_pcb = kread64(obj+0x18); pktopts = kread64(so_pcb+0x120); slot = pktopts+0x10
pipe:    kpipe_addr = obj
kwrite link: kwrite64(master_pktopts+0x10, victim_pktopts+0x10)
kdata_base = 0xffffffff80ef0000n + q.slide
```

The f_data lives at `fileptr+0` reached by a **double dereference** of the fde slot
(`fd_files+8+0x30*fd` → `fileptr`, then `+0` → f_data). This matches the SDK exactly; the
older `pktopts_rw.js` walk used `*(fp+0x18)` for the socket and is NOT what the SDK does —
the SDK/authoritative chain is used here.

## Runtime-verification points for the operator (on a landed hit)

- **`pipe2` = syscall 542.** If `P731E1` shows `pipe2=<negative>`/`rfd=-1`, the firmware
  numbers pipe2 differently; change `P731_SYS_PIPE2`. (`socket=97`, `setsockopt=105`,
  `jitshm_create=533`, `jitshm_alias=534`, `mmap=477` are the probe's existing numbers.)
- **fd-walk / f_data double-deref.** `P731E3..E10` print every hop; each must be a canonical
  kernel pointer (`0xffff8…`). `P731RWPAIR linked=1` (read-back == `victim_pktopts+0x10`)
  confirms the rwpair one-shot landed. `P731RWPIPE kpipe=0x…` confirms the pipe addr.
- **dlsym.** `P731ELF0 dlsym=0x…` must be non-zero (libkernel `sceKernelDlsym`). The SDK's
  `__kernel_init` requires it to resolve `__error`; if 0 the payload bails.
- **Milestone.** `P731ELF$ argOk=1 secflags=0x17 payloadout=0x17` ⇒ payload_args kernel R/W
  mechanism validated end to end. `P731ELF segs=3 relocs=140/140` confirms the loader.

## Switching to elfldr-ps5.elf

Set `P731_ELF_NAME = 'elfldr-ps5.elf'`. The loader is size-driven (jitshm sized to
`q.elfInfo.span`, chunk count `span/0x4000`), so the 394KB 3-segment ELF loads by the same
path; only RELATIVE relocs are applied (GLOB_DAT are left for elfldr's own crt + our dlsym,
matching ps5-payload-dev). `index.html`'s POC selector is left unchanged for the operator.
