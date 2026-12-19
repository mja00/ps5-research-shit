# probe731 build spec — payload_args kernel R/W + multi-segment ELF loader

Goal: `probe731.js` = copy of `probe730.js` extended so that, on a landed hit
(verifyOk path), it (1) sets up SDK-format kernel R/W (rwpipe + rwpair), (2)
builds a `payload_args_t`, (3) loads a real multi-segment SDK PIE into jitshm
(replacing probe730's single-segment loader), and (4) jumps to its entry with
rdi=payload_args. **Milestone target: load `argtest.elf`, read `*payloadout`,
expect `0x17`** (= our security_flags). That proves the whole mechanism; the
394KB elfldr is then the same loader with a bigger blob.

Reference: `14.22/elfldr-aniketoshen-bootstrap-recipe.md`.

## argtest.elf metadata (the validation payload, base64 in elfldr-bootstrap/argtest/argtest.b64)

- entry = 0x0, PT_DYNAMIC va=0x10000, span (roundup 0x4000) = **0x18000**
- PT_LOAD: `off 0x4000 va 0x0 filesz 0x901d` (RWX), `off 0x10000 va 0xc000 filesz 0x4f00`,
  `off 0x18000 va 0x14000 filesz 0x1c memsz 0x960` (.bss tail → zero-fill)
- relocs: 140 × R_X86_64_RELATIVE only. Apply: `*(base + r_offset) = base + r_addend` (8-byte LE).

## payload_args_t (userland buffer, pass pointer as rdi to entry)

```
+0x00 sys_dynlib_dlsym  (sceKernelDlsym addr; see dlsym below)
+0x08 rwpipe   -> int[2] = {pipe_rfd, pipe_wfd}
+0x10 rwpair   -> int[2] = {master_sock_fd, victim_sock_fd}
+0x18 kpipe_addr   (kernel addr of rwpipe's struct pipe)
+0x20 kdata_base_addr = 0xffffffff80ef0000n + q.slide
+0x28 payloadout -> int* (probe731 reads this after the call)
```

## probe730 primitives to reuse (exact)

- **Kernel READ** (arbitrary kaddr → 4 bytes, ×4 per submit): new phase, forge
  `slotOffs[36+i] = kaddr_i - 0xbc`, write_buffer(srcBuf), p730PushSrc + sv0/pm4W24
  cmdW + sv1 cmdR + gcFd submit + sleep50, then `ioctl(hitFd+36+i, 0x4004a101, drOut+i*4)`.
  Read results in poc_done. Model: `read_copypte` phase.
- **Kernel WRITE** (8 bytes → arbitrary kaddr): forge `slotOffs[40] = kaddr - 0x14`,
  submit, then `fchown(hitFd+40, lo32, hi32)` (syscall 123). Model: `raMap` phase (line ~764).
- **fd-table walk**: `p_fd = kread64(curProc + 0x48)`; `fde = fd_ofiles + fd*0x30` (FreeBSD
  filedescent is 0x30? verify: fdt_ofiles at p_fd+0x08, each filedescent 0x30, fde_file at +0x00);
  `file = kread64(fde)`; `f_data = kread64(file + 0x00)` (= struct pipe OR struct socket).
  (Use the SAME kread primitive. Verify filedescent stride on 14.00 by reading a known fd.)
- **jitshm alloc + ELF transfer**: probe730 maps RWX via jitshm_create/alias + mmap, and
  transfers bytes srcBuf→jitshm via xferFd write/read. For >0x4000, loop in 0x4000 chunks.
- **native_call(addr, args)**: calls a function; used for the entry jump `native_call(base+entry, [pargs])`.

## rwpair setup (pktopts) — see poc/pktopts_rw.js (already in tree)

1. `socket(AF_INET6, SOCK_DGRAM, 0)` ×2 (master, victim).
2. `setsockopt(fd, IPPROTO_IPV6=41, IPV6_PKTINFO=46, buf20, 20)` on EACH (allocates pktopts).
3. For each: fd→file→socket `f_data`; `inpcb = kread64(socket + 0x18)`;
   `pktopts = kread64(inpcb + 0x120)`; slot = `pktopts + 0x10`.
4. ONE kernel write: `kwrite64(master_pktopts + 0x10, victim_pktopts + 0x10)`.
   Now master's PKTINFO setsockopt sets victim's target; victim's PKTINFO write hits it.
   rwpair = [master_fd, victim_fd]. (The SDK's kernel_write uses exactly this.)

## rwpipe setup

1. `pipe(int[2])` → rfd, wfd.
2. fd→file→`f_data` = struct pipe kernel addr = **kpipe_addr**. rwpipe=[rfd,wfd].
   (SDK kernel_copyin writes at kpipe_addr+0 and +12 — struct pipe's pipebuf.)

## dlsym

Resolve `sceKernelDlsym` address in libkernel. probe730/boot.js already resolves
libkernel (notify_fn = libkernel_base + impl.lk_notify). Find sceKernelDlsym's
offset (nid-export) OR use the sys_dynlib_dlsym syscall-591 wrapper address.
Put the function pointer at payload_args+0x00.

## Flow (new phases after verify-success, before cleanup)

verify(ok) → setup_rwpair (sockets+pktopts walk+link write) → setup_rwpipe (pipe+walk)
→ load_elf (jitshm, 3 segs, RELATIVE relocs) → build pargs → call entry(pargs)
→ read *payloadout → P731$ beacon with secflags. Keep all probe730 phases intact.

## Beacons

- `P731RWPAIR master=0x.. victim=0x.. linked=1`
- `P731RWPIPE kpipe=0x.. rfd=.. wfd=..`
- `P731ELF segs=3 relocs=140 base=0x.. entry=0x..`
- `P731$ ... argOk=1 secflags=0x17 payloadout=0x..`

## Verify

node --check. Static only; operator applies + tests on-console (needs a landed hit).
