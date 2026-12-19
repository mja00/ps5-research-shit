# elfldr → AniketosHEN bootstrap on 14.00 — validated recipe

Goal: from our webkit kernel-R/W + code-exec (probe730), load ps5-payload-dev
`elfldr-ps5.elf` so it self-bootstraps a daemon on **:9021**, then send
`AniketosHEN.elf` to :9021 for the full HEN.

## Why this works (validated)

- The ps5-payload-dev **SDK supports 14.00 natively** (`crt/kernel.c` has
  `case 0x14000000:` plus 14.10/14.20/14.22/14.23).
- 14.00 offset check against OUR kernel:
  - `TEXT_BASE = DATA_BASE - 0x0CE0000`  →  `DATA_BASE = TEXT_BASE + 0x0CE0000`
  - our unslid TEXT_BASE = `0xffffffff80210000` → **kdata_base (unslid) = `0xffffffff80ef0000`**
  - SDK `SECURITY_FLAGS = DATA_BASE + 0xDA4064 = 0xffffffff81c94064`
  - our probe's `security_flags` (DBG_S) = `0xffffffff81c94064`  ✓ EXACT MATCH
- elfldr's `enable_debug_mode()` sets exactly the flags we already set
  (`target_id=0x82, sec|=0x14, utok|=1, qa[1]|=0x03, qa[2]|=0x01`) → it finds
  them done and skips.
- elfldr does its OWN sandbox escape (`elfldr_raise_privileges`), ptrace into
  `SceRedisServer`, daemonize, rest-mode resume, and per-payload process
  isolation. We provide only kernel R/W + load it once.

## payload_args_t (crt/crt.c `_start` receives this in rdi)

```c
typedef struct payload_args {           // offset
  int (*sys_dynlib_dlsym)(int,const char*,void*);  // +0x00  (sceKernelDlsym addr)
  int* rwpipe;      // +0x08  -> [pipe_rfd, pipe_wfd]
  int* rwpair;      // +0x10  -> [master_sock_fd, victim_sock_fd]
  intptr_t kpipe_addr;      // +0x18  kernel addr of the rwpipe's struct pipe
  intptr_t kdata_base_addr; // +0x20  = 0xffffffff80ef0000 + slide
  int* payloadout;  // +0x28  -> int result slot
} payload_args_t;
```

## The SDK kernel R/W we must provide (crt/kernel.c)

- `rwpair` = IPV6 `IPV6_PKTINFO` master/victim restricted write. **We already
  have this: `poc/pktopts_rw.js`** (offsets match: `so_pcb=+0x18`,
  `in6p_outputopts=+0x120`, `ip6po_pktinfo=+0x10`). Setup = one GPU-DMA write
  `master->ip6po_pktinfo = &victim->ip6po_pktinfo`.
- `rwpipe` + `kpipe_addr` = a real pipe; `kernel_copyin/out` overwrite the pipe
  buffer descriptor at `kpipe_addr+0` and `kpipe_addr+12` via rwpair, then
  read/write the pipe fds for arbitrary length. `kpipe_addr` = kernel addr of
  the pipe's `struct pipe` (= `f_data` of the pipe fd's file).

## Build pieces (probe731 = probe730 + this)

1. **dlsym**: resolve `sceKernelDlsym` address in libkernel (we already resolve
   libkernel offsets for notify_fn). Put at payload_args+0x00.
2. **rwpair**: create master+victim UDP6 sockets, PKTINFO each (allocs pktopts),
   walk fd→socket→inpcb(+0x18)→pktopts(+0x120) for both kernel addrs via
   GPU-DMA read, then GPU-DMA write `*(master_pktopts+0x10) = victim_pktopts+0x10`.
   rwpair=[master_fd, victim_fd].
3. **rwpipe**: `pipe()` → walk fd→file→f_data = struct pipe kernel addr = kpipe_addr.
   rwpipe=[rfd, wfd].
4. **payload_args**: assemble the struct in a userland buffer.
5. **load elfldr-ps5.elf** (394KB, 3 LOAD segs) into a ~0x60000 jitshm RWX:
   copy segments to vaddrs, apply R_X86_64_RELATIVE (140). GLOB_DAT (24) are
   resolved by elfldr's OWN crt via our dlsym — we do NOT resolve them.
   Entry = base + 0.
6. **jump**: native_call(base+entry, [payload_args_ptr]). elfldr main runs
   synchronously in WebProcess: enable_debug_mode (flags done) → raise privs via
   our kernel R/W → ptrace SceRedisServer → inject bootstrap.elf (the :9021
   daemon) → restore → return.
7. **verify** :9021 open: `nc PS5_IP 9021 < AniketosHEN.elf`.

## Binaries (local)

- `elfldr-bootstrap/elfldr-ps5.elf` (394568 bytes) — load via probe731
- `elfldr-bootstrap/AniketosHEN.elf` (8.8 MB, v0.04w) — send to :9021

## Open risks

- 394KB embedded ELF in JS (base64 ~525KB) + robust 3-segment loader with
  RELATIVE relocs (probe730's loader only did 1 seg + RELATIVE for the 346B test).
- struct pipe / pktopts kernel-addr walk correctness on 14.00 (fd-table walk,
  same primitive probe730 uses for the groom).
- ptrace into SceRedisServer succeeding from the WebProcess post-escape.
