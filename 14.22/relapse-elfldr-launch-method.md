# Relapse elfldr-launch method (Jordy's hint: "cleaner way over the jit stuff")

Source: m2k7m/Relapse-Exploit `src/kexp.js` (7.00-13.60). Confirms our jitshm approach
but shows a cleaner native-shellcode launcher instead of probe731's ~400-line JS ELF loader.

## The method (runKexp)
1. `mapElf(elfldr.elf)` -> mmap raw elfldr bytes into a RW buffer (NOT executed; just bytes).
2. `mapExecutable(kexp.bin)` -> write a small **native shellcode launcher** into jitshm RWX
   (SYS_JITSHM_CREATE PROT_RWX + mmap; W^X fallback via SYS_JITSHM_ALIAS PROT_RW).
   - `patchShellcode(blob, symbols)` patches libkernel symbol offsets into the blob first.
3. Two pipe pairs (`makePipePair` x2) + `prepareShellcodePipes`:
   - victim pipe's `buffer` ptr (PIPE.buffer off) is overwritten (via kernel R/W) to point at
     the master pipe -> the classic pipe R/W primitive the SDK expects (rwpipe/rwpair).
4. `spawnAndJoin(entry, args)` -> pthread_create(entry=shellcode, args), pthread_join.

## The shellcode args ABI (0x28 bytes) - THIS IS THE KEY CONTRACT
```
args+0x00  u32  master.readFd
args+0x04  u32  master.writeFd
args+0x08  u32  victim.readFd
args+0x0c  u32  victim.writeFd
args+0x10  u64  allproc            (kernel addr: ktextBase + allproc_rva)
args+0x18  u64  elfldr.base        (userland ptr to raw elfldr ELF bytes)
args+0x20  u64  elfldr.size
```
The kexp.bin shellcode receives this, builds the SDK payload_args from the pipe FDs + allproc,
natively parses/loads/relocates the elfldr ELF, and jumps to it. elfldr then daemonizes into
SceRedisServer and opens :9021.

## connectToElfldr / sendElf (on-console autoload - no PC needed)
After elfldr is up, the SAME WebKit ROP chain:
- `connect(socket, 127.0.0.1:9021)` (sockaddr: port 0x3d23 = htons(9021), ip 0x0100007f)
- streams each payload ELF over the socket (SYS_WRITE in 0x10000 chunks)
- AUTOLOAD_PAYLOADS list in kexp.js (e.g. kstuff, vi-patch) sent in order.
We can send AniketosHEN.elf from the PC instead (send-payload.sh) OR replicate this on-console.

## Why cleaner than probe731's JS loader
probe731 does ELF parse + multi-segment map + R_X86_64_RELATIVE relocs + payload_args
ENTIRELY IN JAVASCRIPT (fragile, ~400 lines, more heap pressure). Relapse offloads all of
that to a tiny native shellcode (kexp.bin), which only needs the 7-field args above. The JS
side just: mmap elfldr bytes, write shellcode, set up pipes, pthread_create.

## For 14.00 adoption
- `kexp_2026_05_25.bin` is built for 13.60 symbol layout; patchShellcode injects libkernel
  offsets. For 14.00 we'd need the kexp.bin SOURCE (to rebuild) or confirm its args-ABI is
  firmware-independent (the allproc + pipe FDs are passed in, so the shellcode's only fw
  dependency is the elfldr it loads + any hardcoded kernel offsets).
- We ALREADY have: jitshm RWX (probe730), pipe-pair + allproc + kernel R/W (probe731),
  elfldr-ps5.elf. So adopting this = replace probe731's JS elf-loader phase with:
  write kexp.bin shellcode -> pthread_create(shellcode, args). Much smaller JS surface.

## Decision
probe731's JS loader is already built + architecturally complete. CURRENT blocker is
upstream (WebKit RCE calibration misses on degraded WebProcess, not the loader). So:
1. First exhaust probe731 on CLEAN memory (reboot + test) - it may work as-is tonight.
2. If the JS elf-loader phase proves flaky after a clean hit, pivot to the kexp.bin
   shellcode-launcher method (need the kexp.bin source for 14.00 offsets).
