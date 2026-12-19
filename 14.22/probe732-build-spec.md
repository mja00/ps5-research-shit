# probe732 build spec — native-stub ELF launcher (replaces probe731's JS loader)

## Why
probe731's in-JS ELF loader (~250 lines: parse + segment-map + reloc) pressures the WebKit
RCE heap -> PACKED_CLEANUP_UNSAFE / OOM, can't land. The native stub moves all that logic
into a 412-byte validated blob, keeping JS light so the RCE stays stable (Jordy's hint).

## The validated native stub (DONE - host-tested, do not rebuild)
- File: `payloads/elfloader_stub/stub.bin` (412 bytes), also served at
  `galberik-userland/document/en/ps5/elfloader_stub.bin`, md5 173073c39bb136f9630e7572defd4e12
- base64 in `payloads/elfloader_stub/stub.bin.b64`
- Host-validated: loads tgt.elf (runs, returns 0x51337) AND argtest.elf (140 relocs applied).
- Entry at offset 0 = `stub_load(struct la *a)`, SysV (a in rdi), pure PIC, no syscalls,
  no relocations. It: copies PT_LOAD segs into rw_base, applies R_X86_64_RELATIVE against
  rx_base, jumps to rx_base+(e_entry-lo) with a->payload_args in rdi.

### stub `la` struct ABI (fill from JS, all little-endian u64 unless noted)
```
+0x00 raw          userland ptr to raw ELF bytes (the fetched argtest/elfldr)
+0x08 raw_size     byte length of raw
+0x10 rw_base      jitshm RW-alias base (stub writes segments here)
+0x18 rx_base      jitshm RX exec base  (same phys as rw; code runs from here)
+0x20 lo           lowest PT_LOAD vaddr, page-aligned (JS computes from phdrs)
+0x28 payload_args SDK payload_args_t ptr (passed to ELF entry in rdi)
+0x30 entry_out    (out) resolved entry
+0x38 relocs_out   (out) # RELATIVE relocs applied  (argtest => 140)
+0x40 ret_out      (out) ELF entry return value
+0x48 status       (out) 1=ok
```

## Base: probe731 (payload.probe731.js). KEEP:
- The whole groom/RCE/verify chain (unchanged).
- The payload_args + pipe/socket kernel-R/W-pair setup (es='sock'/'kread'/'kpipe' phases,
  p731BuildPayloadArgs, efMasterFd/efVictimFd/rwpipe/rwpair/efKpipe, kdata_base). This builds
  the SDK payload_args_t the loaded ELF needs — STILL REQUIRED.
- The lazy ELF fetch in p731AfterKRW (already added).
- `p731AfterKRW` gate (returns 'elf' when kernel R/W + donorPage live).

## REPLACE (remove from probe731):
- `p731ParseElf` is still needed (to compute lo/span/phnum for the `la` struct) - KEEP a
  minimal header parse, but you MAY keep p731ParseElf as-is (it's load-time cost only when
  called lazily post-hit, fine).
- REMOVE `p731BuildElfImage` and the JS segment-copy + reloc application + the es-state
  sub-phases that do the in-JS mapping/relocation (the heavy ~250 lines). The native stub
  does this now.

## ADD (the native-stub launch, in the elf phase after payload_args is built):
1. Fetch stub bytes: sync-XHR `elfloader_stub.bin` (412 B) -> Uint8Array (lazy, post-hit;
   same mechanism as the argtest fetch). Or embed the base64 (552 chars) as a const - 412 B
   is tiny and won't pressure RCE, but prefer fetch to match argtest.
2. jitshm RWX for the ELF image: create jitshm of `span` (PROT_RWX), mmap RX (exec base) +
   JITSHM_ALIAS mmap RW (write base) - REUSE probe730/731's jitshm helpers (jxExecFd path).
3. jitshm RWX (one page) for the stub: write the 412 stub bytes via the RW alias, exec via RX.
4. Buffer for raw ELF: malloc(raw_size), write the fetched ELF bytes in (write4 loop).
5. Build `la` at a malloc'd ptr per the ABI above (payload_args = the probe731-built args).
6. `native_call(stub_rx_addr, [la_ptr])` (SysV: la_ptr in rdi).
7. Read back la.status / la.relocs_out / la.ret_out. For argtest: entry reads security_flags
   via payload_args kernel R/W and writes payloadout; also expose argtest's payloadout.
8. Beacon `P732ELF$ status=.. relocs=.. ret=0x.. payloadout=0x.. argOk=(payloadout==0x17)`.

## Milestone
`P732ELF$ ... relocs=140 payloadout=0x17 argOk=1` = native stub loaded+ran argtest via
payload_args kernel R/W. Then swap `elfloader_stub.bin` target ELF argtest->elfldr-ps5.elf.

## Constraints
- probe732 must be MEANINGFULLY LIGHTER than probe731 (that's the whole point) - remove the
  JS image-builder/reloc code, don't just add on top.
- node --check clean. Don't touch boot.js/arw.js/host.py. Selector flips in index.html.
- Keep probe731's safe-abort behavior (failure -> 'verify', never panic).
