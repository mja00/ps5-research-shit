# PS5 14.00 full-jailbreak plan (per Jordy: y2jb kexp)

Date 2026-12-18. Reference: itsPLK/ps5-kexp `src/kernel.c`, Gezine/Y2JB, ps5-payload-dev/sdk + elfldr.

## VERIFIED DONE (probe722, on retail 14.00)

probe722 already applies **kexp `patch_qa_flags()` exactly** (the >=7.00 IOMMU/GPU-DMA path),
confirmed against its P722G2/P722$ beacon from the recorded debug-menu win:

| flag | kexp value | probe722 beacon | addr (kdata-0x1000 + off) |
|---|---|---|---|
| security_flags | `|= 0x14` | `postSf=0x17` (⊇0x14) | +0x64 = 0xffffffff81c94064+slide |
| target_id | `= 0x82` | `postT=...8202` | +0x6D |
| qa_flags | `|= 0x10300` | `postQa=0x10300` | +0x88 |
| utoken_flags | `|= 1` | `postUt=1` | +0xf0 |

Also done: root ucred (uid/euid 0 + cap62 via fchmod), reliable kernel R/W (forged-fd kread +
GPU-DMA kwrite). The qa-flags patch Jordy pointed at is COMPLETE.

## kexp reference primitives (itsPLK/ps5-kexp)

- `kread`/`kwrite`: socket in6p_outputopts/pktinfo trick (general arbitrary kernel R/W).
- `pfind(pid)`, `get_paddr(vaddr)` (VA->PA via pmap/DMAP), `get_dmap(paddr)`.
- `vm_map_set_protection(vaddr,sz,prot)`: walk proc vmspace(+0x200)->vm_map root->find vme;
  `kwrite(vme+0x64, prot)`. **This makes any mmap'd page RWX via kernel R/W = code exec with
  NO jitshm.** This is the clean code-exec path.
- `patch_qa_flags()`: the flags above (DONE).
- NO ucred patch in kexp; the elfldr does ucred + loads payloads.

## Remaining path to run homebrew

Two code-exec options on probe722's reliable kernel R/W:

### Option A (chosen): port M5 jitshm onto probe722
probe722 already patches ucred for root. Add 2 ucred writes (JIT cred bits: caps[1] bits 61/62 at
cred+0x68, attr bit 0x80 at cred+0x82) via its fchown(123)/fchmod(124) write primitive, then the
M5 jit_exec phase (already written for probe714): jitshm_create(533) -> jitshm_alias(534) ->
mmap RX+RW alias(477) -> write `b8 41 41 41 41 c3` -> call -> verify eax=0x41414141.
Reliable (probe722 hits reliably), no heap luck, reuses existing M5 code.

### Option B: port kexp vm_map_set_protection
Walk our vm_map, kwrite vme+0x64=0x7 on a mmap'd region -> RWX. Needs general kwrite to an
arbitrary kernel heap VA (VA->PA resolve + GPU-DMA page write). More primitives than A.

## ELF loader (after code exec)

Reference: ps5-payload-dev/elfldr `elfldr.c`. Our model is simpler (load into our own process,
already root). r_relative: `*(base_mirror + r_offset) = base_addr + r_addend` where base_mirror =
RW alias (jitshm writeFd mmap) and base_addr = RX exec (jitshm execFd mmap). Steps: parse Ehdr,
mmap jitshm RX + RW alias sized to max p_vaddr+p_memsz, copy each PT_LOAD to mirror+p_vaddr, zero
.bss, apply R_X86_64_RELATIVE from PT_DYNAMIC DT_RELA/DT_RELASZ, build payload_args (dlsym ptr),
native_call(base_addr + e_entry, payload_args). First test ELF: ps5-payload-sdk hello that
returns a magic value (read via native_call rax) or writes a beacon via a syscall.

## Current probe state
- selector: probe714 (M5 dev); switch to probe722 for Option A.
- probe722 cred patch: fchmod(124) cap62 + seteuid/setuid 0; fchown(123) write primitive present.
