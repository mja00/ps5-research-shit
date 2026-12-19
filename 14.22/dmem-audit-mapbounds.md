# dmem CPU-side map audit — bounds / prot / offset→phys / memtype / cross-proc

Target: can an unprivileged (graphics) process map a physical page it does **not** own
(esp. kernel physmem) R/W via the dmem CPU map path, or escalate prot, or map into
another proc. Kernel: `KIMUNAKI_PS5_kernel_1422.elf`. Scratch: `/tmp/knw_A.i64`.

Full chain traced: map syscall → `vm_dmem_map_segment_locked` (ACL+prot+bounds walk) →
`vm_dmem_segment_offset_to_addr` (offset→phys) → `dmem_pmap_enter` (hard net) →
`pmap_enter_mapping` (dumb PTE installer). prot authority = `vm_map_entry_prot_for_thread`.

**Overall verdict: SAFE/GATED on the CPU map path.** Every one of the four requested
escape vectors is confined. The one residual (can the kernel-populated segment table /
cursor bitmap be made to describe non-dmem / kernel physical?) is the **alloc/bitmap/
handle side — out of scope here, owned by peer `DmemHandleAlloc`**. No BUG claimed.

---

## 1. dmem_map_range_set_pid_and_prot @0x805ce7e0 — offset+size bounds + target-pid

Decompiled guard:
```c
if ( (a3 & 0x8000000000003FFFLL) != 0 || a4 < 0 ) reject(EINVAL);   // a3=offset a4=size
if ( 0x5000000000LL - a3 <= a4 || (a4 & 0x3FFF) != 0 || (unsigned)(a3 >> 36) >= 5 ) reject;
```
Raw asm (0x805ce818–0x805ce85d), all 64-bit:
```
setnz al            ; al = (a3 & 0x8000000000003FFF) != 0   (bit63 or low-14 set)
test rcx,rcx; sets cl ; cl = a4 < 0   (SIGNED sign bit)
or cl,al; jnz reject
test r13d,0x3fff; setz al     ; al = (a4 & 0x3FFF)==0    (16KB aligned)
shr rcx,0x24; cmp ecx,5; setb cl  ; cl = (a3>>36) < 5     (UNSIGNED)
mov rdx,0x5000000000; sub rdx,r12  ; rdx = 0x5000000000 - a3   (no wrap: a3<2^39)
cmp rdx,r13; setnbe dl         ; dl = (0x5000000000 - a3) > a4   (UNSIGNED above)
and cl,al; and cl,dl; cmp cl,1; jnz reject
```
**Accept iff `(a3>>36)<5` AND `a4` 16KB-aligned AND `0x5000000000 - a3 > a4`.**
Since `a3 ∈ [0,0x5000000000)` (bit63 clear, `(a3>>36)<5`) and `a4 ≥ 0`, the subtrahend is a
positive ≤0x5000000000 value and the compare is unsigned → **`a3 + a4 < 0x5000000000`,
no integer overflow.** Offset window hard-confined. **SAFE.**

Target-pid path: `a5 = pid`. `v12 = proc_pid_lookup_locked(a5)`; ESRCH if absent; rejects
`(*(v12+176) & 0x2000)` (dying/exec flag). Then `v73 = dmem_bitmap_find_or_alloc_chunk(target_proc, a1, 1)`
and the ACL element is written with the granted prot `a6` keyed to the target proc. This only
*records a grant*; it does not itself install any mapping. Reaching it still requires holding the
dmem object `a1` (the capability). Granting is not escalation — see §4.

## 2. vm_dmem_segment_offset_to_addr @0x805cc490 — THE offset→phys translation

```c
v2 = *(signed char*)(a1+0x8e);  if (v2<=0) panic;       // num segments
for (i=0; i<32*v2; i+=32) {
  v5 = *(u64*)(a1+i+0x98);                               // seg[].dmem_offset_base
  if (a2 < v5) panic;                                    // offset below base
  if (a2 < *(u64*)(a1+i+0xa8) + v5)                      // offset < base+size
      return *(u64*)(a1+i+0xa0) + a2 - v5;               // PHYS = seg_phys_base + (offset-base)
  ... else panic;
}
```
Raw asm: `movsx rcx,byte[rdi+0x8e]` (num signed), `sub rax,r8; jl panic` (offset−base **SIGNED jl**),
`cmp rsi,r8; jl return` (offset<base+size **SIGNED jl**). Compares are signed, **but the input
offset is upstream-confined to `< 0x5000000000` (< 2^39)**, far below the sign bit, so signed≡unsigned
here. phys = `seg_phys_base + (offset − seg_base)` with `offset−seg_base ∈ [0, seg_size)` →
**phys ∈ [seg_phys_base, seg_phys_base+seg_size)**. The segment table (`+0x98` base, `+0xa0` phys,
`+0xa8` size) is **kernel-populated at dmem init** describing the physical dmem carve-out; it is not
writable from the map path. `seg_size + seg_base` could in principle overflow, but both operands are
kernel-set descriptors, not attacker-controlled. **SAFE on this path**; confinement to *dmem-only*
physical reduces to "is the segment table / bitmap honest" → **alloc-side (DmemHandleAlloc)**.

## 3. prot flow — RO→RW escalation blocked by per-proc ACL

In `vm_dmem_map_segment_locked` @0x805d4340 the range/ACL walk (after `dmem_tree_splay(a5,...)`):
```c
while (1) {
  free_range = 13;                                  // EACCES default
  if ( v66 < *(u64*)(v65+72) ) break;               // offset below cursor start -> EACCES
  if ( *(u64*)(v65+80) <= v66 ) break;              // offset >= cursor end     -> EACCES
  v67 = *(char*)(v65+105);                           // cursor memtype
  if ( v67 == -1 || *(u8*)(v65+109) != 0 ) break;   // invalid/locked cursor    -> EACCES
  ...
  v68 = vm_map_entry_prot_for_thread(v123, a4, v65); // allowed prot for THIS proc on cursor
  if ( ((u16)~v68 & (u16)a9) != 0 ) break;           // requested prot a9 ⊄ allowed -> EACCES
  v66 = *(u64*)(v65+80); v65 = *(u64*)(v65+40);       // advance cursor-by-cursor
}
```
Then the actual installer is fed the **validated** prot `a9`:
```c
if ( (a9 & 0x3C7) != 0 ) {
  mem_type_index = dmem_get_mem_type_index(v136);   // v136 = cursor type
  pmap_enter_mapping(pmap, v125, v92+v113, v127/*phys*/, a9/*prot*/, mem_type_index);
}
```
`pmap_enter_mapping` @0x80afd880 is a **dumb installer**: `v12 = a4|accessed`; prot bits folded in
verbatim (`(a5&2)`→writable, `(a5&4)`→exec/`0x400…`-user else `0x8000…`-NX, `(a5&0x300)`/`(a5&0xC0)`
→cache/PAT). **No phys validation, no prot clamp inside pmap_enter** — it trusts its caller. Therefore
escalation is entirely blocked upstream by `(~v68 & a9)!=0 → EACCES`: **you cannot obtain a prot bit
(incl. W) not already in the per-proc grant `v68`.** **SAFE.**

## 4. vm_map_entry_prot_for_thread @0x805d41d0 — the prot/ownership authority (cross-proc gate)

```c
v6 = 1011;                                           // 0x3F3 default cursor max prot
... (devmode-restricted path sets v6=979)
result = ((*(u8*)(a3+104)&1)==0) ? v6 : (v6 & 0x30); // GPU-only cursor -> only 0x30 bits
v8 = *(u64**)(a3+16);                                // ACL list head
if (v8) {
  v10=v11=-1;
  for each acl elem with *((u32*)v8+4)==0:
     if (v8[5]/*owner proc*/ == a1/*this proc*/) v10 = *((u32*)v8+12);  // per-proc grant
     else if (v8[5]==0)                          v11 = *((u32*)v8+12);  // wildcard grant
  if (v10!=-1)                 return v10 & result;                     // my explicit grant
  if (v11!=-1 && (a1==0 || *(u64*)(a3+32)/*cursor owner*/ != a1))
                               return v11 & result;                     // wildcard (non-owner)
} else {
  if (*(u64*)(a3+32) == a1) return result;          // no ACL + owner  -> full cursor prot
  return 0;                                          // no ACL + NOT owner -> prot 0
}
return result;
```
Prot is **strictly keyed to proc identity `a1`**:
- non-owner, no ACL element for your pid → **prot 0** → any requested `a9` fails `(~0 & a9)!=0` → EACCES.
- a per-pid grant exists only if the **object holder** called `set_pid_and_prot` for your pid (§1).
- owner gets `result` but still clamped by the cursor's `0x30`-only GPU flag and `result`.

**Cross-process mapping is GATED by possession of the dmem object handle + explicit per-pid ACL.**
You cannot map another proc's dmem cursor, nor grant yourself W, without already holding the object.
This is the capability model, not a gap. **GATED (by-design).**

## 5. memtype — dmem_get_mem_type_index @0x805d52e0 + syscall gate

```c
if ((unsigned)a1 >= 0x15) dmem_raise_bad_mem_type(a1);   // index 0..0x14 only
return *((u32*)qword_FFFFFFFF81747B40 + a1);              // -> real PAT/memtype
```
The index is the **cursor type byte** (`*(char*)(cursor+105)`), set at alloc, not freely chosen at map
time. `sys_dmem_map_check_range_and_dispatch` @0x80bb9ad0 additionally gates memtypes **0, 3, 10**
(`bittest(1033, type)`) and the high band behind the proc flag `*(a1+580) & 2` (privileged/devkit).
A wrong memtype can only be reached if the **alloc path** lets an unprivileged proc create a cursor
with an MMIO/kernel-direct memtype → again **alloc-side**, not the map path. **GATED here.**

## 6. dmem_pmap_enter @0x805d5380 — hard safety net (confirms confinement)

```c
v10 = vm_dmem_segment_offset_to_addr(v32, offset);        // §2 phys
...
v13 = dmem_tree_splay(v7, ...);
if ( v7 < v13[9] || v13[10] <= v7 || (int)*((char*)v13+105) < 0 )
    panic("unmappable dmem offset 0x%lx ... cursor=[%lx,%lx)");   // offset ∉ owned cursor -> PANIC
v22 = min(a4 - v31 /*remaining*/, v13[10] - v7 /*cursor tail*/);   // clamp to cursor end
pmap_enter_mapping(a2, v31, v22+v31, v11/*phys*/, v30/*prot*/, mem_type_index);
```
Independent of the ACL walk, any offset outside its owning cursor `[v13[9], v13[10])` **panics**
before the PTE install, and the per-iteration length is clamped to the cursor tail (`v13[10]-v7`) so a
single mapping can never straddle into a neighbouring/foreign cursor's phys. Belt-and-suspenders net.

---

## Verdicts

| Vector | Verdict | Confining check |
|---|---|---|
| offset+size integer overflow | **SAFE** | unsigned 64-bit `a3+a4 < 0x5000000000` (§1 asm); no wrap |
| offset→phys steers to kernel physmem | **SAFE (this path)** | `phys = seg_phys+(off-base) ∈ [base,base+size)`, off<2^39, kernel segment table (§2) |
| prot escalation RO→RW/RWX | **SAFE** | `(~prot_for_thread(proc,cursor) & requested)!=0 → EACCES` (§3); pmap_enter is a dumb trustor |
| cross-process map | **GATED** | per-pid ACL via `prot_for_thread`; non-owner/no-ACL → prot 0; needs object handle (§4) |
| memtype → MMIO/direct-map | **GATED (map path)** | index<0x15; type from cursor@alloc; syscall gates types 0/3/10 behind `+580&2` (§5) |

**No BUG on the CPU-side dmem map path.** The map path cannot place a mapped phys page outside the
caller's owned dmem cursor, cannot grant a prot bit not in the per-proc ACL, and cannot map into/with
another proc without the object capability.

## Residual / handoff (NOT a bug, explicitly out of this scope)
The entire confinement rests on **"the cursor's splay bounds `[+72,+80)` and the dmem object's segment
table `[+0x98/+0xa0/+0xa8]` describe only genuine dmem carve-out physical."** The one place a real
escape could still hide is the **alloc/bitmap/handle side** — if `dmem_bitmap_find_or_alloc_chunk`
/ `dmem_bitmap_set_range` / handle-attr confusion can mint a cursor or segment descriptor whose phys
overlaps a ucred page or kernel direct-map (bitmap bounds, double-alloc, attr confusion, or a crafted
segment table). That is **peer `DmemHandleAlloc`'s assignment**; this CPU-map audit assumes an honest
table and finds no gap. If the alloc side can corrupt the table, §2 immediately becomes arbitrary
phys-map (phys is taken verbatim, prot still clamped by ACL — but owner of that cursor gets W).
