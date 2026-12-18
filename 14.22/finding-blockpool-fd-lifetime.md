# Blockpool fd (slot 653, 260 KiB kmem) — full fileops lifetime audit

DB: `14.22/kernel_bp.i64`. Static only, no symbols. 2026-12-10.

## VERDICT

**No lifetime bug on the 260 KiB `bpoolfd` object (B).** No UAF, no double-free, no
free-while-referenced, no resize/realloc, no map-after-free. The object is
refcount-protected with **symmetric, exhaustively-enumerated** accounting, it is a
**single monolithic allocation with zero separately-malloc'd sub-buffers**, and `mmap`
holds a reference that keeps it alive while mapped. **It cannot be paired with the knlist
reclaim lever** — there is no free-while-referenced window to reclaim into.

Confidence: **high** for the direct fd/fileops surface (every alloc/free site that uses the
blockpool malloc type was enumerated and matched 1:1). The one residual anomaly is a possible
**refcount LEAK** (not a UAF) in the type‑11 pager path — see §5.

---

## 1. fileops vtable `off_FFFFFFFF827A0638` (bpoolfd) — fully resolved

All slots are 1‑insn thunks (`jmp`) into the 0x80BBxxxx blockpool cluster. Real handlers:

| off | slot | thunk | real handler | behavior |
|----|------|-------|--------------|----------|
|+00|fo_read |804760D8|`sub_80BBBF90`|`return 6` (ENXIO) stub|
|+08|fo_write|804760D8|`sub_80BBBF90`|`return 6` stub|
|+10|fo_truncate|80475F38|`sub_80BBBFA0`|`return 6` stub|
|+18|**fo_ioctl**|80470678|**`sub_80BBBFB0`**|2 cmds, see §3. No free/realloc.|
|+20|fo_poll|804739B0|`sub_80BBC290`|`return 45` (EOPNOTSUPP)|
|+28|**fo_kqfilter**|8046EF80|`sub_80BBC2A0`|**`return 45`** — fd does NOT support kqueue|
|+30|fo_stat|80471BE8|`sub_80BBC2B0`|memset+fill stat (`sub_80460C20`)|
|+38|**fo_close**|8046EF88|**`sub_80BBC320`**|refcount drop, see §4|
|+40|fo_chmod|80475470|`sub_8093D740`|generic invfo (EINVAL)|
|+48|fo_chown|80476FE0|`sub_8093D750`|generic invfo (EINVAL)|
|+50|fo_sendfile|0|—|NULL|
|+58|fo_seek|0|—|NULL|
|+60|fo_fill_kinfo|804718C0|`sub_80BBC350`|`*(kif+4)=255; return 0`|
|+68|**fo_mmap**|804770B8|**`sub_80BBC360`**|type‑11 VM object, see §5|

Note on the reclaim lever: **the bpoolfd itself returns EOPNOTSUPP from fo_kqfilter**, so the
knlist spray must come from a *separate* kqueue fd (as already assumed), not this one.

---

## 2. Create path `blockpool_new` = slot 653 = `sub_FFFFFFFF80BB7590(td, int *arg)`

- **`v7 = malloc(0x410B0 /*266416 = 260 KiB*/, type &qword_827A0540, 0x8102)`** —
  `0x8102 = M_WAITOK|M_ZERO|0x8000`. `0x410B0 > 0x10000` ⇒ **>64 KiB kmem path
  (`sub_80646ED0`) confirmed** — deterministic, not the hardened random UMA cache.
- Mutex `"bpoolfd"` inited at `v7+40`. Physical range computed into `v7+56`(min)/`v7+64`(max)/
  `v7+48`. Per‑group counter `qword_83DE5E90[idx]` bumped, capped by `qword_83DE5EC0[idx]`
  (returns `24`/EMFILE‑like if full). Linked into `bp_list` (head `qword_83DE5E88`, lock
  `qword_83DE5E78`).
- **refcount init: `_InterlockedAdd(v7+88, 1)`** (= 1).
- `falloc` (`sub_8093A500`) → fp=`v19`, fd=`v18`; on success `finit` (`sub_8093BD50(v19, …, v7,
  &off_827A0638)`) installs fileops + `f_data=v7`; **fd returned via `*(td+1032)` = td_retval[0]**.
- On falloc failure: `_InterlockedExchangeAdd(v7+88,-1)`; if was 1 → `sub_80BB7480(v7)` (free).

**The narg=1 arg is an INPUT int (config flags), read‑only; it is NOT an output handle.**
Constraint: `(*arg & 0xFFAFFFFF) == 0` else EINVAL(22) — i.e. only bits `0x100000` and
`0x400000` may be set; everything else must be 0. `flags|2` is forced internally. This explains
the live `ret=8` with a "bad" pointer: the pointer was *readable* and its dword happened to have
those bits clear → fd allocated. **The object owns no separately-malloc'd sub-buffer** (the only
`malloc` in create is B itself; the bitmaps are inline).

---

## 3. fo_ioctl `sub_FFFFFFFF80BBBFB0(fp, cmd, data)` — two commands, no lifetime ops

- **`0x40104402` = `_IOR('D',0x02,16)`** (query): under `v3+40` mutex, copies 4 dwords
  `v3+76,72,84,80` (used/free/min/max counters) to user. No free.
- **`0xC0184441` = `_IOWR('D',0x41,24)`** (block-allocate): validates `req.size=*(data)`,
  `req.flags=*(data+24)`; clamps against pool min/max (`v3+56`/`v3+64`); calls
  `sub_805CC730(...)` to reserve an address range; under `v3+40` mutex sets bits in the **inline**
  bitmaps at `v3+133264`(0x208D0) / `v3+133272`; returns address at `data+8`. **No malloc/free,
  no realloc, no pointer re-point.** Bitmaps are inline storage inside the 266416‑byte object.

---

## 4. fo_close `sub_FFFFFFFF80BBC320(fp)` + destructor `sub_FFFFFFFF80BB7480`

```c
// fo_close
v2 = *fp_data; *fp_data = 0;
if (_InterlockedExchangeAdd(v2+88, -1) == 1)   // last ref
    sub_80BB7480(v2);                          // dtor -> free
```
```c
// dtor 80BB7480: bp_list lock; unlink (doubly-linked, "Bad link in bp_list" panics on
// corruption); decrement per-group counter; unlock; sub_80E34E80(obj, &qword_827A0540) = free.
```
Clean refcounted close → unlink → free. `*fp_data=0` prevents double-decrement via a second
close of the same fp.

---

## 5. fo_mmap + VM accounting — **the key reason there is no map-after-free**

`fo_mmap sub_80BBC360` builds a type‑11 VM object over the pool via
`vm_pager_allocate(11, fp_data, …)` (`sub_80666870` → `pagerops[11]->pgo_alloc`).
`pgo_alloc = sub_80BB6E30` does, **crucially**:

```c
v28 = vm_object_allocate(11, size, …);     // sub_8066A8B0
_InterlockedAdd(a1 + 88, 1u);              // <<< BUMPS the pool refcount (a1 = pool B)
v28[29] = a1;                              // vm_object+232 = handle = pool B
// link into pager_object_list (qword_83DE5EB0)
```

So **every mapping holds a +1 reference on B's `+88`**. `vm_object_terminate`
(`sub_8066B6C0`) drops it: for `obj+157 == 11` it saves `v7 = obj+232` **then** calls
`blockpool_rele(v7)` = `sub_80BB7460` → `_InterlockedExchangeAdd(B+88,-1)` → dtor if last.
On the `vm_map_find` error path, fo_mmap calls `vm_object_deallocate` → terminate → same rele.

**Exhaustive alloc/free enumeration (xrefs to blockpool malloc-type `qword_827A0540`):**
- `malloc`/`free` of **B**: only in create (alloc + error-free) and dtor (`80BB7480`) — **one
  alloc site, one real free site reached solely at refcount 0.**
- `+88` **increments**: only create (=1) and `pgo_alloc` (+1/mapping).
- `+88` **decrements**: only fo_close, create-error, and `blockpool_rele` (`80BB7460`), and
  `blockpool_rele` is called from exactly one place — `vm_object_terminate`.
- Pager scratch buffers (`vm_object+344/352/400`) are the only sub-allocations; alloc in
  `pgo_alloc`, freed once in `sub_80BB7120`. Re-entry on a torn-down object hits `handle=0` →
  NULL-deref panic, not a double-free.

⇒ **Double-free and free-while-referenced are statically impossible on B.** Accounting is 1:1.

**Residual anomaly (leak, NOT UAF):** `sub_80BB7120` (pagerops[3]) ends with
`*(obj+232)=0; *(obj+157)=5`. If that type flip (11→5) ever precedes `vm_object_terminate`'s
`if(obj+157==11)` check, the `blockpool_rele` is skipped and B's `+88` is **leaked** (B pinned,
never freed). That is a DoS/pin, not a free-while-referenced; it gives the opposite of what a
UAF needs. Worth a dynamic confirm only if a pin/leak primitive is interesting, but it is **not**
a reclaim target.

---

## 6. blockpool_ctl = slot 657 = `sub_FFFFFFFF80BB97B0(td, uap)` — different object, no B free

`uap`: `[0]`=ptr to array of 32-byte command entries; `[+8]`=count (int, `32*count` bytes);
`[+16]`=out "processed count" ptr; `[+24]`=flags (must be 0). Operates on the **per-process
blockpool manager** `v8 = *(*(td+8)+512)` (refcount `+452`, flag `+279`) — **NOT** the 260 KiB
fd object. Each command copies in 32 bytes, looks up a region handle (`cmd+8`) via
`sub_804CEC10` → a type‑11 vm_object, takes `+452` ref, dispatches opcode `cmd[0]` ∈ {1..5}:
`sub_80BB9AD0 / 80BB9C00 / 80BBA100 / 80BBA190 / 80BBAA10` (default→EOPNOTSUPP 45); post-loop
runs a CFI-checked deferred callback `off_81CD67A8[8](mgr)` (slot NULL in static image).

Opcode callees are all **vm_map / pmap / bitmap** ops (`sub_80AFxxxx`, `sub_80BFxxxx`,
`sub_80BB79xx/7Dxx/7Fxx`, `sub_80BBBD80/BE30`). **None call `free`, `vm_object_terminate`, or the
blockpool dtor** (verified by callee enumeration + the malloc-type xref sweep). `sub_80BBBD80`
(op4) is just the inline **bitmap flush** on B (ORs cached bitmap `B+133264`→flushed, within the
266416-byte allocation). So the ctl surface manipulates vm_map mappings of type‑11 regions but
**frees nothing on B and allocates/frees no B sub-buffer**. (A lifetime bug in the ctl region
manager itself — on the type‑11 vm_objects / manager — is a *separate* subsystem not covered by
B's clean accounting and could warrant its own pass; nothing freeing B was found.)

---

## 7. On-console drive recipe (for completeness; surface is clean)

All via ROP, benign args, errno hidden:
1. `fd = syscall(653, &cfg)` with `cfg` an int = 0 (or only bits `0x100000`/`0x400000` set).
   Returns fd≥0 in rax (td_retval). Needs the arg **readable** (true input).
2. `mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0)` → maps pool; faulting runs
   `pgo_alloc`+getpages, carving pool pages (bumps B `+88`).
3. `ioctl(fd, 0xC0184441, &{u64 size, u64 min, u64 max, u32 flags@+24})` → reserve block (addr
   returned @+8); `ioctl(fd, 0x40104402, &out16)` → read {used,free,min,max}.
4. `close(fd)` / `munmap` → B freed **only** when both the fd ref and every mapping ref reach 0.

There is no ordering of these that frees B while a reference (fd, mapping, or `bp_list` link)
is still live, so there is no reclaim window to exploit here.
