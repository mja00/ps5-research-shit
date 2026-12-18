# DCE/aio-object cred audit — the two crfree sites outside POSIX-aio scope

**Scope:** `crfree` (0x804b15c0, DB-mislabeled `apic_release_resource_refcount`) at
`0xffffffff805b8c69` and `0xffffffff805bb4df`, which the POSIX-aio sweep attributed to
`aio_queue_entry_alloc 0xffffffff805b84d0`.

## Attribution correction
The named `aio_queue_entry_alloc` (0x805b84d0) is a **tiny 267-byte page allocator**
(`vm_page_alloc_container_pindex` wrapper, ends 0x805b85db). It does **not** contain either
crfree. The region 0x805b85db–0x805bc200 has **no named functions** in the DB, so both
crfree sites fell under the nearest preceding symbol. The real containing functions, created
and decompiled for this audit:

- Site 1 `0x805b8c69` → `sub_805b86a0` (end 0x805b8f70) — the **`_aio_multi_delete` worker**.
- Site 2 `0x805bb4df` → `sub_805bae30` (end 0x805bb681) — a **DCE/aio ioctl handler** (app-category
  routed; calls `dce_md_wrap_object_release` right before the crfree).
- A **third** balanced site `0x805bd7a1` in `aio_obj_cancel_split_entries`-adjacent code frees
  the same subobject type — included for completeness.

## Object identity + lifecycle
These are **SceIdTable (idt) objects**, not POSIX kaiocb. The primitives:
- `idt_lookup_by_key_locked(table, key, type, &entry)` (0x805a2e90): under the table mutex finds
  the entry, takes the **entry's exclusive sx-lock** (`sx_xlock` on `*entry`), re-reads the
  `state` word (`entry+0x38`) and object ptr (`entry+0x10`); returns the object **holding the
  entry sx-lock**, or NULL if `state!=3` / obj cleared.
- `idt_entry_release(table, key, entry)` (0x805a2a20): under the table mutex sets `state=1`,
  links the slot onto the freelist, **decrements the live count (`table+556`)**, **bumps the
  entry generation (`entry+0x40`)**, and **clears the object ptr (`entry+0x10`=0)** — i.e.
  unlinks the entry.
- `idt_entry_unlock_owner(entry)` (0x805a2aa0): releases the entry sx-lock.

**Per-request subobject** (0x30 bytes, M_type `0x81cf5ed0`) — create path at `0x805bb293`:
```
r12 = malloc(0x30, M_0x81cf5ed0, M_ZERO)
[r12+0x00]=curthread[+0x390]; [r12+0x08]=curthread[+0x08]
rdi = curthread[+0x140]           ; td_ucred
rax = crhold(rdi)                 ; 0x804b3300  -> exactly ONE ref taken
[r12+0x10] = rax                  ; cred stored at subobj+0x10
```
Each subobject takes **its own** crhold of `td_ucred`. The array of subobjects hangs off the
IDT object at `obj→[+0x30]` (indexed slots). Site 2's DCE variant reaches the same subobject
via `obj→[+0x30]→[0]→[+0x18]` and additionally releases a dce md-wrap first.

## The two crfree sites — pairing
**Site 1 (`0x805b8c69`, `_aio_multi_delete` loop), entry sx-lock HELD across the free:**
```
idt_entry_unlock_owner([rbx+0x78])            ; release previous entry
rax = idt_lookup_by_key_locked([rbx+0x48], key, 0x160, &[rbx+0x78])  ; re-lock + re-validate
cmp [rax], r14 (identity token) ; bail on mismatch
r12 = *([rax+0x30] + idx*8)      ; subobject
r14 = [r12+0x18]
rdi = [r14+0x10]; crfree(rdi)                  ; 0x805b8c69  — matching release of the create crhold
[r14+0x10]=0 ; free(r14,0x81cf5ed0) ; [r12+0x18]=0 ; [[rax+0x30]+idx*8]=0   ; slot nulled
```
**Site 2 (`0x805bb4df`, DCE handler), object UNLINKED under lock, freed after unlock:**
```
r14 = idt_lookup_by_key_locked(...)            ; holds entry sx-lock
idt_entry_release(...)                          ; unlink: state=1, obj=0, gen++  (table mutex)
idt_entry_unlock_owner([rbx+0x70])              ; release entry sx-lock
dce_md_wrap_object_release([[r14+0x30]][0]+0x20 +0x20)
rax=[[r14+0x30]][0][+0x18]; rdi=[rax+0x10]; crfree(rdi)   ; 0x805bb4df
free(rax,0x81cf5ed0)
```

## Why no double-free / no free-of-referenced cred (race analysis)
Two threads A,B destroying the same key:
1. A's `idt_lookup_by_key_locked` takes the entry sx-lock (exclusive).
2. B's lookup takes the table mutex, sees `state==3`, drops the table mutex, **blocks on
   `sx_xlock(entry)`**.
3. A frees (site1: under the still-held sx-lock; site2: after `idt_entry_release` has already
   set `state=1`, `obj=0`, `gen++` under the table mutex), then unlocks.
4. B acquires the sx-lock, **re-reads `state` (`entry+0x38`) = 1** → `idt_lookup_by_key_locked`
   returns NULL → B's destroy bails (`test rax; jz`) before any crfree.

The `state`-word re-read after sx-lock acquisition, the generation bump, the live-count
decrement, the obj-ptr clear, **and** the per-request slot-nulling make a second free
unreachable. The crfree drops only the single reference *this* subobject took at create via its
own crhold; no other subsystem shares that specific reference, so it cannot free a
still-referenced cred. This is the **post-Lapse hardened aio/dce lifecycle** — the historic
`aio_multi_delete` cred double-free is patched here.

## Reachability / gate
Both handlers are reached by **indirect dispatch** only (trampoline `jmp` from a per-app-category
op-handler table selected via `app_mgr_get_app_info`/`app_mgr_get_app_category`), i.e. the
aio_multi / DCE ioctl surface. The category selection is **table routing, not a privilege gate**.
`aio_obj_cancel_split_entries` is directly called from the aio dispatcher (0x805a389b). The paths
are plausibly game/WebKit-reachable via the aio_multi / dce ioctl surface, but this is moot given
the verdict.

## VERDICT: SAFE
Both crfree sites are **balanced releases** of a per-subobject `crhold(td_ucred)` taken at
create (0x805bb293), serialized by the SceIdTable entry sx-lock and guarded by
unlink-before-free + obj-ptr clear + per-slot nulling + generation/live-count bookkeeping. No
double-free, no error-path free of a borrowed cred, no free-while-referenced. Not a lever for
cap-62. (Verified decisive ops in raw asm; Hex-Rays had no function here, so functions were
reconstructed and re-decompiled from the ELF.)
