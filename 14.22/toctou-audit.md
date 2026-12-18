# TOCTOU / double-fetch audit — PS5 14.22 kernel

Scope: 14 reachable handlers with ≥2 `copyin` calls. Hunt = a size/count/offset
read from user to VALIDATE, then a second read from the SAME user memory to USE,
where a concurrent thread can change it between the two reads (validated value ≠
used value ⇒ OOB). Verified in named decompile; ipmi bound re-checked in raw asm.

## Result: NO double-fetch bug on this surface. All 14 SAFE.

The decisive structural fact across every target: the length that drives a
variable-size copyin is **never** a second user read. It comes from one of:
- the kernel `uap` syscall-args struct (`a2+N`) — syscall ABI copies these from
  the trapframe; not user memory, so re-reads are consistent;
- the kernel ioctl-arg copy (`a3[N]`/`a4[N]`) — the ioctl framework copies the
  inline `IOCPARM` struct into kernel memory before the handler runs; the length
  fields live there, the embedded *pointers* reach user memory but the lengths do not;
- a header first `copyin`'d into a kernel stack buffer, whose size field is then
  read **once** and cached in a register/stack local used for BOTH the `malloc`
  and the second `copyin` (and, where present, clamped first).

No target re-reads a size from user after validating it. Even the two handlers
whose two copyins hit the *same* user address (dynlib, fpd_flip) use a cached,
clamped length for the second read, so a racing content change cannot grow the copy.

---

## Per-function verdicts

### sys_dynlib_get_proc_param  0xffffffff805558e0  (x3 copyin)  — SAFE  [near-miss: same-addr, cached len]
WebKit/game reachable (dynlib syscall). Stack dst `v35[0x20]` (bzero'd 0x20).
- C1: `dynlib_copyin_proc_param_header(&v37)` → kernel header {v37,v38,v39=user ptr}.
- Validate: `v38<3 || v37<0x50 || v39==0` ⇒ skip.
- C2 (line 55): `copyin(v18=v39, &v40, 8)` → v40 = object size, read from user addr v39.
- Validate: `if (v40 >= 0x21) EINVAL` ⇒ v40 ≤ 0x20.
- C3 (line 77): `copyin(v31=v39, v35, v30)` where `v30 = v40` — **same user address v39**,
  length = cached v40.
- Analysis: C2 and C3 read the same address, but C3's length is the cached, already-
  validated v30 (≤0x20 ≤ sizeof v35). A racing write to *v39 can change the *bytes*
  copied, not the *length*. No OOB. (This is the exact shape that WOULD be a bug if the
  size were re-fetched — it is not.) 4th copyin (`a1+3280`,4) fixed. SAFE.

### sys_copyin_iov_ioctl_args  0xffffffff8073ab60  (sendmsg control/iov)  — SAFE
WebKit/game reachable (sendmsg). a3 = kernel iov/control header (already copied in).
- Len1 `v9 = *(u32*)(a3+8)`, bound `2 ≤ v9 ≤ 0xFF`; `malloc(v9)`; `copyin(v8=a3[0], v26, v9)`.
- Len2 `v11 = *(u32*)(a3+40)`, bound `12 ≤ v11 ≤ 2048`; `mbuf cluster(v11)`; `copyin(v10, v14, v11)`.
- Both lengths read ONCE from the kernel header, bounded, and identical between
  alloc and copy. Not user memory, no re-read. SAFE.

### sys_aio_suspend  0xffffffff80da90e0  — SAFE
WebKit/game reachable (aio). count = `*(u32*)(a2+8)` (uap), checked `>0x10 ⇒ EINVAL`.
- C1: `copyin(v9=*(a2+16), v41, 0x10)` — timeout, fixed.
- C2: `copyin(v14=*(a2+0), v15, 8*count)` into UMA zone obj (sized for 16 ptrs).
- count is a uap/kernel value (not user), max 16 ⇒ 8*count ≤ 128. Single source,
  consistent. SAFE.

### sys_select_copyin_timeout  0xffffffff806f63f0  — SAFE
Reachable (select). C1 `copyin(*(a2+32),&v30,0x10)`, C2 `copyin(*(a2+40),v32,0x10)`.
Two distinct uap pointer fields, both fixed 0x10. No user-derived size. SAFE.

### sys_poll_copyin_args  0xffffffff806f7e50  — SAFE
Reachable (poll). C1 `copyin(*(a2+16),v20,0x10)`, C2 `copyin(*(a2+24),v21,0x10)`.
Distinct uap ptrs, fixed sizes. SAFE.

### sys_sigtimedwait_copyin_request  0xffffffff80767550  — SAFE
Reachable (sigtimedwait). C1 `copyin(v8,v24,0x10)`, C2 `copyin(v15,v27,0x10)`, then
copyout 0x50. Distinct uap ptrs, fixed sizes. SAFE.

### gc_ioctl_dispatch_copyin_out  0xffffffff806842e0  — SAFE   (graphics /dev/gc)
Graphics-reachable. Large cmd dispatcher; every copyin is fixed size — `&v35`(8),
`&v38`(4/4/8/8), `&v33`(16). The one variable-looking size `v18` is assigned the
constant 16 in the preceding block. No malloc, no user-derived length. The cmd-11
path uses a copyOUT whose length v34 is bound `< dword_83DCE4F8-512`. SAFE.

### apr_ctrl_ioctl_dispatch  0xffffffff8084efd0  (x5 copyin)  — SAFE   (graphics)
Graphics-reachable. Early cases copy fixed sizes (0x08/0x10/0x20/0x28) into kernel
header `&v80`, each gated on `v8 == <that size>` (v8 = IOCPARM len, kernel).
- case 0x32: `copyin(v7,&v80,0x28)` → header; count `v82`; `v53 = 16*v82`;
  `malloc(v53)`; `copyin(v81, v54, v53)`. The count v82 is from the kernel header
  copy, read once; malloc size == copyin size (both v53). Single fetch. SAFE.
- 2nd alloc `v70 = 24*v79` / loop over v54: v79 is updated by kernel helper
  `a53io_proc_collect_cached_kblocks` (kernel output, not a user re-fetch) — not
  TOCTOU. (If that helper could return count>input it would be a separate logic OOB
  read of v54, but that is kernel-internal, not user-racing; out of this class.)
SAFE for double-fetch.

### ipmi_ioctl_copyin_request  0xffffffff807611f0  — SAFE   (likely privileged; cmd5 gated by cap-62)
count `v7 = *(u32*)(a2+8)` (uap). Raw asm: `ecx = v7-0x19; cmp ecx,0xFFFFFFE9; jb err`
⇒ valid v7 ∈ [2,24]. `copyin(*(a2), v60, 4*v7)` into `_DWORD v60[24]` (96 bytes);
4*24 = 96 = exact fit. 2nd copyin fixed 8 bytes `&v51`. count from uap, bounded,
no re-read. SAFE. (Note: cmd `v60[0]==5` requires `ctx_flag_test_bit62` = cap-62.)

### sce_deci_ioctl_dispatch  0xffffffff8096bab0  — SAFE   (graphics /dev/deci)
Graphics-reachable. All copyins fixed (0x14, 4, 4, 4, 6, 6) from distinct `a4[N]`
kernel-arg fields. No user-derived size. SAFE.

### dcefsme_copyin_update_params  0xffffffff80a7a280  — SAFE   (graphics; dce_proc_fatg_config)
`v4 = min(a2, 84)` (a2 = ioctl size arg, kernel). C1 `copyin(a1, v36, v4)` into
`v36[10]`+`v37` (84 bytes available before v38). C2 `copyin(a4, v38, 0x80)` into
`v38[16]` (128, exact), gated on `v35==128`. Both sizes kernel-derived/fixed,
clamped. No user re-read. SAFE.

### copyin_fpd_flip_buffer  0xffffffff80b6fb90  — SAFE   (graphics; dce otg)  [same-addr, clamped len]
`copyin(a3, &v24, 0x10)` → {v24=user ptr, v25=size}. `v13 = min(v25, 0x4000)`;
`malloc(v13)`; `copyin(v12=v24, v18, v13)`. Size read once from the kernel header
copy, clamped to 0x4000, used for BOTH malloc and copyin. SAFE.

### sce_deci_fpd_flip_copyin_update_signal  0xffffffff80ec9e70  (x3 copyin)  — SAFE   (graphics)
Three copyins: `copyin(a2[1], v35, 0x40)`, `copyin(a2[2], v33, 0x20)`,
`copyin(a2[0], v34, 0x20)` — all fixed sizes, distinct a2[N] kernel-struct ptrs.
Then copyout 0x20 to a2[2]. No user-derived size. SAFE.

### sce_kernel_clock_set_time_ioctl_copyin  0xffffffff808c8d90  — SAFE   (gated ioctl)
`copyin(v8, v23, 0x10)`, `copyin(v15, v21, 8)` — distinct ptrs, fixed sizes; then a
value check `v9[1] > 0xF423F || *v9 < 0`. No user-derived size. SAFE.

---

## Methodology note (why this surface is structurally immune)
A double-fetch needs the *length* to be re-sampled from user memory after the
check. On FreeBSD/Orbis these handlers never do that: syscall lengths live in the
kernel `uap`; ioctl lengths live in the kernel copy of the inline arg struct;
and header-then-body patterns cache the length in a register. The dangerous
`copyin(hdr); sz=hdr.size; check(sz); copyin(buf, *(volatile)user_size)` form does
not appear. The two "same user address, twice" handlers (dynlib, fpd_flip) are the
closest to the bug but reuse the cached/clamped length, so content races cannot
grow the copy. No cap-62 pivot is available from this list.
