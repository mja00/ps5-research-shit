# Uninitialized-malloc audit — device/ioctl/dce/dmem/shm/usb allocators (14.22)

Scope: 36 non-`M_ZERO` malloc sites in `uninit_dev.txt`. A non-zeroed malloc is a
bug ONLY if a field is READ (ptr/len/index/refcount) before being written on some
reachable path. Flag semantics: 3rd malloc arg; `0x100`(M_ZERO) absent ⇒ NOT zeroed
(`1u`,`2u`,`0x8002u` = not zeroed; `0x101`,`0x102` = zeroed).

## Verdict summary
**No reachable uninitialized-field-read found.** Every reachable allocator either
(a) sets the malloc flag to zero the object, (b) explicitly `bzero`/`kmem_bzero`s it,
or (c) fully fills it via copyin/bcopy/field-by-field before any field is read. The
few non-zeroed objects that are *installed/returned* have every later-read field
written on all paths. Three high-interest creators are cap-62 GATED (unreachable).

---

## Per-function verdicts

### Objects installed/returned — non-zeroed, but fully field-initialized → SAFE
- **shm_dict_insert 0x80a1cdd0** — malloc 0x28 `2u`. Writes +0,+8,+16,+24,+32 (all 5
  qwords) before insert. SAFE. WebKit-reachable (SceWebCore shm_open path).
- **dmem_bitmap_find_or_alloc_chunk 0x805cc520** — malloc 0x38 `2u`. New node fields
  +16,+24,+32,+40,+48,+52 set at alloc; link ptrs +0,+8 set on the insert iteration
  before any read. SAFE. (dmem path, reachable via sys_dmem.)
- **usb_pc_add_device_entry 0x806c7440** (net lltable/addr-entry add; reachable via
  `in6_mcast_group_join_source`, `ifnet_ioctl_dispatch`) — entry objs malloc 0x40
  `0x101` (ZEROED); variable-len key bufs malloc `1u` are fully `bcopy`'d (len = first
  byte). +56 only set on 2-entry path but object pre-zeroed. SAFE.
- **evf_create 0x80ddaee0** — event-flag obj malloc 0x58 `0x102` (ZEROED), fields
  +0,+32(mtx),+40(cv),+56,+64,+72,+76,+80,+84 set; name buf 0x20 `2u` filled by
  `copyinstr` (nul-term key, hashed by strlen). SAFE. Reachable via gnt_evf_create.
- **usb_xfer_batch_complete_or_requeue 0x80b9c1c0** — work node malloc 0x10 `2u`:
  +0 and +8 both written. SAFE.
- **budget object 0x48 / resource arrays** (see GATED below) — `0x102` ZEROED + fully
  field-filled anyway.
- **cam_xpt_pass_ioctl_dispatch 0x80bea710** — ccb malloc 0x4E0 `0x102` (ZEROED); lun
  obj malloc 0x20 `1u` → `cam_lun_lookup_and_ref` writes a1[0..3] (all 4 qwords) on
  success (ret 1), else freed unread (verified in 0x80be7990). SAFE. (CAM xpt; low
  reachability.)
- **usb_fifo_sym_entry_insert 0x80ed3040** — malloc 0x58 `0x8002u` (NOT zeroed).
  Writes 0..15, 16..47, 48..79, 80, 81; **bytes 82–87 left stale**. BUT caller is
  `usb_device_attach_setup` (driver attach, not a syscall) and the stale tail is a
  list-node pad never read. Not reachable, not read → SAFE/NR. (Only residual stale
  field in the set; noted for completeness.)
- **exfatfs_create_new_entry_and_vnode 0x80976d50** — fnode malloc 0x38 `2u` fully
  init by `exfatfs_fnode_init_from_entry` + explicit +40/+48 before use. FS-internal
  (USB exfat). SAFE.

### copyin/bcopy buffers (whole region filled before read) → SAFE
- **dce_alloc_dev_image_buffs 0x80480100** — both mallocs `2u` immediately
  `kmem_bzero_small_buf`'d. Caller pfs_format_init (internal). SAFE.
- **pad_ioctl_get_device_info 0x80b10b60** (net route/ucode insert) — malloc `v39<<7`
  `2u` fully filled by `copyin` of the same length; 128-B records all read from copied
  data. SAFE.
- **budget name buf** / **physhm_open 0x80b2c800** / **physhm_copyinstr_unlink
  0x80b2ce30** / **sce_web_core_shm_open 0x80a1ce60** / **sce_web_core_shm_unlink
  0x80a1d2f0** — 0x20/0x400 path buffers filled by `copyinstr`/`strlcpy`; only
  nul-terminated string reads + bounded strncmp. WebKit-reachable, memory-safe. SAFE.
- **sys_connect_copyin_addr 0x8073a630 / sys_connectat_copyin_addr 0x8073a230** —
  sockaddr buf malloc `v3`(2..0xFF) `2u` fully `copyin`'d then `*buf=len`. Socket
  syscalls, reachable, memory-safe. SAFE.
- **audit_pipe_enqueue_record 0x8074ecf0** — hdr 0x20 `0x101` ZEROED; payload malloc
  `a3` `1u` fully `bcopy`'d. SAFE.
- **dmem_fdl_clone_proc_entries 0x8093ae50** — malloc `8*int16` `2u` fully `bcopy`'d.
  fork-time fd clone. SAFE.
- **fs_iocall_validate_and_dispatch_ioctl 0x805926f0** — generic ioctl arg buffer
  malloc `IOCPARM_LEN` `2u`. Guard `v8<0x20000000`→err and VOID-bit test force every
  malloc path to v8≥0x40000000 ⇒ either IN(`memcpy`) or OUT(`bzero`) runs before the
  handler reads it. No uninit path. SAFE. (apr package ioctls.)
- **ffs_ioctl_realloczones_vtod_ino 0x809596c0** — name buf 0x100 `2u` filled by
  `strlcpy`, returned as nul-term name. SAFE.
- **vm_mem_range_alloc_pages 0x80842cf0** — page-pair array malloc `16*(n+2)` `2u`;
  the n pairs read by the terminator scan are all written from the validated source
  chunk list; the +2 slack is never scanned. SAFE.
- **devfs_rule_apply_single 0x808e83e0** — path scratch 0x40 `2u` filled by
  `vfs_build_path_from_vnode_chain` before glob match. devfs ruleset (root). SAFE.
- **sysmem_alloc_page_from_pool 0x80bcecd0** — bare `malloc(a1,1u)` wrapper; callers
  (e.g. kmem_alloc_zeroed_region) own init. Not a site. SAFE.

### Explicitly bzero'd right after malloc → SAFE
- **dbggc_sqtt_create_context 0x805475e0** — 0x248 `1u` → `kmem_bzero 0x248`. Also
  sandbox/dipsw gated (debug GPU). SAFE.
- **hdcp22_sce_fpd_get_hdcp_data 0x80d3b970** — 0x122 `1u` → `kmem_bzero 0x122`, then
  memcpy from global, copyout only the memcpy'd length. SAFE.
- **sce_deci_fpd_flip_copyin_request 0x809408a0** — 0x17804 `1u` → `kmem_bzero`, then
  partial copyin; rest zeroed. SAFE (DECID debug iface).
- **sce_deci_fpd_flip_copyout_status 0x809416e0** — malloc `a2` `1u` → `kmem_bzero`.
  SAFE (DECID debug iface).
- **sce_deci_fpd_set_output_mode_copyin 0x80d3b490** — malloc `a3`(≤0x108) `1u` fully
  `copyin`'d (len a3); v12[5]/v12[7] within copied region. SAFE (HMD/DECID iface).

### Graphics/driver-internal command buffers (output filled by builder) → SAFE/NR
- **dce_otg_set_drr_range_537ed0 0x80537ed0** — mallocs `2u` are output buffers placed
  into a GPU command descriptor (size-tagged) and filled by the dce submit/builder
  before read. dce display device (graphics authority). SAFE/NR.
- **dcefturb_buffer_resize 0x80cf2db0** — turbulence buf stored @a1+16, filled by
  `dcefturb_buffer_fill_pattern` before use. SAFE/NR.
- **hmd_3daudio_attach_setup_xfer 0x80d409d0** — three 0xA000 `1u` USB DMA buffers in
  softc, filled by USB transfers; `device_get_softc` attach (not a syscall). SAFE/NR.
- **ucred_ipc_or_kthread_reset_ioctl 0x80d2e640** (drm_ioctl path) — 0x100 `2u` fully
  `sysctl_copyin_data`'d (len 0x100); copied data not even consumed. SAFE.
- **sce_deci_log_flush_line 0x806b6c40** — no callers (indirect), DECID log. N/A.

### GATED (cap-62 / shell_core) — unreachable from game/WebKit
- **sbmgr_ioctl_create_object 0x80b1ee00** — first op `ctx_flag_test_bit62(cred)`,
  else EPERM(78). GATED. (Objects are `0x102`/copyinstr-filled anyway.)
- **budget_ioctl_create_budget_instance 0x807afd20** — first op
  `ctx_flag_test_bit62`, else EPERM(78). GATED.
- **copyin_fpd_flip_buffer 0x80b6fb90** — guarded by `ctx_flag_test_bit62`. GATED.

---

## Bottom line
This allocator class is clean on the reachable (game/WebKit) surface: no
uninitialized pointer/length/index/refcount is read before init on any reachable
path. No primitive toward the cap-62 ucred write here. The only stale-tail object
(`usb_fifo_sym_entry_insert`, bytes 82–87) is behind USB device-attach, not a
syscall, and the tail is never read. Consistent with the prior OOB / cred-refcount /
fd-refcount sweeps coming back clean.
