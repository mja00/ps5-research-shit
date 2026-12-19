# Type-confusion / uninit-reuse, TOCTOU double-fetch, DCE-aio cred — re-audit — 2026-12-12

Authorized Sony HackerOne audit. Named IDA DB, 4-agent swarm, covering the three bug classes NOT
touched by the prior OOB / cred-refcount / fd-refcount sweeps. Any primitive here → cap-62 via
512-bucket `ucred` reclaim.

## Result: all SAFE/GATED. No reachable primitive.

| Class | Scope | Verdict | Report |
|---|---|---|---|
| Uninitialized-field reuse — device/ioctl/dce/dmem/shm/usb | 36 non-M_ZERO allocators | SAFE | `uninit-audit-dev.md` |
| Uninitialized-field reuse — network/socket/ip6/unp | 29 non-M_ZERO allocators | SAFE | `uninit-audit-net.md` |
| TOCTOU double-fetch | 14 reachable ≥2-copyin handlers | SAFE | `toctou-audit.md` |
| DCE/aio-object cred crfree sites | `0x805b8c69`, `0x805bb4df` | SAFE | `cred-audit-dce-aio-object.md` |

## Key facts
- **Uninit device:** every reachable non-M_ZERO alloc is zeroed by flag (0x101/0x102), bzero'd
  immediately, or fully filled before any read. 3 interesting creators (`sbmgr_ioctl_create_object`,
  `budget_ioctl_create_budget_instance`, `copyin_fpd_flip_buffer`) are **cap-62 GATED**. Only genuine
  stale tail is `usb_fifo_sym_entry_insert` — behind `device_attach` (not a syscall), pad never read.
- **Uninit net:** ip6_pktopts (historically bug-prone) is clean — `malloc(0xD0)` immediately bzero'd by
  the HBH parser, so the error-path `ip6_clearpktopts`+free walks a zeroed struct; replace/clear is
  clear-then-reinstall-NULL-on-fail. All sockaddr allocators bzero before fill. The 4 `sock_*_chunk_*`
  and 6 `ipfw_ioctl_build_*` entries are Hex-Rays MISLABELS (GEOM bio / devfs symlink builders with
  M_ZERO), not network-reachable.
- **TOCTOU:** structurally immune — every variable-length copyin derives its length from kernel memory
  (the syscall uap struct, the kernel copy of the inline ioctl arg, or a header copied once then
  validated/clamped and cached), never a second user read. The two "same user address twice" near-
  misses (`sys_dynlib_get_proc_param`, `copyin_fpd_flip_buffer`) reuse a cached validated length.
- **DCE/aio cred:** prior sweep mis-attributed these (they're past `aio_queue_entry_alloc`'s end, in
  unnamed code). They are **SceIdTable (idt) object** destructors: per-request subobject (0x30,
  M_type 0x81cf5ed0) holds its own `crhold(td_ucred)`@+0x10, freed exactly once under the IDT entry
  **sx-lock** (lookup re-reads `state` after locking, returns NULL once released → bumped generation).
  Post-Lapse hardened; no double-free / borrowed-free / free-while-referenced.

## Resolved lead: `pru_attach_socket_ioctl_dispatch` (IPv6 getsockopt) — SAFE
The net agent flagged this UNRESOLVED (fixed 128/512 heap buffers memcpy'd with kernel-stored lengths
guarded only vs user buflen — a potential bounded heap overflow). **Traced the SET path (cmd 128) and
resolved it SAFE:**
- memcpy #1 → the `malloc(0x80)`=128B buffer, length = `*(u8*)v70` where the SET path validates the
  sockaddr `*v70==16` (sa_len) and family==2 → length is exactly **16** into 128B. ✓
- memcpy #2 → the `malloc(0x200)`=512B buffer, length = `*(u32)(v32+56)` = the SET-stored `v75`.
  The SET guard `if (*(word)v70==0 || v75 - 513 < 0xFFFFFE00) reject` bounds `v75` to **[1, 512]**
  (unsigned: proceed iff `v75-513 >= 0xFFFFFE00`, i.e. v75∈[1,512]; `malloc(v75)` matches). So memcpy #2
  copies ≤512 into the 512B buffer. ✓ Both fit exactly; no overflow. The obfuscated-looking compare is
  a correct clamp.

## Bottom line
The three previously-untouched bug classes are clean on the reachable 14.22 surface. Combined with the
OOB / cred-refcount / fd-refcount sweeps, every enumerated controlled-write / UAF / type-confusion
path to cap-62 is now closed on the reachable kernel.
