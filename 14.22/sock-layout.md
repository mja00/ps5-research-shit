# PS5 14.22 `struct socket` layout + UMA zone (verified from decompiled kernel)

Kernel: `14.22/kernel.elf`. All offsets verified
against decompiled bodies, not DB names (DB names are frequently wrong — e.g. the
`uma_zcreate` target is mislabeled `umtx_wait_enqueue_async_request`).

## Allocation path
- `soalloc` = `so_create_sockbuf_locks_and_state` @ `0xffffffff80710480`.
  Allocates from socket UMA zone via `uma_zalloc(zone=qword_FFFFFFFF837B0AF8, 0, 257)`
  (257 = M_WAITOK|M_ZERO). The zone global `0x837B0AF8` is BSS; written by soinit.
- `sofree` = `so_release_sockbuf_resources` @ `0xffffffff807105f0` → `uma_zfree(zone, so)`.
- `sonewconn` @ `0xffffffff80710770` (clones a listen socket), `so_unlink_from_listen_queue_and_free`
  @ `0xffffffff80710d90` (free guard), `soclose` @ `0xffffffff80711290`.

## Socket UMA zone (soinit, zone-create site @ 0xffffffff80716780)
```
lea  rdi, "socket"          ; zone name (0xffffffff81548a94 = "socket\0")
mov  esi, 0x568             ; size  = 1384 (0x568) = sizeof(struct socket)
xor  edx,ecx,r8d,r9d        ; ctor/dtor/init/fini = NULL
push 0x420                  ; flags
push 0x07                   ; align = 7  (UMA_ALIGN_PTR, 8-byte)
call uma_zcreate            ; (DB-mislabeled 0xffffffff80643f40)
mov  [0x837B0AF8], rax      ; = socket zone
```
- **UMA item size / per-struct slab stride = 0x568 = 1384 bytes** (uk_rsize = roundup(1384,8)=1384).
- Dedicated zone (not a malloc bucket): items are packed back-to-back at 1384-byte stride
  on each slab. Reclaim spray: `socket()` → 1384-byte objects from this one keg.
- Zone flags 0x420, align 7.

## Field offsets in `struct socket` (all < 0x200 unless noted)

| off (hex) | off (dec) | field | type | notes |
|-----------|-----------|-------|------|-------|
| 0x00 | 0    | **so_count**  | u_int | refcount. Free guard: `(*(u32*)so | so_state&0x4000)!=0` blocks free (so_unlink_...+free). |
| 0x04 | 4    | so_type       | short | copied from listener `*(a1+4)` in sonewconn |
| 0x06 | 6    | so_linger     | short | copied from `*(a1+6)` |
| 0x08 | 8    | so_options    | int   | `& ~2` (clears SO_ACCEPTCONN) on new socket |
| 0x0c | 12   | (int)         | int   | copied from `*(a1+12)` |
| 0x10 | 16   | **so_state**  | int   | SS_NOFDREF=1 (OR'd in), SS_PROTOREF=0x4000. Checked in free guard. |
| 0x18 | 24   | **so_pcb**    | ptr   | → inpcb / in6pcb / unpcb (logged "pcb %p" in sonewconn). KERNEL HEAP pointer. |
| 0x28 | 40   | **so_proto**  | ptr   | → `struct protosw` in kernel **.data** (STABLE KASLR anchor). Dispatch: `(*(*(*(so+40)+88)+16))` = so_proto->pr_usrreqs->pru_attach. |
| 0x30 | 48   | so_head/so_listen | ptr | → listening `struct socket` (heap) |
| 0x58 | 88   | so_comp/incomp queue | ptr | TAILQ head of pending conns (heap) |
| 0x98 | 152  | knlist (rcv)  | —     | knote list, embedded |
| 0xF0 | 240  | so_rcv.sb_mtx | mtx   | "so_rcv" mutex (embedded) |
| 0xF8 | 248  | so_rcv_sx     | sx    | embedded |
| 0x1e0| 480  | knlist (snd)  | —     | embedded |
| 0x238| 568  | so_snd.sb_mtx | mtx   | "so_snd" mutex (embedded) |
| 0x240| 576  | so_snd_sx     | sx    | embedded |
| **0x318** | **792** | **so_cred** | ptr | → `struct ucred` (crhold on set, crfree on free). **>= 0x200.** cap-62 target lives at ucred+0x60; cr_uid at ucred+0x04. |
| 0x330| 816  | so_gencnt     | u64   | `++global` counter (NOT a pointer) |
| 0x340| 832  | so_label/mac  | ptr   | MAC/osd label pointer (>= 0x200) |
| 0x348| 840  | so_osd        | —     | embedded osd (object-specific data) |

sb_hiwat fields: so_rcv.sb_hiwat @ 0x154(340), so_snd.sb_hiwat @ 0x29c(668)
(used by soreserve/chgsbsize with `*(so_cred+32)` = cr_uidinfo).

## Pointers that hold kernel addresses (pointee named)
- **so_proto @ 0x28** → `struct protosw` in kernel `.data`  → **best KASLR leak anchor**
  (fixed offset from kbase; GPU-read it to defeat KASLR).
- **so_pcb @ 0x18** → inpcb/in6pcb/unpcb on the kernel heap (leaks heap layout).
- so_head @ 0x30, so_comp @ 0x58 → other heap `struct socket`s.
- **so_cred @ 0x318** → `struct ucred` → the privilege object. GPU-read so_cred to find
  the live ucred (then GPU-write ucred+0x60 |= 1<<62), OR GPU-write so_cred to a fully
  attacker-forged ucred.
- so_label @ 0x340 → MAC label.

Function pointers reachable from a reclaimed socket are NOT stored inline in the socket;
they live one hop out in `*so_proto` (protosw: pr_usrreqs->pru_* at protosw+88 then +16, etc.),
and in each sockbuf's sb_upcall. so_proto being a stable .data pointer makes it the clean
anchor; the exploitable fn-pointer dispatch is `so_proto->pr_usrreqs->pru_attach` seen in sonewconn.

## Weaponization relevance
- 1384-byte GPU-RW window per reclaimed socket. so_proto(0x28) and so_cred(0x318) are both
  inside it. Read so_proto → KASLR base. Read so_cred → ucred addr. Write ucred+0x60.
- so_count(0x00) must stay nonzero while you hold the fd; the free guard reads it.
