# Cred UAF/double-free audit — Sony TCP-over-UDP-P2P + syncache + pcb cluster (14.22)

Hunt: ONE reachable cred refcount slip (double-free / underflow / borrowed-free) that leaves
`listen_so->so_cred` / `inp->inp_cred` / `tw->tw_cred` freed-but-still-referenced, so an RTHDR(472)
spray reclaims it with `+0x60 = 1<<62` → cap-62. crfree = `0xffffffff804b15c0`
(DB alias `apic_release_resource_refcount`); crhold = `0xffffffff804b3300`.

Scratch: /tmp/knw_A.i64. Decompiles from the named 14.22 DB + cred_crfree_callers_decomp.c.

## Bottom line
**No cred UAF/double-free/refcount-underflow in this cluster.** Every crhold/crfree pair is balanced,
and every concurrency-exposed free is guarded (bucket-lock + unlink-before-free, owner-field zeroed
under lock before the drop, or atomic last-ref gate). The cred free is centralized in three
finalizers (in_pcbfree, so_release_sockbuf_resources, tcp_tw_2msl_remove); all the P2P/tw/pcb
detach/close/remove helpers delegate to them and touch no cred. The S1 UAF on the P2P path is a
page/object-level (mbuf/zone) reclaim, **not** a cred refcount slip — confirmed none exists here.

## Reachability (all HIGH, but refcounting is airtight)
An unprivileged game/WebKit process can `socket(AF_INET, SOCK_STREAM)` + `listen()` and the S1 SYN-inject
over UDP-P2P drives `syncache_add`/`syncache_expand`/`sonewconn` and the TIME_WAIT path. So reachability is
not the blocker — the invariants are.

## The cred lifecycle in this subsystem (why it is safe)
- **Listener `so_cred`** (off 0x318) is pinned by the listen socket's own reference for the whole time
  any of these paths run. Every transient user (syncache entry, child socket, timewait, netsock blob)
  takes its **own** `crhold`, so an extra/early drop would hit the *transient* copy's balance, not the
  listener's live ref — and no path produces an extra drop.
- Each transient holder frees its ref exactly once, and (where another thread could race) only after it
  has privately removed the object from the shared container under the container lock.

## Per-function verdicts

### syncache_add 0xffffffff8054a720 — SAFE
- `v94 = crhold(listen_so->so_cred)` (listener ref, held once; `*a5+792`).
- Exactly one consumer runs:
  - early-exit "duplicate SYN already cached" (before entry alloc): `v48 = v94; goto LABEL_120` →
    `if (v48) crfree(v48)` — frees the just-held ref; the pre-existing entry is untouched. Balanced.
  - normal insert: `v35->sc_cred (entry+0x88, idx17) = v94` (line 2636); the entry now owns the ref;
    `v48 = 0` at end → no free here (entry freed later by expand/drop/bucket_remove).
  - `syncache_respond_syn` fail after store: inlined syncache_free of `v35` frees `v35->sc_cred` once
    (line 2846) and sets `v48 = 0` → no second drop at LABEL_120.
  - cache-full eviction: `syncache_bucket_remove(v36,…)` frees a **different** victim entry's own ref.
- crhold/crfree: 1 hold ↔ 1 drop on every path. No double-free, no leak that matters.

### syncache_expand 0xffffffff80549540 — SAFE
- No crhold. Two crfree sites, both free `v14->sc_cred (entry+0x88, idx17)` then zfree the entry.
- Decisive ordering (confirmed in pseudocode): under bucket lock `v152`, LABEL_20 does the TAILQ_REMOVE
  (`**((_QWORD**)v14+1) = *(_QWORD*)v14; --bucket_count`) **before** `mtx_unlock(v152)` at LABEL_56.
  The entry is privately owned once unlinked — no concurrent timer/drop/expand can re-find or re-free it.
- The two crfree sites are mutually exclusive branches of the post-unlock flow:
  - reject path (ACK != ISS+1, or TSval regression): crfree v51 @ ida-468 (file line 1897).
  - success path (after `sonewconn` + inp_hash_insert): crfree v98 @ ida-907 (file line 2336).
  Each frees the entry's sc_cred exactly once; sleeping `sonewconn` runs after the unlink, so no
  double-exposure. `if (v14 != v157)` guards the syncookie **stack** entry (sc_cred==0, never held) from
  being zfree'd/crfree'd. No double-free.

### syncache_bucket_remove 0xffffffff805491d0 — SAFE
- Drop/timeout/evict finalizer. Unlinks the entry from the hash (`*(v8+8)=v6` / `*v10=*a1`, caller holds
  the bucket lock), then `v14 = a1[17] (sc_cred); if (v14) crfree(v14)` once, then zfree. One drop per
  entry, under the serializing bucket lock. No double-free.

### sonewconn 0xffffffff80710770 — SAFE (the flagged so_cred-store race does NOT exist)
- `new_so->so_cred (+0x318, idx99) = crhold(head->so_cred (a1+792))` at the top, into a **freshly
  allocated, not-yet-published** socket. The store target is private until the socket is linked into the
  accept queue (`*(a1+80)=v7+88`) ~60 lines later; the source (`head->so_cred`) is pinned by the live
  listen socket for the whole call. No thread can see `new_so` before so_cred is set → no store/free race.
- Both error paths (`soreserve` fail, `pru_attach` fail) call `so_release_sockbuf_resources(v7)` (sodealloc),
  which crfrees `v7->so_cred` exactly once, then return 0; the caller (syncache_expand) bails without
  touching `v7` → single free. Success: the child owns the ref until its own sodealloc. Balanced.

### so_release_sockbuf_resources 0xffffffff807105f0 (sodealloc) — SAFE
- Socket finalizer: `crfree(so->so_cred (a1+792))` once, then zfree the socket. Runs once at last-ref.
  Paired 1:1 with the crhold in socreate/sonewconn. No double-free.

### in_pcbfree 0xffffffff80584e50 — SAFE
- pcb finalizer: `crfree(inp->inp_cred (a1+96, idx12))` once. Paired 1:1 with
  `sys_socket_pool_inpcb_alloc` (in_pcballoc) `inp->inp_cred = crhold(so->so_cred (a1+792))`.
  The `inp+124` atomic is a separate pcb in-use count gating the zfree; inp_cred is dropped once by the
  finalizer. All P2P/pcb detach helpers (in_pcbdetach, tcp_pcb_close_detach_free, udp6_p2p_link_remove_*,
  socket_pcb_release_resources) call **no** crfree — verified 0 direct cred ops — they delegate here. Balanced.

### tcp_tw_2msl_remove 0xffffffff80931560 — SAFE
- Timewait finalizer. Paired with `tcptw_fill_hw_descriptor` (tcp_twstart): `tw->tw_cred (tw+32, idx4) =
  crhold(inp_socket->so_cred (v5+792))`, held once.
- Double-free guard: under `rw_wlock(0x..83BC1E10)` it does `v13 = a1[4]; a1[4] = 0;` **before** unlocking
  and `crfree(v13)`. A racing second remove sees `a1[4]==0 → v13==0 → no crfree`. Exactly one drop even
  under concurrency. No underflow.

### netsock_create_connection_info 0xffffffff809c7250 — SAFE
- Sony TCP-over-UDP-P2P stats/notification builder (`totalTcpOverUdpP2pSocketCount` etc.).
- `mtx_lock(a1+328); v11 = crhold(*(a1+64)); mtx_unlock(a1+328);` → `devpfs_a53_is_asset_file_open(v11)`
  → `crfree(v11)` immediately. Textbook hold-use-release under lock; the owner ref (`a1+64`) is never
  disturbed and the ref is dropped exactly once. No stash, no dangling. SAFE.

## What was specifically checked for and ruled out
- Double-free of a syncache entry's sc_cred (would underflow the LISTENER so_cred → the money bug):
  blocked by unlink-under-bucket-lock before every free; the two expand branches and the bucket_remove
  path are mutually exclusive per entry.
- Error/early-return crfree without the paired hold: syncache_add early-exit frees only the ref it just
  held; respond-fail zeroes the LABEL_120 cleanup var. None drop an unheld ref.
- so_cred store/free race in sonewconn: store is to an unpublished socket from a pinned source. No window.
- Non-atomic tw_cred race: serialized by `a1[4]=0` under the tw write lock.
- Borrowed-cred free by a child/P2P detach helper: the detach/close/link-remove helpers hold/free no cred;
  the free is centralized in the three finalizers above.

## Caveats / limits
- Verdicts rest on the named-DB Hex-Rays + raw control flow of the 45-crfree-caller set; the marker scan of
  cred_crfree_callers_decomp.c shows these 7 are the ONLY TCP/syncache/pcb/netsock crfree sites, and the
  adjacent P2P/tw helpers were confirmed to contain 0 direct cred ops (delegation). If a crfree reaches
  one of these creds through an **indirect/vtable** call not resolved by the decompiler, it is outside this
  static view — but no such pattern was observed in the pru_detach/so_upcall sites examined.
