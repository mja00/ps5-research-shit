# Finding N1 — Does a corrupted `in6_llentry` emit kernel memory onto the wire?

**Target:** PS5 kernel 14.22 (`kernel.elf`, link base `0xffffffff80210000`), cross-checked on 13.60.
**Context:** `sppp_lcp_RCR` PPPoE LCP heap overflow (14.22 `0xffffffff806b21b0`) corrupts an adjacent
`in6_llentry` (512 UMA zone) in netisr context. Write primitive = repeating `03 04 c0 23` on a 6-byte
stride, with ~4 fully-controlled bytes per magic option (NOT 8 contiguous controlled bytes).

---

## BOTTOM LINE

**YES — there is a clean, aimable, PPPwn-style network readback, and it costs a single corrupted byte.**

- **The vector:** overwrite **`in6_llentry + 0x38`** (the cached-link-header length `r_hdrlen`, normally
  `0x0e` for Ethernet) with a larger value. On the next frame the console sends to that neighbour via
  `ether_output`'s **`ro_lle` fast path**, it prepends `lle[0x38]` bytes read **directly from `lle+0x20`**
  to the outgoing frame. Bytes `0x0e..lle[0x38]` are adjacent kernel-heap memory (the rest of the
  `in6_llentry` and into the next 512-zone object) and go **straight onto the wire** — no stack canary,
  no bounds cap, no CFI gate in the copy.
- **Primitive fit is excellent.** `r_hdrlen` is one byte. Two of the four *fixed* overflow-pattern bytes
  are already usable lengths: `0xc0` (192) and `0x23` (35), both `> 0x0e` and `<= 0xff`. With `r_hdrlen = 0xc0`
  the frame carries `lle+0x20 .. lle+0xe0` (192 bytes), spanning the `lle_tbl` kernel-heap pointer (`+0x40`),
  a **`.text` callback pointer (`+0x50`) → KASLR leak**, `la_hold` (`+0x58`), and the callout block (`+0xb8`).
- **Caveat (exploit-side, not audit-side):** the same overflow must leave the fast-path validity flags
  intact — `lle+0x3c & 1`, `lle+0x3e != 0`, `lle+0x70 & 8` — or the entry falls back to slow resolution
  (which does NOT leak; see below). All three sit just above `+0x38` and are reachable by tuning the
  overflow length/alignment so the pattern there keeps `+0x3c` bit0 set. This is a reachability-tuning
  problem, not a structural blocker.

**Mechanism (1) ND LL-address option — DEAD** (length/bytes sourced from `ifp->if_addrlen` + the interface's
own MAC, never from the LLE). **Mechanism (2) `la_hold` transmit — impractical** (needs a fully-crafted fake
mbuf behind an 8-byte pointer; our 4-byte write can't place it reliably).

---

## `in6_llentry` layout on this kernel (confirmed offsets)

Anchored on `lla_rt_output` (14.22 `FUN_ffffffff80910690`), `nd6_output` (`FUN_ffffffff80b6afa0`),
`nd6_resolve` (`FUN_ffffffff80b6acf0`), `nd6_na_input` (`FUN_ffffffff80c97a10`),
`nd6_llinfo_timer` (`FUN_ffffffff80b6b860`).

| Offset | Field (FreeBSD name) | Evidence |
|-------:|----------------------|----------|
| `+0x10` | `r_l3addr` / target IPv6 addr (16 B) | `nd6_llinfo_timer` passes `lle+0x10` as NS target; `nd6_ns_output` reads it |
| `+0x20` | **`r_linkdata[]`** — cached full L2 header (dst MAC+src MAC+ethertype = 14 B) | `lla_rt_output` writes it: `memcpy(lle+0x20, hdr, len)` @ `0xffffffff80910721` (line 91) |
| `+0x38` | **`r_hdrlen`** (1 byte) — length of the cached header | `lla_rt_output` `*(char*)(lle+0x38) = (char)len` (line 92); consumed as copy length (below) |
| `+0x3c` | `r_flags` (byte; bit0 = header-valid) | `lla_rt_output` `lle+0x3c |= 1` (line 97); checked in resolve/ether_output |
| `+0x3e` | short validity/lookup counter | `ether_output` fast path requires `lle+0x3e != 0` (line 51) |
| `+0x40` | `lle_tbl` (→ ifp via `FUN_ffffffff80910670`) — **kernel heap ptr** | `nd6_llinfo_timer` line 25; `ether_output` line 52 |
| `+0x50` | callback / `lle_free`-ish fn ptr — **`.text` ptr (KASLR)** | `ether_output` line 67 `(*lle[0x50])(lle)`; CFI-range-checked |
| `+0x58` | **`la_hold`** — head of held-mbuf chain (linked by mbuf `+8` = `m_nextpkt`) | `nd6_output` lines 106-128; grab/flush below |
| `+0x68` | `la_expire` / timer | `nd6_output` line 108 area; timer |
| `+0x70` | `lle_flags` (ushort; bit3 `0x8` = fast-path valid `RLLE_VALID`) | `ether_output` line 50 `lle[0x70] & 8`; `lla_rt_output` lines 94-96 |
| `+0x72` | `la_asked` (probe counter) | `nd6_output` line 108/110; `nd6_llinfo_timer` case 0 |
| `+0x76` | `ln_state` (short) | state machine throughout |
| `+0x78` | `ln_router` (isRouter) | `nd6_na_input` line 121/194 |
| `+0x98` | `lle_refcnt` (int) | refcount inc/dec throughout |
| `+0xa0` | ptr into `r_linkdata` at the lladdr offset | `lla_rt_output` `*(lle+0xa0) = lle+0x20 + off` (line 93) |
| `+0xb8` | callout block | `nd6_llinfo_timer` line 132 `callout_reset(lle+0xb8, ...)` |
| `+0x110` | lle rwlock | `*(lle+0x110)` lock ops everywhere |
| `+0x130` | (end region) | consistent with 0x138 total size |

**Allocation / size:** entries are created through the lltable `llt_alloc_entry` vtable slot
(`lltable+0x28`; wrapper `FUN_ffffffff8090fbd0`, an indirect CFI-guarded tail-call), so the literal
`malloc(0x138,...)` is not inlined at a statically-resolvable site from here. The `0x138` size / 512-zone
is corroborated structurally: live fields extend to the `+0x110` rwlock and a `+0x130` tail, matching the
project's established `in6_llentry` size of `0x138` (→ 512 UMA zone). (Established in prior findings; not
re-derived here.)

---

## Mechanism (1): ND source/target LL-address option — **REFUTED / DEAD**

`nd6_ns_output` = **`FUN_ffffffff80c974d0`** (also called from `nd6_output` and `nd6_llinfo_timer`).
SLLA option emission (`param_5==0`, normal NS), `0xffffffff80c977c0`:

```c
// param_1 = ifp
lVar14 = *(ifp->if_sadl) + 8 + sdl_nlen;          // ifp's OWN link-layer address
uVar12 = *(byte*)(param_1 + 0x9d) + 9;            // ifp->if_addrlen + 9
...
*(undefined1*)(lVar11 + 0x40) = 1;                // ND opt type = 1 (Source LL Addr)
*(char*)(lVar11 + 0x41) = (char)(uVar12 >> 3);    // opt length (8-byte units) from if_addrlen
FUN_ffffffff80461810(lVar14, lVar11 + 0x42,       // bcopy(ifp's MAC, opt+2, if_addrlen)
                     *(undefined1*)(param_1 + 0x9d));
```

The option length field **and** the copied bytes come from **`ifp->if_addrlen` (`ifp+0x9d`)** and the
**interface's own MAC** (`ifp->if_sadl`). The `in6_llentry` is not referenced in option construction at all.
The `param_5 != 0` TLLA path (line 150) copies a fixed **6** bytes. **Corrupting the LLE cannot widen or
redirect any ND option.** This matches stock FreeBSD. `nd6_na_output` is the structural twin (TLLA built the
same way from `ifp->if_addrlen`); same verdict.

**Verdict: NO. Dead vector.** Evidence line: `nd6_ns_output` `0xffffffff80c977c0`+ (`FUN_...80c974d0.c:146`).

---

## Mechanism (2): `la_hold` held-mbuf transmit — **impractical**

`la_hold` is at **`lle+0x58`**, a chain of mbufs linked by `m_nextpkt` (mbuf `+8`):

- Enqueue: `nd6_output` (`FUN_ffffffff80b6afa0`) lines 106-128 — appends the pending mbuf, walks via `*(m+8)`.
- Flush on resolve: `nd6_na_input` line 198 calls **grab** `FUN_ffffffff80b6aaa0`
  (`*param_2 = lle[0x58]; lle[0x58] = 0;`) then **send** `FUN_ffffffff80b6aaf0`, which iterates the chain and
  calls `(*ifp->if_output)(ifp, m, ...)` (`ifp+0x488`) per mbuf — CFI-range-checked.

To leak, the overflow would have to point `la_hold` at a **fully-formed fake mbuf** whose `m_data`/`m_len`
span kernel memory, survive the entire `if_output` path, and then `m_freem`. That needs a valid 8-byte
kernel pointer placed at `+0x58` **and** a second controlled write to populate the fake mbuf — neither is
available from a ~4-byte-at-a-time, mostly-fixed-pattern primitive. The real queued mbuf lives in the mbuf
zone (not the 512 zone), so the overflow cannot reach it directly either.

**Verdict: feasible only in theory; not reachable with this write primitive.** Offset `la_hold = lle+0x58`.

---

## THE vector: `r_hdrlen` (`lle+0x38`) → `ether_output` `ro_lle` fast path → wire

### The copy that reaches the wire
`ether_output` = **`FUN_ffffffff806f8490`** (string-ref `0xffffffff806f87fb`). It has two header-source paths:

**Fast path (route caches `ro_lle`), lines 46-63:**
```c
lVar10 = *(long*)(param_4 + 8);                 // ro->ro_lle
if (*(byte*)(lVar10 + 0x70) & 8) {              // RLLE_VALID
  if (*(short*)(lVar10 + 0x3e) != 0 && *(byte*)(lVar10 + 0x3c) & 1) { ...refresh... }
  unaff_RBX = (code*)(ulong)*(byte*)(lVar10 + 0x38);   // >>> prepend length = lle[0x38] (r_hdrlen) <<<
  uVar9    = *(ushort*)(lVar10 + 0x3c);
  puVar11  = (undefined2*)(lVar10 + 0x20);             // >>> source = lle+0x20 DIRECTLY <<<
  goto LAB_...84ea;
}
```
Prepend into the mbuf, lines 206-224:
```c
iVar6  = (int)unaff_RBX;            // = lle[0x38] in fast path
lVar12 = (long)iVar6;
if (lVar10 < lVar12) m = M_PREPEND(m, lle[0x38], ...);   // just grows headroom; no crash
else { m->m_data -= lVar12; m->m_len += iVar6; }
...
FUN_ffffffff80460ce0(m->m_data, puVar11, lVar12);        // memcpy(frame, lle+0x20, lle[0x38])
```

So in the fast path the **wire byte count is `lle[0x38]`** and the **source is `lle+0x20` with no stack
staging and no canary**. Enlarging `lle[0x38]` makes `memcpy` read past the real 14-byte header into
adjacent kernel heap and write it into the frame that is handed to `if_transmit` (`ifp+0x4c0`, line 276).
**That is the leak.**

### Why the *slow* path does not leak (and would crash)
When the route has no cached lle, `ether_output` calls `nd6_resolve` (`FUN_ffffffff80b6acf0`, line 120) with
`desten = &local_46` — a stack region laid out as `dst MAC(6) | src MAC(6) | ethertype(2) | canary`.
`nd6_resolve` (and its slow sibling `nd6_output`) do `bcopy(lle+0x20, desten, lle[0x38])`
(`FUN_...80b6acf0.c:41`, `FUN_...80b6afa0.c:94`; `bcopy` = `FUN_ffffffff80461810`, confirmed arg order
`(src,dst,len)`). But the subsequent wire copy uses a **hardcoded `0xe` (14)** (`unaff_RBX = 0xe`, line 181),
so only 14 bytes ever reach the frame. A corrupted `lle[0x38] > 14` overruns the 14-byte stack buffer into
the stack canary → `__stack_chk_fail` (`FUN_ffffffff80909b60`) → **panic, no leak**. Hence the exploit must
drive traffic down the `ro_lle` fast path (cached route / connected flow), not the slow resolve path.

### Resolved-lladdr-as-frame-dst note (task's "probably not a leak")
The frame destination MAC is indeed only 6 bytes — but it is drawn from the same `r_linkdata` at `lle+0x20`,
and the exploitable quantity is the **length byte `lle+0x38`**, not the 6-byte content. The task's guess that
this is "probably not a leak" is **refuted**: it is the leak, through the length field.

---

## Write-primitive fit

- `r_hdrlen` is a single byte at a fixed offset `+0x38`. We need any value `> 0x0e`.
- The *fixed* overflow pattern `03 04 c0 23` already contains usable lengths: a `0xc0` byte landing at
  `+0x38` leaks 192 bytes from `lle+0x20` (reaches `+0x40` lle_tbl, `+0x50` `.text` ptr, `+0x58` la_hold,
  `+0xb8` callout); a `0x23` byte leaks 35 bytes (reaches low dword of `+0x40`). No controlled bytes are
  strictly required for `r_hdrlen` itself.
- Constraint: the overflow must preserve fast-path validity (`+0x3c` bit0, `+0x3e != 0`, `+0x70` bit3).
  These are within `0x04` of `+0x38`; alignment/length tuning of the spray keeps them set (e.g. pattern
  byte at `+0x3c` must be odd — `0x03`/`0x23` qualify). Pure exploit tuning, no structural obstacle.

---

## 13.60 cross-check (struct is firmware-stable)

- `lla_rt_output` = `FUN_ffffffff809141f0`: `memcpy(lle+0x20, hdr, len)` (line 91), `*(lle+0x38)=(char)len`
  (line 92), `*(lle+0xa0)=lle+0x20+off` (line 93), `lle+0x3c |= 1` (line 97) — **identical**.
- `ether_output` = `FUN_ffffffff806ff460`: fast path `lle[0x70] & 8` (line 50), `lle[0x3e]!=0 && lle[0x3c]&1`
  (line 51), `unaff_RBX = lle[0x38]` (line 59), `puVar11 = lle+0x20` (line 61), slow-path hardcoded `0xe`
  (line 181) — **identical, line-for-line**.

All anchored offsets (`+0x20`, `+0x38`, `+0x3c`, `+0x3e`, `+0x70`, `+0xa0`) match on both firmwares. Note:
these are 14.22/13.60 RVAs; the live console runs 14.00, for which no dump exists — the **offsets** are
firmware-stable and expected to hold, but the 14.00 function VAs must be re-derived on target.

---

## Function VA reference

| Function | 14.22 | 13.60 |
|----------|-------|-------|
| `ether_output` | `FUN_ffffffff806f8490` | `FUN_ffffffff806ff460` |
| `nd6_resolve` | `FUN_ffffffff80b6acf0` | — |
| `nd6_output` (slow) | `FUN_ffffffff80b6afa0` | — |
| `nd6_ns_output` | `FUN_ffffffff80c974d0` | — |
| `nd6_na_input` | `FUN_ffffffff80c97a10` | — |
| `nd6_llinfo_timer` | `FUN_ffffffff80b6b860` | — |
| `lla_rt_output` | `FUN_ffffffff80910690` | `FUN_ffffffff809141f0` |
| `nd6_grab_holdchain` | `FUN_ffffffff80b6aaa0` | — |
| `nd6_send_holdchain` | `FUN_ffffffff80b6aaf0` | — |
| `bcopy(src,dst,len)` | `FUN_ffffffff80461810` | — |
| `memcpy(dst,src,len)` | `FUN_ffffffff80460ce0` | — |
| lltable alloc thunk | `FUN_ffffffff8090fbd0` | — |

Decompiles saved under `/tmp/ps5work/decomp/` (14.22) and `/tmp/ps5work/decomp1360/` (13.60).
