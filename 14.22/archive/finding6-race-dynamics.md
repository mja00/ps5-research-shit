# Finding 6 (/dev/dce EOP create/destroy race) — concurrency dynamics for a non-destructive harness

2026-12-02 · Static RE only, read-only. Addresses are **unslid link addresses** (base `0xffffffff80210000`). Confirmed with capstone 5.0.7 against `14.22/kernel.elf` and `13.60/kernel.elf`. The Ghidra project was NOT opened.

## CONCLUSION (first)

- The whole create/destroy/query handler is **byte-identical in structure across 13.60 and 14.22** — same object layout, same field offsets, same publish-then-unlock-then-init ordering, same error-path re-walk, same return codes. Only call targets and rip-relative displacements differ (different link layout). The cited offsets/addresses in the task are all confirmed. So 14.00 is high-confidence the same (no 14.00 image exists to prove it).
- The **race window is the span from the create's `spin_unlock` to the completion of `dce_alloc_eop`** — and it is genuinely wide: everything the creator writes into the entry (`+0x28`, and via `dce_alloc_eop` `+0x18`/`+0x20`) happens *after* the lock is dropped, and `dce_alloc_eop` both does a **copyout** (first-create-per-open) and a **sleepable GPU-VM alloc**.
- The three outcomes are cleanly separable by instruction range. Crucially: **outcomes (b) NULL-deref panic and (c) double-free are reachable ONLY when `dce_alloc_eop` returns an error** (entering the error re-walk). Outcome (a) UAF-write does not require that. **Therefore a non-destructive observational harness keeps `dce_alloc_eop` succeeding (never exhaust the EOP pool) so it never enters the error re-walk, and never sprays the freed bucket — it then only ever reaches the (a) region, where a "lost" write lands in still-free memory.**
- The handler hands userland enough return/errno/copyout signal to classify attempts **without** having to free a live object: create returns `0` / `0x10` (dup-id live) / `0x16` (bad op) / alloc-error; destroy returns `0` / `0x16`; and **op 2 (query) is a pure read that frees nothing** and is the safe liveness/consistency probe.

---

## Address map (14.22 ↔ 13.60)

| item | 14.22 | 13.60 |
|---|---|---|
| ioctl handler (create/destroy/query) | `0x808a0ee0` | `0x808a49f0` |
| spin_lock wrapper | `0x808a13b0` | `0x808a4ec0` |
| spin_unlock wrapper | `0x808a13d0` | `0x808a4ee0` |
| global mutex object | `0xffffffff83b44428` | `0xffffffff83b13698` |
| mtx lock primitive | `0x806d0060` | `0x806d7190` |
| mtx unlock primitive | `0x806d03f0` | `0x806d7520` |
| malloc wrapper | `0x80e1c6e0` | `0x80e00970` |
| free wrapper | `0x80e1c6f0` | `0x80e00980` |
| memset | `0x80460c20` | `0x80468ff0` |
| dce_alloc_eop | `0x80a74680` | `0x80a74820` |
| dce_free_eop | `0x80a74740` | `0x80a748e0` |
| alloc inner: first-create copyout + gvmsw open | `0x80e1c170` | `0x80e00400` |
| alloc tail: real GPU-VM/gvmsw alloc (CAN SLEEP) | `0x80e1c300` | `0x80e00590` |
| event-register (create success) | `0x80e755e0` | `0x80e581e0` |
| knote-cleanup (destroy) | `0x80e75860` | `0x80e58460` |

The global mutex is a single dedicated per-driver mutex (loaded by a fixed `lea rip+disp`, both paths use the same object). Lock primitive `0x806d0060` reads `gs:[0]` (curthread) and checks `word[td+0x114]` before entering — standard FreeBSD mtx fast path; **create and destroy serialize on this one lock, but only for the brief linked-list ops; neither sleeps while holding it.** That is the entire basis of the race.

## ioctl argument / id decoding (confirmed identical both kernels)

- cmd `0xc0588212` → 0x58 (88)-byte in/out arg struct `*rsi`.
- `dword0 = [rsi+0]` = **op selector**: `0`=create, `1`=destroy, `2`=query, else `EINVAL`.
- `dword1 = [rsi+4]` carries the **id and a flag gate**:
  - gate: `test dword1, 0x3000; je EINVAL` — bit 12 or bit 13 must be set.
  - id: `bextr ebx, dword1, 0x608` → bits **[8..13]** (6-bit id, 0-63).
  - Because the id field (bits 8-13) **overlaps** the gate bits (12-13), only ids with bit4 or bit5 set — i.e. **id ∈ [0x10..0x3f]** — pass the gate. (Flag/id overlap is identical in both kernels; confirm the API intends this on-console.)
- create success copyout: `user[+8] = entry[+0x18]` (GPU VA), `user[+0x10] = entry[+0x28]` (size = 0x170).

## EOP entry layout (0x840 bytes; all offsets confirmed, identical both kernels)

`+0x08` backptr (softc r14) · `+0x10` 6-bit id · `+0x18` GPU VA · `+0x20` DMAP ptr · `+0x28` size(0x170) · `+0x830` ptr to 0x18-byte sub-obj · `+0x838` list next. List head = `softc+0x68`. Sub-obj: dword[0]=0x40 (ring capacity), dwords[+4/+8/+0xc]=0, qword[+0x10]=0.

---

## 1. The three outcomes — exact instruction ranges and preconditions

### Window opens (14.22 / 13.60)
Create publishes under the lock then unlocks:
```
808a0ff5/808a4b05: mov [r15+0x10], ebx        ; id written UNDER lock
808a0ff9/808a4b09: mov rax,[r14+0x68]          ; entry->next = head
808a0ffd/808a4b0d: mov [r15+0x838], rax
808a1004/808a4b14: mov [r14+0x68], r15         ; head = entry  (PUBLISHED, still uninit)
808a1008/808a4b18: call spin_unlock            ; <<< WINDOW OPENS
808a100d/808a4b1d: mov qword [r15+0x28], 0x170 ; post-unlock write #1 (size)
808a1015/808a4b25: lea rsi,[r15+0x18]
808a1019/808a4b29: lea rdx,[r15+0x20]
808a1026/808a4b36: call dce_alloc_eop          ; writes +0x18(GPU VA),+0x20(DMAP); copyout+SLEEP
808a102b/808a4b3b: test eax,eax ; je success    ; <<< WINDOW CLOSES on success
```

### (a) Destroy wins → UAF write (does NOT need alloc failure)
- **Precondition:** a concurrent destroy (op 1, same id) finds the just-published entry, unlinks it under the lock, unlocks, and runs `dce_free_eop` + `free(sub-obj)` + `free(entry 0x840)` **before** the creator executes `0x808a100d`/`0x808a1026`. `dce_alloc_eop` still returns 0.
- **Corrupting instructions (writes into freed memory):**
  - `808a100d / 808a4b1d: mov qword [r15+0x28], 0x170`
  - inside `dce_alloc_eop`: writes to `[r15+0x18]` (GPU VA) and `[r15+0x20]` (DMAP ptr)
  - then success copyout reads freed memory back to userland:
    `808a11a2-808a11b0 / 808a4cb2-808a4cc0: [r13+8]=[r15+0x18]; [r13+0x10]=[r15+0x28]`
- **Destroy free sites:** `dce_free_eop` `808a1300/808a4e10`; free sub-obj `808a1326/808a4e36`; free entry(0x840) `808a1341/808a4e51`; then knote-cleanup `808a134f/808a4e5f`.
- **Values written are kernel-chosen** (0x170, a GPU VA, a DMAP pointer) — this is why the plain single-free UAF does not by itself aim a read. If the freed chunk has NOT been reclaimed yet, these writes land in still-free memory (benign). Secondary panic note: the success path calls event-register (`0x80e755e0/0x80e581e0`) and panics (`ud2`) if it returns nonzero — registration is by id, not entry pointer, so normally robust, but it is a latent panic site under heavy corruption.

### (b) alloc_eop fails + entry already freed, not reused → NULL-deref panic
- **Precondition:** `dce_alloc_eop` returns nonzero (`808a102b` test fails → error path). This requires the internal EOP/gvmsw resource to be exhausted (prior analysis: ~32-slot pool, error ~`0xc`; the cap lives inside `0x80e1c300/0x80e00590`, not re-derived here). A concurrent destroy has already unlinked+freed the entry, and nothing relinked a chunk at that address.
- **Error re-walk (14.22 / 13.60):**
```
808a1033/808a4b43: mov r12d, eax               ; save error
808a1036/808a4b46: call spin_lock
808a103b/808a4b4b: mov rax,[r14+0x68]           ; head
808a103f/808a4b4f: cmp rax, r15 ; je (head case)
808a1050/808a4b60: mov rcx, rax                 ; walk loop
808a1053/808a4b63: mov rax,[rax+0x838]          ; <<< NULL-DEREF when rax==0
808a105a/808a4b6a: cmp rax, r15 ; jne loop
```
- **Exact panicking deref:** `0x808a1053` (14.22) / `0x808a4b63` (13.60): `mov rax, [rax+0x838]` with `rax = NULL`. Because the loop only terminates on `[rax+0x838]==r15`, if r15 is no longer in the list the walk reaches the tail (`rax` becomes 0), loops back to `0x1050`, and dereferences `[NULL+0x838]` → read fault → panic.

### (c) alloc_eop fails + third create reused the chunk → double-free
- **Precondition:** same as (b) — `dce_alloc_eop` returns error AND destroy freed the entry — but a **third create** has `malloc(0x840)`'d the same freed chunk (same address) and relinked it under the lock (its own id; dup-check passes because the original was unlinked).
- **Error re-walk finds "r15" (now the live chunk C) and unlinks + frees it:**
  - head match: `808a103f/808a4b4f cmp rax,r15; je 808a1249/808a4d59` → `[r14+0x68]=[r15+0x838]`
  - mid-list match: `808a105a/808a4b6a cmp rax,r15` → unlink `808a105f-808a1066 / 808a4b6f-808a4b76`: `rax=[r15+0x838]; [rcx+0x838]=rax`
  - then **cleanup frees the live chunk:** unlock `808a1254/808a4d64`; `free(sub-obj)` `808a127a/808a4d8a`; `free(entry 0x840)` `808a1295/808a4da5`; return the saved error `r12d`.
- Result: the reused live object C (and its sub-obj) are freed while still referenced → double-free / dangling, the real exploitation primitive.

### What drives toward (c) and away from (b)
Both require `dce_alloc_eop` error first. Given that, the difference is whether the freed 0x840 chunk is **re-malloc'd at the same address and relinked** before the stalled creator's error re-walk runs:
- Many concurrent `create` threads hammering `malloc(0x840)` (the "4096" bucket) so the just-freed chunk is handed straight back (LIFO freelist favors immediate reuse) → drives (c).
- Keeping the list non-empty and ensuring a relink at the freed address avoids the walk-off-the-end → away from (b)/panic.
- **For the observational (non-destructive) harness the correct choice is to enter neither:** keep `dce_alloc_eop` succeeding by holding the live-EOP count well below the pool cap, so the error re-walk is never reached. Then only outcome (a) is possible, and with no reclaim spray its lost writes fall on free memory.

---

## 2. Non-destructive observables (classify without corrupting)

All are plain ioctl return values / errno + copied-back fields; **op 2 frees nothing** and is the safe probe.

| call (op) | ret 0 means | nonzero codes | copies back |
|---|---|---|---|
| create (0) | entry created & initialized | `0x10`(16)=**dup id already live**; `0x16`(22)=bad op/flags; alloc-error (~`0xc`)=EOP pool exhausted (AVOID) | on success: `user[+8]`=GPU VA, `user[+0x10]`=0x170 |
| destroy (1) | found id, unlinked + freed | `0x16`(22)=id not currently linked | — |
| query (2) | id found (reads EOP ring) | `0x16`(22)=id not found | `user[+8..+0x20]` = 4 qwords from ring slot `entry+0x30+(idx<<5)`, or zeros if ring empty. **Pure read, no free.** |

Harness measurement (two `thr_new` ROP threads on one shared fd, create-spam id=X vs destroy-spam id=X):
- Counters: `N_create_ok`, `N_create_dup(0x10)`, `N_create_badflags(0x16)`, `N_create_poolerr` (must stay ≈0 — if it rises, back off; you are near the panic/double-free region), `N_destroy_ok`, `N_destroy_miss(0x16)`.
- **Win-rate proxy:** `N_destroy_ok / N_destroy_attempts`, read against create throughput. Simultaneous high `N_create_ok` and high `N_destroy_ok` on the same id = the publish→init window is being hit frequently (each destroy_ok that lands while a create of X is mid-flight freed that creator's entry inside its window).
- **Benign window-hit indicator (no corruption):** add a third observer thread issuing `op2(X)`. A `create_ok` for X immediately followed by `op2(X)` returning `0x16` (vanished) — or a `create_ok` whose returned GPU VA at `user[+8]` is implausible / disagrees with what `op2` reports — flags that X was destroyed inside or right after its init window. `op2` only reads, so sampling costs nothing.
- `N_create_dup(0x10)` vs `N_destroy_miss(0x16)` together bound how often the id is live vs free, i.e. the duty cycle the two spammers achieve — useful to tune thread pacing toward maximum overlap.

---

## 3. Window width, and tuning double-free up / panic down

**Everything the creator writes to the entry is post-unlock**, so the window spans `spin_unlock (0x1008/0x4b18)` → end of `dce_alloc_eop (0x1026/0x4b36)`. Inside `dce_alloc_eop`:
1. `0x80e1c170/0x80e00400` — the **first-create-per-open** helper: does a **copyout** to the user (page-fault-able → can sleep) and a `gvmsw` device open. Widest on the first create after each `open("/dev/dce")`; on later creates it is a quick already-initialized check. (Failure here is a hard panic, not an error return.)
2. tail `0x80e1c300/0x80e00590` — the real GPU-VM/`gvmsw` allocation: page allocation / sleepable lock → **can block**. This is also the call that returns the error that drives outcomes (b)/(c).

Even before `dce_alloc_eop`, the bare `mov [r15+0x28],0x170` at `0x100d/0x4b1d` is a small pre-window.

To **widen** the window on purpose (weaponization, not the observational pass): use a **fresh `open("/dev/dce")` per create attempt** so every create takes the slow first-create copyout+gvmsw-open path; and/or run under light memory pressure so the gvmsw alloc sleeps.

To **maximize double-free probability while minimizing panic** (weaponization):
- Pick an id that passes the gate (bit4/5 set → id 0x10–0x3f); keep create/destroy on the **same single id** so the dup-check serializes cleanly and the destroy reliably targets the creator's entry.
- **Pin the create and destroy threads to different CPUs** (`rtprio_thread`/cpuset if reachable) so they run truly in parallel; the single global spin mutex only serializes the brief list ops, leaving the wide post-unlock region fully concurrent.
- Drive `dce_alloc_eop` to fail (exhaust the EOP pool) **only when you want the error path**, and immediately have spare create threads re-`malloc(0x840)` to relink the freed address → favors (c) over (b).

For the **non-destructive harness specifically:** do the opposite — one id, live-count kept far below the pool cap so `dce_alloc_eop` always succeeds, no bucket spray, CPU pinning still fine (it only raises overlap, not corruption). This stays strictly in outcome (a) with writes to free memory, and measures win-rate via the return/errno/op2 signals above.

---

## 4. 13.60 vs 14.22 byte-identity and on-console confirmations

**Byte-identical structure (confirmed instruction-by-instruction):** object sizes `0x840`/`0x18`; all field offsets `+0x08/+0x10/+0x18/+0x20/+0x28/+0x830/+0x838`; head `softc+0x68`; sub-obj ring capacity `0x40`; size `0x170`; id decode (`test 0x3000` + `bextr 0x608`); malloc flag `edx=2` (M_WAITOK) and type `r8d=0x13`; publish-then-unlock-then-init ordering; the error re-walk and its NULL-deref loop; dup-id → `0x10`; not-found → `0x16`; the query-op ring readback; destroy's unlink→unlock→`dce_free_eop`→free(sub)→free(entry)→knote-cleanup order. `dce_alloc_eop` is also identical in shape in both (inner copyout/open call → tail sleepable alloc). **Divergences are only call targets and rip-relative displacements** (see address map) — expected from the different link layouts; no behavioral divergence. ⇒ High confidence the same on 14.00, but there is **no 14.00 image** to prove it.

**Must be confirmed on-console (cannot be settled statically):**
- Full `open("/dev/dce")` (not just `stat`) succeeds from the WebKit sandbox. Static: open handler is ungated; on-console so far only `stat` → PRESENT.
- The gate/id overlap really restricts usable ids to 0x10–0x3f (API intent), and the exact flag bits the API sets in dword1.
- The internal EOP pool cap and the exact error code from `dce_alloc_eop` failure (to stay safely under it in the observational pass, and to drive (c) deliberately later).
- That the single global spin mutex + brief critical sections still leave a **winnable wall-clock window** on retail SMP; and that CPU pinning (`rtprio_thread`/cpuset) is reachable from the sandbox.
- Whether `op2` query reads are safe while racing destroy (it reads `entry+0x830` → could UAF-*read*, but never frees; acceptable for an observer but note it).
- 14.00 offsets, by self-dump once a read primitive exists.
