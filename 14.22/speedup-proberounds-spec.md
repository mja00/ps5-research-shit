# probe714 payload: per-run dead time — measurement + exact edit spec

Scope: `galberik-userland/document/en/ps5/src/poc/payload.probe714.js` only (sibling owns `boot.js`;
one cross-file item is listed at the end and must go to that owner).
Static analysis + offline simulation only. No console work.

**Headline:** sleeps are *not* the problem (160 ms of an 18.1 s round phase). Two 4 MB
`p714Scan()` dumps and 43 no-op rounds are. The four payload-side edits below cut a measured
**18.1 s → ~7.0 s** (−61 %) of per-run round time without touching a single dup, trunc, or
GPU-dump timing.

---

## 1. Measured baseline (not estimated)

Source: `galberik-userland/logs/host.log`, run `18:09:13.961 → 18:09:32.041` (2026-12-18,
failed groom, `ready=0`), beacon timestamps are ms-resolution.

| Segment | Measured |
|---|---|
| R0 pivot → final `P714$` | **18.08 s** (72 rounds) |
| R1 → R2 gap (R1 `poc_done`: control `p714Scan` of 4 MB) | **3.703 s** |
| R14 → R16 gap (R15 round + **two** 4 MB `p714Scan`) | **6.677 s** |
| empty round, R32…R71 (3.450 s / 39) | **88.5 ms** |
| close-batch round, R20…R31 | **~118 ms** |
| 680-dup round (R3…R7, R10…R14) | **~120 ms** |
| run-to-run cycle (back-to-back runs) | 43–48 s (so ~25–30 s is pre-R0 boot/CAL = sibling's scope) |

Cost model of one `p714Scan(addr, 256)`:

* `read_buffer()` → `read_memory()` in `read_chunk_size` = `0x100` slices (`boot.js:12,444`),
  i.e. **16 384 ARW reads** per 4 MB, each a `pack_read_graph` + style-recalc +
  `decode_css_string` round trip (`boot.js:59-82`).
* plus a 524 288-iteration qword loop that builds a BigInt per qword (`p714Scan`, line 155).

Measured split: the BigInt loop over 4 MB runs **62 ms on desktop V8** (`/tmp/scanbench.js`,
rewritten u32 form: 7 ms, 8.9×, byte-identical results). Even at a 5× JSC penalty that is
≤0.4 s, so **≥2.9 s of each 3.3–3.7 s scan is ARW traffic → ~0.19 ms per 256-byte ARW read**
[INFERENCE on the split; the 3.3–3.7 s totals are measured].

Across the whole log: **91 R15 dumps, 67 (74 %) had `c1tails=` empty** → in 74 % of runs the
second 4 MB scan (P2) could not produce a usable result and was pure dead work.

---

## 2. Assignment item (1): sleep50 inventory

`q.sleep50` = 50 ms (`timespec{0, 50000000}`, line 306). 20 emit sites, but per run only these
execute:

| Round / phase | tag | runs on | purpose | verdict |
|---|---|---|---|---|
| R1 | `sleepR2` | every run | 256-packet (4 MB) P→DST dump must land before `poc_done` reads DST | **load-bearing** |
| R15 | `sleepR3` | every run | fence between dump #1 and the rewrite of `P714_CMD` for dump #2 (same IB address) | **load-bearing** |
| R15 | `sleepR3b` | every run | last 4 MB dump before the JS read | load-bearing, shrinkable (see below) |
| R16 | `sleepWA` | `exploitReady` | fence: `wB` overwrites `P714_SRC`, the *source page of submit A* | **load-bearing** |
| R16 | `sleepWB` | `exploitReady` | page-B plant must land before the `fcntl` hit sweep in the same chain | **load-bearing** |
| R18 | `updSleep` | cred path | single-page write before the `ioctl` read-back | shrinkable |
| R≥20 | `dSleep`,`raSleep`,`dzSleep`,`dwSleep`,`dpSleep`,`rbSleep`,`cpSleep`,`tSleep`,`rSleep`×2,`jcSleep`,`jrSleep`,`jwSleep` | success path, one per phase round | single 0x4000 write (`pm4W24`/`pm4WB`, one PM4 packet) before the read-back | shrinkable |
| R1 | `rtm_sleep` (10 ms, `q.ts`) | every run | `recv` uses `MSG_DONTWAIT` (0x80) — the reply must arrive first; this is the KASLR leak | **load-bearing** |

**Totals.** Failed groom (74 % of runs): `3 × 50 ms + 10 ms = 160 ms` — **0.9 % of the 18.1 s**.
Full success path: ~20–30 extra phase rounds × 50 ms ≈ **1.0–1.5 s**.

**Verdict: do not touch the sleeps.** The three that run on every run are all genuine fences
(source-page reuse at R16, command-buffer reuse at R15), and the entire sleep budget on the
common path is 160 ms — 2 % of what items 3–6 below recover. The only defensible shrink is
the success-path-only `50 ms → 20 ms` for the single-packet writes in the R≥20 phases
(−0.6…0.9 s on a *successful* run only); it is **not recommended** because a short fence there
makes the PTE walk read stale data, which aborts the exploit via `phase='restore'` rather than
failing loudly. Dead sleep that can go for free: `wSleep` sits in the `q.phase === 'write'`
branch, which is **unreachable** — `'write'` and `'probe_fds'` are never assigned
(`grep "'probe_fds'\|'write'"` → only the two `===` comparisons at lines 803/850 and their
`poc_done` halves at 1477/1516). Removing both branches saves 0 ms; listed only so nobody
tunes a sleep that cannot run.

---

## 3. Assignment item (2): could the 8220 dups use fewer pivots?

Current spread (counts verified by simulation, see §8):

```
R1  dupFirst(1) + d1(150)                                  = 151
R2  d2(240)                                                = 240
R3-R7  680 each                                            = 3400   <- pure-dup rounds
R8  dPre(208) + dupPreEnd(1)                               = 209     [pre total 4000]
R9  d9a(82) | mprotect×2 | trunc0 | d9b(598)               = 680
R10-R14 680 each                                           = 3400   <- pure-dup rounds
R15 d15a(98) | mprotect×2 | trunc2 | d15b(41) + dupEnd(1)  = 140     [post total 4220]
```

**What caps dups per round:** the ROP chain is emitted at `ROP_H = 0x4000` (`rop.js:2`) and the
result array starts at `RESULT_OFF = 0xc000` (`boot.js:13`) — so the chain has a hard ceiling of
`0x8000 B = 4096 qwords`; one qword past that corrupts the result slots the harness reads back.
Fixed overhead per round = getpid call (18 qw) + `p714E()` errno call (18 qw) + the trailing
`pop_rsp,c1` (2 qw) = **38 qw**. `p714DupRaw` emits `pop_rax,41,pop_rdi,fd,syscall` = **5 qw per
dup** ⇒ **max 811 dups/round**, versus 680 used today (131 qw headroom, so nothing is at the cap).

**What that buys:** the 6800 filler dups in the ten pure-dup rounds would fit in nine rounds of
≈756. That is **one pivot ≈ 120 ms**. Raising the ceiling from boot.js (moving `RESULT_OFF` to
`0xe000`; results need ≤250 slots = 2 KB, so 8 KB still has 4× headroom) gives 1016 dups/round →
seven rounds → **three pivots ≈ 360 ms**.

**Recommendation: do not do it.** 120–360 ms against ~10 s available elsewhere, in exchange for
perturbing the only thing the brief calls load-bearing. (The denser encoding — dropping
`pop_rdi, fd` per dup because FreeBSD's `sysret` path restores `%rdi`/`%rsi` as a "bonus" — would
give 3 qw/dup and fold the whole spray into ~7 rounds, but if that assumption is wrong on this
kernel every dup after the first targets a garbage fd and the spray dies silently. Console-only
decision, out of scope here.)

The real finding is that **round count, not dup packing, is where the rounds are wasted**: 43 of
the 72 rounds in the measured run carried no work at all (§5).

---

## 4. Assignment item (3): redundant GPU dumps / scans

* **R1 control dump (`submitR2` + `sleepR2` + `p714Scan(P714_DST, 256)`)** — the dump itself is
  cheap and is the only proof the GPU path works before the groom; keep it. What costs 3.70 s is
  *scanning all 4 MB in JS* to compute one boolean. `P714_DST` was zeroed by `zeroDST`
  immediately before, and the dump is 256 independent 0x4000 PM4 packets, so a packet that did
  not execute leaves its whole page zero. Sampling one ARW chunk (0x100 = 32 qwords) per page
  detects that with **256 reads instead of 16 384**. → **Edit A/D.**
* **R15 P2 dump** — the dump is required (stale-GPU-PTE timing, untouched). Its *scan* is only
  usable together with a P1 tail: `if (c1.tails.length > 0 && tb)` (line 1049) gates everything
  downstream, and `basePath`/`tb` are dead without a tail. In 67/91 logged runs there was no
  tail, so the 3.3 s P2 scan produced nothing. → **Edit E** (gate it, with
  `P714_SCAN_C2_ALWAYS` for when the operator wants the P2 diagnostics anyway).
* P and P2 are each dumped exactly once into disjoint DST thirds; no dump is duplicated. No
  change.

---

## 5. Assignment item (4): per-round work that needs to happen once (or never)

* **43 rounds of nothing.** `poc_done` only returns `true` at `R === P714_ROUNDS - 1` (line 1611),
  so every run burns all 72 rounds. On the measured failed run: R16–R19 are `[p714E()]`-only
  pivots (gated by `!q.exploitReady`), R20–R31 close the 8220 fds, and **R32–R71 are 40 empty
  pivots** (3.54 s). Fix: route to cleanup as soon as the groom is known dead and return `true`
  once the fd range is closed. → **Edit F** (72 → 29 rounds, simulation-verified).
* **`read_buffer(q.srcBuf, P714_SZ)` every phase round** (13 sites) re-reads 16 KB through ARW
  (64 reads ≈ 12 ms) that *this payload itself wrote last round*. `q.srcBuf` is never a syscall
  destination — all 14 writers are `write_buffer(q.srcBuf, …)` and every syscall use is
  `write(2)` *from* it (lines 560, 617, and `p714PushSrc`). A JS-side mirror is exactly
  equivalent. → **Edit G** (success-path only, ≈0.24 s).
* `p714Scan`'s BigInt loop runs on every qword of every dump for three counters that are
  decidable on `(lo, hi)` u32 pairs. → **Edit C** (8.9× on the loop, benchmark-verified
  identical output).

---

## 6. Edit spec (all applied to a scratch copy and validated — see §8)

All anchors below were `grep`-verified against the current file; line numbers are from the
unpatched file.

### Edit A — new constants (after line 46)

```js
const P714_CLOSE_PER_ROUND = 690;
```
→
```js
const P714_CLOSE_PER_ROUND = 690;
const P714_HEAD_LEN = 0x100;             // one ARW chunk: control-dump head sample per page
const P714_HEAD_QW = P714_HEAD_LEN / 8;
const P714_SCAN_C2_ALWAYS = false;       // scan P2 even when P1 produced no tail (diagnostics only)
```

### Edit B — head-sampling scanner (insert immediately before `function p714FindTablePage(c2, q) {`, line 179)

```js
// Control dump only: the GPU runs one 0x4000 packet per page into a freshly
// zeroed DST, so a packet that did not run leaves its whole page zero. Reading
// one ARW chunk per page catches that at 256 reads instead of 16384 for 4 MB.
function p714ScanHeads(addr, pages) {
  const res = { pat: 0, bad: [] };
  for (let pg = 0; pg < pages; pg++) {
    const b = read_buffer(addr + pg * P714_SZ, P714_HEAD_LEN);
    for (let oo = 0; oo + 8 <= P714_HEAD_LEN; oo += 8) {
      if (p714U64(b, oo) === P714_PAT) res.pat++;
      else if (res.bad.length < 8) res.bad.push(pg);
    }
  }
  return res;
}

```

### Edit C — `p714Scan` inner loop, u32 fast path (lines 154–164)

```js
    for (let oo = 0; oo < P714_SZ; oo += 8) {
      const x = p714U64(b, base + oo);
      if (x === P714_PAT) pp++;
      else if (x === 0n) pz++;
      else if (x >= 0x800000000n) { pk++; res.kptr++; }
      else { po++; res.other++; }
      if (x !== 0n && (x & 0x3fffn) === 0n && x >= 0xffff800000000000n && x < 0xffffffff00000000n) {
        if (res.ptrs.length < 20) res.ptrs.push(`p${pg}+0x${oo.toString(16)}=0x${x.toString(16)}`);
        if (oo === 8) tail8 = x;
      }
    }
```
→
```js
    // Same classification as before on (lo,hi) u32 pairs: BigInt is built only
    // for the rare pointer candidates, not for all 524288 qwords of a dump.
    for (let oo = 0; oo < P714_SZ; oo += 8) {
      const lo = p714U32(b, base + oo), hi = p714U32(b, base + oo + 4);
      if (lo === 0x41414141 && hi === 0x41414141) pp++;
      else if (lo === 0 && hi === 0) pz++;
      else if (hi >= 8) { pk++; res.kptr++; }
      else { po++; res.other++; }
      if ((lo & 0x3fff) === 0 && hi >= 0xffff8000 && hi < 0xffffffff) {
        const x = (BigInt(hi) << 32n) | BigInt(lo);
        if (res.ptrs.length < 20) res.ptrs.push(`p${pg}+0x${oo.toString(16)}=0x${x.toString(16)}`);
        if (oo === 8) tail8 = x;
      }
    }
```

Equivalence (all four predicates, `p714U32` is `>>> 0` so both halves are exact u32 numbers):
`x === 0x4141414141414141n` ⟺ both halves `0x41414141`; `x === 0n` ⟺ both 0;
`x >= 0x800000000n` ⟺ `hi >= 8`; `(x & 0x3fffn) === 0n` ⟺ `(lo & 0x3fff) === 0`;
`x >= 0xffff800000000000n` ⟺ `hi >= 0xffff8000`; `x < 0xffffffff00000000n` ⟺ `hi < 0xffffffff`
(and `x !== 0n` is implied by `hi >= 0xffff8000`). `tail8` stays a BigInt, so the later
`0xffffff80…/0xffffffc0…` window test is untouched.

### Edit D — R1 control check (lines 998 and 1000)

```js
    try { const c = p714Scan(P714_DST, P714_PAGES); patN = c.pat; ctl = (c.pat === P714_VPLEN / 8) ? 1 : 0; } catch (e) {}
```
→
```js
    try { const c = p714ScanHeads(P714_DST, P714_PAGES); patN = c.pat; ctl = (c.pat === P714_PAGES * P714_HEAD_QW) ? 1 : 0; } catch (e) {}
```

and inside the `P714B` beacon template on line 1000 (unique substring):

```
|pat=${patN}|ctl=${ctl}|
```
→
```
|pat=${patN}/${P714_PAGES * P714_HEAD_QW}|ctl=${ctl}|
```

`ctl` keeps its meaning (1 = every sampled qword is the 0x41 pattern); the denominator is printed
because `pat` now reads 8192 instead of 524288. The `!ctl → q.stop` gate on line 1002 is unchanged.

### Edit E — lazy P2 scan (lines 1031–1032 and 1048)

```js
    const c1 = p714Scan(P714_DST + P714_VPLEN, P714_PAGES);
    const c2 = p714Scan(P714_DST + 2 * P714_VPLEN, P714_PAGES);
```
→
```js
    const c1 = p714Scan(P714_DST + P714_VPLEN, P714_PAGES);
    // The P2 table page is only usable together with a P1 tail, so without a
    // tail the second 4 MB scan is dead work (~3.3 s, 74% of runs).
    const c2 = (c1.tails.length > 0 || P714_SCAN_C2_ALWAYS)
      ? p714Scan(P714_DST + 2 * P714_VPLEN, P714_PAGES)
      : { pat: 0, zero: 0, kptr: 0, other: 0, pages: 'skipped', cap4k: [], cap8k: [], cap16k: [], tails: [], ptrs: [], b: null };
```

```js
    let tb = p714FindTablePage(c2, q);
```
→
```js
    let tb = c2.b ? p714FindTablePage(c2, q) : null;
```

The stub keeps every field the `P714E` beacon and the `c2.cap16k.length > 0` base-path test read;
`c2pages=skipped` marks the run in the log. The GPU dump itself (`submitR3b`) is untouched.

### Edit F — end the run when it is over (72 → 29 rounds)

**F1** — `poc_prepare`, line 335:

```js
  q.closeEnabled = false; q.cleanupCur = 0; q.cleanupEnd = -1;
```
→
```js
  q.closeEnabled = false; q.cleanupCur = 0; q.cleanupEnd = -1; q.finalRound = false;
```

**F2** — insert immediately before `function poc_run() {` (line 429) and extend its preamble:

```js
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  const q = p714;
```
→
```js
// One cleanup round: the next close batch, or - once the dup range is gone -
// the init fds plus the end-of-run flag poc_done() stops on.
function p714CleanupPlan(t, q) {
  const calls = [];
  q.cleanupN = 0;
  if (q.closeEnabled && q.cleanupCur <= q.cleanupEnd) {
    const n = Math.min(P714_CLOSE_PER_ROUND, q.cleanupEnd - q.cleanupCur + 1);
    q.cleanupStartUsed = q.cleanupCur;
    q.cleanupN = n;
    const raw = [];
    for (let i = 0; i < n; i++) raw.push(t.pop_rax, 6, t.pop_rdi, q.cleanupCur + i, t.syscall_wrapper);
    calls.push({ raw, tag: 'closeBatch' });
    q.finalRound = false;
    return calls;
  }
  const init = [q.gcFd, q.shmFd, q.shm2Fd, q.xferFd, q.sv0, q.sv1, q.zeroFd];
  const seen = {}; let ci = 0;
  for (const fd of init) {
    if (fd >= 0 && !seen[fd] && ci < 20) { calls.push(p714S(6, [fd], 'ci' + (ci++))); seen[fd] = 1; }
  }
  q.finalRound = true;
  return calls;
}

function p714FinalSync(q, err) {
  p714Sync('P714$', `leak=${q.leak}|slide=0x${q.slide.toString(16)}|ready=${q.exploitReady ? 1 : 0}|hit=${q.hitFd}|rootOk=${q.rootOk ? 1 : 0}|pid=${q.pid}|dmap=0x${q.dmapBase.toString(16)}|alias=0x${q.dmapAlias.toString(16)}|pageOk=${q.pageOk ? 1 : 0}|aliasOk=${q.aliasOk ? 1 : 0}|verifyOk=${q.verifyOk ? 1 : 0}|rootFinal=${q.dbgRootFinal ? 1 : 0}|cleanup=${q.cleanupCur}|rangeEnd=${q.cleanupEnd}|testOk=${q.testOk ? 1 : 0}|copyOk=${q.pageCopyOk ? 1 : 0}|jit=${q.jitRet}|jitBits=${q.jitBitsOk ? 1 : 0}|jitOk=${q.jitOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
}

function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  const q = p714;
  // A missed groom makes every round after R15 a no-op pivot, and an aborted
  // init makes every round after R1 one. Go straight to the fd cleanup the
  // run still owes, so poc_done() can end the run ~43 rounds early.
  if (R >= 2 && q.phase !== 'cleanup' && (q.stop || (R >= 16 && !q.exploitReady))) {
    q.phase = 'cleanup';
    p714Sync('P714F', `skip=${q.stop ? 'stop' : 'no-exploit'}|round=${R}|ready=${q.exploitReady ? 1 : 0}|close=${q.closeEnabled ? 1 : 0}|range=${q.cleanupCur}..${q.cleanupEnd}`);
  }
  if (R >= 2 && R < 20 && q.phase === 'cleanup') {
    q.lastPhase = 'cleanup';
    const calls = p714CleanupPlan(t, q);
    calls.push(p714E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
```

**F3** — the R≥20 cleanup branch (lines 938–955) collapses onto the new helper:

```js
    } else if (q.phase === 'cleanup') {
      q.cleanupN = 0;
      if (q.closeEnabled && q.cleanupCur <= q.cleanupEnd) {
        const n = Math.min(P714_CLOSE_PER_ROUND, q.cleanupEnd - q.cleanupCur + 1);
        q.cleanupStartUsed = q.cleanupCur;
        q.cleanupN = n;
        const raw = [];
        for (let i = 0; i < n; i++) raw.push(t.pop_rax, 6, t.pop_rdi, q.cleanupCur + i, t.syscall_wrapper);
        calls.push({ raw, tag: 'closeBatch' });
      }
      if (R === P714_ROUNDS - 1) {
        const init = [q.gcFd, q.shmFd, q.shm2Fd, q.xferFd, q.sv0, q.sv1, q.zeroFd];
        const seen = {}; let ci = 0;
        for (const fd of init) {
          if (fd >= 0 && !seen[fd] && ci < 20) { calls.push(p714S(6, [fd], 'ci' + (ci++))); seen[fd] = 1; }
        }
      }
    }
```
→
```js
    } else if (q.phase === 'cleanup') {
      const cl = p714CleanupPlan(t, q);
      for (let i = 0; i < cl.length; i++) calls.push(cl[i]);
    }
```

**F4** — `poc_done`, after line 967 (`const rv = …`), add the matching early handler:

```js
  const rv = (tag) => num(v[q.ridx[tag]]);
```
→
```js
  const rv = (tag) => num(v[q.ridx[tag]]);
  if (R >= 2 && R < 20 && q.lastPhase === 'cleanup') {
    if (q.cleanupN > 0) q.cleanupCur = q.cleanupStartUsed + q.cleanupN;
    const errC = p714ReadErrno(v, q);
    if (q.finalRound) { p714FinalSync(q, errC); return true; }
    return false;
  }
```

**F5** — `poc_done`'s cleanup tail (lines 1611–1614):

```js
      if (R === P714_ROUNDS - 1) {
        p714Sync('P714$', `leak=${q.leak}|…|err=${err}`);
        return true;
      }
```
→
```js
      if (q.finalRound || R === P714_ROUNDS - 1) {
        p714FinalSync(q, err);
        return true;
      }
```

(The `…` in F5's *before* block is the single long template literal on line 1612 — replace the
whole three-line `if` body; the literal itself moves verbatim into `p714FinalSync`.)

Harness support is already there: `boot.js:718-724` breaks the round loop on
`poc_done() === true` and emits `POC_DONE round=N|rounds=N`; everything after the loop is
round-count independent. `P714_ROUNDS = 72` stays as the ceiling — with F in place it is only a
safety bound, and the worst-case success path (≈12 `proc` retries + 4 PTE walks + jit + thrash +
12 cleanup rounds) genuinely needs most of it.

### Edit G — stop re-reading `q.srcBuf` through ARW (optional, success path only)

Add next to the other helpers:

```js
// srcBuf is only ever written by this payload (the GPU reads P714_SRC, never
// srcBuf), so the 16 KB ARW read-back each phase round is pure overhead.
function p714SrcRead(q) {
  if (!q.srcMirror) q.srcMirror = read_buffer(q.srcBuf, P714_SZ);
  return q.srcMirror;
}
function p714SrcWrite(q, bytes) {
  q.srcMirror = bytes;
  write_buffer(q.srcBuf, bytes);
}
```

then replace **all 13** occurrences of `read_buffer(q.srcBuf, P714_SZ)` with `p714SrcRead(q)`
and **all 14** occurrences of `write_buffer(q.srcBuf, <expr>)` with `p714SrcWrite(q, <expr>)`
(`q.srcMirror = null;` next to `q.srcBuf = p714M(P714_SZ);` on line 261). Mechanical, no
behaviour change: every writer is this payload, every syscall use of `q.srcBuf` is `write(2)`
*from* it.

---

## 7. Expected saving per run

Failed groom with no P1 tail — 74 % of logged runs:

| Edit | Mechanism | Saved |
|---|---|---|
| A+B+D | R1 control scan 16 384 → 256 ARW reads, 4 MB → 64 KB of JS scanning | **−3.4 s** |
| E | P2 scan skipped when `c1.tails` is empty | **−3.5 s** |
| F | 72 → 29 rounds (4 empty + 40 empty pivots removed, cleanup moved up) | **−3.8 s** |
| C | u32 loop on the one remaining 4 MB scan | **−0.3…0.5 s** |
| G | — (no phase rounds on this path) | ~0 |
| | **total** | **≈ −11 s of 18.1 s → ~7.0 s** |

Failed groom *with* a tail but no table page (26 % of runs): A+D −3.4 s, C −0.6…1.0 s,
F −3.8 s ⇒ ≈ −8 s. Success path: additionally G ≈ −0.24 s and F ends the run right after
`donor_post`/cleanup instead of idling to R71.

Per full operator cycle (43–48 s wall, of which ~25–30 s is pre-R0): **~45 s → ~34 s, −25 %**,
i.e. ~1.3× more groom attempts per hour at an unchanged per-attempt success rate.

**Canonical form of Edit F's saving.** The close-batch term cancels: baseline R16…R71 =
`4m + 12c + 40m`, patched R16…R28 = `12c + m`, so the saving is **`43 × m`**, where `m` is the
payload-silent round period (pivot-to-pivot) and `c` the close-batch period. `m` is run-to-run
noise, not a constant: median of per-run medians over the last 20 payload-silent rounds is 98 ms
across 88 runs in `host.log` (84–134 ms per-run spread; the `boot.js` owner's independent cut over
79 runs gives 105 ms, p25 92 / p75 120). **Shared unit agreed with that spec: `m ≈ 100 ms` ⇒
4.3 s (range 3.6–5.2 s).** The 3.81 s used in the table above is the same formula evaluated
against the specific 18:09 run measured in §1 (`m` = 88.5 ms); use `43m` at `m ≈ 100 ms` whenever
this document's numbers are summed with the boot.js spec's.

**Ledger unit (do not double-count with `14.22/speedup-bootdriver-spec.md`).** Edit F's 3.81 s is
priced at the *measured inter-pivot period*: baseline R16…R71 = 4×88.5 ms (empty) + 12×118 ms
(close) + 40×88.5 ms (empty) = 5.31 s, patched R16…R28 = 12×118 ms + 88.5 ms = 1.50 s. 88.5 ms is
the whole round — capture, chain build, pivot, every beacon flush, the boot.js errno read and
`poc_done` — so any per-component split of a deleted round must sum to **≤88.5 ms**, not more.
Observed inside round 66 (a slow one, 117 ms pivot-to-pivot): `POC_RESULT` at `31.349` →
`POC_ERRNO` at `31.405`, i.e. the errno read plus its flush is a ~56 ms window there. Rounds that
Edit F deletes are claimed by Edit F; any boot.js-side per-round saving must be re-priced against
the 29 rounds that remain.

---

## 8. Validation performed (offline, no console)

1. All edits A–F applied to a scratch copy; `node --check /tmp/p714_patched.js` → **OK**.
2. Harness stub + driver (`/tmp/stub.js`, `/tmp/d2.js`) replay `poc_prepare` → `poc_run`/
   `poc_done` for all rounds with per-tag oracle returns (`mmapP → P714_P`, `dupEnd → 8233`, …)
   and a synthetic 0x41 control dump:
   * **baseline: `ROUNDS_EXECUTED=72`** (`R71 DONE`).
   * **patched: `ROUNDS_EXECUTED=29`** (`R28 DONE`) — R16…R27 close batches, R28 init closes.
   * `diff` of the per-round plan traces for **R0…R15 is empty** → the groom is byte-identical:
     same tags, same order, same raw-chain lengths, `trunc0` still between `d9a(82)` and
     `d9b(598)`, `trunc2` still between `d15a(98)` and `d15b(41)`.
   * dup accounting identical in both: **8217 raw dups + 3 single `dup()` calls = 8220**.
   * close coverage identical: **12 batches, 690×11 + 630 = 8220 fds**, final beacon
     `cleanup=8234|rangeEnd=8233`.
   * lazy-c2 gate: with a synthetic tail at page 24 → `c2pages=ZZZZ…` (scan ran); without →
     `c2pages=skipped`; baseline always scans.
3. `p714Scan` loop rewrite benchmarked over a 4 MB synthetic dump (desktop V8): 62 ms → 7 ms,
   `JSON.stringify` of `{pat, zero, kptr, other, tails, ptrs}` **identical**.

Reproduce: `cat /tmp/stub.js <payload> /tmp/d2.js > run.js && node run.js`.

4. Cross-run period sample behind `m` (all 88 runs in `host.log` with ≥60 round boundaries,
   last 20 payload-silent rounds, pivot-to-pivot): median of medians 98 ms, per-run medians
   84 ms (18:09:13) … 134 ms (18:02:20). The spread wanders with link/console noise rather than
   trending, so no run in the window is the "right" one — price with `m`, not with one run.

---

## 9. Explicitly NOT touched

* Dup totals and placement: `P714_PRE_TOTAL=4000`, `P714_POST_TOTAL=4220`, every per-round count
  (151/240/680×5/209/82+598/680×5/98+41+1) — simulation-diffed as identical.
* `trunc0` (R9) and `trunc2` (R15) ordering relative to the mprotect pair and the surrounding dup
  chunks — untouched, including the on-console-tested `trunc2` position.
* Stale-GPU-PTE dump timing: `submitR3`/`submitR3b` and their 50 ms fences stay exactly where and
  how long they are; only the *JS scan* of the result changed.
* `P714_PAGES`, `P714_CLOSE_PER_ROUND`, `P714_ROUNDS`, every mmap/mprotect/mlock, the fcntl sweep,
  the pageB plant and the restore path.

---

## 10. Cross-file item for the `boot.js` owner (biggest remaining lever)

Not applied here — `boot.js` is the sibling's file.

`read_chunk_size` is pinned to `READ_CHUNK_SIZE = 0x100` (`boot.js:12`, calibrated at
`boot.js:433-447`), while `read_memory` accepts up to `0x10000` (`boot.js:65`). Every 4 MB scan
therefore pays 16 384 ARW round trips (~0.19 ms each ⇒ ~3 s). The calibration block already
*proves* the chosen size by writing a pattern at `STAGE_READ_TEST` (0x8000) and reading it back,
so a ladder is self-verifying:

```js
for (const size of [0x1000, 0x400, READ_CHUNK_SIZE, 16]) { …write pattern, read back, break on match… }
```

`0x1000` keeps the test window inside the chain region (0x8000…0x9000, rebuilt every round) and
would cut the one remaining full scan from ~3.0 s to ~0.2 s — another **−2.8 s/run** on top of
§7, taking the round phase to ~4 s. Current fallback semantics must be kept (anything that fails
the read-back falls back to 16).

Implemented by the `boot.js` owner as EDIT 5 of `14.22/speedup-bootdriver-spec.md` §5c (ladder
`[0x1000, 0x400, 0x100, 16]`, per-step byte-exact read-back, `READ_CHUNK size=N` beacon; `0x3000`
is the hard top before `RESULT_OFF`). **Ordering note for whoever measures it:** Edit A/D of this
spec deletes the 16 384-read R1 scan, so the `R1 → R2` gap is no longer a ladder benchmark. Land
and measure the ladder against the **`R14 → R16` gap** (the full-size c1 scan, which stays), or
measure it before applying Edit A/D. Per-call cost confirmed by that owner: the first
`read_memory` after a pivot carries the style-recalc penalty, later reads in the same round are
steady-state — and `boot.js`'s own per-round errno read (`boot.js:680-697`) runs *before*
`poc_done`, so it already absorbs that penalty and every payload-side read, including the 16 384
scan reads, is steady-state. The ~0.19 ms/call figure in §1 and the savings in §7 are unaffected.
