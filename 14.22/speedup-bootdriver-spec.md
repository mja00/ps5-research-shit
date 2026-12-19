# probe714 run-time: harness dead-time analysis + edit specs (boot.js / arw.js / host.py)

Scope: wall-clock cost of one probe714 run (page load → VERDICT), **excluding** anything that
touches groom quality. No dup counts, no GPU/PTE timing, no round counts, no sleep50 changes.
Payload file `payload.probe714.js` is owned by another agent and is **not** edited here.

Everything below is measured from `galberik-userland/logs/host.log`, which timestamps every beacon
to the millisecond (`Tee._stamp`, host.py:26). Sample = the **last 12 runs** (ending 18:03:37 today).

---

## 1. Measured baseline: where a run actually goes

| phase | marker span | measured (12 runs) |
|---|---|---|
| page GET → `BOOT` | `GET /document/en/ps5/` → `beacon BOOT` | 0.37 – 2.69 s (12 serial script GETs) |
| `BOOT` → first `SCANCHUNK` (incl. all `CAL_*`) | | **0.29 – 2.42 s** |
| stage-rebuild heap scan (`SCANCHUNK`/`FRESHPROBE`) | first `SCANCHUNK` → `STAGE_READY` | **18.6 – 24.8 s** |
| `STAGE_READY` → `pre0` capture | | 0.10 – 0.40 s |
| round loop (boot.js, 72 rounds) | `pre0` → `VERDICT` | **12.9 – 29.3 s** (19 – 29 s for full 72-round runs) |
| dead gap to next run | `VERDICT` → next page `GET` | ~4.5 s (external driver, not in-page) |
| **total cycle** | | **~45 s in-page + ~4.5 s reload ≈ 49 s** |

Two sinks dominate and both are pure dead time:

1. **The arw.js stage-rebuild marker scan: ~21 s/run** (≈45 % of the cycle).
2. **boot.js per-round beacon + errno traffic: 11 – 14 s of the ~24 s round loop** (43 – 56 %,
   measured per run below).

### 1.1 Two suspects from the brief are REFUTED

* **(a) fixed per-round delay / cadence between font-event pivots — does not exist.**
  `grep -n "setTimeout\|setInterval\|requestAnimationFrame\|await new Promise" src/native/boot.js`
  → **zero hits**. The round loop (boot.js:555-733) is fully synchronous; the only timers in the
  whole harness are `setTimeout(start_exploit, 16)` (arw.js:2323), `setTimeout(run_calibration, 25)`
  (arw.js:1325) and the `fail_after(300000)` watchdog (arw.js:698). Nothing to cut.
* **(b) startup RCE calibration (`CAL_*`) is over-provisioned — no.** `BOOT → SETUP → WINNER →
  CAL_DERIVED → CAL_TARGET` takes **~0.3 s** total (e.g. 64974.619 → 64974.804). The 1700
  pairs / 2000 face spray cost ~0.15 s. The expensive startup phase is the *stage rebuild scan*
  that runs **after** calibration (§2), not calibration.

### 1.2 Per-round cost model (measured, boot.js)

Measured constants, pooled over 12 runs:

| item | n | median | p25 | p75 |
|---|---|---|---|---|
| one **synchronous** beacon POST (`SYNC_BEACON_TAGS`, arw.js:2047-2181) | 1080 | **36 ms** | 26 ms | 45 ms |
| per-round `POC_ERRNO` block, async arrival (last `POC_RESULT` → `POC_ERRNO`) | 693 | 80 ms | 58 ms | 92 ms |
| **whole period of a payload-silent cleanup round** (pivot → pivot, rounds 32-70, one run) | 39 | 116 ms | 105 ms | 133 ms |
| same, **median of per-run medians over every ≥60-round run in host.log** | 79 runs | **105 ms** | 92 ms | 120 ms |
| font-event pivot itself (`PC_PRE` → `SETTER_RETURN`) | — | **5 – 12 ms** | | |
| results read + 36× `beacon()`+`poc_screen()` (round 18, 36 calls) | — | **14 ms total** | | |

Dead-time share per run (72-round runs; `xhr_s` = `POC_RESULT` count × 36 ms,
`errno_s` = round count × 80 ms, i.e. the arrival-lagged upper bound; see the period bound below):

```
roundloop_s  nres  xhr_s  nerrno  errno_s  share
   18.90      159   4.13     72    4.03    43%
   21.47      251   6.28     72    4.03    48%
   24.02      159   7.00     72    6.41    56%
   24.67      158   6.64     72    5.98    51%
   29.25      159   7.63     72    6.16    47%
```

Notes that fix attribution:

* **The errno read must be priced inside the round period, not added to it.** `POC_ERRNO` is an
  *async* beacon, so the 80 ms above is an arrival-lagged upper bound, and the round that contains
  it measures 116 ms end to end (88.5 ms in the payload owner's 18:09 run). Round 66 of that run
  pins the split directly — `POC_RESULT` 31.349 → `POC_ERRNO` 31.405 → next pivot 31.453 — i.e.
  **errno ≈ 45-80 ms** and everything else in the round (2 triggers, graph pack, chain build,
  result read, flushes, `poc_done`) **≈ 35-60 ms**. All savings below use that bound.
* **The period is run-to-run noise, not a per-run constant.** Across all 79 ≥60-round runs in
  `host.log` the per-run median ranges 83-197 ms with a median of **105 ms** (p25 92, p75 120); the
  payload owner's independent cut over 88 runs gives 98 ms. The 116 ms run analysed above and their
  88.5 ms run are both inside the spread, with no monotonic session trend (17:45-17:51 at 87-93 ms,
  17:58-18:02 at 105-147 ms, 18:08+ at 84-96 ms). Call the payload-silent round period **m ≈ 100 ms**
  and scale: the link speed moves `m`, the POST term and the errno term together.
* `poc_screen()` is **not** a cost: 36 results were queued in 14 ms. Leave it alone.
* The pivot trigger is **not** a cost (5-12 ms). Leave it alone.
* `PROBE_OUTPUTS` is `[]` for probe714 (payload.probe714.js:356) → the `want_outputs` block is free.
* The per-round stack re-capture costs only ~15-20 ms (one extra trigger + 2 async flushes) and is
  the only thing preventing a pivot onto a moved frame. **Do not remove it** — it is 1.2 s/run for
  a safety property, and the brief forbids trading success for speed.

---

## 2. EDIT 1 (biggest win, arw.js): cache the last marker hit in `findMarker`

### Mechanism

`rebuild_nodes()` locates 4 freshly-allocated graph nodes, plus 1 tail probe, by calling
`findMarker()`. Each call restarts at the victim chunk, page 0, and walks pages with one
`FontFaceSet.check()` per page (`pageMarkers` → `cov(pgb+4, 2040)`), **~36 ms per page**
(2.5 s for a 64-page chunk).

Measured reality across 6 consecutive runs: *every* hit of a page load is in the **same chunk and
the same page** as the previous hit, yet every call re-walks ~120 pages to get there:

```
   +0.00 SCANCHUNK cb=0x1001a00000
   +2.47 SCANCHUNK cb=0x1001b00000          <- 2.5 s wasted in the victim chunk
   +4.63 TAILPROBE  a0=0x1001bf403c   chunk=0x1001b00000 page=61
   +4.72 SCANCHUNK cb=0x1001a00000          <- restart from scratch
   +7.22 SCANCHUNK cb=0x1001b00000
   +9.47 FRESHPROBE mi=1|addr=0x1001bf552c  chunk=0x1001b00000 page=61
  +14.33 FRESHPROBE mi=2|addr=0x1001bf5e3c  chunk=0x1001b00000 page=61
  +19.50 FRESHPROBE mi=4|addr=0x1001bf485c  chunk=0x1001b00000 page=61
  +24.47 FRESHPROBE mi=5|addr=0x1001bf5a7c  chunk=0x1001b00000 page=61
```

Other runs: all hits page 57, all page 59, all page 61 — the cluster is per-run stable.
The existing `frontGuess` fast path (`findFresh`, arw.js:1661-1665) misses every time because the
nodes are not allocated at `cell+80` strides (observed addresses go down then up).

Starting the scan at the last hit (chunk first, page first, **wrapping**) is a pure search-**order**
change: the same chunk list and the same 64 pages per chunk are still covered, so a marker that
exists is still found. Nothing kernel-side, nothing groom-side — this all runs before the stage is
even armed.

### Saving

Per repeat find: 4.5 s → ~0.1 s (1 page probe + `exactAt`). 3 of the 4 fresh finds always repeat
the previous chunk+page ⇒ **13.5 s/run**; when the tail probe already lands in the hit chunk
(2 of 6 runs) the first fresh find short-circuits too ⇒ up to **18 s/run**.
Scan phase: ~21 s → ~5 s.

### Spec

File: `galberik-userland/document/en/ps5/src/webkit/arw.js`
Anchor: line **1599** `const findMarker = (v, v2) => {` — verify uniqueness:

```
grep -n "const findMarker = (v, v2) => {" src/webkit/arw.js     # -> 1599 (single hit)
grep -c "findMarker" src/webkit/arw.js                          # -> 4 (1 def + 3 calls)
```

`lastChunk`/`lastPage` must be declared in the block that encloses **both** `findMarker` and
`rebuild_nodes` (the bare block opened at arw.js:1535) so the cache survives all 5 calls of one page
load. Inserting them immediately before the `const findMarker` line does exactly that.

BEFORE (arw.js:1599-1620, verbatim):

```js
        const findMarker = (v, v2) => {
          // Only scan chunks known to be mapped: the victim chunk itself and
          // the core heap chunks seen in every boot (0x1000000000 is unmapped).
          const vc = victim_table - (victim_table % CHUNK_SIZE);
          const list = [vc, 0x1001b00000, 0x1000100000, 0x1000200000, 0x1000300000, 0x1001c00000, 0x1001d00000, 0x1001900000, 0x1001800000, 0x1001e00000, 0x1001f00000];
          const seenC = {};
          for (let li = 0; li < list.length; li++) {
            const cb3 = list[li];
            if (!cb3 || seenC[cb3]) continue;
            seenC[cb3] = 1;
            send_beacon_sync('SCANCHUNK', 'cb=0x' + hex64(cb3) + '|v=0x' + hex64(v));
            for (let pg = 0; pg < CHUNK_SIZE / PAGE_SIZE; pg++) {
              const pgb = cb3 + pg * PAGE_SIZE;
              const hits = pageMarkers(pgb, v);
              for (let hi = 0; hi < hits.length; hi++) {
                if (exactAt(hits[hi] + 8, v2)) return hits[hi];
                send_beacon_sync('FINDMISS', 'a=0x' + hex64(hits[hi]) + '|v2=0x' + hex64(v2));
              }
            }
          }
          return 0;
        };
```

AFTER:

```js
        // Every marker of a page load lands in the same chunk, and nearly
        // always the same page, as the previous one, but each call restarted at
        // the victim chunk page 0 and re-walked ~120 pages at ~36 ms per page.
        // Start at the last hit and wrap: same search space, 4.5 s -> ~0.1 s.
        let lastChunk = 0;
        let lastPage = 0;
        const findMarker = (v, v2) => {
          // Only scan chunks known to be mapped: the victim chunk itself and
          // the core heap chunks seen in every boot (0x1000000000 is unmapped).
          const vc = victim_table - (victim_table % CHUNK_SIZE);
          const list = [vc, 0x1001b00000, 0x1000100000, 0x1000200000, 0x1000300000, 0x1001c00000, 0x1001d00000, 0x1001900000, 0x1001800000, 0x1001e00000, 0x1001f00000];
          if (lastChunk) list.unshift(lastChunk);
          const pages = CHUNK_SIZE / PAGE_SIZE;
          const seenC = {};
          for (let li = 0; li < list.length; li++) {
            const cb3 = list[li];
            if (!cb3 || seenC[cb3]) continue;
            seenC[cb3] = 1;
            send_beacon_sync('SCANCHUNK', 'cb=0x' + hex64(cb3) + '|v=0x' + hex64(v));
            const first = cb3 === lastChunk ? lastPage : 0;
            for (let k = 0; k < pages; k++) {
              const pg = (first + k) % pages;
              const pgb = cb3 + pg * PAGE_SIZE;
              const hits = pageMarkers(pgb, v);
              for (let hi = 0; hi < hits.length; hi++) {
                if (exactAt(hits[hi] + 8, v2)) {
                  lastChunk = cb3;
                  lastPage = pg;
                  return hits[hi];
                }
                send_beacon_sync('FINDMISS', 'a=0x' + hex64(hits[hi]) + '|v2=0x' + hex64(v2));
              }
            }
          }
          return 0;
        };
```

Why it stays exhaustive: `list.unshift(lastChunk)` only *reorders* (the duplicate later in the list
is skipped by `seenC`), and `(first + k) % pages` for `k < pages` visits all 64 pages exactly once.

Risk: **none to the groom** (pre-stage search order only). Failure mode if wrong: identical to today
(`findMarker` returns 0 → `STAGE_*` rebuild failure verdict), never a silent wrong address — a wrong
page simply does not pass `pageMarkers` + `exactAt(+8, v2)`.

After-change check in the log: the first `FRESHPROBE` still ~4.5 s in, then
`SCANCHUNK` lines drop to one per later find and `FRESHPROBE mi=2/4/5` arrive <0.3 s apart.

---

## 3. EDIT 2 (boot.js): make the per-round `POC_ERRNO` read opt-in

### Mechanism

boot.js:667-700 reads the thread-local `__error` **every round** via `read_memory()`, which is a full
packed-graph CSS read (`pack_read_graph` + `String(target.display)` + decode + 2× carrier
snapshot/restore). As the **first** read after a pivot it carries the style recalc and costs
**~45-80 ms** (80 ms async-arrival median over n=693, bounded by the 88.5-116 ms round period, §1.2).

probe714 does not need it: the payload reads errno itself (`p714ReadErrno`,
payload.probe714.js:362-370) and prints `err=` in its own `P714*` beacons. For the 52 cleanup rounds
of a 72-round run the payload emits nothing at all, so boot.js's read is the single largest item in a 116 ms
round whose other components (2 triggers + graph pack + chain build + result read + the
`POC_RESULT` POST) make up the remaining ~35-60 ms.

### Saving

**≈2.2 s/run** on payload-silent rounds (52 × ~42 ms). The per-round errno term is
`m − POST − work` ≈ `100 − 36 − 20…30` ms, i.e. **35-45 ms** at the cross-run median `m ≈ 100 ms`
(§1.2); it rises to ~60-80 ms on a slow-link run (`m` 134-197 ms) and falls to ~30 ms on a fast one
(`m` 84 ms), so quote **1.8 – 3.0 s** when a single run is not specified. It is bounded by the round
period, never by the 80 ms async-arrival gap.
On the ~11 rounds where the payload reads memory itself (rounds 0,1,2,8,9,15,16,17,18,19,71 in the
measured run), this edit saves ~nothing: boot.js's errno read currently *absorbs* the post-pivot
style recalc, so removing it just moves that ~45-80 ms onto the payload's first read. Confirmed by the
payload owner: all 16 384 scan reads of a round run at the steady-state 0.19 ms rate because the
recalc was already paid. The ≈2.2 s above is only the payload-silent rounds.

**Ledger note — overlap with `14.22/speedup-proberounds-spec.md` Edit F.** That edit deletes 44
cleanup rounds and adds 4 close-batch rounds; the close-batch term cancels
(`44m + 12c − (12c + m) = 43m`), so its saving is exactly **43 payload-silent round periods** —
**4.3 s** at `m ≈ 100 ms` (range 3.6 – 5.2 s over the 83-120 ms per-run spread), or 3.81 s if priced
against their 18:09 run alone, as their §7 does. Those rounds carry their errno read with them, so
the two specs must not both book it. Agreed split: Edit F claims the deleted rounds at `43m`;
EDIT 2 here re-prices against the **29 rounds that survive**, 13 of them payload-silent, at the same
errno term ⇒ **~0.6 s**. Standalone, without Edit F, EDIT 2 is worth the full ≈2.2 s because those
rounds really do exist. Both specs must use the **same `m`** so they move together when the link
speed does. Either way it is the only way to stop paying an ARW read on a round that
does nothing but close fds.

The post-loop single-shot errno read (boot.js:735-766) is **kept**, so the last round's errno is
still logged exactly as today.

### Spec

File: `galberik-userland/document/en/ps5/src/native/boot.js`
Anchor: line **673** `let round_errno_index = -1;` — verify:

```
grep -cF "let round_errno_index = -1;" src/native/boot.js   # -> 1
grep -nF "if (round_errno_index > 0) {" src/native/boot.js  # -> 680 (single hit, left untouched)
```

BEFORE (boot.js:673-679):

```js
      let round_errno_index = -1;
      for (let index = 1; index < calls.length; index++) {
        if (calls[index] && calls[index].tag === 'errno') {
          round_errno_index = index;
          break;
        }
      }
```

AFTER:

```js
      // The per-round __error read is a full packed-graph CSS read (~45-80 ms on
      // hardware); payloads that log their own errno opt out of it.
      let round_errno_index = -1;
      if (globalThis.POC_ERRNO_EACH_ROUND === true) {
        for (let index = 1; index < calls.length; index++) {
          if (calls[index] && calls[index].tag === 'errno') {
            round_errno_index = index;
            break;
          }
        }
      }
```

Nothing else changes: `if (round_errno_index > 0)` (boot.js:680) already guards the read, so a
`-1` index skips the whole block including its `flush_beacons()`.

Opt back in from `index.html` with `window.POC_ERRNO_EACH_ROUND = true;` (place it next to
`window.POC_SCRIPT = 'payload.probe714.js';`, index.html:306) for any older payload that depended on
per-round `POC_ERRNO` lines.

Risk: log-only. probe714's own `err=` fields are unaffected.

---

## 4. EDIT 3 (boot.js): one synchronous POST per round instead of one per call

### Mechanism

`POC_RESULT` is in `SYNC_BEACON_TAGS` (arw.js:2049), so `flush_beacons()` sends **one blocking
`XMLHttpRequest` per result line** (arw.js:2183-2206). Measured 36 ms each (median, n=1080); runs
post 84 / 159 / 251 of them. `POC_QUIET` is explicitly `false` in probe714, so every round logs every
call — which is wanted; the per-line *transport* is what costs.

Joining a round's lines into one body keeps every field and keeps round-level crash localisation
(the POST still happens at the same point in the round), at 1 request instead of N.

### Saving

(N_results − N_rounds) × 36 ms → **3.1 s** for a 159-result run, **6.4 s** for a 251-result run.
(Partly overlapping with the payload spec's Edit F, which removes 43 single-result rounds and
therefore 43 of these POSTs — those are booked by Edit F at the full round period. What survives is
bounded by the ~35-60 ms non-errno remainder of each remaining round; EDIT 4 keep-alive makes it
nearly free either way.)
With EDIT 4 (keep-alive) applied first the per-POST cost drops to ~8 ms, so EDIT 3 then adds ~0.7 s;
the two together take `POC_RESULT` transport from ~5.7 s to ~0.6 s per run.

### Spec

File: `galberik-userland/document/en/ps5/src/native/boot.js`
Anchor: line **650** `if (log_round) {` — verify:

```
grep -nF "const log_round = globalThis.POC_QUIET" src/native/boot.js  # -> 648 (single hit)
grep -cF "beacon('POC_RESULT'" src/native/boot.js                     # -> 1
```

BEFORE (boot.js:650-663):

```js
      if (log_round) {
        for (let index = 1; index < calls.length; index++) {
          const call = calls[index];
          const tag = call && call.tag ? call.tag : '';
          const rax = call && call.rax !== undefined ? call.rax : '';
          const value = results[index];
          const executed = value !== null;
          const ret_text = executed
            ? '0x' + hex32(Number((value >> 32n) & 0xffffffffn)) + hex32(Number(value & 0xffffffffn))
            : 'not-executed';
          beacon('POC_RESULT', `${round_tag}idx=${index}|tag=${tag}|rax=${rax}|ret=${ret_text}`);
          poc_screen('[POC] ' + `${round_tag}idx=${index}|tag=${tag}|ret=${ret_text}`);
        }
      }
```

AFTER:

```js
      if (log_round) {
        // POC_RESULT is a synchronous POST, so one per call cost one request
        // round trip each (~36 ms measured). Join the round into one body.
        let result_line = '';
        for (let index = 1; index < calls.length; index++) {
          const call = calls[index];
          const tag = call && call.tag ? call.tag : '';
          const rax = call && call.rax !== undefined ? call.rax : '';
          const value = results[index];
          const executed = value !== null;
          const ret_text = executed
            ? '0x' + hex32(Number((value >> 32n) & 0xffffffffn)) + hex32(Number(value & 0xffffffffn))
            : 'not-executed';
          result_line += (result_line ? ' ;; ' : '') + `${round_tag}idx=${index}|tag=${tag}|rax=${rax}|ret=${ret_text}`;
          poc_screen('[POC] ' + `${round_tag}idx=${index}|tag=${tag}|ret=${ret_text}`);
        }
        if (result_line) beacon('POC_RESULT', result_line);
      }
```

Log format after the change (still one line per round, still greppable by `idx=`/`tag=`):

```
[LOG] beacon POC_RESULT round=18|idx=1|tag=updSeek|rax=478|ret=0x... ;; round=18|idx=2|tag=...
```

No tooling breaks: `grep -rn "POC_RESULT" --include=*.py` over the repo returns **nothing** — the
beacons are only read by eye and by `host.log` greps. The on-screen console (`poc_screen`) is
unchanged, one line per call.

Risk: if the renderer dies *between* result POSTs of one round, today you would keep the first k
lines; after the change you lose that round's whole result line. The pivot (the crash point) happens
**before** results exist, so this costs nothing in practice. Round-level markers (`PC_PRE`,
`SETTER_RETURN`, `POC_DONE`, `VERDICT`) are untouched.

---

## 5. EDIT 4 (host.py): HTTP keep-alive — every sync beacon currently pays a TLS handshake

### Mechanism

`RequestHandler` inherits `SimpleHTTPRequestHandler`, whose `protocol_version` default is
**`HTTP/1.0`** → the server closes the socket after every response → each synchronous beacon
(`send_beacon_sync`, arw.js:2183-2189) opens a **new TCP connection and a new TLS handshake**
(host.py wraps each accepted socket, `TLSThreadingHTTPServer.get_request`, host.py:244). That is the
36 ms. The same applies to the 12 serial script GETs at page load (~0.4-0.5 s) and to every
`navigator.sendBeacon`.

With `HTTP/1.1` the console reuses one connection and a beacon costs ~1 RTT (~5-10 ms on this link).

### Saving

~175 synchronous POSTs per run (159 `POC_RESULT` + ~16 `P714*`/`STACK_CAPTURED`/`POC`/`POC_DONE`/
`VERDICT` + ~12 scan markers) × ~28 ms saved ≈ **4.9 s/run**, plus **~0.4 s** on the script loads.
Combined with EDIT 3 the measured `POC_RESULT` transport (5.7 s) collapses to ~0.6 s.

### Spec

File: `galberik-userland/host.py`. Three edits; all anchors verified unique:

```
grep -n "class RequestHandler" host.py                                 # -> 64
grep -nF 'print("!POST!: INFO: "' host.py                              # -> 123
grep -nF 'self.send_header("Content-type", "text/html")' host.py       # -> 136
```

**4a — enable keep-alive.** BEFORE (host.py:64-65):

```python
class RequestHandler(http.server.SimpleHTTPRequestHandler):
    def log_request(self, code="-", size="-"):
```

AFTER:

```python
class RequestHandler(http.server.SimpleHTTPRequestHandler):
    # HTTP/1.0 (the library default) closes the socket after every response, so
    # each synchronous beacon paid a fresh TCP+TLS handshake (~36 ms measured
    # from the console). Keep-alive turns that into one round trip.
    protocol_version = "HTTP/1.1"

    def log_request(self, code="-", size="-"):
```

**4b — frame the "INFO" POST reply** (today this path returns *no* response at all; under HTTP/1.1
the client would block until timeout). BEFORE (host.py:122-124):

```python
                body = self.rfile.read(int(self.headers["Content-length"]))
                print("!POST!: INFO: " + body.decode("utf-8", "replace"))
                return
```

AFTER:

```python
                body = self.rfile.read(int(self.headers["Content-length"]))
                print("!POST!: INFO: " + body.decode("utf-8", "replace"))
                # Keep-alive needs a framed response on every path.
                self.send_response(204)
                self.end_headers()
                return
```

**4c — give the dump reply a length** (a bodyless 200 without `Content-Length` is "read until
close" under HTTP/1.1). BEFORE (host.py:135-137):

```python
        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
```

AFTER:

```python
        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.send_header("Content-Length", "0")
        self.end_headers()
```

Already safe without edits: `do_GET`/`serve_probe_with_arm`/`send_error` all emit `Content-Length`,
and `beacon()` answers `204` (bodiless by definition, legal keep-alive response).

Risk: server-side only; the WebProcess is untouched. Groom-relevant timing (GPU submit → sleep50 →
dup chains) is in-kernel inside a single pivot and never crosses a beacon. The only behavioural
change in-page is that JS idles ~28 ms less between rounds. If the operator wants a strict A/B, this
is the one change that alters inter-round *pacing*; EDIT 1-3 are the safer first wave.
`host.py` is already a `ThreadingHTTPServer`, so persistent connections just hold their worker
thread; the console opens a handful.

---

## 5b. Round count and the loop break condition (no edit — measured, nothing to cut in boot.js)

`total_rounds` is `min(POC_ROUNDS, 4096)` (boot.js:489-491) and the loop breaks the moment
`poc_done()` returns `true` (boot.js:718-729). boot.js never forces an extra iteration: it is the
payload that returns `true` only at `R === P714_ROUNDS - 1` (payload.probe714.js:948, 1611), so a run
always walks all 72 rounds.

That is not waste in disguise: in the failed run analysed above the groom missed at R19
(`P714L fail=cond ... phase=cleanup`) and rounds 20-71 are the fd cleanup that closes the 8220
dup'd fds at `P714_CLOSE_PER_ROUND = 690` per round. Those closes must happen inside pivots, so the
round count is load-bearing and payload-owned — **do not cap `POC_ROUNDS` from the harness side.**
The payload owner's Edit F does compress that tail from the payload side (43 of those rounds
removed, closes redistributed); that is the correct layer for it, and it changes nothing in boot.js.

What *is* waste is their cost: a payload-silent cleanup round measures `m ≈ 100 ms` pivot-to-pivot
(cross-run median; 116 ms in the run analysed here, 88.5 ms in the payload owner's 18:09 run), split
~35-45 ms errno read (EDIT 2), ~36 ms `POC_RESULT` POST (EDIT 3/4) and ~20-30 ms of real work — the
components must sum to the measured period, never exceed it (§1.2). After EDIT 2-4 such a round is
~25-30 ms, i.e. 52 cleanup rounds drop from ~5.2 s to ~1.5 s. Already included in §6, and
overlapping with the payload spec's Edit F (which deletes 43 of those rounds and books them at
`43m`) — see the ledger note in §3.

Per-round stack re-capture + plan rebuild (brief item 3) is measured at **~15-20 ms**
(`PC_PRE` → `SETTER_RETURN` of the capture pass = 5-12 ms, `pack_callback_graph` +
`build_call_sequence` + `seed_result` the rest), i.e. ~1.2 s per run for the guarantee that a pivot
never resumes a moved frame (`STACK_UNSTABLE_ROUND_*`, boot.js:565). Not worth trading.

## 5c. EDIT 5 (boot.js): calibrate the ARW read chunk with a ladder instead of pinning 256 B

Raised by the payload owner (`14.22/speedup-proberounds-spec.md` §10) and verified here against
boot.js: the lever is entirely in this file.

### Mechanism

`read_chunk_size` (boot.js:39) is the stride of **every** `read_buffer()` scan (arena.js:80-91,
its only consumer — `grep -rn read_chunk_size --include=*.js` returns arena.js:86 plus the three
boot.js sites). Boot pins it to `READ_CHUNK_SIZE = 0x100` (boot.js:12) after one read-back test
(boot.js:433-447), while `read_memory()` accepts up to **0x10000** (boot.js:65) and
`pack_read_graph()` takes the length as a plain u32 field (arw.js:485) with no cap;
`decode_css_string()` (arw.js:430-461) is a length-agnostic loop.

An ARW read is dominated by fixed per-call overhead (~0.19 ms in a tight loop, payload-side
measurement; consistent with the ~10-16 ms *first-of-round* read measured here, which is a style
recalc, not a per-byte cost). probe714 scans 4 MB per dump ⇒ 16384 round trips at 0x100.

### Saving

**~2.8 s/run** (payload-measured scan time ~3.0 s → ~0.2 s at 0x1000, a 16× stride). Also 16× less
garbage per scan, which matters on a memory-tight WebContent.

**Benchmark the ladder on the `R14 → R16` gap, not `R1 → R2`.** `R1 → R2` (3.70 s) contains the R1
control scan, which `speedup-proberounds-spec.md` Edit A/D deletes — after that edit the gap falls
to ~0.15 s whether the ladder lands or not. `R14 → R16` (6.68 s) still contains the full-size c1
scan (16 384 reads, ~3.3 s) and survives every edit in both specs. If both specs land in one
session, take one `R14 → R16` sample before and after EDIT 5.

### Why 0x1000 is the safe top of the ladder

The read-back window is `STAGE_READ_TEST = 0x8000` (boot.js:11). `0x8000 + 0x1000 = 0x9000`, which
is inside the ROP chain region (`ROP_H = 0x4000` … `ROP_LIMIT = 0xB000`, rop.js:2-3) but **below**
`RESULT_OFF = 0xc000` (boot.js:13) and the arena (`HEAP_OFFSET = 0x10000`). The calibration runs
once at boot (boot.js:433) before any chain is built, and `build_call_sequence()` rewrites the
chain from `cursor = 0` every round, so the pattern bytes are transient scratch. **Do not raise the
ladder top past 0x3000** or the window would reach `RESULT_OFF`.

### Spec

File: `galberik-userland/document/en/ps5/src/native/boot.js`. Two edits; anchors verified:

```
grep -rn "READ_CHUNK_SIZE" --include=*.js .    # -> boot.js:12,433,439,440,444 only (clean cutover)
grep -n "const pattern = new Uint8Array" src/native/boot.js   # -> 433 (single hit)
```

**5c-1 — replace the pinned constant.** BEFORE (boot.js:12):

```js
const READ_CHUNK_SIZE = 0x100;
```

AFTER:

```js
const READ_CHUNK_LADDER = [0x1000, 0x400, 0x100, 16];
```

**5c-2 — ladder the calibration.** BEFORE (boot.js:433-447):

```js
    const pattern = new Uint8Array(READ_CHUNK_SIZE);
    for (let i = 0; i < pattern.length; i++) {
      pattern[i] = (i * 7 + 3) & 0xff || 0xff;
      stage_view.setUint8(STAGE_READ_TEST + i, pattern[i]);
    }
    try {
      const chunk = read_memory(stage.backing + STAGE_READ_TEST, READ_CHUNK_SIZE, 'READ_CHUNK');
      let ok = chunk.length === READ_CHUNK_SIZE;
      for (let i = 0; ok && i < pattern.length; i++) {
        if (chunk[i] !== pattern[i]) ok = false;
      }
      read_chunk_size = ok ? READ_CHUNK_SIZE : 16;
    } catch (ignore_chunk) {
      read_chunk_size = 16;
    }
```

AFTER:

```js
    // An ARW read is dominated by fixed per-call overhead, so the chunk size
    // sets the cost of every read_buffer() scan. Take the largest window that
    // reads back byte-exact; 16 stays the fallback. The window lives at
    // STAGE_READ_TEST and must end below RESULT_OFF.
    const pattern = new Uint8Array(READ_CHUNK_LADDER[0]);
    for (let i = 0; i < pattern.length; i++) {
      pattern[i] = (i * 7 + 3) & 0xff || 0xff;
      stage_view.setUint8(STAGE_READ_TEST + i, pattern[i]);
    }
    read_chunk_size = 16;
    for (let li = 0; li < READ_CHUNK_LADDER.length; li++) {
      const size = READ_CHUNK_LADDER[li];
      try {
        const chunk = read_memory(stage.backing + STAGE_READ_TEST, size, 'READ_CHUNK');
        let ok = chunk.length === size;
        for (let i = 0; ok && i < size; i++) {
          if (chunk[i] !== pattern[i]) ok = false;
        }
        if (ok) {
          read_chunk_size = size;
          break;
        }
      } catch (ignore_chunk) {}
    }
    beacon('READ_CHUNK', `size=${read_chunk_size}`);
```

Cost of the ladder itself: at most 3 extra reads at boot (~0.1 s, and only when a size fails), paid
once, against ~2.8 s per run.

Risk: the ladder self-verifies byte-exactness and keeps the 16-byte fallback, so a wider read that
the engine refuses or truncates simply loses the step. Two caveats to watch, both unchanged in
kind by this edit: a wider stride makes `read_buffer()` fault on the *first* chunk that covers an
unmapped page instead of after a few smaller successes (the caller asked for that range either
way), and the ladder measures correctness, not speed — if the new `READ_CHUNK size=4096` beacon
appears but `R14 → R16` does not shrink in `host.log`, drop the ladder top to `0x400`.

Verification after the change: `beacon READ_CHUNK size=4096` in the log, `P714B`/`P714E` payload
fields unchanged (same scan results), and the `R14 → R16` gap collapsing by ~3 s.

## 6. Expected result

Per full 72-round run, starting from the measured ~49 s cycle:

| change | file | saved |
|---|---|---|
| EDIT 1 marker-scan cache | arw.js | **13.5 s** (up to 18 s) |
| EDIT 2 opt-in per-round errno | boot.js | **≈2.2 s** standalone (1.8 – 3.0 s over the link-speed spread); **~0.6 s** if the payload spec's Edit F lands too — see §3, do not double-count |
| EDIT 3 + EDIT 4 beacon transport | boot.js + host.py | **≈5.7 s** standalone; **≈4.0 s** with Edit F (43 of the POSTs leave with their rounds) |
| EDIT 5 read-chunk ladder (§5c) | boot.js | **~2.8 s** |
| **total** | | **≈ 24 s standalone → cycle ≈ 25 s**; **≈ 21 s** from this spec when Edit F also lands, plus Edit F's `43m` ≈ 4.3 s ⇒ combined ≈ 25 s |

≈2× more groom attempts per hour, with the dup spray, the GPU/PTE timing, the round count, the
pivot flow and the per-round stack re-capture all bit-identical.

Not touched, with reasons: round count (`P714_ROUNDS = 72`, payload-owned and load-bearing, §5b),
`poc_screen` (0.4 ms/line), the pre0/pre1 capture passes (safety), the per-round re-capture
(safety), `PC_PRE`/`SETTER_RETURN` beacons (crash localisation, async, ~2-4 ms).

## 7. Verification performed (static)

Copies of the three files were patched with exactly the AFTER blocks above and parsed clean:

```
node --check boot.js && node --check arw.js && python3 -m py_compile host.py   # ALL_SYNTAX_OK
```

Each BEFORE block was matched **exactly once** in its file (the patch script asserts `count == 1`),
so the anchors are unambiguous. No file in the repo was modified.

Post-change log checks (one run each):
* EDIT 1 — `grep -c SCANCHUNK` per run drops from 9-11 to ~3; `FRESHPROBE mi=2/4/5` land <0.3 s after
  the previous one; `STAGE_READY` arrives ~5 s after the first `SCANCHUNK`.
* EDIT 2 — no `POC_ERRNO round=` lines; the final `POC_ERRNO ptr=...` line is still present.
* EDIT 3 — exactly one `beacon POC_RESULT` line per round, carrying every `idx=`.
* EDIT 4 — consecutive `POC_RESULT` lines inside one round (if EDIT 3 is not yet in) drop from
  ~36 ms apart to <12 ms apart.
* EDIT 5 — `beacon READ_CHUNK size=4096` at boot; the `R14 → R16` gap collapses by ~3 s while
  `P714B`/`P714E` scan fields stay identical. (`R1 → R2` is not a valid benchmark once the payload
  spec's Edit A/D lands.) If the beacon says 4096 but the gap does not move, drop the top to `0x400`.

## 8. Apply order, and how this spec composes with the payload spec

The payload-side work lives in `14.22/speedup-proberounds-spec.md` (edits A-G, owned by the payload
agent; `payload.probe714.js` is not touched here). The two documents were reconciled, so they share
exactly **one** scaling variable, the payload-silent round period `m ≈ 100 ms` (§1.2):

* Priced in `m`: EDIT 2 here, and Edit F there (`43m`). These overlap — see the ledger note in §3,
  and never sum both against the same rounds.
* Priced in other units and therefore **not** rescaled by `m`: EDIT 1 (page-scan count), EDIT 3/4
  (sync-arrival POST count), EDIT 5 (ARW read count), and the payload spec's A+B+D, C and E (ARW
  read counts against the 3.3-3.7 s scan totals).

Suggested order, each step independently verifiable from one run of `host.log`:

1. **EDIT 1** (arw.js) — largest, zero interaction with anything else, and it shortens the phase
   that is hardest to attribute later.
2. **EDIT 5** (boot.js read-chunk ladder) — benchmark on `R14 → R16` (§5c), before the payload spec's
   Edit A/D removes the R1 control scan.
3. **EDIT 2 + EDIT 3** (boot.js) — both log-shape only.
4. **EDIT 4** (host.py) — last of this spec, because it is the one change that alters inter-round
   pacing; one armed run to confirm the groom rate is unchanged.
5. Payload edits A-G.

Combined picture with both specs landed: pre-R0 phase ~22 s → ~5 s and the round phase ~18 s → ~7 s,
i.e. **cycle ~49 s → ~24-25 s, ≈2× groom attempts per hour** at an unchanged per-attempt success
rate — nothing in either spec touches dup counts, GPU/PTE timing, the sleeps (payload spec concludes
they are load-bearing), the pivot flow or the per-round stack re-capture.
