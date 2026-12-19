# Fix: PACKED_CLEANUP_UNSAFE is a false-negative caused by `cleanup_marker`

File: `galberik-userland/document/en/ps5/src/webkit/arw.js`
Scope: post-RCE `cleanup_safe` integrity gate. READ-ONLY analysis; operator applies + tests on-console.

## TL;DR
`PACKED_CLEANUP_UNSAFE` is **not** a heap-corruption alarm. In 23/23 observed
cases it fires because the main primitive threw **before** `marker_expected` was
captured, which makes the `cleanup_marker` sub-check *structurally impossible* to
satisfy (`bytes_equal(null, …)` is always `false`). The heap is provably safe in
every one of those cases. The fix neutralises `cleanup_marker` **only** when
`marker_expected === null`, leaving the real RCE-path check 100% unchanged.

---

## Which of the 6 sub-checks fails, and how often

Tally over all 23 `PACKED_CLEANUP_UNSAFE` verdicts in `logs/host.log`:

| sub-check     | passes | fails | note |
|---------------|:-----:|:-----:|------|
| cleanup_carrier (`car`) | 23 | 0 | whole-carrier match vs entry snapshot |
| cleanup_base4 (`b4`)    | 23 | 0 | dash baseline idx+4 intact |
| cleanup_base5 (`b5`)    | 23 | 0 | dash baseline idx+5 intact |
| cleanup_source (`src`)  | 23 | 0 | source-host string intact |
| **cleanup_marker (`mk`)** | **0** | **23** | **sole failing check, always** |
| stable                  | n/a | n/a | not printed in beacon (see §Diagnostic gap) |

Error field on every one of those 23: main primitive **threw**:
- `err=STAGE_ADDRESS_VALIDATION` ×22 (thrown at line 1840)
- `err=FAMILY_BOOTSTRAP` ×1 (thrown at line 1446)
- `err=none` ×0 — the primitive **never** succeeded-then-tripped-cleanup.

`det=1`, `car=1`, `b4=1`, `b5=1`, `src=1` in all 23. So the only thing driving
`cleanup_safe=false` is `mk=0`.

---

## Why `cleanup_marker` fails (root cause)

`marker_expected` is declared null and assigned in exactly one place, deep inside
the main `try` block, **after** the stage-address scan and the first two decode
stages:

arw.js:1396-1397
```js
  let marker_expected = null;
  let marker_after = null;
```

arw.js:1916-1920 (only assignment of `marker_expected`)
```js
    read_target_3 = backing + ID_OFFSET;
    packed_snapshot = snapshot_carrier();
    marker_expected = packed_snapshot.slice(ID_OFFSET, ID_OFFSET + 16);
    if (read_uint32(marker_expected, 0) !== (0x63000000 + early_winner) >>> 0) throw new Error('WINNER_MARKER_ID_PRE');
    for (let mk = 4; mk < 16; mk++) if (marker_expected[mk] !== 0) throw new Error('WINNER_MARKER_TAIL_PRE');
```

Both observed throws happen **earlier** than line 1916:
- `FAMILY_BOOTSTRAP` — arw.js:1446
- `STAGE_ADDRESS_VALIDATION` — arw.js:1835-1841:
```js
          throw new Error(
            'STAGE_ADDRESS_VALIDATION|b=' + bestAt + ':' + bestReached + '|fmi=' + bestFailMi + '|mi=' + marker_fail + '|idx=' + idx + '|m=' + (found.join(',') || 'none'),
          );
```

So when either is thrown, `marker_expected` stays `null`. The cleanup block then
computes:

arw.js:1966-1973
```js
      marker_after = snapshot_carrier().slice(ID_OFFSET, ID_OFFSET + 16);
      const source_host_after = string_bytes(spray_strings[idx + 5]);
      cleanup_carrier = carrier_matches(carrier_snapshot);
      cleanup_base4 = exact_baseline(dash_words(idx + 4));
      cleanup_base5 = exact_baseline(dash_words(idx + 5));
      cleanup_source = bytes_equal(source_host_before, source_host_after);
      cleanup_marker = bytes_equal(marker_expected, marker_after);
      cleanup_safe = cleanup_carrier && cleanup_base4 && cleanup_base5 && stable && cleanup_source && cleanup_marker;
```

`bytes_equal` returns `false` on a null arg:

arw.js:249-254
```js
function bytes_equal(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
```

So `cleanup_marker = bytes_equal(null, marker_after) = false` → `cleanup_safe =
false` → `PACKED_CLEANUP_UNSAFE`, regardless of actual heap state.

---

## Why this is a provable false-negative (not masking a real failure)

1. **`cleanup_marker` is a strict subset of `cleanup_carrier`.** The marker check
   only compares the 16 bytes at `ID_OFFSET` (168). `cleanup_carrier =
   carrier_matches(carrier_snapshot)` compares the **entire** carrier, byte for
   byte, against the entry snapshot:

   arw.js:260-272
   ```js
   function snapshot_carrier() {
     const a = new Array(winner_view.length);
     for (let i = 0; i < a.length; i++) a[i] = winner_view[i];
     return a;
   }
   …
   function carrier_matches(a) {
     if (!a || a.length !== winner_view.length) return false;
     for (let i = 0; i < a.length; i++) if (winner_view[i] !== a[i]) return false;
     return true;
   }
   ```
   That full-carrier comparison **already includes** `ID_OFFSET..ID_OFFSET+16`.
   If the marker region were corrupted, `cleanup_carrier` would already be
   `false`. In all 23 failures `car=1`, so the marker region *is* clean.

2. **The heap is intact in every observed case.** `car=1` (whole carrier
   restored to entry snapshot), `b4=1`/`b5=1` (both dash baselines intact),
   `src=1` (source-host string intact), `det=1` (victim object detached from
   `font_sets[2]`). Nothing points at live corruption.

3. **`stable` is true in these cases.** When the primitive throws at 1446/1840,
   `display_1`/`display_2` are both `false` (the decode stages at 1888+ never
   ran), so the `stable` loop (arw.js:1954-1965) takes the plain
   `else stable = bytes_equal(before[si], now)` branch for every index, and the
   stage strings were never mutated → `stable` stays `true`. The fix keeps
   `stable` in the AND anyway, so even a hypothetical stale-string case is still
   caught.

4. **The code already has the correct benign verdict for this path.** When `err`
   is set and cleanup is safe, the intended verdict is `PACKED_EXCEPTION_SAFE`
   (benign "primitive failed, heap fine, retry"):

   arw.js:2015-2018
   ```js
   if (err) {
     verdict('PACKED_EXCEPTION_SAFE|' + String(err.message || err.name).slice(0, 100), 'fail');
     return;
   }
   ```
   The false `cleanup_marker` is the *only* thing diverting a calibration miss
   away from this benign verdict into the alarming `PACKED_CLEANUP_UNSAFE`
   (arw.js:1978-2002), which the operator currently cold-boots on (wasted, since
   the heap was never degraded).

**No weakening of the real RCE gate.** In a successful primitive run
`marker_expected` is non-null, so the fix leaves `cleanup_marker =
bytes_equal(marker_expected, marker_after)` exactly as today. The post-success
marker correctness is additionally re-verified downstream at arw.js:2031
(`PACKED_MARKER_MISMATCH`), which is untouched.

---

## The fix

### Primary edit (required) — gate `cleanup_marker` on `marker_expected`

File: `galberik-userland/document/en/ps5/src/webkit/arw.js`
Anchor: arw.js:1972 (inside the `if (detached)` block, after `cleanup_source`).

FIND (line 1972):
```js
      cleanup_marker = bytes_equal(marker_expected, marker_after);
```
REPLACE WITH:
```js
      // marker_expected is only captured after the primitive reaches line ~1918;
      // an earlier throw (STAGE_ADDRESS_VALIDATION, FAMILY_BOOTSTRAP) leaves it
      // null, which would force a false PACKED_CLEANUP_UNSAFE. In that case the
      // 16-marker bytes are already covered by cleanup_carrier (whole-carrier
      // match), so fall back to it instead of an impossible bytes_equal(null,…).
      cleanup_marker = marker_expected === null ? cleanup_carrier : bytes_equal(marker_expected, marker_after);
```

`cleanup_carrier` is assigned two lines above (arw.js:1968), so it is in scope
and already computed when this line runs. `cleanup_safe` (arw.js:1973) is left
unchanged — it still ANDs `cleanup_carrier && cleanup_base4 && cleanup_base5 &&
stable && cleanup_source && cleanup_marker`.

Behaviour:
- **Primitive succeeded path** (`marker_expected !== null`): identical to today.
- **Early-throw path** (`marker_expected === null`): `cleanup_marker` now mirrors
  `cleanup_carrier`; a real marker-region corruption still fails via
  `cleanup_carrier`, so the gate cannot be fooled. The round then reaches
  `PACKED_EXCEPTION_SAFE` (benign) instead of `PACKED_CLEANUP_UNSAFE`.

### Secondary edit (recommended, diagnostic) — print `stable` in the beacon

`stable` is the one `cleanup_safe` input not surfaced in the failure beacon,
leaving a blind spot. Add it so any *future* non-marker cleanup failure is
diagnosable. It is a local inside the `if (detached)` block; to log it outside,
hoist it. Minimal version — declare a wider-scoped mirror.

Anchor A: arw.js:1418 (var block), FIND:
```js
  let cleanup_marker = false;
```
INSERT AFTER:
```js
  let cleanup_stable = false;
```

Anchor B: arw.js:1973, FIND:
```js
      cleanup_safe = cleanup_carrier && cleanup_base4 && cleanup_base5 && stable && cleanup_source && cleanup_marker;
```
REPLACE WITH:
```js
      cleanup_stable = stable;
      cleanup_safe = cleanup_carrier && cleanup_base4 && cleanup_base5 && stable && cleanup_source && cleanup_marker;
```

Anchor C: arw.js:1998-2000, FIND:
```js
        '|src=' +
        (cleanup_source ? 1 : 0) +
        '|mk=' +
```
REPLACE WITH:
```js
        '|src=' +
        (cleanup_source ? 1 : 0) +
        '|stb=' +
        (cleanup_stable ? 1 : 0) +
        '|mk=' +
```

This edit is independent of the primary fix and changes no control flow.

---

## Expected result after applying the primary edit

- The 23/23 `err=STAGE_ADDRESS_VALIDATION|…|mk=0` / `err=FAMILY_BOOTSTRAP` rounds
  will now emit `PACKED_EXCEPTION_SAFE` instead of `PACKED_CLEANUP_UNSAFE`.
- Operators stop cold-booting on these benign calibration misses (the heap was
  never degraded), so retries proceed on the same session — directly addresses
  "does NOT recover well even after a full console cold boot": there was nothing
  to recover from.
- A genuine post-success cleanup corruption (primitive completed, carrier/base/
  source/stable/marker actually broken) still trips `PACKED_CLEANUP_UNSAFE`
  exactly as before — `cleanup_carrier`, `cleanup_base4/5`, `stable`,
  `cleanup_source`, and the real non-null `cleanup_marker` are all unchanged.

## Verification checklist for the operator (on-console)
1. Confirm post-fix that early-throw rounds report `PACKED_EXCEPTION_SAFE` (not
   `PACKED_CLEANUP_UNSAFE`) and the session keeps running without a cold boot.
2. Confirm a successful RCE round still shows `cleanup_safe` gating on the real
   `bytes_equal(marker_expected, marker_after)` — i.e. `mk` is meaningful and the
   downstream `PACKED_MARKER_MISMATCH` guard (arw.js:2031) remains reachable.
3. (If secondary edit applied) confirm `stb=1` accompanies the early-throw rounds,
   proving `stable` was never the failing input.

## Note
This cleanup fix removes the *false alarm* but does **not** fix the underlying
`STAGE_ADDRESS_VALIDATION` calibration miss itself (the stage-address scan failing
to resolve the 12 marker bases under memory pressure). That calibration miss is
the real round failure; it is a separate problem (owned by the calibration-side
analysis). This fix only ensures a calibration miss is reported as the benign
`PACKED_EXCEPTION_SAFE` so the console does not get needlessly cold-booted.
