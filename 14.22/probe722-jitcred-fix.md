# probe722 — jit_cred ENOTTY fix spec

**Target:** `galberik-userland/document/en/ps5/src/poc/payload.probe722.js`
**Symptom (verbatim beacon):**
`P722JX0 proc=0xffffa2963811ccf0 | liveCred=0x0 | oldCred=0xffffa29237513e00 | same=0 | rd=-1,-1 | ok=0 | phase=cleanup | err=25`
jit_cred's re-read of `proc+0x40` (ioctl `hitFd+36/37`, `0x4004a101`) returns `-1,-1` ENOTTY(25).

Static analysis only. Operator applies + tests on-console.

---

## Verdict

**INCONCLUSIVE-made-moot → FIXED by relocating the capture.** (high confidence)

The forged-fd read builder in `jit_cred` is byte-identical to the working `dRd`/`cpRd`
builders, but it is **the only forged-fd read in the whole run that executes *after* the
mid-exploit PTE/VMID remaps and the `verify`-phase restore submit**. By that point the GPU
forge primitive is no longer re-establishable, so a fresh `pm4W24` submit does not re-point
`hitFd+36/37` at GPU-fileops files — the ioctl lands on a non-GPU file whose `fo_ioctl`
rejects `0x4004a101` → ENOTTY. The builder being identical is a red herring; the GPU/VM
*state it depends on* is dead at R≥20/jit time.

**Fix:** stop re-reading in `jit_cred`. Capture the live (post-`setuid0`) cred pointer during
the **`read_copypte` phase**, which is a *proven-live* forged-fd read (`cpRd` works there),
runs *after* `setuid0` (R18) and *before* any remap, and already has `q.curProc` resolved.
Feed that into the existing `q.liveCred`/`q.liveCredOk` fields that `jit_read` already consumes.

---

## Evidence / trace

- **All working forged-fd reads run pre-remap:** `R18` cred reads (`updSubmit`→`rdUid` etc.,
  lines 650-668), walk `dRd` (line 710), `read_copypte` `cpRd` (line 847). Each does the exact
  `p722PushSrc(…'xx')` + `pm4W24` cmdW + cmdR + `gcFd` submit + sleep + `hitFd+N` ioctl sequence.
- **jit_cred (lines 888-900) is the first forged read after:** `remap_read`/`vmid_walk`/
  `vmid_patch` (rewrites GPU VMID page tables, lines ~1398-1469), `remap_write` (remaps alias
  PTEs), and critically the `verify` phase's **restore submit** which pushes `q.pat` via
  **`pm4WB`** (lines 877-880) — un-forging the fd-table page back to legitimate `struct file`
  pointers. The verify→jit_cred transition is direct (lines 1636-1637); `jit_cred`'s own
  `pm4W24` re-forge no longer lands.
- **err=25 = ENOTTY** is exactly "this fd's `fo_ioctl` does not implement `0x4004a101`", i.e.
  the slot points at a non-GPU-fileops file — the re-forge did not take.
- **`read_copypte` is the ideal capture window:** reached only via the `testVA` leaf walk
  (`p722RecordLeaf`, lines 456-462 → `q.phase='read_copypte'`), so `q.curProc != 0` is
  guaranteed; it is post-`setuid0`, so `proc+0x40` already holds the crcopy'd live cred; and
  `cpRd` is confirmed working (the copy-PTE read succeeds and the run proceeds to verify).

### Why slots 38/39 + `drOut+8/+12` are free to reuse in `read_copypte`
`read_copypte` already forges slots 36-39 and issues `cpRd0..cpRd3` into `q.drOut+0..12`
(line 847). Its done-handler reads `read_memory(q.drOut,16)` but **only consumes `cp =
p722U64(b,0)`** (slots 36/37 = `copyPTEAddr`); `cpRd2`/`cpRd3` (slots 38/39 → `drOut+8/+12`)
are **discarded** (lines 1574-1575). Repurposing slots 38/39 to `curProc+0x40/0x44` therefore
does not disturb the copy-PTE logic.
- Slot 38 stale `srcBuf` value is overwritten by `remap_read` (re-forges 36-39, line 739)
  before any later phase reads `hitFd+38`; the only phase between (`testwrite`) reads `hitFd+39`
  only. Slot 39 is re-forged by both `testwrite` (line 853) and `remap_read`.
- `verify` reads `hitFd+28..35` (not 38/39), so `verifyOk` is unaffected.
- All 44 slots are forged with valid `fops`/flags/refcount at R15 setup (lines 1165-1171), so
  `hitFd+38`/`hitFd+39` are valid GPU-fileops files and accept `0x4004a101`.

---

## Edits

### Edit 1 — `read_copypte` builder: also forge slots 38/39 to `curProc+0x40/0x44`

**Before** (lines 839-840):
```js
        for (let i = 0; i < 4; i++) p722PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.copyPTEAddr + BigInt(i * 4) - 0xbcn));
        write_buffer(q.srcBuf, np);
```

**After:**
```js
        for (let i = 0; i < 4; i++) p722PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.copyPTEAddr + BigInt(i * 4) - 0xbcn));
        // Piggyback live-cred capture: slots 38/39 (cpRd2/cpRd3 are otherwise discarded) read
        // proc+0x40/0x44 while the forge primitive is still live (pre-remap, post-setuid0).
        if (q.curProc !== 0n) {
          p722PutU64(np, q.slotOffs[38], BigInt.asUintN(64, q.curProc + 0x40n - 0xbcn));
          p722PutU64(np, q.slotOffs[39], BigInt.asUintN(64, q.curProc + 0x44n - 0xbcn));
        }
        write_buffer(q.srcBuf, np);
```

The existing `cpRd2`/`cpRd3` reads (line 847) already land on `q.drOut+8`/`q.drOut+12`; no
read calls need to be added.

### Edit 2 — `read_copypte` done-handler: capture `q.liveCred` from `drOut+8`

**Before** (line 1575):
```js
      const cp = b ? p722U64(b, 0) : 0n;
```

**After:**
```js
      const cp = b ? p722U64(b, 0) : 0n;
      if (b && !q.liveCredOk) {
        try {
          const lc = BigInt(p722U32(b, 8) >>> 0) | (BigInt(p722U32(b, 12) >>> 0) << 32n);
          if (lc >= 0xffff800000000000n && lc < 0xffffffffffffffffn && (lc & 7n) === 0n) {
            q.liveCred = lc; q.liveCredOk = true;
          }
        } catch (e) {}
      }
```

(`b` is `read_memory(q.drOut,16)` from line 1574, so bytes 8-15 hold `cpRd2`/`cpRd3`.)

### Edit 3 — verify→jit transition: use the captured cred, skip `jit_cred`'s dead re-read

**Before** (lines 1636-1637):
```js
      if (ph === 'verify' && q.verifyOk && !q.jitDone && q.credOk && q.hitFd >= 0 && q.twentyTwo && q.curProc !== 0n && q.vmspace !== 0n) {
        q.jxStep = ''; q.phase = 'jit_cred';
```

**After:**
```js
      if (ph === 'verify' && q.verifyOk && !q.jitDone && q.credOk && q.hitFd >= 0 && q.twentyTwo && q.curProc !== 0n && q.vmspace !== 0n) {
        q.jxStep = ''; q.phase = q.liveCredOk ? 'jit_read' : 'jit_cred';
```

When `read_copypte` captured the cred (expected path), jit goes straight to `jit_read`, which
already uses `q.liveCred` (lines 905-911). `jit_cred` is retained only as a fallback if the
capture somehow did not land — no regression versus current behavior.

---

## Caveats

- **Slide-qualified:** `curProc`, `liveCred` are slide-relative kernel pointers resolved at
  runtime; no new hardcoded addresses are introduced.
- The fix assumes `proc+0x40` (p_ucred) is correct for 14.22 — same offset `jit_cred` already
  used (lines 890-891); unchanged.
- If the beacon still shows `liveCredOk=0` after Edit 1/2, the `read_copypte` `cpRd2/3` path is
  also degraded (would contradict `copyOk=1` in `P722CP`); in that case report `P722CP` +
  raw `drOut+8/+12` so the capture can be moved one phase earlier (walk `dRd`).

## Verification done
- Exact anchors confirmed against the live file (awk dump of lines 839-840, 1575, 1636-1637).
- All three snippets pass `node --check` and execute without error in a stubbed harness.

## Next step
Operator applies Edits 1-3, re-runs on-console. Success signal: `P722CP … ok=1`, then
`P722JX1 cred=0x<kptr> … leakOk=1` with `phase=jit_write` (jit_cred beacon `P722JX0` should no
longer appear on the success path).
