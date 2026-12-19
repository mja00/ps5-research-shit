# Finding 14 — type-3 "unlock" hypothesis: TESTED ON-CONSOLE AND FALSIFIED (2026-12-05)

Authorized Sony HackerOne audit. Static (capstone 5.x on `14.22/kernel.elf`) + one on-console
probe on 14.00 (`poc/hid_f14type3.js`). Unslid base `0xffffffff80210000`.

## Result: sub-op 2 is structurally **type-0-only**. Type-3 handles cannot reach the F14 leaf.

The hypothesis (open a **type-3** HID handle, bound to the live type-3 class table, to resolve the
sub-op-2 endpoint and fire the OOB) is **wrong**. On-console `hid_f14type3.js` opened type-3 handles
for class {0,23,5} and fired sub-op 2 (idx=0); **all three returned `subop2_ret=0x803b0002`** — a
*handle-not-found* error raised **before** the vulnerable leaf `0x80cf0f30` is ever called.

## Why (mechanism, re-derived from the forwarder — the gate I missed the first time)

Sub-op 2 → forwarder `0x80c7bb80` → leaf `0x80cf0f30` (sole caller `0x80c7bc5b`). **Before** the leaf
call, the forwarder validates the handle via `0x806688a0`:
```asm
80c7bbdd: mov edi, ebx          ; (ignored by callee)
80c7bbdf: mov edx, r13d         ; id  = sub-op-2 arg.handle
80c7bbe2: xor esi, esi          ; type = 0   <-- HARDCODED
80c7bbe4: call 0x806688a0
80c7bbe9: test eax,eax ; js 0x80c7bce0   ; negative -> bail, return that error
```
`0x806688a0(ctx, type=esi, id=edx)` picks a **per-type** handle list by `esi`:
`type0→ctx+0xe8`, `type1→ctx+0x28`, `type3→ctx+0x1a8`, scans ≤24 slots for `[entry]==id`, and
returns **`0x803b0002` when the id is not in that list** (`mov eax,0x803b0002` @`0x806688b4`, kept on
loop-exhaust). The forwarder passes **`esi=0`**, so sub-op 2 **only ever searches the type-0 list**.

- A **type-0** handle lives in `ctx+0xe8` → found → forwarder proceeds → leaf runs → leaf's own
  endpoint lookup `0x805b0a90` returns **null** (type-0 class table empty, handle never
  device-registered) → leaf returns **0**. *(This is the prior "`0x0`" console result — it reached
  the leaf, not `:38` of a sub-object.)*
- A **type-3** handle lives in `ctx+0x1a8`, NOT `ctx+0xe8` → `0x806688a0` returns **`0x803b0002`** →
  forwarder bails at `0x80c7bce0` → **leaf never called.** *(This is the observed console result.)*

The id's high byte encodes the type (`0x03…` for type-3) but the forwarder ignores it; the list is
chosen solely by the hardcoded `esi=0`.

## Consequence for F14

**F14's leaf is reachable only with a type-0 handle, which requires a live entry in the type-0 class
table `0x83e30978` — and populating that table is cap-62 gated** (sole writer `0x80c75390` via
register ioctl `0x80084805`, gate `0x80811680`). The prior "privileged-capability-gated precondition"
verdict in `kernel-audit-findings.md` is therefore **CORRECT**. This note's earlier claim that
type-3 unlocks F14 was wrong and is retracted.

## Type-3 HID ioctl surface swept — CLEAN (2026-12-05)

The probe proved the **sandbox can open + device-register a type-3 HID handle** (ids `0x3040700`/
`0x3050701` returned; type-3 table live on 14.00). So a live, bound type-3 HID handle is a
sandbox-reachable object, and the type-3 ioctl surface is reachable via the **ungated** `/dev/hid`
d_ioctl dispatcher `0x808a5080`. I swept it.

**26 handlers** operate on type-3 handles (functions containing an `esi=3` call to the per-type
lookups `0x806688a0`/`0x806687b0`); 25 are dispatched from `0x808a5080` (d_ioctl) and one
(`0x80c76890`) from the `0xc0484851` sub-op dispatcher `0x808a6f50`. Full static sweep (capstone):

- **Every scaled-index deref is bounded.** The ubiquitous `[reg + idx*4 + 0xc0]`/`+0x60` reads index
  by the handle's class idx, bounded `cmp eax,0x17; ja`. The only other `*4` indexed reads
  (`0x76999`, `0x77f71`, `0x7900b`, `0x790b4`, `0x79d97`) are **jump tables** (`movsxd; add; jmp`),
  each preceded by a `cmp eax,N; ja default` bound. **No unchecked user index anywhere** — the F14
  leaf's `endpoint+0x18+idx*4` pattern does not recur in the type-3 surface.
- **No indexed writes** off a user index (F14's write-back `[endpoint+0x18+idx*4]=counter` has no
  type-3 analog).
- **Every copy length is bounded.** Copies via `0x80550130` use either a constant length (`4`, `0x2c`,
  `0x44`, `0x60`, `0xaa`, `0x3bc`, `0x260`, …) or `count * record_size` (`*0x98`, `*0xe0`) where
  `count` is the ioctl arg bounded to **`[1,0x40]`** by the same `(count-0x41) <_u 0xffffffc0` gate
  F14's forwarder uses. Verified in full on the two deepest handlers: `0x80c76530` (main dispatch,
  count=3rd arg, bound @`0x7655e`) and `0x80c76890` (sub-op dispatch, type-3 via `esi=3` @`0x76918`,
  count=4th arg, bound @`0x768be`). Allocation sizes and copyout lengths both derive from the bounded
  count; no overflow.

**Verdict: the type-3 HID ioctl surface is bounded/clean — no unchecked-index or unbounded-length
primitive.** The only unchecked index in all of `/dev/hid` is F14's type-0 leaf, which is type-0-
gated (cap-62). The HID driver avenue (read + write side) is now exhausted for the WebKit sandbox.

## Lesson

Tracing a vuln leaf backward to "what makes the deref fire" missed a **pre-leaf handle-type gate**
in the forwarder. Map the full entry→leaf path (every gate, with its hardcoded constants) before
predicting reachability.
