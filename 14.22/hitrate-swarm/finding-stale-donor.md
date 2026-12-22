# Stale-donor finding: the current gap is to the R15 grow, not the old 5120 grow

## Conclusion

At `firstDup=17`, the current `FD17_REALIGN` groom frees both donor sets in R9 immediately before the **4096->8192** grow, but the R15 readback is after the **8192->16384** grow. There are exactly **4096 completed dups between the R9 free and the R15 grow-triggering dup** (the trigger is the 4097th post-free dup). The intermediate R9 grow is already adjacent to the free, so further changes to `d9a` cannot make that grow fresher.

The reversible fix is already present but default-off: enable **`FD17_FRESH`**. It moves the same six mprotect/truncate calls from R9 to R15 between `d15a` and `d15b`, reducing the R15 staleness from 4096 completed dups to **0**; the first `d15b` dup then triggers the grow. No dup count needs to change and no ROP chain exceeds 680 dups.

The old `~1025 -> ~447 -> ~27/~7` calculations belong to the previous `fdAlign`/assumed-5120 variant. Its R9/R10 counts must **not** be copied unchanged into the current realigned groom.

## Current code and exact fd positions

Relevant current values in `payload.probe757.js`:

- `P756_PRE_TOTAL = 4000`, `P756_POST_TOTAL = 4220`, hence 8220 actual dups.
- `FD17_REALIGN` defaults on; `FD17_FRESH` defaults off.
- R9: `d9a = 96-firstDup = 79`, `d9b = 680-d9a = 601`.
- R10-R14: 680 dups each.
- R15: `d15a = 112-firstDup = 95`, `d15b = 139-d15a = 44`, then one `dupEnd`.
- With the default `FD17_FRESH=false`, the free block (`mprotectCOW`, `mprotectGPUW`, `trunc0`, `mprotectCOW2`, `mprotectGPUW2`, `trunc2`) is in R9 between `d9a` and `d9b`.

`p756DupRaw` emits five 8-byte ROP words per dup, so one dup costs **40 bytes**.

The pre-R9 endpoint is:

```text
preEndFd = firstDup + P756_PRE_TOTAL - 1
         = 17 + 4000 - 1
         = 4016
next fd  = 4017
```

### Default R9 free

```text
R9 d9a: 79 dups allocate 4017..4095
free:   next fd = 4096; the 4096-entry table is exactly full
R9 d9b: first dup allocates fd 4096 and triggers 4096->8192
```

Thus the **R9 grow has zero intervening dups** after the free. After all 601 `d9b` dups, next fd is 4697. R10-R14 add 3400, making next fd 8097. R15 `d15a=95` allocates 8097..8191, leaving next fd 8192; the first `d15b` dup triggers 8192->16384.

The R15/readback staleness is therefore:

```text
R9 d9b                   601
R10-R14                 3400
R15 d15a                  95
                          ----
completed dups before
the R15 trigger         4096
```

The first `d15b` dup is post-free dup **4097** and fires the grow.

### Why located runs can still have high p24

`p24` is `tail.pg`, the 0..255 page index in the dumped donor window (`P756F` prints `q.p24pg`); it is not itself a timestamp. The timing evidence and the observed low-p24 wins support the following reclaim-order explanation:

1. R9's adjacent 4096->8192 allocation can consume the freshest freed donor pages into the intermediate table, which is not the final readback table.
2. The remaining freed pages then sit through 4096 further dups, including file-descriptor allocations and the intermediate table grow.
3. The R15 8192->16384 allocation therefore need not draw from the freshly freed top of the donor cache. A qualifying tail captured late in the 256-page alias window appears as high p24, while the fake-file write misses the live table and produces `hit=-1`.

This is a code-proven timing gap plus an allocator-effect inference; p24 alone does not prove which of the two grows produced a particular tail. The existing `P756E` `cap8k`/`cap16k` fields can help attribute a run, but they are not needed to see that the R15 free/grow ordering is wrong.

## Reconciling the earlier 1025/447/27/7 numbers

The previous variant used `q.fdAlign=3` at firstDup=17, so `preEndFd=4013` and next fd entering R9 was 4014. It also targeted an assumed **5120** boundary in R10:

| Old variant | Next fd at free | Assumed grow | Completed dups after free before trigger | Trigger ordinal |
|---|---:|---:|---:|---:|
| `d9a=82`, `d9b=598` | 4096 | 5120 | 1024 | 1025 |
| primary `d9a=660`, `d9b=20` | 4674 | 5120 | 446 | 447 |
| aggressive `d9a=1080`, `d9b=598` | 5094 | 5120 | 26 | 27 |
| split R9=680, R10 `420|free|260` | 5114 | 5120 | 6 | 7 |

The aggressive R9 chain contained 1678 dups, or **67,120 ROP bytes** before other calls; even `d9a=1080` alone is 43,200 bytes. That explains `ROP_TOO_LONG`.

The current file has no `fdAlign` adjustment, has `preEndFd=4016`, and `FD17_REALIGN` explicitly places the boundaries at 4096 and 8192. Consequently, the old R9=680/R10=420-free-260 split is not boundary-aligned here and is not the recommended fix.

## Exact reversible edit

### Recommended A/B: enable the existing R15 free placement

Keep `FD17_REALIGN` on. For an on-console A/B, set:

```js
globalThis.FD17_FRESH = true;
```

If a source-default edit is required, change line 16 from:

```js
globalThis.FD17_FRESH = (globalThis.FD17_FRESH === true);
```

to:

```js
globalThis.FD17_FRESH = (globalThis.FD17_FRESH !== false);
```

This defaults the test on while still allowing `globalThis.FD17_FRESH=false` to restore the current R9-free behavior. Reverting the source line restores the original default-off A/B.

The resulting round layout is exactly:

| Round | Dup counts | Free placement |
|---|---|---|
| R9 | `d9a=79`, `d9b=601` (unchanged) | Remove/skip the six-call free block |
| R10-R14 | 680 each (unchanged) | None |
| R15 | `d15a=95` (unchanged) | **Insert the same six-call free block here** |
| R15 continued | `d15b=44`, `dupEnd=1` (unchanged) | First `d15b` dup grows 8192->16384 immediately after the free |

In code, the existing guarded blocks already implement this movement:

```js
// R9: free only in the control case.
if (!globalThis.FD17_FRESH) {
  // mprotectCOW/mprotectGPUW/trunc0 and
  // mprotectCOW2/mprotectGPUW2/trunc2
}

// R15:
calls.push({ raw: p756DupRaw(t, q.zeroFd, _d15a), tag: 'd15a' });
if (globalThis.FD17_FRESH) {
  // the identical six mprotect/truncate pushes
}
calls.push({ raw: p756DupRaw(t, q.zeroFd, _d15b), tag: 'd15b' });
```

At the R15 free, next fd is exactly 8192. Staleness becomes **0 completed dups**, and the first `d15b` dup is the grow trigger.

### Dup-total and ROP invariants

There are **no dup-count edits**:

```text
pre-R9                         4000
R9                              680
R10-R14                        3400
R15 d15a+d15b                   139
dupEnd                            1
                                ----
actual grand total             8220 dups
```

At firstDup=17, `lastDup = 17 + 8220 - 1 = 8236`. Thus **8236 is the last fd, not the dup grand total**; the expected invariant beacon remains `range=17..8236:8220:1`.

Maximum dup count in any one chain remains 680:

- R9 and each of R10-R14: `680 * 40 = 27,200` dup-ROP bytes, plus only the small non-dup calls.
- R15 with the moved free: `139 * 40 = 5,560` dup-ROP bytes, plus six free calls, `dupEnd`, readback calls, and errno; comfortably below the roughly 28 KB limit.

No aggressive pre-free burst and no done-handler split are needed.

## Predicted p24 effect and on-console acceptance

For runs that locate a tail (`tbB>=0`), moving the free next to the R15 readback grow should increase reclamation of just-freed donor pages and shift the empirical p24 distribution **from the 100-250 scattered tail toward 0-6**, with a corresponding increase in `ready=1 -> hit>=0` conversion if stale reclaim is the limiting cause. Exact page indices cannot be guaranteed because p24 is an alias-window index, not an age counter.

Test the flag on/off with otherwise identical settings and tally only located runs for the p24 shift. Also track `tbB=-1` separately: removing the R9 free can change the intermediate 4096->8192 reclaim and therefore tail location, so this A/B is not guaranteed to improve the tail-not-located failure class. If p24 becomes low but `hit` remains -1, the next suspect is candidate/slot coverage or GPU-alias coherence, not donor staleness.

Confirm on every test run:

```text
P756E: firstDup=17, lastDup=8236, range=17..8236:8220:1
P756F: p24 distribution for tbB>=0, plus hit/ok
```

When `FD17_FRESH` is on, R9's `P756D2` free fields will be `undefined` because those tags moved to R15; that is expected cosmetic fallout, not evidence that the R15 truncate failed.
