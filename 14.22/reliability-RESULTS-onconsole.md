# Reliability fixes — on-console results (14.00, own console)

Measured 2026-12-18 on real hardware. Each run = one probe714 groom attempt (~60s).

## Alignment-independent hit (band-probe + slot encoding) — CONFIRMED GOOD

Change: candidate-fd sweep now strides `[firstDup..lastDup]` with pitch 40 (< the 44-fd
overwritten run), and each fake file's flags low byte encodes its slot index so any hit
decodes back to slot-0's fd.

Result: **every `ready=1` run now converts to `ok=1`** (was ~4%, i.e. only `tbOff=0x8`
phase). Observed `ready=1 -> ok=1` on 100% of ready runs post-fix. KEEP.

## B1 "trunc2 reorder" (free both donor sets in R9) — REVERTED, it broke the groom

Theory (reliability-multishot-AGENT.md §B1): free P2 donor at R9 (with P) so both 512
pages are free before the final fdgrowtable boundary -> ~2x P[located].

On-console reality: **P[located] collapsed to ~0%** (0/12 ready=1 on a fresh reboot, and
0/14 on the batch before that). Reverting (trunc2 back in R15) immediately restored the
ready-rate (2/8 ready=1, both converted).

Why the theory was wrong: freeing P2 at R9 lets the R10-R14 dup spray consume those pages
before the table-defining growth, and the R15 GPU dump of the P2 region no longer overlaps
the fdtable tail -> FindTablePage finds nothing. The original late free (R15, right before
the dump) is load-bearing: P2 must be freed *immediately before* the dump that reads it.
DO NOT reorder the donor frees.

## Net state

- Alignment fix: applied, confirmed.
- B1: reverted.
- Groom P[located] remains the dominant loss (~40% on a fresh heap, decaying with runs).
  The honest lever left is in-page multishot (more attempts/load) + a fresh reboot per
  session, NOT donor-free reordering.
