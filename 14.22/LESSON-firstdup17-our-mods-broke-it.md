# The firstDup=17 saga: our own modifications were the bug

## TL;DR
AniketosHEN is live on 14.00. The multi-day "firstDup=17 won't hit" grind was
caused by OUR accumulated modifications to probe757, NOT the console.

## The proof (deterministic, 233 runs)
- probe714 (our debug-menu probe): 137/137 firstDup=14, lands hits
- probe757 (OUR modified elfldr loader): 96/96 firstDup=17, never hit
- MotoSquid's UNMODIFIED probe757: firstDup=14 on his console, identical scripts
- firstDup is 100% deterministic per-probe, zero variance

## Root cause
Over the grind we piled onto probe757:
- fdAlign / fat-state compensation (ZigZag-derived)
- firstDup===14 special-case candidate paths
- donor-split / donor-freshness reclaim reorder
- localStorage carrier-sweep (added 3 SQLite WAL fds)
- aggressive dup counts (caused ROP_TOO_LONG)

These "fixes" for firstDup=17 BROKE the reclaim that MotoSquid's clean,
firstDup-AGNOSTIC version handles natively. His groom (dPre=208, d9a=82,
d9b=598) and his bounds (fd >= firstDup, hit < firstDup) are all RELATIVE to
the measured firstDup, so they work at ANY value including 17.

## The fix
Reverted probe757 to MotoSquid's exact unmodified code (kept our index.html
status banner + host.py serving). It landed the hit at firstDup=17 on the
FIRST session, opened :9021, and brought up the full AniketosHEN Toolbox (:9048).

## Lesson for next time
When a known-good upstream exists, A/B against the UNMODIFIED upstream BEFORE
stacking "reliability" fixes. We spent days optimizing a regression we created.
Minimal diffs from upstream; measure each change against upstream, not against
our own accumulated state.
