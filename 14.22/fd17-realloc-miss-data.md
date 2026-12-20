# fd17 final-reclaim (realloc) miss — swarm data

## Chain status at firstDup=17
1. calibration ✓ (ready=1, realign + arw.js)
2. table located ✓ (tbB small, realign recoupled free+grow)
3. kfake built ✓ (valid kernel addr e.g. 0xffffff8014e78100)
4. **final fd-table reclaim ✗ — vals=0, all 8 candidates read 0**

## THE KEY METRIC: p24 (donor page freshness)
- p24 = which page of the fake-spray the fd-table realloc grabbed
- LOW p24 (0-9, "fresh") = grabbed recently-freed donor = fake lands on candidate = HIT
- HIGH p24 (>=10, "stale") = grabbed scattered/old page = MISS
- **Measured: p24<10 (fresh)=16, p24>=10 (stale)=70 → 81% grab STALE pages**
- Located runs show p24 = 205,249,100,243,131,169,254,60 (scattered high) = all misses

## Mechanism (probe757, PS5 14.00 fd-table UAF)
- R9: donors dup'd then freed (d9a realign = 96-firstDup; d9b grows 4096->8192 to reclaim)
- R15: d15a = 112-firstDup (table full at 8192), d15b grows 8192->16384 (readback window)
- freed donors -> UMA LIFO cache; fd-table grow should POP most-recently-freed (fresh, low p24)
- but 81% pop OLD pages (high p24) = something interleaves allocations between free and realloc, polluting the LIFO cache
- kfake written via GPU DMA to the fresh donor page; if realloc grabs a stale page, kfake isn't the backing -> vals=0
- candidates: ncand=8 k-pattern for tbOff=0x8 = fds 1024,2048,3072...8192

## Constraints
- REVERSIBLE A/B only (globalThis flag, default preserving current). Modifying probe757 proved costly.
- probe757 is MotoSquid's clean code + our realign (d9a/d15a = N-firstDup). At firstDup=14 realign is a no-op and MotoSquid's tuning makes this reclaim reliable (p24 low).
- grand-total dups must stay invariant (8220) to not break calibration.
