# fd17 loader hit-rate data
## Funnel (last 60 runs): 28 ready=1, 6 hit, 6 elfOk. firstDup=17 (100%).
## Dominant failure: tbB=-1 (fdtable tail NOT located) = 60% of ready=1 runs.

## P756F (table-location) — tbB vs p24 across recent ready=1 runs:
p24=-1	tbB=-1
p24=-1	tbB=-1
p24=-1	tbB=-1
p24=-1	tbB=-1
p24=-1	tbB=-1
p24=36	tbB=12
p24=-1	tbB=-1
p24=239	tbB=0
p24=254	tbB=0
p24=5	tbB=11
p24=1	tbB=61
p24=-1	tbB=-1
p24=11	tbB=130
p24=250	tbB=18
p24=-1	tbB=-1
p24=77	tbB=0
p24=-1	tbB=-1
p24=246	tbB=225
p24=229	tbB=0
p24=-1	tbB=-1
p24=-1	tbB=-1
p24=213	tbB=0
p24=-1	tbB=-1
p24=-1	tbB=-1
p24=4	tbB=5

## Groom completes fully: lastDup=8236 (grand total intact).
## FD17_REALIGN is ON (d9a/d15a recoupled to firstDup). WIDEN_SCAN ON.
## Wins have LOW p24 (fresh donor pages 0-6); fails have HIGH p24 (100-250) or p24=-1 (no tail).
