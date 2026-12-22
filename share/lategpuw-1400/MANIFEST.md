# 14.00 LATEGPUW runs (dce_cap62, galberik-userland chain)

Each file is one page load cut verbatim from our host log, from its `beacon BOOT` line up to the next `BOOT`.
Firmware for every load is 14.00: the host served `offsets/14.00.js` for all of them. The file name carries the
first 16 hex digits of the segment's sha256.

Source: `galberik-userland/logs/host.log`, sha256 `4d001b5330a630241b9248fdf92dba76c5e9436e3f4850399fe1f0ce3520e7dc`
(75053199 bytes, still being appended). Line ranges are 1-based and inclusive in that file.

| class | sha256 | lines | GPU re-read (HITGATE) | CPU check (getuid / cap62) |
|---|---|---|---|---|
| cpu_coherent_root | 1bb64bf4b519c19ee6cf764ca3a78d03b163e43e848db7b5f4916887a3ec35b6 | 11678-11738 | HIT | 0 / 0 |
| cpu_coherent_root | a107930a62d2bab488bfceb0e5af8b59647024358648fc268c85ae1a3b3ceff4 | 11794-11854 | HIT | 0 / 0 |
| gpu_hit_cpu_unchanged | e99d23c88834e9825712fc8c1c1377167b7594b1add141abed313bea04166a57 | 10554-10611 | HIT | 1 / -1 |
| gpu_hit_cpu_unchanged | e5540506a4e2d63bb9297e6d5d87aa1759b5eddf9dcfb44de7ba02d0d0043b86 | 10726-10789 | HIT | 1 / -1 |
| gpu_hit_cpu_unchanged | d8c757a723a254ea52f66485a4ea4d55f47d4e3785ccddca217f4aab3a5b22e2 | 11014-11071 | HIT | 1 / -1 |
| gpu_only_dma_landed | b6508722ee5213de8f88bf28072807613ca0fcec91d2001805819c74a3391947 | 34894-34957 | GKPTR_WRITE LANDED (0x34b8 = cafebabedeadbeef) | none; the log stops after WEAPON and the host was restarted |
| miss_gate_miss | 6d246f307e81c96936c53ed804bccff5e72a7d6e251de8f8488b7bf30683002d | 9151-9209 | MISS | 1 / -1 |
| miss_gate_miss | fbda944a60352bf28fd87a5ebdb09b1b18113dae5fc25f396ed155dc2ebd9a38 | 9962-10019 | MISS | 1 / -1 |
| miss_gate_miss | 2fdcaafb9fa70be3487eb7bb4ee7b6e243637a87286b36bd075e7395246b0e45 | 10020-10077 | MISS | 1 / -1 |
| miss_skipped_sentinel | bce48a3b7ed67e3aeefd78fb7a67c70fccf14f97402c89c7a942a68e88c4e390 | 13621-13686 | MISS | 0x11111111 / 0x22222222: the gate MISS skipped BATCH2, so the prefilled sentinels were never overwritten |
| miss_skipped_sentinel | f4cc3a32b49842a30ac4b8fbd47f0de762363bcbae42eda42f5777325d760db3 | 13687-13752 | MISS | sentinels (BATCH2 skipped) |
| miss_skipped_sentinel | 3a1994417caf18a141b071678c17c640363904b584911756fd5fcdfa473f6e90 | 13753-13813 | MISS | sentinels (BATCH2 skipped) |

Totals across all 500 loads in the log that reached the write stage, by (getuid, DMA verdict, HITGATE):
391 with no getuid result; 54 sentinel (skipped)/MISS; 19 1/MISS; 18 0/MISS; 9 1/no-gate; 3 1/HIT; 2 0/HIT; 1 LANDED.

## How to read them
- **GPU side.** `HITGATE`, `GKPTR_WRITE`, `WEAPON`, `FRAME` and `GKPTR_MAP` are all re-reads of the reclaimed
  kstack frame through the same GPU mapping that did the write. They can only show what the GPU sees.
- **CPU side.** `ROOT getuid … cap62(sc636)` comes from ordinary syscalls after the wake. uid 0 and cap62 = 0 mean the
  CPU fetched the GPU-planted ENTRY/BODY from the kstack and ran the chain. That is consumption, not a CPU read of the
  same address.
- **The deciding pair.** `cpu_coherent_root` and `gpu_hit_cpu_unchanged` have identical GPU re-reads: S, ENTRY and
  BODY all equal their wanted values. The CPU outcome differs (0/0 vs 1/-1). A GPU-side HIT alone is therefore not
  enough evidence of a coherent write on 14.00.
- **Ordering.** Beacons arrive asynchronously, and lines from more than one pass interleave. Within a load,
  `ROOT` can be logged before `HITGATE`.

## Not in these logs
- **No direct CPU readback.** Nothing reads the GPU-written kernel address through the CPU.
- **No restoration record.** No code restores the slot. `restored=1` and `packedRestored=1` refer to WebKit stage
  objects, not kernel memory.
- **No fault details for misses.** This WebKit chain has no fault handler. A miss shows up only as wrong values, as
  sentinels, or as the log ending (panic or hang).
- **No run sid.** These are LAN runs, so the hash above is the only ID.
