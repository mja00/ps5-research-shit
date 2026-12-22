# WebKit calibration, winner stability and bootstrap speed

This document covers the PS5 WebKit exploit's calibration and placement (bmalloc chunk layout, the victim seat, the winner index), the cleanup and FastMalloc fixes, the candidate n-day bugs, the localStorage database path, the FTP DELE finding, and the timing specs. The current verdict: the CVE-2024-44308 port from the User's Guide WebView is a dead end (JIT off, the JSC write primitive never fired on console). Calibration is the main unsolved reliability problem. The fixes for it (`winner-variance-fix`, `fix-cal-chunk-boundary`, `fix-packed-cleanup-unsafe`, `fix-memory-footprint`) are specified but not applied. The only code that has landed is an additive copy of the seat logic (`arw-v2.js`), and it has no console result yet. The localStorage WAL root cause of firstDup is strong but unproven.

## Status

| Finding / approach | Status | One-line reason |
|---|---|---|
| CVE-2024-44308 port via User's Guide WebView | dead | `WebAssembly` is `undefined` (JIT off); self-calibrating pool gave `victimIdx=-1` on console; the DFG `PutByVal` miscompile route is not reachable there. |
| JSC int-typed-array primitive | confirmed on console | Works 23/23 across runs (CVE status doc). Corruption path never fired (`corrupt=0/256`). |
| Gigacage in Sony's tree | static only | `GIGACAGE_ENABLED 0` in the source tree; Gigacage covers JSC buffers only. |
| bmalloc chunk layout (line refcounts, usable span, low/high bands) | static only | Derived from `libSceNKWebKit.sprx` (14.00 dump). Not measured on console. |
| Seat placement (pin class S, burn `k0` carriers, seat victim at `chunk+0x3000 + k0*S`) | static only | Recommended placement; `CALIB_S=80` was measured by `cal_derive_phase()`, not confirmed on console. |
| `arw-v2.js` seat (additive, toggleable copy) | open | Landed in `galberik-userland/.../arw-v2.js`; `arw.js` untouched; on-console A/B pending, no result. |
| Winner index stability (`winner-stabilize`) | confirmed on console (partial) | No knob value makes the low/variable winner stable at 43 in the b-chunk runs (0/149 winner 43); a-chunk 148/158. Fix needs adaptive plan recovery. |
| Winner re-anchor fix (`winner-variance-fix`) | static only, unapplied | Proposed; the `early_winner` strict-check interaction is unresolved. |
| CAL_TARGET_CHUNK_BOUNDARY verdict (`fix-cal-chunk-boundary`) | static only, unapplied | Calibration returns `INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY` at `arw.js:1157-1162`, a true guard (fires when `r >= 0xFC000`); do not relax. Naive carrier re-spray is a no-op. Proposed in-page `rearm_calibration()` with `MAX_CAL_ATTEMPTS=6`; lower-risk alt is a shell-level reload retry at `verdict()` 2228-2234. |
| Packed cleanup (`fix-packed-cleanup-unsafe`) | confirmed on console (log) | `cleanup_marker` failed 23/23 in `logs/host.log` because `marker_expected` is `null` (`arw.js:1396-1397`, set only at 1916-1920). Fix proposed (`arw.js:1972`), unapplied; does not fix `STAGE_ADDRESS_VALIDATION`. |
| Memory footprint reduction (`fix-memory-footprint`) | static only, unapplied | Max observed winner index 63 over 544 scans; proposed `FACE_CARRIER_COUNT` 2000 to 256 (512 optional). |
| firstDup root cause: localStorage SQLite WAL DB at WebProcess startup | open (unproven) | Strong hypothesis per `HANDOFF.md`; path and functions are static RE; not shown to cause firstDup. |
| localStorage DB path derivation | static only | Modern `<root>/<H>/<H>/LocalStorage/localstorage.sqlite3`, `H = base64url(SHA256("https://manuals.playstation.net" + salt8))` without padding, salt in `<root>/salt` (8 bytes). Legacy filename unverified. Plan: P0 blind legacy DELE, P1 modern exact, P2 recursive nuke of `R/`; verify by relaunch expecting `firstDup=14`. `NEEDS-DATA` verdict. |
| FTP exact-name DELE/SIZE/CWD (`webkit-ftp-delete-method`) | static only | No jail prefix in `ftp_abspath` (`0x1160`). LIST `0x17d0` and MLSD `0x1e90` enumerate the host dir; DELE `0x1700`, SIZE `0x2990`, CWD `0x1600` act on exact name. Static only; `<ORIGINDIR>` hash unguessable; nothing run. |
| Candidate n-day: `CSSSegmentedFontFace::fontRanges()` reentrancy UAF | static only, absent | Not present in shipped binary per the scan; reported as a 14.23 item (carried as [D]). |
| Candidate n-day: resizable ArrayBuffer inverted check (bug 285876) | static only, absent | Check present in reverse order / not as fixed; [V]. |
| Candidate n-day: YARR duplicate named captures OOB write (bug 308707) | static only, absent | [V]; present in both NKWebKit and libSceJsc. |
| Candidate n-day: ShadowBlur size mismatch (bug 264978) | static only, absent | Reachability [I]. |
| Candidate n-day: `TypedArray.from` OOB (bug 312513) | static only, absent | Fix guard tokens absent; reachability on JIT-off webview [I]. |
| Candidate n-day: `CSSFontFace::setStatus` missing client re-check (bug 313577) | static only, absent | [V]. |
| Candidate n-day: `Node::m_shadowIncludingRoot` UAF (bug 312712) | open | Lead; function not mapped. |
| Mistral n-day ranking (NamedSlotAssignment, HistoryController, CSSFontFace clients, CSSOM @namespace, Range `processEnd`) | static only | Ranked by static reading, 2026-12-20; no console reachability verified. |
| Eight n-day preimage/feature-gate rejections | dead | Rejected at preimage or feature gate per the Mistral review. |
| Opus chain rerank (C1-C6) | static only | Per-page-load rates: firstDup=14 ready 40.6%, net root 20.7%; firstDup=17 ready 33.3%, net root 3.35%. C1 other WebView host (NPXS40087 SHELL_UI_2 vs NPXS40093 COMMON_DIALOG_2), measure first. C2 calibration plus gated `FD17_DUAL_DONOR`. C3 non-JIT WebCore/DOM/LLInt/bmalloc only (JIT gated by kernel credential). C4 Artemis loader is the kernel-bug lab, not an entry. C5 SceShellCore `WorkaroundCtl` path-select (RVA `0xa5dc60`), open whether parse precedes `SecurityUtil::VerifySignature`. C6 persistence not reachable. None tested on console. |
| Speed-up: `findMarker` cache (speedup-bootdriver EDIT 1) | static only, unapplied | Estimated saving 13.5-18 s/run from `host.log` measurements. |
| Speed-up: boot-driver edits 2-5 (errno, POST, HTTP/1.1, read ladder) | static only, unapplied | Estimated per-edit savings. Patched copies passed `node --check` and `py_compile` only; not run on console. |
| Speed-up: probe-rounds edits A-G (`payload.probe714.js`) | static only, unapplied | Estimated about -11 s of 18.1 s on the failed-groom path with no tail (74% of 91 R15 dumps); about -8 s with a tail but no table page. Edit F saving is `43 x m`, so it depends on the round period `m` (about 4.3 s at 100 ms). Groom byte-identical in a stub replay. Scratch copy only; not run on console. |

## Confirmed facts

### Console-tested

| Item | Value | Source |
|---|---|---|
| JSC int-typed-array primitive | works, 23/23 across runs | `CVE-2024-44308-PORT-STATUS.md` |
| Corruption on console | never fired; `corrupt=0/256` | `CVE-2024-44308-PORT-STATUS.md` |
| Self-calibrating 48-wide pool, User's Guide WebView | `victimIdx=-1` | `CVE-2024-44308-PORT-STATUS.md` |
| Packed `cleanup_marker` failures | 23/23 (`err=STAGE_ADDRESS_VALIDATION` x22, `err=FAMILY_BOOTSTRAP` x1) | `fix-packed-cleanup-unsafe.md` (`logs/host.log`) |
| Winner 43, a-chunk `0x1001a00000` | 148/158 | `winner-stabilize.md` |
| Winner 43, b-chunk `0x1001b00000` | 0/149 (spans 27-38) | `winner-stabilize.md` |
| Fill 256 in b-chunk | 39 runs: winner 30 in 37, 31 in 1, 34 in 1; 0 at 43 | `winner-stabilize.md` |
| firstDup=17 in b-chunk | 30/30 low | `winner-stabilize.md` |
| firstDup=14 in b-chunk | 58/58 low | `winner-stabilize.md` |
| Max winner index observed | 63 over 544 scans | `fix-memory-footprint.md` |
| `STAGE_SCAN` at span=128 | `tried=547 found=none` | `winner-variance-fix.md` |
| Per-round sync beacon (median) | 36 ms (n=1080) | `speedup-bootdriver-spec.md` |
| `POC_ERRNO` async | 80 ms | `speedup-bootdriver-spec.md` |
| Payload-silent round, median | 105 ms over 79 runs (p25 92, p75 120) | `speedup-bootdriver-spec.md` |
| Stage-rebuild heap scan | 18.6-24.8 s (about 21 s) | `speedup-bootdriver-spec.md` |
| Calibration time | about 0.3 s (not a sink) | `speedup-bootdriver-spec.md` |
| Baseline full cycle | about 45 s in page + about 4.5 s reload | `speedup-bootdriver-spec.md` |
| Probe baseline, R0 pivot to `P714$` | 18.08 s (72 rounds) | `speedup-proberounds-spec.md` |
| R1 control 4 MB `p714Scan` | 3.703 s | `speedup-proberounds-spec.md` |
| R15 dumps with empty `c1tails` | 67/91 (74%) | `speedup-proberounds-spec.md` |
| Cross-run round period `m` | median of medians 98 ms (per-run 84-134 ms) | `speedup-proberounds-spec.md` |

### Static (14.00 binary, as the source states)

| Item | Value | Source |
|---|---|---|
| Binary | `libSceNKWebKit.sprx`, WebKit 605.1.15, build `Neko.1400.PPR.Dist` | `RELIABILITY-bmalloc-calibration.md`, `dump-hunt-webkit-nday-binary.md` |
| File offset to vaddr | file `0x4000` maps to vaddr `0x0` (first LOAD) | `RELIABILITY-bmalloc-calibration.md`, `dump-hunt-webkit-nday-binary.md` |
| Chunk size | `0x100000` | `RELIABILITY-bmalloc-calibration.md` |
| `PAGE_SIZE` (bot) | `0x4000` (`arw.js`) | `fix-cal-chunk-boundary.md` |
| `smallLineSize` | 256 | `RELIABILITY-bmalloc-calibration.md` |
| Line refcounts | chunk+`0x28`, 1 byte per line, 4096 lines (`0x1000` bytes), ends `0x1028` | `RELIABILITY-bmalloc-calibration.md` |
| Page table | chunk+`0x1028`, 256 `SmallPage` x 24 bytes (`0x1800`), ends `0x2828`; `smallPageSize` 4096, 16 lines/page | `RELIABILITY-bmalloc-calibration.md` |
| `SmallPage` fields | `+0x00` prev, `+0x08` next, `+0x10` uint16 flagsWord, `+0x12` uint8 sizeClass (static) | `RELIABILITY-bmalloc-calibration.md` |
| Size class buckets | one free-list bucket per size class; deallocator indexes `[heap + sizeClass*8 + 0x28]` and `[r8 + sizeClass*16]` (static). Full `Heap` struct not resolved (open item) | `RELIABILITY-bmalloc-calibration.md` |
| Per-class capacity | S=16: 256/page, 64768/chunk; S=32: 128/page; S=64: 64/page; S=128: 32/page (`floor(4096/S)` x 253) | `RELIABILITY-bmalloc-calibration.md` |
| `firstDup` cost of one WAL SQLite DB | 3 fds (`db`, `db-wal`, `db-shm`); the +3 from 14 to 17 is the added localStorage carrier (static reasoning; the source ties it to `LESSON-firstdup17-our-mods-broke-it.md`) | `RELIABILITY-bmalloc-calibration.md` |
| Usable span | `0x3000..0x100000` = 253 pages | `RELIABILITY-bmalloc-calibration.md` |
| Low band | `chunk+0x3000 .. +objSize` (`STAGE_ADDRESS_VALIDATION`) | `RELIABILITY-bmalloc-calibration.md` |
| High band | `chunk+0x100000-objSize ..` (`CAL_TARGET_CHUNK_BOUNDARY`) | `RELIABILITY-bmalloc-calibration.md` |
| `objectsPerPage` | `floor(4096/S)` | `RELIABILITY-bmalloc-calibration.md` |
| `objectsPerChunk` | `objectsPerPage * 253` | `RELIABILITY-bmalloc-calibration.md` |
| Seat placement | pin class S; `k0 = 2*objectsPerPage` carriers; victim at `chunk+0x3000 + k0*S` | `RELIABILITY-bmalloc-calibration.md` |
| `m_clients` backing | FastMalloc | `RELIABILITY-bmalloc-calibration.md` |
| `CSSFontFace` allocator | FastMalloc in WebKit 605 (not IsoHeap) | `RELIABILITY-bmalloc-calibration.md` |
| JIT-off webview gate | `WebAssembly` is `undefined` | `CVE-2024-44308-PORT-STATUS.md` |
| `AB_VECTOR_OFF` | `0x10` | `CVE-2024-44308-PORT-STATUS.md` |
| FontFace `target.m_wrapped` | `addrof(FontFace)+0x18` | `CVE-2024-44308-PORT-STATUS.md` |
| Gigacage | `GIGACAGE_ENABLED 0` in Sony's tree | `CVE-2024-44308-PORT-STATUS.md` |
| Gigacage in binary | `Gigacage.cpp` compiled in; Primitive and JSValue auxiliary cages present [V]; per-kind records at struct `+0x440` (JSValue); Primitive cage can be disabled asynchronously under pressure (handler RVA `0x638cc`) [V]. Reservation size unresolved (open). Conflicts with the tree flag above; unresolved which governs the shipped binary | `RELIABILITY-bmalloc-calibration.md` |
| DFG miscompile | `compilePutByValForIntTypedArray`, commit `ded4d02` | `CVE-2024-44308-PORT-STATUS.md` |

### Calibration knobs (`galberik-userland/.../arw-v2.js`, landed, untested)

| Knob | Default | Meaning |
|---|---|---|
| `CALIB_COMPUTED` | on | Use computed seat placement |
| `CALIB_S` | 80 (`0x50`) | Pin class; measured by `cal_derive_phase()`, not console-confirmed |
| `CALIB_K0` | `2*objectsPerPage` | Carrier burn count |
| `CALIB_FILL` | (see source) | Fill step |
| `CALIB_STRING_LEN` | `S-16` | String length |
| Beacons | `CALIB_SEAT`, `CALIB_SEAT_ERR` | Seat result and error |

### Calibration and winner code (`arw.js`, unapplied fixes)

| Item | Value | Source |
|---|---|---|
| Chunk candidate list | `arw.js:1602-1603`; add `wc` and `0x1001a00000` | `winner-variance-fix.md` |
| Marker re-anchor | after `findMarker` (`arw.js:1621`) when `bestPlan===null` | `winner-variance-fix.md` |
| Strict winner checks | `arw.js:1296` (`winner===early_winner`) | `winner-variance-fix.md` |
| Plan/marker recovery | `arw.js:735-753`, `arw.js:1483-1849` | `winner-stabilize.md` |
| Calibration verdict | `arw.js:1157-1162`; retry at `verdict()` 2228-2234 | `fix-cal-chunk-boundary.md` |
| Proposed `MAX_CAL_ATTEMPTS` | 6, with `rearm_calibration()` | `fix-cal-chunk-boundary.md` |
| Cleanup bug | `marker_expected` null (set at `arw.js:1916-1920`); `bytes_equal(null,...)` false (`arw.js:249-254`) | `fix-packed-cleanup-unsafe.md` |
| Cleanup fix | `arw.js:1972`: `cleanup_marker = marker_expected === null ? cleanup_carrier : bytes_equal(marker_expected, marker_after);` | `fix-packed-cleanup-unsafe.md` |
| `FACE_CARRIER_COUNT` | 2000 to 256 (`arw.js:2`); 512 optional | `fix-memory-footprint.md` |
| `STREAM_PAIR_COUNT` | 1700 or 1200 via `PAIR_VARIANT='small'` | `fix-memory-footprint.md` |
| P731 allocations | do not change | `fix-memory-footprint.md` |

### localStorage DB (static RE, `NEEDS-DATA`)

| Item | Value | Source |
|---|---|---|
| Path | `<WEBKIT_STORAGE_ROOT>/<H>/<H>/LocalStorage/localstorage.sqlite3` (+ `-wal`, `-shm`) | `localstorage-db-path.md` |
| `H` | `base64url(SHA-256("https://manuals.playstation.net" \|\| salt8))`, 43 chars | `localstorage-db-path.md` |
| Salt | `<root>/salt` | `localstorage-db-path.md` |
| Legacy name | `https_manuals.playstation.net_0.localstorage` (unverified) | `localstorage-db-path.md` |
| `encodeSecurityOriginForFileName` | `0x6f7d80` | `localstorage-db-path.md` |
| `originDirectoryPath` | `0x6e4570` | `localstorage-db-path.md` |
| `typeStoragePath` | `0x6f1f20` | `localstorage-db-path.md` |
| DB builder / reader | `0x6e14e0` / `0x6e0f90` | `localstorage-db-path.md` |

### FTP (static, nothing run)

| Command | Handler / call | Source |
|---|---|---|
| `ftp_abspath` | `0x1160`; no jail prefix | `webkit-ftp-delete-method.md` |
| DELE | `0x1749` to remove `0x1755` | `webkit-ftp-delete-method.md` |
| SIZE | `0x29ec` to stat `0x29ff` | `webkit-ftp-delete-method.md` |
| CWD | `0x1649` to stat `0x165c` | `webkit-ftp-delete-method.md` |
| Candidate roots | `/mnt/sandbox/NPXS40087_000/user/system/webkit/webbrowser/` | `webkit-ftp-delete-method.md` |

### n-day candidates (static, file offset `0x4000` = vaddr 0)

| Candidate (bug) | RVA / location | Tag |
|---|---|---|
| `CSSSegmentedFontFace::fontRanges()` reentrancy (upstream `425cd4e565`) | RVA `0x1af9470` (size `0x10f0`); call `0x1afa560` at `0x1af9ff3`; `&ranges` at `r14+0x48`, size/count `+0x50`/`+0x54` | [D] |
| Resizable ArrayBuffer inverted check (285876, `a12f52cb55e9`) | `IDBKey::createBinary` RVA `0x17f7b00` (560 bytes, match 0.893); check `0x17f7cc9..0x17f7ce5` | [V] |
| YARR duplicate named captures (308707, `e5368156542a`) | NKWebKit `0x1f5bc0`; libSceJsc `0x94bc70` | [V] |
| ShadowBlur `blurShadowBuffer` (264978, `1e8c797c8799`) | RVA `0x2403960` (384 bytes); `blurLayerImage` `0x2401790` (1,136 bytes); call `0x2403a40`; size from `templateSize`, not `layerData->size()` | reachability [I] |
| `TypedArray.from` OOB (312513, `7a9d14998def`) | loop at `0x3050816` (NKWebKit builtins), `0xb84195` (libSceJsc); fix guard tokens occur 0 times in both | fix absent [V]; reachability [I] |
| `CSSFontFace::setStatus` client re-check (313577, `5aedb82710ba`) | RVA `0x1ac9d90` (704 bytes); copy `0x1ac9de3`; virtual call `0x1ac9e4d`; no WeakHashSet membership check between them | [V] |
| Range `processEnd` not validated (Mistral #5, bug 311700, `9dac735381`) | `processStart` guard `0x1d4ab29`; `processEnd` load `0x1d4ab3e`; no check before loop `0x1d4ab60`; sibling walk `0x1d4ac88`; `processNodes` `0x1d4de80` (`processNodes` call `0x1d4acfe`). Out-of-range extraction static only; no UAF/OOB shown | [D]/[V] bytes; reachability [I] |
| NamedSlotAssignment bucket loop (Mistral #1, bug 312247, `20beac1f6e`) | `resolveSlots` `0x1d6c100`; bucket loop `0x1d6c8f9`; `assignSlots` call `0x1d6c951` inside loop (inlined `hasAssignedNodes`); `assignSlots` `0x1d6b860`; next bucket `0x1d6c9a0`. Guard missing | [D]/[V] bytes; reclaim not shown [I] |
| HistoryController children cache (Mistral #2, bug 313623, `efe49205d3`) | `recursiveGoToItem` `0x220ff90` (cached buffer `[rsi+0x60]`, count `[rsi+0x6c]`); `recursiveSetProvisionalItem` `0x220fe20`. No vector copy | [D]/[V] bytes; reclaim content [I] |
| CSSOM `@namespace` index (Mistral #4, bug 317517, `44ba2b5c11`) | `wrapperInsertRule` `0x1b65730`; original index passed `0x1b65b65`; namespace `Vector::insert` `0x1b65c80`; underflow when position > size | [D]/[V] bytes; crash/OOB [I] |

[V] = verified in binary; [D] = reported elsewhere, carried; [I] = inferred. All candidates were absent from the shipped binary per the scan, with no console reachability verified.

### Timing and budgets

| Item | Value | Source |
|---|---|---|
| Probe rounds, groom byte-identical | `ROUNDS_EXECUTED` 72 to 29 (edit F); dup total 8220 (8217 raw + 3 single); 12 batches, 8220 fds | `speedup-proberounds-spec.md` |
| Dup totals (untouched) | `P714_PRE_TOTAL=4000`, `P714_POST_TOTAL=4220` | `speedup-proberounds-spec.md` |
| Dup ceiling | max 811 per round vs 680 used | `speedup-proberounds-spec.md` |
| Read chunk | `READ_CHUNK_SIZE=0x100` (`boot.js:12`); ladder `[0x1000,0x400,0x100,16]`; top must stay at or below `0x3000` | `speedup-bootdriver-spec.md` |
| `STAGE_READ_TEST` / `RESULT_OFF` | `0x8000` / `0xc000` | `speedup-bootdriver-spec.md` |
| Estimated savings, full stack | cycle about 49 s to about 24-25 s (speed-up specs, unapplied) | `speedup-bootdriver-spec.md` |
| Probe-only estimate | 18.1 s to about 7 s (cycle about 45 s to about 34 s) | `speedup-proberounds-spec.md` |
| Boot-driver baseline (per cycle) | probe714 about 45 s in-page + about 4.5 s reload, about 49 s total; `findMarker` stage-rebuild scan about 21 s/run; boot.js round loop 12.9-29.3 s | `speedup-bootdriver-spec.md` |
| Payload-silent round period `m` | about 100 ms (median 105 ms over 79 runs; 116 ms in analysed run; 88.5 ms in 18:09 run); `PROBE_OUTPUTS` is `[]` for probe714 | `speedup-bootdriver-spec.md` |
| Per-round costs | `POC_ERRNO` read about 45-80 ms; `POC_RESULT` POST about 36 ms each (84/159/251 posts per run); per-round stack re-capture about 15-20 ms (keep) | `speedup-bootdriver-spec.md` |
| Refuted suspects | (a) `setTimeout`/`setInterval`/`await new Promise` in boot.js: zero hits. (b) CAL phase about 0.3 s. Neither is a cost source | `speedup-bootdriver-spec.md` |
| Round count | `P714_ROUNDS=72` and `P714_CLOSE_PER_ROUND=690` are load-bearing; do not cap `POC_ROUNDS` | `speedup-bootdriver-spec.md` |
| Measured baseline (failed groom, `ready=0`, host.log 18:09:13-18:09:32, 2026-12-18) | R0 pivot to final `P714$` 18.08 s (72 rounds); R1 to R2 gap 3.703 s; R14 to R16 gap 6.677 s; empty rounds R32-R71 3.450 s / 39 = 88.5 ms; close-batch rounds R20-R31 about 118 ms; 680-dup round about 120 ms; run-to-run cycle 43-48 s | `speedup-proberounds-spec.md` |
| Probe-round read cost model | `read_chunk_size` 0x100 gives 16 384 ARW reads per 4 MB; about 0.19 ms per 256-byte read [INFERENCE from split]. Desktop scan: BigInt loop 62 ms vs u32 7 ms over 4 MB, byte-identical JSON | `speedup-proberounds-spec.md` |
| Probe sleeps | All sleeps total 160 ms on the failed-groom path (0.9% of 18.1 s). Verdict: do not touch. `wSleep` is dead (`'write'`/`'probe_fds'` never assigned) | `speedup-proberounds-spec.md` |
| Dup packing | `ROP_H=0x4000` (rop.js:2), `RESULT_OFF=0xc000` (boot.js:13), fixed overhead 38 qw, 5 qw per dup. Recommendation: do not change (about 120-360 ms gain). Denser 3-qw encoding is a console-only decision | `speedup-proberounds-spec.md` |
| `m` sample | 88 runs with at least 60 round boundaries: median of medians 98 ms; per-run medians 84 ms (18:09:13) to 134 ms (18:02:20). Price with `m`, not one run | `speedup-proberounds-spec.md` |

## Dead ends

- **User's Guide WebView for CVE-2024-44308.** JIT off (`WebAssembly` undefined). The self-calibrating 48-wide pool returned `victimIdx=-1` on console. The DFG `PutByVal` miscompile route cannot be used there. Future race-free entries must be non-JIT (WebCore/DOM or LLInt). (`CVE-2024-44308-PORT-STATUS.md`)
- **Fixing winner instability by knob values.** No knob value makes the low/variable winner stable at 43 in the b-chunk. Fill 256 gives 37/39, firstDup=14 and firstDup=17 both land low. (`winner-stabilize.md`)
- **Widening the stage scan span.** Span 128 gave `STAGE_SCAN tried=547 found=none`. (`winner-variance-fix.md`)
- **Tracking `early_winner`, changing `find_winner` (`arw.js:1245`).** Rejected in favour of the marker re-anchor. (`winner-variance-fix.md`)
- **Gigacage as a protection for WebCore objects.** Gigacage covers JSC buffers only, and it is off in Sony's tree. (`RELIABILITY-bmalloc-calibration.md`, `CVE-2024-44308-PORT-STATUS.md`)
- **CSSFontFace from IsoHeap.** Checked: it is FastMalloc, not IsoHeap. (`RELIABILITY-bmalloc-calibration.md`)
- **Eight n-day candidates at preimage or feature gate.** `a93904b977`, `934ecdc220`, `96ec73a1e5`, `87d203651d`, `e75354878c`, `eaa2b441ff`, `70753442a3`, `5549b3663c`. (`dump-hunt-mistral-webkit-nday.md`)
- **Relying on the six candidates in the shipped binary.** All are absent from the shipped binary per the scan. (`dump-hunt-webkit-nday-binary.md`)
- **Source-listed leads with no binary locator or no build target.** Node shadow-root UAF (bug 312712), DataList owner UAF (313521) and PNG ICC OOB (`USE(LCMS)`, likely N/A) are unadjudicated. ReadableStream (313706, 312357) and Navigation API (314944) files are absent from the 14.00 source baseline (N/A). WebAudio UAFs and the >4 GB `SharedBuffer` truncation are N/A (no WebAudio on this port; trigger impractical). (`dump-hunt-webkit-nday-binary.md`)
- **Raising the probe duplicate ceiling.** Not needed; 811 max per round vs 680 used. (`speedup-proberounds-spec.md`)
- **Changing the probe sleeps.** Payload spec concludes they are load-bearing. (`speedup-proberounds-spec.md`)
- **Replacing the marker-0 `findMarker` search with a span widen.** See winner dead-end above.
- **Re-using the `cleanup_marker` result with `marker_expected` null.** Always fails 23/23. (`fix-packed-cleanup-unsafe.md`)

## Open questions

- **Winner re-anchor and the strict check.** Does the `winner===early_winner` check at `arw.js:1296` fail under the `winner-variance-fix` re-anchor? Not decided by the sources. Unresolved.
- **Seat placement on console.** Does the `arw-v2.js` seat (`CALIB_S=80`) produce a stable victim? On-console A/B has no result. Unresolved.
- **Gigacage reservation size.** Exact size not determined. (`RELIABILITY-bmalloc-calibration.md`)
- **Heap free-list bucket struct.** Not determined. (`RELIABILITY-bmalloc-calibration.md`)
- **Whether any WebCore object is IsoHeap'd.** Only `CSSFontFace` was checked (not IsoHeap). (`RELIABILITY-bmalloc-calibration.md`)
- **Final winner index.** No final `WINNER idx=32` or `idx=37` observed in the logs. (`winner-stabilize.md`)
- **firstDup root cause.** Localstorage WAL DB is the strongest hypothesis (`localstorage-db-path.md`) but unproven.
- **localStorage legacy filename.** `https_manuals.playstation.net_0.localstorage` is unverified. (`localstorage-db-path.md`)
- **`Node::m_shadowIncludingRoot` UAF (bug 312712, `9414a9722a84`).** Lead, not adjudicated; function not mapped. (`dump-hunt-webkit-nday-binary.md`)
- **ShadowBlur, TypedArray.from, CSSSegmentedFontFace reachability.** Reachability in the JIT-off webview not verified. (`dump-hunt-webkit-nday-binary.md`)
- **Opus chain C1-C6.** Ranked by static reading; none tested on console. (`dump-hunt-opus-chain-rerank.md`)
- **Speed-up edit interaction.** Whether the boot-driver read ladder (EDIT 5) is measured before or after probe Edit A/D. Ordering note in `speedup-bootdriver-spec.md`; not decided.
- **`MAX_CAL_ATTEMPTS` retry effect.** Proposed, untested. (`fix-cal-chunk-boundary.md`)
- **Cleanup fix effect.** Proposed, untested. (`fix-packed-cleanup-unsafe.md`)
- **FTP exploitability.** Static only; candidate `<ORIGINDIR>` salted hash not guessable. (`webkit-ftp-delete-method.md`)
- **Fill-256 vs memory-footprint.** `fix-memory-footprint.md` predicts 256 carriers is safe for the ordinal; `winner-stabilize.md` measured fill 256 giving winner 30 in 37/39 b-chunk runs. Both recorded; the measured result is the later evidence and stands.

## Sources

The source files are in git history at `d2b502e` under `14.22/`: `git show d2b502e:14.22/<name>`. Older `HANDOFF.md` statements cited above are in `git show d2b502e:HANDOFF.md`.

- `CVE-2024-44308-PORT-STATUS.md`: Status of the CVE port from the User's Guide WebView: JIT-off dead end, JSC primitive results, Gigacage off, DFG miscompile details. Also kept live in `14.22/`; see the summary below.
- `RELIABILITY-bmalloc-calibration.md`: bmalloc chunk layout, line refcounts, usable span and bands, the computed seat placement, `arw-v2.js` landing notes.
- `winner-stabilize.md`: Winner-index measurements over a-chunk and b-chunk runs, fill and firstDup variants; implication for plan recovery.
- `winner-variance-fix.md`: Proposed `arw.js` edits to chunk candidates and marker re-anchor; rejected alternatives; unresolved `early_winner` check.
- `fix-cal-chunk-boundary.md`: The `INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY` verdict and the proposed retry (`MAX_CAL_ATTEMPTS = 6`).
- `fix-packed-cleanup-unsafe.md`: `cleanup_marker` failure 23/23 from `logs/host.log`, null `marker_expected` cause, proposed one-line fix.
- `fix-memory-footprint.md`: Carrier and stream-pair count reductions, observed winner index maxima, P731 note.
- `localstorage-db-path.md`: Static RE of the localStorage SQLite path, hash derivation, functions; `NEEDS-DATA` verdict.
- `webkit-ftp-delete-method.md`: FTP DELE/SIZE/CWD handlers and the missing jail prefix; static only.
- `dump-hunt-webkit-nday-binary.md`: Six n-day candidates with RVAs, all absent in the shipped binary; one unadjudicated lead.
- `dump-hunt-mistral-webkit-nday.md`: Static ranking of five candidates and eight rejections by preimage or feature gate.
- `dump-hunt-opus-chain-rerank.md`: Per-page-load success rates for firstDup 14 and 17, and chains C1-C6. Cites `fd17-reclaim-conversion-diagnosis.md`.
- `speedup-bootdriver-spec.md`: Measured boot-driver timings and five unapplied edits (findMarker cache, errno, POST, HTTP/1.1, read-chunk ladder).
- `speedup-proberounds-spec.md`: `payload.probe714.js` baseline, the stub replay showing the groom is byte-identical, edits A-G, and the cross-run round-period sample.

Also linked: `fd17-reclaim-conversion-diagnosis.md` (per-page-load firstDup rates, cited by the Opus rerank) and `FD17-calibration-robustness.md` (companion calibration notes in `14.22/`). Other 14.00 references that the sources cite (`MILESTONE-jit-enabled-14.00.md`, `finding-sweep-devices.md`) are not in this topic set and are not linked.

### CVE-2024-44308 port status (summary)

The port from the User's Guide WebView is dead: `WebAssembly` is undefined there, so JIT is off, and the self-calibrating pool gave `victimIdx=-1` on console. The JSC primitive works 23/23, but the corruption path never fired (`corrupt=0/256`). Future race-free entries must be non-JIT. Full detail is in `14.22/CVE-2024-44308-PORT-STATUS.md`.
