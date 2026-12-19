# Recent-work audit — 2026-12-18

## Baselines and scope

- Parent repository: `ps5-exploration`, HEAD `d8808ff`.
- Nested repository: `galberik-userland`, HEAD `6f6daf2`.
- Audited tracked uncommitted changes, nested commits `d197955..6f6daf2`, latest parent commit `d8808ff`, and directly affected callers and documentation.
- The audit was read-only. This report is the only file created.
- No live console, exploit, server, or external network action was run.

## Verdict

**Do not run the current F7 bench or interpret its hit/miss output yet.** The active probe is forced leak-only, host arming has no target, the driver expects different beacons, and an “inert” stub actually enables another pivot experiment. Syntax checks are green; the experiment contracts are not.

Effort and risk below describe the fix. “Introduced” means the issue came from the recent diff or commits; “mixed” means recent work added to a pre-existing issue in touched code.

## Primary findings

| # | Finding | Impact | Effort / risk | Confidence | Evidence |
|---|---|---|---|---|---|
| 1 | **Correctness — armed F7 control plane is disconnected** (introduced) | As checked in, ARM has no effect, `DOFIRE` is permanently false, and the driver cannot recognize active-probe hits. Its “ARMED” and hit/miss reporting is invalid. | M / high | High | `galberik-userland/host.py:101`, `galberik-userland/document/en/ps5/src/poc/dce_cap62.js:44-49`, `galberik-userland/document/en/ps5/src/native/boot.js:282`, `galberik-userland/drive_f7.py:29,226-237`; active beacons are `HITGATE`/`ROOT` at `dce_cap62.js:621,638`. |
| 2 | **Safety — empty `poc_step` enables a real pivot loop** (introduced) | Leak-only loads still enter the five-iteration `getpid` pivot experiment, with crash and result-contamination risk. | S / medium | High | The supposedly inert stub is `galberik-userland/document/en/ps5/src/poc/dce_cap62.js:545-547`; `boot.js:518` checks only `typeof`, and `boot.js:541` executes the real pivot. |
| 3 | **Correctness — Lua F7 probe cannot produce a valid fire result** (introduced) | `kev` is a table, but the fire loop passes it where a numeric event pointer is required, causing a Lua type error before the oracle. Trigger documentation also conflicts, and `closed` is write-only so close/add overlap is not enforced. | M / high | High | `lua-probes/archive/f7_fire.lua:89-92,127,146,165,212`; header says `EV_ENABLE` at `:12`, code uses `EV_DELETE` at `:212`. Contradictory conclusions: `14.22/finding-f7-knote-fire-dead.md:154-168` versus `14.22/finding7-gate1-reclaim.md:351-353`. |
| 4 | **Research validity — cap-62 oracle contract is internally contradictory** | Current sources variously define SET as return `22` or `0`; one document says sc636 is uncorroborated. ROOT and negative cap-62 beacons are therefore not trustworthy until the actual syscall and return convention are established. | M / high | High that the contract is inconsistent; semantics unresolved | `galberik-userland/document/en/ps5/src/core.js:152`, adjacent contradictory comments and verdict at `galberik-userland/document/en/ps5/src/poc/dce_cap62.js:632-638`, and `14.22/finding-f7-firewrite.md:217-224`. |
| 5 | **Security/reliability — PPPoE UDP trigger is unauthenticated and fails open** (introduced) | Any host that can reach the port can release the root injector early or supply fake read-back data. Timeout also fires without the intended signal, outside the planned overflow window. Practical exposure depends on LAN/PPP reachability. | S / low | High on code; medium on exposure | `galberik-userland/pppoe/leak.py:677,686-689,702,745-760`. |
| 6 | **Security — HTTP path confinement is bypassable** (mixed) | Raw prefix checks run before path normalization, allowing blocked dump/config/`.git` content to be reached. The new custom probe handler also joins an unnormalized path and can escape `ROOT`. A local, non-network probe confirmed both behaviors. | S / low | High | `galberik-userland/host.py:77-92`. The prefix check is pre-existing; the custom handler is introduced. |
| 7 | **Correctness — bench observations and arming fail open** (introduced) | On I/O errors, stale screenshots/logs can be treated as fresh; arm-write failures are silent; exceptional exit can leave stale arm state. This permits false verdicts or navigation based on stale state. | S–M / medium | High | `galberik-userland/drive_f7.py:34-39,68-89,111-124,241`. |
| 8 | **Telemetry — panic-locus beacons are not guaranteed** (introduced) | `beacon_sync` swallows transport errors and ignores HTTP status, while the trigger proceeds anyway. The currently inactive `payload.js` also has a malformed one-argument beacon that loses its `open_fd` diagnostic. | S / low | High | `galberik-userland/document/en/ps5/src/webkit/arw.js:1472-1500`, `galberik-userland/document/en/ps5/src/native/boot.js:467-469`, `galberik-userland/document/en/ps5/src/poc/payload.js:83`. |

## Lower-priority findings

| # | Finding | Impact | Effort / risk | Confidence | Evidence |
|---|---|---|---|---|---|
| 9 | **HAMMER-GUARD fails open and can stall automation** (introduced) | Storage errors silently disable the guard. A sub-10-second intentional reload returns before `arw_main`, emits no verdict, and leaves the driver waiting. [INFERENCE] Whether normal driver timing hits this depends on navigation latency. | S / medium | High on code; medium on timing | `galberik-userland/document/en/ps5/src/main.js:103-112`, `galberik-userland/drive_f7.py:128-143`. |
| 10 | **Payload sources and fallbacks have drifted** (introduced) | Edits to tracked `payload.js` do not affect the active chain, which hardcodes `dce_cap62.js`. Three probes document a deleted fallback file. | S / low | High | `galberik-userland/document/en/ps5/src/native/boot.js:282`; `poc/dce_leak.js:19`, `poc/dce_race.js:12`, `poc/dce_shakedown.js:11`. |
| 11 | **Recent docs still present closed work as open** | The HV document’s top says NPT validation is complete, while its OPEN/Next steps request the same audit again. A collaboration note still requests a 14.00 kernel dump despite the explicit project rule against asking for one. | S / low | High | `14.22/finding-hv-nptxo-no-cpl-check.md:3-10,56-74`, `14.22/collab-notes-14.00.md:81`. |

## Considered and rejected

- **Equal 14.00 string/dash calibration indices:** rejected as a standalone finding. The branches are distinguished by hit type, and 14.10 already uses equal values.
- **`table_shift` formula:** the new constants remain unverified against hardware; this is not confirmed defective.
- **Result-region overlap:** `RESULT_OFF2`/`RESULT_OFF3` at `0x15000`/`0x16000` remain below `HEAP_OFFSET` at `0x18000`; no overlap finding was confirmed.
- **NOWAKE batch gating:** the reviewed `poc_run2`/`poc_run3` early-return paths did not produce a confirmed finding.

## Verification performed

| Check | Result |
|---|---|
| `node --check` on all 9 changed JavaScript files | Passed |
| `poc/lint.sh dce_cap62.js` and `poc/lint.sh payload.js` | Passed syntax and global-collision checks |
| `ruff check --no-cache galberik-userland/host.py galberik-userland/drive_f7.py galberik-userland/pppoe/leak.py` | Passed |
| `python3 -B galberik-userland/pppoe/leak.py --selftest` | 36/36 checks passed |
| `bash -n galberik-userland/pppoe/serve_ppp.sh galberik-userland/pppoe/fire_n1.sh` | Passed |
| `luac -p lua-probes/archive/f7_fire.lua` | Passed under Lua 5.5.1; Lua 5.1 validator unavailable |
| Parent and nested `git diff --check` | Passed |
| Local, non-network HTTP path-confinement probe | Confirmed finding 6 |

These checks establish syntax and whitespace validity only; they do not invalidate the logic and experiment-contract findings above.

## Not audited

- Older untracked probe and checkpoint variants.
- Earlier parent-commit contents beyond the stated scope.
- Independent binary re-derivation of the new kernel and hypervisor documentation.
- Live firmware behavior.
- Hardware validation of the 14.00 calibration and `table_shift` constants.

## Recommended order

1. **Findings 1–2:** establish one active probe with an explicit ARM/DOFIRE/verdict contract; remove or explicitly gate the branch experiment.
2. **Findings 3–4:** repair the Lua event pointer and resolve trigger/oracle semantics before interpreting any result.
3. **Findings 5–8:** harden network boundaries and fail-open automation.
4. **Findings 9–11:** clean up after behavior is stable.

Further grooming/reclaim work should wait for **findings 1–4**; otherwise it measures a disabled or wrong path.

## Implementation-plan candidates

Suggested initial plan set: findings **1–5**. No implementation plans have been authored; selection remains pending.
