# PS5 14.00 Jailbreak — Session Handoff

**Date:** 2026-12-20 · **Status:** Full jailbreak + AniketosHEN working; FPKG in progress; hit-rate tuning ongoing.

> Read `CLAUDE.md` first: **no 14.00 kernel dumps/sprx exist to request — everything is dumped from the console itself.** Static RE uses `14.22/kernel.elf` as a proxy (`.text`-identical to 14.00, but **`.data`/offsets differ** — 38/78 core offsets changed).

---

## TL;DR — what works right now

The full chain lands on 14.00 and has been reproduced multiple times:

```
WebKit (User's Guide) → kernel R/W (GPU-DMA) → root → ★Debug Settings
  → jitshm code-exec → ELF loader → elfldr daemon :9021 → AniketosHEN (Toolbox :9048)
```

- **Homebrew works** via AniketosHEN (app-jailbreak / FSELF).
- **FPKG does NOT work yet** (kstuff crashes — see below, actively being fixed).
- **No reboot persistence** (re-run the WebKit exploit each boot).

---

## Hardware / network map

| What | Address | Notes |
|---|---|---|
| PS5 console | `192.168.48.93` | **SLIM**, firmware **14.00** (`fw=0x14000039`) |
| Host PC (this machine) | `192.168.48.64` | runs `host.py` (serves exploit over TLS :443) |
| Pad Pi (drives console) | `pi-zero-w.local` | USB-gadget DualShock; `ps5nav` tool; **USB-powered by console** (reboots with it) |
| HDMI capture | `192.168.48.52:8090/snapshot.jpg` | brightness ~2=rest/black, ~20+=awake |
| Fake DNS | `manuals.playstation.net → 192.168.48.64` | host.py answers DNS :53 + serves the probe |
| UFW | only **:9099** open to console | payload callbacks must use 9099 (kdump/klog/dbnuke all retargeted to it) |

**Driving the console:** `~/.local/share/ps5ocr/venv/bin/ps5nav` (skill `ps5nav-console-control`). `goto home`, `goto guide-open`. Reboot via Control Center: PS → Down → Left (wraps to Power) → Restart. **NEVER "Turn Off"** remotely unless user will physically power on (WAKEUP only wakes from rest, not off).

---

## Running the exploit (operator = user drives the pad; agent reads `host.log`)

1. `host.py` must be running (user starts it, needs sudo for :443/:53). Serves `HTTP/1.0` (keep-alive OFF — critical, see firstDup note).
2. User launches **User's Guide** on console → accepts cert ("Yes/Display") → probe auto-runs.
3. Reload for fresh attempts: **circle → cross** (fresh WebContent, avoids OOM). NOT triangle (reuses process → OOM → `CE-108262-9`).
4. Agent watches `galberik-userland/logs/host.log` for beacons.
5. On a hit → loader opens **:9021**. Send payloads with:
   `elfldr-bootstrap/send-payload.sh <file.elf> -i 192.168.48.93`

**Bring up AniketosHEN** (once :9021 is open):
```
send-payload.sh elfldr-bootstrap/daemon_1400.elf -i 192.168.48.93   # Toolbox → :9048
send-payload.sh elfldr-bootstrap/util_1400.elf   -i 192.168.48.93   # utilities/cheats
```
(MotoSquid also has `bootstrapper_singlesend_1400.elf` = one-send whole stack.)

---

## Current active probe + reliability flags

**Active:** `payload.probe757.js` (index.html:304) — MotoSquid's clean probe757 base + our fd17 fixes.
`arw.js` / `boot.js` are MotoSquid's **proven RCE harness** — see the hard lesson below.

Flags in `galberik-userland/document/en/ps5/index.html`:
| Flag | Value | Meaning |
|---|---|---|
| `window.USE_ARW_V2` | `false` | computed-calibration experiment — **made it worse on-console, keep false** |
| `window.P756_WIDEN_SCAN` | `true` | dense candidate band (recovers off-grid hits) |
| `window.FD17_FRESH` | `true` | moves R15 donor free between d15a/d15b → staleness 0 (stale-donor fix) |
| `FD17_REALIGN` (probe757) | on | dup constants realigned to measured firstDup (82=96−firstDup etc.) |
| basePath override | **gated to firstDup=14** | was hardcoding an fd14 probe at firstDup=17, masking hits |

Last two commits (`257325d`, `d1332cb`) applied FD17_FRESH + basePath gate. **These were applied but NOT yet A/B-verified on-console** — user suspected they may have hurt ready-rate OR it was a bad boot heap. **First task next session: pull before/after ready+hit counts from host.log to confirm.**

---

## ⚠️ THE firstDup=17 SAGA (read before touching the groom)

**The single biggest time-sink of the project. Understand it before "fixing" anything.**

- `firstDup` = the fd number of the first dup in the groom. **Governs the fd-table UAF geometry.**
- **firstDup=14** = MotoSquid's console state → all his constants are perfectly tuned → hits land reliably.
- **firstDup=17** = our console's current persistent state → the fd-table geometry is shifted +3 → the fd14-tuned groom misses → low hit rate.
- It is **100% deterministic** (not random per-run): in logs, probe714→always 14, probe757→always 17, 233 runs zero variance.
- It **survives cold boots, Safe Mode rebuild, and browser-pkg removal.**

**Root cause (strong but UNPROVEN):** a localStorage SQLite WAL DB (`localstorage.sqlite3` + `-wal` + `-shm` = 3 fds) opened at WebProcess startup. We added it via a localStorage carrier-sweep commit, removed the *code*, but the *DB file persists on disk*. See `14.22/FIRSTDUP-ROOT-CAUSE-*.md`.

**DB nuke attempted and FAILED:** `dbnuke_payload.elf` recursive-walked `/mnt/sandbox` → `seen=0 deleted=0`. The nullfs **overlay blocks readdir enumeration** (only exact-name stat/unlink cross it), and exact-name SIZE probes at every known webkit anchor returned ENOENT. **The DB location is unconfirmed/unfindable so far.** Possibly ZigZagBoi1's "random fat-boot state" instead.

**IMPORTANT:** the exploit **works fine at firstDup=17** (we brought up full AniketosHEN at 17 multiple times) — it's just a lower hit rate. Don't block on firstDup; the fd17 groom fixes (FD17_FRESH, realign, widen-scan, basePath gate) are the pragmatic path.

### The hard lesson (cost ~a full day)
**Our accumulated modifications to MotoSquid's proven probe/harness BROKE the reclaim.** firstDup=17 "couldn't hit" until we reverted probe757 to MotoSquid's **exact unmodified code** — then it hit immediately and brought up AniketosHEN. **When reliability regresses: diff against MotoSquid/ZigZag pristine and A/B, do NOT pile on more code.** Every groom change must be reversible + default-off until on-console verified.

### fd17 failure modes (from mistral swarm, `14.22/fd17-hitrate-*.md`)
- Calibration (`ready=1`) rate ~47%. The `CAL_TARGET_CHUNK_BOUNDARY` is a **true negative** (don't relax it → panic).
- `ready=1 → hit` losses are: **stale-donor (high p24)** runs [→ FD17_FRESH fixes] + **basePath fd14 masking** [→ gated]. The `tbB=-1` rows were mostly `ready=0` artifacts.
- Reclaim wins have **low p24** (fresh donor page); fails have high p24 (stale/scattered).

---

## FPKG / kstuff-ng — IN PROGRESS (big win this session)

**Goal: FPKG (fake package / .pkg backup install) on 14.00.** Homebrew already works; this adds pirated/backup game install.

- Built `kstuff_1400.elf` from EchoStretch/kstuff-ng source with **`FPKG_FW_14_PLUS=1`** (unlocks 14.00/14.10 FPKG ceiling past stock's 13.60). Needed: SQLite 3.46.1 cross-compiled for PS5, local `yasm` 1.3.0, `ld.lld` with `--image-base=0` for the A53 aarch64 blob. Source + build notes committed.
- **Blind fire PANICS the console** (user confirmed). So we built a **klog diagnostic**: `klogtail.elf` (pure `sysctl kern.msgbuf` streamer, **cannot panic**) → `recv_klog.py` on :9099 (cumulative capture).

### Progress bisecting the crash (all via klog):
```
resume gate ✓ → r0gdb_init ✓ → kekcall ✓ → shellcore n=35 ✓
  → TSS read ✓ → IDT int1/int3/int13 ✓ → fwver ✓
  → [ORIGINAL ASYNC PANIC HERE]
```
**ROOT CAUSE FOUND + FIX CONFIRMED:** r0gdb's `copyout` leaves the kernel pipe with `cnt=0x40000000` and its buffer pointer at the last kernel address read → a later kernel callout dereferences it → **async panic** (fault point ≠ bug point, which is why it was hard). **Fix: reset the pipe (`cnt=0`, what copyin does) after each copyout.** Proven by bisect Variant A (do-nothing heartbeat survived 3s) + Variant B (full copyout seq + pipe reset survived) + full chain showing `H1 past-fwver (pipe fix held)`.

**Fix committed** in the `kstuff-ng/src` sub-submodule (`src/core_main.c`, the `r0gdb_rpipe` reset after copyouts). Commit `61c36f7`.

### NEW WALL (next task):
Full chain now reaches **`H2 kmalloc loop start`** then silence = crash is in the **`r0gdb_kmalloc` loop** (384 kallocs → first real kernel-code-exec / likely triggers r0gdb's IDT-handler install). `kstuff_1400_heavy.elf` has H1–H5 markers. **Next: instrument inside the kmalloc loop** (first call vs r0gdb_setup trigger) to pinpoint the next bad 14.00 offset.

### Offline verification done:
- `event_head` = NULL ✓ (correct). phase3/4 callbacks = valid CFI thunks ✓.
- FPKG pre-validates targets with memcmp → simple wrong offsets **bail gracefully, don't panic**. So remaining crashes are kernel-exec-path offsets, not table offsets.
- **A53 path** (SDBGP to ARM security coprocessor) is the eventual FPKG-install mechanism and is the scary unverifiable part — but we're not there yet; the current wall is r0gdb_kmalloc. A53 RE material is in `~/Downloads/Telegram Desktop/` (DrSenior 13.60 package, named A53 ELF) — copied to `kstuff-swarm/a53-material/`.

**kstuff builds staged** (`elfldr-bootstrap/`): `kstuff_1400.elf` (clean), `_diag`, `_varA`, `_varB`, `_fixed`, `_heavy` (current diag).

---

## What we've dumped (`dumps/14.00/`, 298 MB, gitignored)

- **318 decrypted 14.00 system modules** (`/system/common/lib`) — ftpsrv reads them decrypted (kernel self-decrypt path as root). `1400-sprx.zip`.
- **Full WebKit stack** (`/system_ex/common_ex/lib`): `libSceNKWebKit.sprx` (60MB, WebKit 605.1.15 / bmalloc), `libSceJsc.sprx` (13MB, JSC), `NKWebProcess.self`, + bundle/requirements. **This is the RE target for making calibration deterministic.**
- `kernel_14.00.bin` (partial — our kdump hit XOM `.text`; only metadata + partial data). Live `text_base=0xffffffff96e70000` (slide `0x16c60000`) captured. **`.text` is execute-only on 14.00 — can't copyout it.**
- `gpu-net/` (GPU driver + net userland), `sysinfo/`.

**kernel dumper v2** (`kdump/`, DUMP-KERNEL.sh) is panic-safe (4KB chunks, DATA region) but untested post-rebuild.

---

## Repos (all pushed, signed as mja00)

| Repo | HEAD | Remote |
|---|---|---|
| parent `ps5-research-shit` (this folder) | `d1332cb` | github.com/mja00/ps5-research-shit (private) |
| `galberik-userland` submodule | `257325d` | github.com/mja00/galberik-userland (public) + gitea |
| `kstuff-ng/src` sub-submodule | `61c36f7` | (local, pipe fix + diag) |

**COMMIT IDENTITY:** use `mja00 <me@mja00.dev>` (global config, GPG auto-signs). **NEVER** `git -c user.name=agent` — that produced 5 unverified commits earlier that had to be rebased+re-signed. Prefer the eval `commit.draft()` helper or plain `git commit` (inherits global).

Repo `.git` is ~1.8GB locally (old Ghidra DBs in history); remote is a clean orphan so pushes stay lean. Don't rewrite history unless asked.

---

## Immediate next steps (priority order)

1. **Verify the fd17 hit-rate fixes** — pull ready/hit counts from host.log before vs after `257325d`. If regressed, A/B each flag (FD17_FRESH, basePath gate) by toggling. User wasn't sure if it helped or was a bad boot.
2. **FPKG: instrument the r0gdb_kmalloc loop** — build a diag that logs first kmalloc / r0gdb_setup entry, fire on next loader, find the next bad 14.00 offset. Pipe fix is confirmed; keep going down the chain.
3. **(optional) firstDup=14 permanent cure** — if the DB can be located (needs a non-readdir enumeration method, or find the app-set `<ROOT>` via IPC trace), nuking it returns the console to the reliable firstDup=14 regime forever.

## Key skills to re-read
`ps5nav-console-control`, `ps5-lua-loader-*` (methodology), `ps5-kernel-*` (RE), `curl-pipe-sh-installer-audit`. Session memory: this folder's `14.22/*.md` findings docs.

## Collaborators (verify claims, don't blind-trust)
- **MotoSquid** (github.com/MotoSquid/PS5-14.00-Debug-Menu) — our probe/harness base; got AniketosHEN + :9021 working first; credits mja00 for the jitshm JIT path.
- **ZigZagBoi1/V14.00-v14.23-Research** — firstDup/fat-console calibration insight.
- **xS3Cx/AniketosHEN** — the HEN. **EchoStretch/kstuff-ng + ps5-payload-dev** — FPKG/elfldr/SDK.
