# PS5 14.00 Jailbreak — Session Handoff

**Date:** 2026-12-20 · **Status:** Full jailbreak + AniketosHEN working; FPKG in progress; hit-rate tuning ongoing.

---

## ⏩ UPDATE 2026-12-21 morning

- **p2heal2 verified:** Blue Prince launch → back out → relaunch works (unmount deadlock fixed).
- **License screen explained:** main profile `0x1336c9c7` has a real expired PS Plus entitlement for
  PPSA25009 (`entitlement4.db`, type 5, inactive 2026-06-15) that shadows the fake RIF. Second profile
  `0x1336c9c8` gets past license + mount and fails **CE-100008-9**:
  `self_pager_activate 2007 sceSblAuthMgrAuthHeader returned unexpected error 46`,
  `kern_get_self_auth_info error 46`, `sceSblACMgrGetFsSandboxType(...eboot.bin) failed 0x80020008`
  (`elfldr-bootstrap/klogtail/exec8_klog.txt.cumulative`). Next wall = **FSELF on no-TF**.
- **FSELF P3 (`KSTUFF_FSELF_P3`, uncommitted, design `14.22/fself-notf-14.00.md`):** always-armed poison of
  `auth sm sx` (kdata+0x20a4648). fself2: installs clean, handovers=0, Minecraft OK; Blue Prince **execs**
  (`EXEC /app0/eboot.bin ... native_game`) then the console livelocks ~3 s later (contenders spin on #GP
  while the holder sleeps in SAMU). Fix in progress: native sleep + native-unlock handoff → fself3.
- **🎉 BLUE PRINCE BOOTS (combo3, 2026-12-21 ~19:05):** root cause of the post-exec hard hang = fake-signed
  modules with SELF header word +8 = `0x10000101` (PS5Util.prx, fakelib/libSceAgc, libSceAgcDriver, libScePsml)
  taking the kernel XO (execute-only) load route. Fix `KSTUFF_FSELF_P3_NOXO` adds the FSELF PAID
  (0x3100000000000002) to the kernel no-XO PAID list (kdata+0x20a4690) under auth sm sx. Build
  `elfldr-bootstrap/kstuff_1400_combo3.elf` = fself8 diag + KlogKernel + PrxPath NOXO + P3Concurrency D1-D4
  and watchdog (uncommitted; patch `dist/swarm/Combo3.patch` vs 1b4e0d9, tree /tmp/kswarm/Combo3). klogk
  self-disabled on 14.00 (`msgbuf not found ... magic=0x63062 size=0x17fb8`; failing check unknown).
  Swarm docs: `14.22/swarm-{PrxPath,PkgDiff,P3Concurrency,KlogKernel,GameplayMounts}.md`.
- **🎉 FIRST fPKG BOOT ON 14.00 (fself5, 12:58):** Katamari (PPSA21906, backup PKG, main profile) booted with
  `kstuff_1400_fself5.elf` (P2 + FSELF P3, uncommitted in kstuff-ng/src). Klog: `first FSELF event`, trace shows
  verify swapped / loadable emulated / segment / block / multi emulated, `native=0 deny=0 last_fail=0x0`,
  `EXEC /app0/eboot.bin [user] ... native_game`. Log: `elfldr-bootstrap/klogtail/fself5launch_klog.txt.cumulative`.
  fself3/fself4 panics were most likely the stack-resident 0x6a0 header backup (moved to shared area in fself5)
  [INFERENCE]. Blue Prince on fself5 not yet tested.
- Outside reports: MotoSquid saw `a63e702` + AniketosHEN crash ShellUI ~6 s after Toolbox injection
  (`CE-108262-9`; `ceb9959` fine). Not yet reproduced here.

## ⏩ RESUME HERE (2026-12-21 night) — kstuff FPKG on 14.00

**State:** kstuff installs cleanly on 14.00 (no-TF build) and a backup PKG (Blue Prince PPSA25009,
plaintext `PPRPLAIN-NOAUTH`) **mounts and reaches launch**. Code: `mja00/kstuff-ng` `feat/14.00-no-tf`
@ `a63e702` (all pushed). Full log of the work: `14.22/swarm-synthesis-nondr.md` (+ `kstuff-rik-probe-result.md`).

**Next fire (after a cold boot):** `scripts/fire_kstuff.sh elfldr-bootstrap/kstuff_1400_p2heal2.elf p2heal2`
- Install log must show `DIAG FPKG P2 lock SblPfs:sx ... (armed per nmount)` (p2heal had a byte-swapped
  name check → P2 off; fixed a63e702, verified against the dump).
- Then: launch Blue Prince → expect license msg; back out → expect `DIAG P2 cleanup planted=1 emulated=1`,
  `life ... sbl_armed=0 kms_armed=0`; launch again → must reach the license msg, not freeze.
- Run a klog receiver + size guard during launches (unmount storms can write 400+ MB).

**Build:** `PS5_PAYLOAD_SDK=/tmp/ps5sdk/ps5-payload-sdk make FPKG_FW_14_PLUS=1 KSTUFF_KELF_NO_TF=1
KSTUFF_FPKG_P2=1 "FPKG_A53_LD=$PS5_PAYLOAD_SDK/bin/clang -fuse-ld=lld -Wl,--image-base=0"` (SDK v0.50 in /tmp
— re-download if /tmp was wiped; libsqlite3.a built from the cargo-registry sqlite amalgamation).

**Key facts learned:**
- Retail HV turns any CPL0 #DB and any guest DR write into #SX → all TF/DR-based kstuff is dead on 14.xx.
- Replacements: r0gdb kernel calls via int9 + ret into add_rsp_iret; KELF CR3 via savectx/resumectx;
  UELF gadgets return via jmp_int3 (#BP); FPKG hooks via sx lock-owner poisoning (#GP) + return hijack
  (verifyImage, get_xts/cmac_index, ClearKey, cleanup handshake); max_prot widening for remote mprotect.
- 14.00 .text == 14.22 only in the low entry region; upstream `14_00.h` is correct (earlier "fixes" reverted).
- KELF #GP entry shares TSS IST3 with r0gdb's int9 gate → no r0gdb kernel calls after H9 (pool frozen).
- A53 FPKG patch installs fine on 14.00.

**Open blockers:**
1. Verify p2heal2 (second-launch freeze fix, cc68dc8).
2. License: `SetEndTime() ret = 80e9000f` (ShellCore expiry check; likely a time-limited PS Plus RIF on an
   offline console). Plan in `14.22/npdrm-license-14.00.md`: emulate npdrm ioctls 0xC0204E0D/0E/16 at the
   int3 ioctl hook (integer-only crypto).
3. Not done on 14.00: FSELF (fake-signed eboots; verifyHeader), legacy fake-key fPKG (verifySuperBlock +
   crypt service), npdrm. Another dev is working on verifySuperBlock/crypto for 14.10.

## ⏩ SESSION UPDATE (2026-12-20 late) — details in `14.22/*.md`

**All public-code flags reverted to safe defaults (proven path byte-identical). Nothing committed.**

1. **Loader hit-rate (banked):** `FD17_FRESH=false` is correct — R9-free ~48% calibration vs R15-free
   ~10%. Already the default.
2. **Race-free entry CVE-2024-44308 — DEAD END from User's Guide.** Proven arbitrary R/W in jsc
   (23/23), full port built — but the WebView has **JIT DISABLED** (`WebAssembly` undefined on-console;
   self-calib victimIdx=-1). A DFG JIT bug can NEVER fire there. `USE_CVE_ENTRY=false`. Any future
   race-free entry MUST be non-JIT (WebCore/DOM/LLInt). See `14.22/CVE-2024-44308-PORT-STATUS.md`.
3. **kstuff FPKG — 4 verified offset fixes + real wall.** Fixed malloc (-0xbb430), mov_rax_cr3
   (-0x3edd51), syscall_after (-0x8f758a), syscall_before (-0x8f75ac) in `offsets/14_00.h` (rizin-
   verified; malloc was garbage = original H2a panic). STILL panics: real wall is the **first
   `run_in_kernel`** (r0gdb `int 9` kernel-exec), fails on 14.00's first use (works 10.x-13.x). NOT an
   offset. See `14.22/kstuff-offset-fixes-14.00.md`; captured `dumps/14.00/kernel_14.00.bin` (50MB
   real .data); diag builds `elfldr-bootstrap/kstuff_1400_{h2diag,kfdiag}.elf`.
4. **Reclaim conversion (ready=1→hit = 12%) root cause FOUND + fix staged.** Probabilistic
   (p24/tbB/c2 don't predict it); `slot=-1` = kfake run never forms because at firstDup!=14 the tail
   (d9b/R9 donors) and readback (d15b) need donors at different times but the groom frees once. Fix:
   `FD17_DUAL_DONOR` (default-off) adds a 2nd GPU-shm donor (shm3Fd) freed before d15b, fully gated
   (proven path byte-identical off). NOT yet A/B'd. **Next: loader up → `FD17_DUAL_DONOR=true`, drive
   a batch, compare P756F `ok=1` + new P756# `dualDonor=1` marker.** See
   `14.22/fd17-reclaim-conversion-diagnosis.md`.

5. **kstuff wall localized: kernel-mode #DB, not int9 (RIK probe).** int9 → kernel RIP/RSP works
   on 14.00 (RIK1 OK); the TF single-step #DB never returns (RIK2 panics). [INFERENCE] HV swallows
   guest #DB (NMI-emulation path). All TF-based r0gdb (rdmsr/wrmsr/trace/kfncall) must move to
   int9 + kernel ROP; kstuff runtime int1 hooks are suspect too. See `14.22/kstuff-rik-probe-result.md`.
   Fire 2: ROP return to user + kernel GS via set_user_gsbase WORK; kernel malloc on the IST stack
   panics. Fire 3: a 14.22-address leaf call panicked → **14.00 .text ≠ 14.22 above the entry
   region**; the earlier 4 "offset fixes" were wrong and are reverted (upstream 14_00.h is right).
   Fire 4: kernel malloc via int9+ret chain WORKS. r0gdb ported to ROP for fw>=14.00 (kfncall,
   read_cr3 via savectx). Fire 5 full chain reached H9 (runtime IDT hooks installed) then panicked.
   **Next: fire `elfldr-bootstrap/kstuff_1400_rop2.elf`** (H10-H16 markers around hook go-live) with
   `scripts/fire_kstuff.sh`. rop2b reached H12 and died on the first hooked syscall: KELF's own trap
   path TF-steps CR3 reads/writes. Ported to savectx/resumectx (`KSTUFF_KELF_NO_TF=1`).
   notf2: hooks work without TF (getppid kekcall round trip OK). But every other hook uses kernel DR
   breakpoints (#DB) → background mprotect etc. panic. **Next: `scripts/fire_kstuff.sh
   elfldr-bootstrap/kstuff_1400_safe.elf safe`** (kekcall + ShellCore patches only). safe reached all 35
   ShellCore patches then died in the fpkg hook installer; swarm fixes in. **Next:
   `scripts/fire_kstuff.sh elfldr-bootstrap/kstuff_1400_safe2.elf safe2`.** Plan + HV #SX finding:
   `14.22/swarm-synthesis-nondr.md`.

**kstuff 14.00 work is tracked publicly:** https://github.com/mja00/kstuff-ng branch
`feat/14.00-no-tf` (fork of EchoStretch/kstuff-ng; local remote `mja00` in `kstuff-ng/src`).

**Uncommitted (no-commit rule):** 4 offset fixes + diag markers in `kstuff-ng/src`; `FD17_DUAL_DONOR`
code in `payload.probe757.js` + `index.html` flag (default-off); CVE port files (all
`USE_CVE_ENTRY`-gated off); `14.22/*.md` findings; `galberik-userland/drive_loader.py`.

---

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
