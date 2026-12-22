# PS5 14.00 Jailbreak: Session Handoff

**Updated:** 2026-12-21. Current state only. Background is in the topic docs indexed by
[`14.22/README.md`](14.22/README.md); the previous long handoff is `git show d2b502e:HANDOFF.md`.

> No 14.00 kernel dumps or sprx exist to request: everything is dumped from the console itself.
> Static RE uses `14.22/kernel.elf` as a proxy. 14.00 `.text` matches 14.22 **only in the low entry
> region**, and `.data` offsets differ, so check anything above the entry region against
> `dumps/14.00/kernel_14.00.bin` (live `.data`) or on-console.

## What works

```
WebKit (User's Guide) → kernel R/W (GPU-DMA) → root → Debug Settings
  → jitshm code-exec → ELF loader → elfldr :9021 → AniketosHEN (Toolbox :9048)
```

- Homebrew works through AniketosHEN.
- fPKG backups boot with development kstuff builds: Katamari (PPSA21906) on `fself5`, Blue Prince (PPSA25009) on `combo3`.
- Blue Prince launch → back out → relaunch works (`p2heal2`, unmount deadlock fixed).
- No reboot persistence: re-run the WebKit exploit each boot.

## kstuff / FPKG on 14.00

**Code:** `kstuff-ng/src`, branch `feat/14.00-no-tf` at `1b4e0d9`, public at github.com/mja00/kstuff-ng
(local remote `mja00`). `src/main.c` has uncommitted changes.

**Latest documented build:** `elfldr-bootstrap/kstuff_1400_combo3.elf` = fself8 diag + KlogKernel +
PrxPath NOXO + P3Concurrency D1-D4 and watchdog. Patch: `dist/swarm/Combo3.patch` against `1b4e0d9`.

**Fire (after a cold boot):** `scripts/fire_kstuff.sh <elf> <tag>`. Run a klog receiver with a size guard
during launches; unmount storms can write 400+ MB.

**Build:**
```
PS5_PAYLOAD_SDK=/tmp/ps5sdk/ps5-payload-sdk make FPKG_FW_14_PLUS=1 KSTUFF_KELF_NO_TF=1 \
  KSTUFF_FPKG_P2=1 "FPKG_A53_LD=$PS5_PAYLOAD_SDK/bin/clang -fuse-ld=lld -Wl,--image-base=0"
```
This is the P2 build. FSELF adds `KSTUFF_FSELF_P3=1`; `KSTUFF_FSELF_P3_NOXO` is not in the submodule's Makefile
and comes with `Combo3.patch`. SDK v0.50 lives in `/tmp`, so
re-download it if wiped; `libsqlite3.a` is built from the cargo-registry sqlite amalgamation.

**Facts that shape the design:**
- The retail HV turns any CPL0 #DB and any guest DR write into #SX, so all TF/DR-based kstuff is dead on 14.xx.
- Replacements: r0gdb kernel calls via int9 + ret into `add_rsp_iret`; KELF CR3 via savectx/resumectx; UELF
  gadgets return via `jmp_int3` (#BP); FPKG hooks via sx lock-owner poisoning (#GP) + return hijack.
- The KELF #GP entry shares TSS IST3 with r0gdb's int9 gate, so no r0gdb kernel calls after H9 (pool frozen).
- Upstream `14_00.h` is correct. Our four earlier "offset fixes" were wrong and are reverted.
- FSELF P3 is an always-armed poison of `auth sm sx` (kdata+0x20a4648).
- Post-exec hard hang: fake-signed modules with SELF header word +8 = `0x10000101` take the kernel XO
  (execute-only) load route. `KSTUFF_FSELF_P3_NOXO` adds the FSELF PAID (0x3100000000000002) to the no-XO PAID
  list (kdata+0x20a4690) under `auth sm sx`.
- The A53 FPKG patch installs fine on 14.00.

**Open:**
1. klogk: `kern.msgbuf` is Sony's PRIVLOG ring, not FreeBSD's msgbufp. `combo6` writes to it but has no recorded
   console result yet. See [`swarm-KlogKernel.md`](14.22/swarm-KlogKernel.md).
2. License: a real expired PS Plus entitlement for PPSA25009 on the main profile shadows the fake RIF
   (`SetEndTime() ret = 80e9000f`). A second profile gets past it. Plan: [`npdrm-license-14.00.md`](14.22/npdrm-license-14.00.md).
3. Not done: legacy fake-key fPKG (verifySuperBlock + crypt service) and npdrm.
4. MotoSquid reports `a63e702` + AniketosHEN crashes ShellUI ~6 s after Toolbox injection (`CE-108262-9`;
   `ceb9959` is fine). Not reproduced here.

Details: [`kstuff-fpkg-fself.md`](14.22/kstuff-fpkg-fself.md), [`fself-notf-14.00.md`](14.22/fself-notf-14.00.md),
[`swarm-synthesis-nondr.md`](14.22/swarm-synthesis-nondr.md).

## Loader hit rate

`galberik-userland/document/en/ps5/index.html` currently loads **`payload.probe750.js`**:

| Flag | Value | Meaning |
|---|---|---|
| `USE_ARW_V2` | `false` | computed calibration; worse on-console |
| `P756_WIDEN_SCAN` | `true` | dense candidate band |
| `FD17_FRESH` | `false` | R9-free ~48% calibration vs R15-free ~10% |
| `FD17_DUAL_DONOR` | `false` | second donor experiment |
| `USE_CVE_ENTRY` | `false` | CVE-2024-44308 cannot fire: JIT is disabled in the User's Guide |

- `arw.js` and `boot.js` are MotoSquid's proven RCE harness. **When reliability regresses, diff against pristine
  MotoSquid and A/B; do not pile on code.** Our own edits once broke the reclaim for a full day. Keep every
  groom change reversible and off by default until verified on-console.
- The exploit works at firstDup=17, just less often. `1eef61d` forces firstDup=14 in probe750 through appcache fd closes.
- `CAL_TARGET_CHUNK_BOUNDARY` is a true negative. Relaxing it panics the console.

Details: [`firstdup17-hitrate.md`](14.22/firstdup17-hitrate.md), [`webkit-calibration.md`](14.22/webkit-calibration.md).

## Running the exploit

The operator drives the pad; the agent reads `galberik-userland/logs/host.log`.

1. The user starts `host.py` (needs sudo for :443 and :53). It serves `HTTP/1.0`; keep-alive must stay off.
2. Open **User's Guide**, accept the certificate, and the probe runs by itself.
3. To retry, press **circle → cross** for a fresh WebContent. Not triangle: it reuses the process and OOMs (`CE-108262-9`).
4. A hit opens the loader on **:9021**. Then bring up AniketosHEN:

```
elfldr-bootstrap/send-payload.sh elfldr-bootstrap/daemon_1400.elf -i 192.168.48.93   # Toolbox :9048
elfldr-bootstrap/send-payload.sh elfldr-bootstrap/util_1400.elf   -i 192.168.48.93   # utilities/cheats
```

## Hardware and network

| What | Address | Notes |
|---|---|---|
| PS5 | `192.168.48.93` | Slim, firmware 14.00 (`fw=0x14000039`) |
| Host PC | `192.168.48.64` | runs `host.py` |
| Pad Pi | `pi-zero-w.local` | USB-gadget DualShock, powered by the console and reboots with it |
| HDMI capture | `192.168.48.52:8090/snapshot.jpg` | brightness ~2 = rest/black, ~20+ = awake |
| Fake DNS | `manuals.playstation.net → 192.168.48.64` | served by `host.py` |
| UFW | only **:9099** open to the console | payload callbacks must use 9099 |

Drive the console with `ps5nav` (skill `ps5nav-console-control`). Restart through Control Center: PS → Down →
Left → Restart. **Never "Turn Off" remotely**: WAKEUP only works from rest mode.

## Dumps (`dumps/14.00/`, gitignored)

- 318 decrypted modules from `/system/common/lib`, plus the WebKit stack from `/system_ex/common_ex/lib`.
- `kernel_14.00.bin`: 50 MB of live kernel `.data`. `.text` is execute-only on 14.00 and cannot be copied out.

## Git

- Commit as the global `mja00` identity, which GPG-signs. **Never** use `git -c user.name=...`; that produced
  unverified commits that had to be redone.
- Local `.git` is large (old Ghidra databases). Do not rewrite history unless asked.

## Collaborators (verify claims)

- **MotoSquid** (`MotoSquid/PS5-14.00-Debug-Menu`): our probe and harness base.
- **ZigZagBoi1** (`V14.00-v14.23-Research`): firstDup and calibration insight.
- **xS3Cx/AniketosHEN**: the HEN. **EchoStretch/kstuff-ng** and **ps5-payload-dev**: FPKG, elfldr, SDK.
