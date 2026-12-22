# JIT, elfldr and AniketosHEN bring-up

This covers the path from the WebKit exploit to kernel read/write, credential and debug-menu flags, JIT code execution (M5), the elfldr ELF loader, and loading AniketosHEN on PS5 14.00. The on-console milestone of 2026-12-19 shows AniketosHEN online on 14.00, which supersedes the earlier static verdict that it would be blocked there. Kernel read/write, root, JIT code execution (jitshm) and the elfldr daemon are confirmed on console. Nothing survives a reboot; the WebKit exploit reruns each boot. Still open: the process-hijack and persistence steps (static only), and 14.10 injection (unproven).

## Status

| Finding / approach | Status | Reason |
|---|---|---|
| Kernel read/write via fd fake-slot primitives (probe714/722) | confirmed on console | Beacons `P714K readMatch=1`, `P714RB match=1` in the success chain. |
| Root (uid 0) and debug-menu flags | confirmed on console | Chain beacons through `P714J2`; `security_flags` write verified by `P714DP pristine=1`. |
| Cred caps bits 61/62 | confirmed on console (pid 92) | `P714J2 bit61=1 bit62=1 credSame=1 bitsOk=1`. |
| JIT code execution, M5 (jitshm RX/RW) | confirmed on console | `CODEEXEC=1` (root README); the working chain runs through it (HANDOFF 2026-12-21). The first attempt failed at `P714J3 cal=-1, err=9` (EBADF on the RW alias). |
| elfldr loader and :9021 daemon | confirmed on console | `argtest.elf` hit (`*payloadout == 0x17`) and elfldr daemon open, per BRING-UP prerequisites and the 2026-12-19 milestone. |
| AniketosHEN on 14.00 | confirmed on console (2026-12-19) | `MILESTONE-aniketoshen-14.00-LIVE.md` shows it online. Supersedes the requirements-doc verdict that it would be blocked. |
| AniketosHEN ShellUI crash (CE-108262-9) | open | Crash about 6 s after injection. Not reproduced in the lab. |
| probe722 JIT/cred fixes | static only | Specs in `probe722-*`. Slot schemes conflict between two specs (conflict 3). |
| verifyok per-slot dmap alias fix | static only | Applied to a sandbox copy only (`node --check` clean). Unverified on console. |
| Persistence donor (kernel `.bss` dead page, a-1) | static only | Donor address derived from the static kernel image. Alternatives a-2 and a-3 recorded but not chosen (a-3 rejected). |
| Menu persistence (REMAP) | static only | `menu-persist-impl-spec` and the persistence plan. Not landed. |
| Process hijack (M9-M10) | open | Described in the plans; no on-console result. |
| relapse `kexp` native launcher | dead for 14.00 (unverified) | Built for the 13.60 layout. Fallback only. |
| Reboot persistence of the chain | dead | Per HANDOFF, the WebKit exploit must rerun each boot. |
| `suser_enabled` uid-0 shortcut | open, possibly dead on retail | Boot value unknown (`[RUNTIME-LEAK]`). See Open questions. |
| 14.10 auto-HEN injection | open, unproven | Designed in `docs/auto-hen-injection-design.md`. `bootstrapper.elf` never run on 14.10. |
| 14.10 WebKit primitive | open | 0 of 372 runs reached a kernel beacon; only `HELLO` is sent. Root cause unresolved. 14.00 in the same data: about 27% leak-land, 12% root (9 of 73). |

## Confirmed facts

### Firmware and kernel constants (14.00 unless marked)

| Item | Value | Source |
|---|---|---|
| Firmware word | `fw=0x14000039` | HANDOFF |
| Kernel text base (unslid) | `0xffffffff80210000` | HANDOFF |
| kdata base (unslid) | `0xffffffff80ef0000` | HANDOFF |
| `TEXT_BASE` relation | `TEXT_BASE = DATA_BASE - 0x0CE0000` | HANDOFF |
| `allproc` | `DATA_BASE + 0x28D9EA0` | HANDOFF |
| `security_flags` | `DATA_BASE + 0xDA4064 = 0xffffffff81c94064` | HANDOFF; matches probe DBG_S value |
| `rootvnode` | `DATA_BASE + 0x315B510` | HANDOFF |
| `VMSPACE_P_ROOT` | `0x1d0` | HANDOFF |
| `VMSPACE_VM_PMAP` | `0x2e8` | HANDOFF |
| `suser_enabled` | `0xffffffff83f37bc0` (static; runtime value `[RUNTIME-LEAK]`) | persistence plan B.4 |
| `shm_chmod` | `0xffffffff80a1bc90` | persistence plan |
| `sysent` table | `0xffffffff810aa940`, 737 entries, stride 48, inside RO LOAD | persistence plan |
| sysent handler 26 | `0xffffffff80c47ab0` | persistence plan |
| sysent handler 477 | `0xffffffff80cdfef0` | persistence plan |
| sysent handler 533 | `0xffffffff80911d20` | persistence plan |
| sysent handler 534 | `0xffffffff80912100` | persistence plan |
| sysent handler 612 | `0xffffffff80555aa0` | persistence plan |
| RW LOAD vaddr | `0xffffffff81c95000` | persistence plan |
| File-backed end | `0xffffffff82f71c28` | persistence plan |
| `.bss` end | `0xffffffff84072040` | persistence plan |
| Reference KASLR slide (probe714 success) | `0x5bda0000` | MILESTONE-jit-enabled |
| Another recorded slide (pid 92) | `0xe120000` | MILESTONE-jit-enabled |

Note: the 14.22 static kernel is only a proxy. HANDOFF says 14.00 `.text` matches 14.22 in the low entry region only, and `.data` offsets differ. Anything above the entry region needs on-console verification or `dumps/14.00/kernel_14.00.bin`.

### Persistence donor candidates (static only)

| Candidate | Range | Notes |
|---|---|---|
| C1 (preferred) | `0xffffffff83f04bb0`-`0xffffffff83f37bb0` | 204 KB `.bss`. Donor `D = 0xffffffff83f20000`. |
| C2 | `0xffffffff83933b58`-`0xffffffff83a13b00` | Alternate. |
| C3 | `0xffffffff83e372f0`-`0xffffffff83efa5f0` | Alternate. |
| Rejected | `0xffffffff830aa000`-`0xffffffff8368a000` | Rejected. |

### Kernel primitives

| Primitive | Mechanism | Writes or reads |
|---|---|---|
| kread32 | `ioctl(fd, 0x4004a101)` | reads `f_data+0xbc` |
| kwrite64 | `fchown(fd, lo, hi)` | writes `f_data+0x14` and `+0x18` |
| kwrite8 | `fchmod(fd, mode)` | writes byte at `f_data+0x1c` |

Warning: `fchmod` also zeroes `ucred+0x70` and `+0x83` through `shm_chmod`. The fchmod route is unsafe for M3 (HANDOFF; persistence plan).

File-descriptor fake-slot walk (probe714/722):

```
p_fd     = kread64(curProc + 0x48)
fd_files = kread64(p_fd)
fileptr  = kread64(fd_files + 8 + 0x30 * fd)
f_data   = kread64(fileptr)
```

### ucred and thread layout

| Offset | Field |
|---|---|
| `+0x40` (curProc) | live ucred after setuid |
| `+0x58` | sceAuthID |
| `+0x60` | caps[0] |
| `+0x68` | caps[1] |
| `+0x6f` | top byte of caps[1] |
| `+0x70` | zeroed by fchmod route (see above) |
| `+0x82` | attribute byte |
| `+0x83` | zeroed by fchmod route |
| thread `+0x140` | `td_ucred` |

### Probe and beacon chain (success path)

| Beacon | Meaning |
|---|---|
| `P714J0 ok=1, same=0` | JIT setup first step |
| `P714J1 leakOk=1` | leak step |
| `P714J2 w1=0 w2=0 bit61=1 bit62=1 exec80=1 credSame=1 bitsOk=1` | cred and bit state |
| `P714J3` | jitshm and M5 step |
| `P714RA copyOk=1` | copy step |
| `P714W` | write step |
| `P714DP step=zero/write/post pristine=1` | `security_flags` write/restore |
| `P714RB match=1` | read-back match |
| `P714K readMatch=1` | kernel read match |
| `P714$` | end marker |

Probe722 variant beacons: `P722JX0`, `P722JX1`, `P722JX2`, `P722JX` (`CODEEXEC=1`), `P722JWA`, `P722JWB`.

Failure fingerprint with the old verifyok logic: `P714W step=bucket|val=0x00000000000000ff|phase=restore`.

### probe714 and verifyok constants

| Item | Value |
|---|---|
| Target file | `galberik-userland/document/en/ps5/src/poc/payload.probe714.js` |
| Size before / after verifyok fix | 1344 / 1620 lines |
| `P714_ROUNDS` | 72 |
| `P714_SLOT_FLAGS` (fixed) | `(i) => ((P714_FAKE_FLAGS & ~0xff) \| ((i & 0x3f) << 2) \| 0x03) >>> 0` |
| `P714_STATIC_RETRY_MAX` | 2 |
| `P714_WALK_RETRY_MAX` | 4 |
| `P714_WALK_RETRY_R` | 40 |
| Dead slots without the fix | 24, 36, 28, 32, 4, 12, 8 |

Static only. The fix replaces the uniform `0x1234567b` tag of earlier successes with a per-slot tag (conflict 5).

### probe722 target

`galberik-userland/document/en/ps5/src/poc/payload.probe722.js`. Specs: `probe722-jitcred-fix.md`, `probe722-jitread-fix.md`, `probe722-m5-port-spec.md` (all static).

### elfldr and AniketosHEN artifacts

| Artifact | Size or fact |
|---|---|
| `elfldr-ps5.elf` | 394568 bytes. LOAD segments: `0x0 RWE`, `0x10000 RW`, `0x5c000 RW` (last has `.bss`). Span `0x60000`. 140 RELATIVE, 24 GLOB_DAT. Entry `0x0`. |
| `argtest.elf` | Span `0x18000`. 140 RELATIVE, 0 GLOB_DAT. `payloadout` expected `0x17`. |
| `AniketosHEN.elf` | 8813968 bytes, v0.04w. |
| `bootstrapper.elf` (auto-HEN) | 46488536 bytes, sha1 `4b3cd859...`. Never run on 14.10. |
| HEN ports | 9020 (private elfldr), 9021, 9047, 9048 |
| Toolbox load port | 9048 (`daemon_1400.elf`, then `util_1400.elf`) |
| Elfldr dlsym | `payload_args + 0x00` (`sys_dynlib_dlsym`) |

Loader rule: the loader applies RELATIVE relocations only. GLOB_DAT relocations are resolved by elfldr's own crt through `payload_args->sys_dynlib_dlsym`. Do not add GLOB_DAT handling to the loader (BRING-UP). `fw_version` must read `0x14000000` through syscall 649. Send a beacon before calling elfldr so a silent death is visible.

Loader steps: copy segments to their vaddrs, zero the `.bss` tail (`memsz > filesz` on the third LOAD), apply RELATIVE, call `base + 0` with `rdi = payload_args`.

Relapse `kexp` native launcher: built for the 13.60 layout. Not verified on 14.00.

### Bring-up recipe

Prerequisite: probe731 with `argtest.elf` reads `*payloadout == 0x17`, which proves multi-segment load, RELATIVE relocs, `payload_args`, and kernel R/W.

1. Swap `argtest.elf` for `elfldr-ps5.elf` in the probe731 embedded or fetched blob. Nothing else changes.
2. Run the usual exploit flow once per boot. The beacon must show the hit landed and the elfldr call returned (`P731$`). A dead WebProcess means the kernel R/W or dlsym in `payload_args` is wrong; return to argtest.
3. Confirm :9021 is open from the host with `./elfldr-bootstrap/send-payload.sh -c -w 30` (exit 0 when open). A refusal most likely means elfldr did not daemonize. Probes are connect-and-close with zero bytes; do not spam.
4. Send AniketosHEN: `./elfldr-bootstrap/send-payload.sh elfldr-bootstrap/AniketosHEN.elf`. Defaults: port 9021, retry every 2 s for 60 s (`-w SECS`). Exit 0 means the bytes were handed off. Success is judged on the console. Do not resend during startup.
5. Expect AniketosHEN notifications, a ShellUI restart, and about 1.5 minutes until the toolbox loads. Then `send-payload.sh -c -p 9020` should open.
6. If :9021 is open but nothing happens, the ELF was rejected or required kernel privileges are missing. Resend once, then check console logs.
7. Reboot: rerun the whole chain. Do not stack daemons; a second elfldr run while the daemon is up has not been tried.

Load for the Toolbox path (HANDOFF): `elfldr-bootstrap/send-payload.sh elfldr-bootstrap/daemon_1400.elf -i <console IP>` on Toolbox port 9048, then `util_1400.elf`. Retry the loader by circle, not triangle. The lab console is configured with `USE_CVE_ENTRY=false` (JIT disabled in User's Guide). `bootstrapper_packed_1400.elf` stalls at "boot step: util"; send the two payloads separately.

Full details: `../elfldr-bootstrap/BRING-UP.md`. Auto-HEN design for 14.10: `../docs/auto-hen-injection-design.md`.

## Dead ends

- **relapse `kexp` as default launcher.** Built for the 13.60 layout. Kept as a fallback only if the JS loader proves flaky. Not verified on 14.00.
- **Direct `elfldr_spawn` for the 46 MB bootstrapper.** Rejected in the auto-HEN design. Recommended path is a native sender stub.
- **fchmod route for cred caps bits.** Zeroes `ucred+0x70` and `+0x83` via `shm_chmod`. Unsafe for M3.
- **Reboot persistence.** Out of reach. The WebKit exploit must be rerun each boot.
- **Patching the sysent table.** The table is in the RO LOAD segment. Not writable through the primitives.
- **Reusing the donor frame directly (a-3).** Named shm donor is pageable (`OBJT_SWAP`). Rejected.
- **probe713 direct-map write.** Killed the console.
- **14.10 probe723 socket-reclaim change.** Reverted after crashing consoles at R10.
- **14.10 root path.** 0 of 372 runs got past the WebKit stage (`debug-menu-deployment-report`).
- **Uniform `0x1234567b` alias tag.** Replaced by a per-slot tag in the verifyok fix (static).
- **Loader GLOB_DAT handling.** Not needed; elfldr's crt resolves them through dlsym.

## Open questions

1. **Persistence donor zero-check.** Donor `D` must be verified as zero at run time before use; move to alternative a-2 if it is not.
2. **probe722 live slot scheme.** `probe722-m5-port-spec.md` uses `jit_read` on slots 7, 8, 9, 17, 18 and `jit_write` on 20, 21. `probe722-jitread-fix.md` uses post-remap slots 36-39 (reads, ioctl `0x4004a101`) and slot 40 (writes, fchown 123). Both recorded; unresolved which is live on console (conflict 3).
3. **`suser_enabled` boot value.** B.4 says there is no store to `0xffffffff83f37bc0` anywhere in the kernel. Its runtime value is unknown. The uid-0 shortcut may be dead on retail.
4. **14.10 WebKit primitive failure.** `debug-menu-deployment-report` says 14.10 fails after HELLO with an unresolved root cause. HANDOFF's chain is 14.00-only (conflict 4). Coverage gap.
5. **Auto-HEN sender libkernel offsets.** Offsets for `socket`, `connect`, and `write` in the native sender stub are not settled.
6. **JSC addrof path.** How to get the Uint8Array backing-store address for the auto-HEN sender is not settled.
7. **Single 46 MB write to socksrv.** Whether socksrv accepts one write of the full bootstrapper is untested.
8. **AniketosHEN ShellUI crash (CE-108262-9).** About 6 s after injection on the field console. Not reproduced in the lab.
9. **Persistence and process hijack.** Donor a-1 and REMAP menu persistence are static only. M9-M10 process hijack has no on-console result.
10. **verifyok fix on console.** Static, applied only to a sandbox copy of `payload.probe714.js`.

Licensing and klogk are covered in `kstuff-fpkg-fself.md`.

Superseded (for the record): the requirements-doc verdict that AniketosHEN would be blocked on 14.00 (conflict 1). The pre-firstDup=17 assumptions (conflict 7).

### Unresolved conflicts

1. Resolved: AniketosHEN runs on 14.00 (on console, 2026-12-19), against the requirements verdict.
2. Resolved: jitshm execution works; `err=9` was the first attempt.
3. **probe722 slot scheme:** `probe722-m5-port-spec.md` vs `probe722-jitread-fix.md`. Unresolved.
4. **14.10 coverage:** `debug-menu-deployment-report` (WebKit primitive fails) vs HANDOFF (14.00-only chain). Gap, not a direct contradiction.
5. **Alias tag:** earlier successes used a uniform tag; the verifyok fix uses per-slot tags. Static; the fix is unverified on console.

## Sources

Originals are in git history: `git show d2b502e:<original path>`. For `plans/recent-work-audit-2026-12-18.md`, the original path is `plans/recent-work-audit-2026-12-18.md`. Other sources are at `14.22/<name>` in d2b502e, except `debug-menu-deployment-report-2026-12-18.md`, which is at the repo root.

- `HANDOFF.md` (repo root). Current status, 2026-12-21: firmware, offsets, console state, open kstuff/HEN items, auto-HEN overview.
- `MILESTONE-aniketoshen-14.00-LIVE.md`. On-console AniketosHEN online on 14.00 (2026-12-19). Supersedes requirements verdict. Firstdup=17 finding.
- `MILESTONE-jit-enabled-14.00.md`. Beacon chain `P714J0`-`P714$`, slide values, M5 failure `P714J3 err=9` (2026-12-18).
- `elfldr-aniketoshen-bootstrap-recipe.md`. Bring-up recipe: derived `security_flags` offset, payload_args layout.
- `elfldr-aniketoshen-requirements.md`. Static requirements; the "blocked on 14.00" verdict is superseded.
- `debug-menu-deployment-report-2026-12-18.md`. Debug-menu deployment result; 14.10 WebKit primitive failure.
- `recent-work-audit-2026-12-18.md`. Static audit of recent probe work (classed as analysis note).
- `relapse-elfldr-launch-method.md`. `kexp` native launcher; built for 13.60 layout.
- `probe731-build-spec.md`. Build spec for probe731 (elfldr swap into the argtest hit).
- `probe731-impl-notes.md`. Implementation notes for probe731.
- `probe732-build-spec.md`. Build spec for probe732.
- `probe722-jitcred-fix.md`. Static cred fix for probe722 (caps and ucred offsets).
- `probe722-jitread-fix.md`. Static read fix for probe722; post-remap slots 36-40.
- `probe722-m5-port-spec.md`. M5 port spec (mmap RX, alias 534, slot scheme 7-21).
- `m2-m4-impl-spec-2026-12-18.md`. M2-M4 implementation spec (static).
- `menu-persist-impl-spec-2026-12-18.md`. Menu persistence spec (REMAP, donor addresses; static).
- `persistence-and-elfloader-plan-2026-12-18.md`. Persistence donor analysis (C1-C3, a-1/a-2/a-3), kernel layout, `suser_enabled`, sysent handlers, elfloader plan (static).
- `verifyok-dmap-alias-fix-spec.md`. Per-slot dmap alias tag fix and retry constants for probe714 (static; applied to sandbox copy only).

Repo files also used: `elfldr-bootstrap/BRING-UP.md` (bring-up steps, ELF table, expected notifications) and `docs/auto-hen-injection-design.md` (14.10 auto-HEN design, `bootstrapper.elf`, rollout R1).
