# External notes (third-party research)

This collects findings from outside sources: the ZigZagBoi1 14.20+ review (2026-12-20) and the wooluo firmware research notes (2026-10-19 and later). Every claim is third-party and attributed to its author. None has been reproduced by us unless the status table says so. The main verdicts are: wooluo's offset and layout work is static-only and mostly cross-checked against a 13.60 live dump; the 14.20 FontFace claim in ZigZagBoi1's PR #397 conflicts with other reports and is unresolved; and the PUP key-extraction claim is single-source and unverified.

## Status

| Finding / claim | Status | Reason |
|---|---|---|
| ZZB PR #397: GPU-DMA physical write to LOAD2 `security_flags` makes Debug Settings visible (14.20 Pro) | static only, third-party | Reporter Unkown607, one session; no code committed; volatile. Not reproduced by us. |
| ZZB PR #396: Canvas2D UAF R/W (14.20 Pro) | third-party, not reproduced | Reporter elanonimo832; `RW_CONFIRMED` 3/3, spray 80; addrof open. |
| ZZB PR #404: WebProcess ARW via `CSSSegmentedFontFace::fontRanges()` reentrancy UAF (14.23) | third-party, not reproduced | Reporter gringoestrangeiro; upstream fix `425cd4e565` missing from Sony WebKit-1400. RIP/RSP control and syscall args open. |
| ZZB #382: 14.23 canvas UAF R/W | third-party, 11/11 | Master-retained in ZZB repo. |
| FontFace `load()` as entry (14.23) | dead | ZZB #382 reports NOLEAK; #404 explains the live bug is `fontRanges()`, not `load()`. |
| FontFace / `fontRanges` entry on 14.20 | unresolved | #397 claims it on 14.20; galberik's "14.20+ patched" stance and #382 conflict. See Open questions. |
| ZZB #374: 14.22 symbol crosswalk | third-party data | 25,150 vs 8,319 rows, 5,934 shared addresses, 1,209 shared names. |
| ZZB #379: 14.22 EVF field map | third-party, no UAF | Master-retained. |
| zecoxao `aio_multi_delete` prolapse | superseded | Reported patched 14.20+. |
| wooluo `ucred` and `filedesc` layouts unchanged across FW 7.00-13.60 | static only, third-party | 33 firmwares; mapping against FreeBSD 12.0 headers. |
| wooluo `proc.aioInfo` offset evolves 3128 → 3136 → 3144 | static only, third-party | Ranges per firmware group below. |
| wooluo offset table (35 firmwares) | static only, third-party | Derived by wooluo; 13.60 cross-checked against a live dump, the rest not. |
| wooluo 13.60 live dump (terrafirma2021) | third-party evidence | One dump; `oid.b.kind` caught mid-flip (dump made with Relapse). |
| wooluo sysctl OID primitive `mib=[9,8]` (walk `mib=[9,7]`) | static only, third-party | Listed for all firmwares in the offset report. |
| wooluo elfldr (itsPLK build) does not listen; exploit-side listener on 127.0.0.1:9021 | third-party claim | README, 2026-10-19. Not verified by us. |
| wooluo 14.10.00.00 PUP (SHA-256 URL-embedded, verified by author) | third-party, verified by author | Author states verification; not verified by us. |
| PUP key extraction (Deepkicks, GBAtemp thread/686235) | single-source, unverified | Only cited by wooluo; no second source. |
| wooluo PUP decryption | blocked | Blocked on TitaniaPy v2 per wooluo's PROGRESS. |
| wooluo 13.60 vs 14.10 diff | open | Pending per wooluo. |

## Confirmed facts

Everything in this section is third-party. "Static only" applies to all of it unless noted.

### ZigZagBoi1 review (2026-12-20), repo `ZigZagBoi1/V14.00-v14.23-Research`

- Master force-pushed `6a449e53` → `6f19ee97` at 19:16Z, dropping 9 merged PRs: #404, #398, #397, #396, #394, #390, #388, #386, #385. Content is reachable via `git fetch origin pull/N/head`.
- Master-retained items: #382, #374, #379, and the zecoxao prolapse note.

PR #397 (reporter Unkown607, FW 14.20 PS5 Pro, one session, `slide=0x5d320000`), LOAD2 `security_flags` write:

| Field | Before | After |
|---|---|---|
| flags | `0x100000000000003` | `0x100000000000017` |
| target | `0xc20009202` | `0xc20008202` |
| qa | `0x0` | `0x10300` |
| utoken | `0x0` | `0x100000000` |

- `sPhys = 0x89efb4000`, `newLeaf = 0x400089efb4177`.
- Method: GPU-DMA physical write. No code committed.

PR #396 (reporter elanonimo832, 14.20 Pro): Canvas2D UAF R/W, `RW_CONFIRMED` 3/3, spray 80. devravik's V650 oracle does not port (`m_canvas = 0`, null-deref). addrof open.

PR #404 (reporter gringoestrangeiro, 14.23): WebProcess ARW via `CSSSegmentedFontFace::fontRanges()` reentrancy UAF.
- Native call path: `JSFunction+0x18 -> NativeExecutable+0x28`.
- Layouts: `JSGlobalObject+0x38 = m_vm`; `Structure->m_globalObject` at `+0x28`; `hostFunctionStructure` at struct base `+0x5b40`.
- Upstream fix `425cd4e565` is missing from Sony's WebKit-1400.

### wooluo firmware research (third-party)

Struct layouts (static, against FreeBSD 12.0 headers):

| Struct | Field | Offset | Note |
|---|---|---|---|
| `ucred` | first 0x1C bytes | n/a | match FreeBSD 12.0 |
| `ucred` | `sceAuthId` | `0x58` | Sony field |
| `ucred` | `sceCaps` | `0x60` | Sony field |
| `ucred` | `sceCaps1` | `0x68` | Sony field |
| `ucred` | `sceAttrs` | `0x80` | Sony field |
| `proc` | `dynlib` | `0x3E8` | |
| `proc` | `aioInfo` | `0xC38+` | |
| `proc` | `pid` | `0xBC` | |

- `ucred` and `filedesc` unchanged across 33 firmwares, 7.00-13.60.
- `proc.aioInfo` size: `3128` (7.00-9.60), `3136` (10.00-11.60), `3144` (12.00-13.60).

Offsets table (35 firmwares; kernelData, allproc, rootvnode, securityFlags). Example row, 13.60:

| FW | kernelData | allproc | rootvnode | securityFlags |
|---|---|---|---|---|
| 13.60 | `0xcc0000` | `0x3589e80` | `0x3e0b510` | `0x1a5c064` |

- KASLR mode `rtmsg2` for all FW 7.00-13.60.
- Sysctl OID primitive `mib=[9,8]` (walk `mib=[9,7]`) for all listed firmware.
- Syscall count 331 (13.60). Gadgets: 26 across all listed firmware.
- 13.60 retStatic: `0xae2da0`.

13.60 live dump (terrafirma2021, SHA-256 prefix `c3f745e2…cddd`):
- Text VA `0xffffffff9e3f0000`; data VA `0xffffffff9f0b0000`; data RVA `0xCC0000`.
- Ghidra recovers 25,611 functions; symbol table stripped.
- Forensic: `oid.b.kind = 0x7f048002`, caught mid-flip (dump made with Relapse).
- Empirical `sysctl_oid` layout: `next` `0x00`, `oid_name` `0x08`, `oid_number` `0x10`, `oid_kind` `0x14`, `oid_arg1` `0x18`, `oid_arg2` `0x20`, `desc` `0x28`, `oid_handler` `0x30`.
- `sysctl_handle_int` at `0xffffffff9e947540`.
- Stack canary at `0xffffffffa1d0c310`.

Loader and elfldr (wooluo README, 2026-10-19):
- Claim: the itsPLK elfldr build does not listen. The listener is exploit-side, bound to `127.0.0.1:9021`.
- On completion it execs `/system/vsh/app/NPXS40112/eboot.bin`.
- Protocol: fixed 64-byte header.

PUP and keys:
- Latest firmware cited: 14.10.00.00. The SHA-256 is URL-embedded and was verified by the author.
- Key extraction claim (Deepkicks, GBAtemp thread/686235): single source, unverified.

Status (wooluo PROGRESS, last entry): 13.60 kernel decompiled; offset study complete; PUP decryption blocked on TitaniaPy v2; 13.60 vs 14.10 diff pending.

## Dead ends

- **FontFace `load()` as a 14.23 entry point.** ZZB #382 reports NOLEAK. #404 locates the live bug in `fontRanges()` reentrancy, not `load()`.
- **Canvas2D exploit oracle from V650 (devravik).** Does not port to 14.20 Pro (`m_canvas = 0`, null-deref), per the #396 reporter.
- **zecoxao `aio_multi_delete` prolapse.** Reported patched on 14.20+.
- **Volatile LOAD2 write (#397) as a durable method.** No code committed; the reporter describes it as single-session.

## Open questions

1. **Unresolved conflict: FontFace / `fontRanges` on 14.20.** PR #397 (Unkown607) claims a FontFace entry on 14.20. galberik's "14.20+ patched" stance and ZZB #382 (FontFace `load()` dead on 14.23) conflict with it. PR #404 explains the gap by saying the live bug is `fontRanges()`, not `load()`. We cannot tell from the sources whether `fontRanges()` is present on 14.20. Both claims are recorded; neither is confirmed on console.
2. Does the #397 LOAD2 `security_flags` write reproduce on a non-Pro 14.20 unit? Single session, not reproduced.
3. Does #404's `fontRanges()` path reach RIP/RSP control, and what are the syscall args? Open per the reporter.
4. #396: can addrof be obtained for the Canvas2D UAF on 14.20 Pro? Open.
5. Is the PUP key-extraction claim (Deepkicks, GBAtemp) correct? Single source; unverified.
6. wooluo: 13.60 vs 14.10 diff is pending. Not analysed.
7. wooluo `aioInfo` size transitions: the table gives the three values; which field is added at each step is not stated.
8. Whether the elfldr listener is exploit-side on all firmware is only asserted in one README.

## Sources

Git paths: `git show d2b502e:<path>`. Confirmed with `git ls-tree -r --name-only d2b502e`.

- `ZZB_14.20PLUS_REVIEW_2026-12-20.md` (repo root in git): ZigZagBoi1 review of PRs #404, #398, #397, #396, #394, #390, #388, #386, #385, plus master-retained #382, #374, #379, and the zecoxao prolapse. Includes the force-push note and the #397 LOAD2 field table.
- `wooluo_README.md` (`14.22/wooluo_README.md`): project overview; elfldr listener claim (127.0.0.1:9021, 64-byte header, `NPXS40112/eboot.bin` exec); latest FW 14.10.00.00 and SHA-256 note.
- `wooluo_freebsd_mapping.md` (`14.22/wooluo_freebsd_mapping.md`): `ucred`/`filedesc` layouts, Sony fields `0x58`/`0x60`/`0x68`/`0x80`, `proc` offsets `0x3E8`/`0xC38`/`0xBC`, FreeBSD 12.0 comparison.
- `wooluo_kernel_13_60_report.md` (`14.22/wooluo_kernel_13_60_report.md`): 13.60 live dump details (VAs, RVA, SHA-256 prefix, 25,611 functions, `oid.b.kind` mid-flip, `sysctl_oid` layout, `sysctl_handle_int`, stack canary).
- `wooluo_offsets_report.md` (`14.22/wooluo_offsets_report.md`): offset table for 35 firmwares; KASLR mode `rtmsg2`; sysctl primitive `mib=[9,8]`/`[9,7]`; syscall count 331; gadget count 26; 13.60 retStatic `0xae2da0`; `aioInfo` size history.
- `wooluo_re_decomp_report.md` (`14.22/wooluo_re_decomp_report.md`): decompilation notes for the 13.60 kernel.
- `wooluo_PROGRESS.md` (`14.22/wooluo_PROGRESS.md`): status log; PUP decryption blocked on TitaniaPy v2; key-extraction claim (Deepkicks, GBAtemp thread/686235); 13.60 vs 14.10 diff pending.

Related topic docs in 14.22/: `attack-surface.md`, `kernel-audits.md`, `findings-1-and-6.md`, `hypervisor.md`, `cap62-rop-wake.md`.
