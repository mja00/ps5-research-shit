# Whole-chain re-rank: is there a faster path than WebKit-race → fd-table UAF → GPU-PTE?

**Agent:** OpusChainRerank · **Date:** 2026-12-20 · Static only, no console traffic.
Tags: **[V]** verified from bytes/disassembly this session (module + RVA), **[V-log]** verified
from on-console beacons already in this repo, **[D]** derived, **[I]** inference.

---

## TL;DR — ranked

The measured chain cost is **not** where the research effort has been going. Per page load:

| regime | sessions | ready | net root | ready→root |
|---|---|---|---|---|
| firstDup=14 | 271 | 40.6% | **20.7%** | 50.9% |
| firstDup=17 (our console today) | 1494 | 33.3% | **3.35%** | 9.9% |

(`14.22/fd17-reclaim-conversion-diagnosis.md`) **[V-log]**. Once `hit != 0`, the whole kernel half
— GPU-DMA R/W → ucred root → cap bits → JIT → debug-settings remap — lands **in a single run**
(`MILESTONE-jit-enabled-14.00.md`, one run: `rootOk=1 rootFinal=1 jitOk=1 pristine=1`) **[V-log]**.

**⇒ Both lotteries are inside the WebKit userland stage. The kernel stage is effectively
deterministic. Re-scoring kernel bugs (imo_grow, F1/F6/F7/F14) cannot speed up the chain unless it
replaces the *entry*, and the only deterministic entry we own (Artemis Lua) cannot run the existing
kernel stage at all (container, §C4).** That is the central result of this pass.

| # | Chain | R/W it yields | Entry determinism | Kernel step | New bug needed? | First step |
|---|---|---|---|---|---|---|
| **C1** | **Same exploit, other WebView host** (NPXS40087 SHELL_UI_2 ↔ NPXS40093 COMMON_DIALOG_2) | unchanged (full kernel R/W) | measure; plausibly the fd14 geometry → **3.35% → ~20%** | unchanged, ~1.0 | **no** | measure `firstDup` in the other host (§C1) |
| **C2** | Current chain + the two already-designed fixes (computed FastMalloc calibration, `FD17_DUAL_DONOR`) | unchanged | 48%→~1.0 (calib) × 12%→? (conv) | unchanged | no | already staged; A/B |
| **C3** | Non-JIT WebCore/DOM/LLInt race-free n-day in the new 14.00 `libSceNKWebKit` | userland R/W in WebProcess, then unchanged | 1.0 if found | unchanged | **yes** (hunt in progress by peers) | only class allowed — JSC/JIT bugs are architecturally dead (§C3) |
| **C4** | **Artemis Lua loader** (game save, TCP 9026) + a kernel-heap bug | would be 1.0 entry + 60 s relaunch loop | **1.0** | **none today**; GPU path container-dead, container switch priv-gated **[V]** | yes (kernel-heap class) | use it as the *lab*, not the delivery path (§C4) |
| **C5** | SceShellCore `WorkaroundCtl` / envelope config parsing | code exec in a system-authid VSH process (better than WebProcess) | n/a | n/a | yes (parser bug) | check verify-before-parse order (§C5) |
| **C6** | Reboot persistence of anything | — | — | — | — | **nothing found**; see §C6 |

---

## C1 — Other WebView host: the only free 6× on the table

**What the dump says.** SceShellCore's per-title resource/sandbox table (14.00
`system/vsh/SceShellCore.elf`, string block around the `NPXS40087` / `NPXS40093` entries, e.g.
`NPXS40087/NKWebProcess.self`, `NPXS40087/NKUIProcess.self`, `NPXS40087/NKNetworkProcess.self`,
then the same triple for `NPXS40093`) lists **exactly two retail processes that host a
WebProcess** **[V]**. Identity from the local wiki mirror (`ps5wiki/html/Talk:Title_ID.html`):
`NPXS40087 = TITLEID_SIE_SHELL_UI_2`, `NPXS40093 = TITLEID_SIE_COMMON_DIALOG_2` **[V]**.
Additional WebProcess flavours referenced by ShellCore: `/common_ex/lib/NKWebProcessMediaApp.self`,
`SecureWebProcess.self`, `LoginMgrWebProcess.self` **[V]**.

**The three dumped WebProcess binaries are the same build.** Byte-diff of
`dumps/14.00/webkit/NKWebProcess.self` vs `NKWebProcessHeapLimited.self`: 2610 differing bytes in
135 runs, all of them program-header sizes (file off `0x98`–`0x320`), dynamic/symbol table shifts
(`0x14b45`–`0x16ef1`) and the embedded build path
(`…/system_ex/common_ex/lib/NKWebProcess.elf` → `…NKWebProcessHeapLimited.elf`). **Exactly two
bytes in the instruction stream differ** (file offs `0x7f61`, `0x9d5a`), both `lea` displacements
tracking the string-table shift **[V]**. ⇒ The heap-limited / media variants are not different
code; **host-to-host differences in fd baseline and heap pressure are environmental**, i.e.
exactly the thing `firstDup` measures **[D]**.

**Why this is the top candidate.** `firstDup` is a property of *the host process's inherited fd
set*, which is set by the launching UIProcess and its sandbox mounts — different per host app.
Our console is pinned in the **firstDup=17** regime for the host we currently attack, which costs
**6.2×** net root rate vs. firstDup=14, and the DB-nuke attempt to "cure" the console failed
(`HANDOFF.md`). Switching the *host*, not the console state, sidesteps the whole saga with **zero
new exploit work**: the exploited library (`/system_ex/common_ex/lib/libSceNKWebKit.sprx`) is
shared by both hosts, so the bug, the groom shape and probe757 all carry over; only the dup
constants are re-measured (the probe already measures `firstDup` at runtime and `FD17_REALIGN`
already realigns off it) **[D]**.

**Gap to close first:** the webview URL inventory lives in `/system_ex/app/NPXS4008?/…`, which is
**not in the dump** (`dumps/14.00/system/` has only `common/`, `priv/`, `sys/`, `vsh/`; grep for
`manuals.playstation.net` across the whole dump returns nothing) **[V]**. So "which user-visible
webview lands in which host" is not statically answerable right now.

### ★ First concrete experiment (top candidate)

1. **Next successful run, before anything else, re-dump `/system_ex/app/NPXS40087` and
   `/system_ex/app/NPXS40093`** over the existing ftpsrv path (`DUMP-NOTES.md` procedure; both are
   ordinary app dirs, not on the panic list). Grep the eboot/JS bundles for `http(s)://` to get the
   **URL inventory per host** — i.e. the exact list of hijackable webview entry points.
2. **Measure, don't theorise:** serve the existing probe page (measurement path only — `firstDup`
   + calibration beacons, no groom, no UAF) on a second hijacked hostname and open it from a
   webview that resolves to the *other* host. Compare `firstDup` and the calibration `victimIdx`
   distribution against the current entry.
3. Decision rule: if the other host reports `firstDup=14` (or any value whose dup band the realign
   code already handles with a populated R15 band), move the whole probe there and expect the
   measured fd14 conversion (≈50% ready→root) instead of 9.9%.

Cost: one re-dump + two page loads. No new bug, no kernel work.

---

## C2 — Finish what is already designed (second, because it is already staged)

- **Calibration lottery (48%)**: root cause is published in `RELIABILITY-bmalloc-calibration.md`
  (victim is a plain FastMalloc `CSSFontFace::m_clients` vector; carriers live in the Primitive
  Gigacage — a *different* region, so spraying carriers only perturbs the victim through global
  pressure). The fix (spray same-size-class FastMalloc objects, place the victim as the k-th
  allocation inside a fresh 1 MB chunk) is specified but **not implemented**. This is the single
  largest determinism gain that does not depend on any measurement.
- **Conversion lottery (12%)**: `FD17_DUAL_DONOR` is coded and gated off, never A/B'd.

Nothing in the new dumps contradicts either; both remain the cheapest in-chain wins after C1.

---

## C3 — Entry-bug class: JIT is a *kernel credential* gate, so JSC bugs are permanently out

`libSceNKWebKit.sprx` carries the whole JSC option surface (`JSC_useJIT`, `JSC_useDFGJIT`,
`JSC_useBaselineJIT`, `JSC_useJITCage`, `WebProcess_IsJITEnabled`, and the
`INCOHERENT OPTIONS: at least one of useLLInt or useJIT must be true` assert) **[V]**, and the
three WebProcess binaries contain **no** JIT-related strings at all **[V]** — i.e. nothing in the
process binary decides it.

On-console, JIT only became available after the kernel-side credential was edited:
`caps[1] 0x80000000 → 0xe0000000` (bits 61+62) plus `ucred+0x82 |= 0x80`, after which
`jitshm_create(0,0x4000,7)` succeeded (`MILESTONE-jit-enabled-14.00.md`, beacons `P714J2`/`P714J3`)
**[V-log]**. ⇒ JIT availability is a property of the process credential, not of a webview setting,
so **no retail webview can be made JIT-capable before kernel R/W** **[D]**. CVE-2024-44308 and
every other DFG/FTL/baseline bug is therefore dead as an *entry* on any host — the
`CVE-2024-44308-PORT-STATUS.md` verdict generalises from "the User's Guide" to "retail", and C1's
host swap will **not** revive it.

**Consequence for the peers hunting n-days in the new WebKit dump:** only WebCore / DOM / LLInt /
bmalloc-level bugs qualify. Worth stating explicitly in the hunt scope.

---

## C4 — Artemis Lua loader: the perfect entry, still with no kernel step (now with the gate verified)

The loader (`remote_lua_loader/`, Hamidashi Creative CUSA27389, TCP 9026, skill
`ps5-artemis-lua-loader`) gives **deterministic native-capable code exec with the full syscall
surface**, relaunchable in ~60 s, and F12 already defeats KASLR from inside that process
(`[F12] *** KASLR DEFEATED in game process ***`, `14.22/finding-sweep-devices.md` log block)
**[V-log]**. If a kernel R/W existed there, the entire WebKit stage would be deleted.

**Why it still cannot carry the existing kernel stage — and the new verification:**

1. The GPU stale-PTE primitive needs the freed shm page to land in the **kernel's** vm_page
   container. Kernel data allocates only out of containers {0, 10} (`kmem_object`/`noobj`), while a
   **bigapp's** pages come from its own containers 1–3 (`finding-gpu-uaf-r4-reclaim.md`, §3/§4)
   — reclaim from a game is a same-app UAF, worth nothing.
2. **New this session [V]:** the "set VM container" path cannot be used to escape that.
   `14.22/kernel.elf` `0xffffffff80ce3ff0`:
   ```
   r14d = proc[0x5c0]                      ; current container
   lea edx,[r14-2]; cmp edx,0xfffffffd; jb …   ; v in {2..0xfffffffe} -> no-check path
   cmp r14d,-1; jz …                       ; -1 = unset sentinel
   mov esi,0x2ad ; 685                     ; priv_check(td, 685)
   call 0xffffffff80d079b0                 ; -> rdi = td+0x140 (ucred); jmp priv_check_cred 0xffffffff80d07800
   …
   new = [rsi]                             ; requested container
   lea ecx,[r14-2]; cmp ecx,0xfffffffd; jb ret(EINVAL=0x16)
   cmp r14d,-1; jz ret(0)                  ; -1 = no-op
   call priv_check(td,685); jnz ret(EINVAL)
   cmp dword [0xffffffff83775ea0 + v*0x88 + 0x70], 0 ; container must be live
   mov [proc+0x5c0], new ; xor eax,eax
   ```
   i.e. **only containers 0 and 1 are settable at all (2+ → EINVAL 22), and both require
   `priv_check(td, 685)`**. A sandboxed bigapp will not hold it. (Proxy caveat: 14.22 kernel;
   14.00 `.text` is known to diverge above the entry region — re-verify the gate on 14.00 before
   relying on it, see `HANDOFF.md` Fire 3.)
3. **But kernel-heap bugs are container-independent** [D]: UMA/`kmem_malloc` slabs come from
   `kmem_object` → container 0 regardless of which process triggers the allocation
   (`finding-gpu-uaf-r4-reclaim.md` §3) **[V-doc]**. So `imo_grow` (socket/IPv6 multicast),
   bt knlist UAF (F15), dce F6/F7 and blockpool F1 are **equally reachable from the Lua process**
   as from WebKit — the earlier "no kernel-write primitive from the game sandbox" verdict
   (`finding-s1-cap62-attack.md`) is about *cross-cache feasibility*, not about containers.

**Re-score from the stronger starting point.** Everything the Lua loader adds is on the *attempt
economics*, not on the bug list: unlimited scripted retries, readback oracles, no pad dance, a
crash costs a 60 s relaunch instead of a hung WebView, and KASLR is free. `imo_grow`'s blocker is
exactly an economics problem (the starve/pre-seed recipe needs many precisely ordered socket
operations and a live free-count oracle — `finding-imo_grow-double-free.md` DEFECT A/B, and the
RLIMIT_SBSIZE/<1 MB-per-socket clamp that made the WebKit-side stuff fd-infeasible).

**Recommendation:** keep WebKit as the delivery path, and **use the Lua loader as the kernel-bug
lab** for `imo_grow`: it is the only environment where the 32-join / pre-seed / starve sequence can
be iterated hundreds of times with instrumentation. If it lands there, C4 becomes rank 1 outright
(deterministic entry + deterministic kernel step), and the port back to WebKit is optional.

**Supporting artifact produced this session [V]:** the full 14.00 syscall-number inventory, taken
from `dumps/14.00/system/common/lib/libkernel_sys.sprx` (stub table at RVA `0x2340`, stride `0x20`,
encoding `48 c7 c0 <imm32> 49 89 ca 0f 05`): 447 stubs, **443 distinct numbers, max 734**. Present:
`573`, `601` (mdbg), `661`–`669` (aio family), `585`–`593`, `640`–`643`, `646`–`694`, `700`–`734`.
Absent in `[500,734]`: `500, 504–514, 518–521, 523–530, 537, 574–584, 644, 645, 695–699`. This
kills the open "14.00 may have renumbered" caveat in the `ps5-artemis-lua-loader` skill for every
number the probes use — the 13.60-era numbering holds on 14.00 for the whole relevant range
(reproduce: the regex above over the flattened sprx).

---

## C5 — SceShellCore `WorkaroundCtl`: externally-supplied data parsed by a system-authid process

New in the dump (14.00 `SceShellCore.elf`). ShellCore carries a complete config-download
subsystem (`workaround_ctl/{http_client,envelope_util,title_workaround_parser,workaround_ctl_manager}.cpp`
build paths, `DownloadTitleWorkaroundFileFromServer`, `SceWorkaroundCtlPriodicJobQueue`) **[V]**
with these stores:

- read-only baseline `/system/priv/workaround_ctl_ro/title_workaround.xml`
- downloaded/persistent `/system_data/priv/workaround_ctl/title_workaround{,.e1-np,.disc,.dummy}.env`
- temp `/user/temp/workaround_ctl/title_workaround.tmp`

Path selection is at RVA **`0xa5dc60`** (`lea rax, [0x1ea4b1c]` = `…/title_workaround.env`, with a
`.e1-np` variant at `0x1e5d648` chosen by an `'e1-n'`/`'p'` compare, and a **dev-mode byte at RVA
`0x212013c`** that switches the whole config set to the hardcoded dev endpoints, e.g.
`http://192.168.92.190/update/ps4/wctl/wctl-config.env` at RVA `0x1d9d601`) **[V]**.

Why it matters to the chain:

- The content is **attacker-supplied in principle** (retail URLs are `https://envelope2.*.dl.playstation.net/…`,
  and we own DNS; the local `.env` under `/system_data` is writable once we have root) **[V]**.
- It is parsed by **SceShellCore**, a VSH process with system authid and cap-62 — a dramatically
  better starting point than the WebProcess: a bug there skips the entire userland stage of the
  chain and lands next to the privileged surfaces (`F14` hid, cap-62 ioctls, debug services) **[D]**.
- Signature material is present (`SecurityUtil::VerifySignature(…xml_str…)`,
  `RsassaPkcs1v15Verify2048(&sign,&digest,&pubKey,ID_SHA256)`, `<!--Sce-Np-Signature: `,
  SBL envelope decrypt through `/dev/envelope`) **[V]** — so forging a file is out, and the attack
  is strictly **"is any attacker-controlled byte parsed before the signature verdict?"**
  (the signature itself lives *inside* the XML as a comment, which forces at least a scan of the
  document before verification — the classic parse-before-verify shape) **[I]**.
- Bonus lever if an attacker ever *can* set flags: the flag table contains
  **`BUG193000_USE_OLD_WEB_BROWSER_ENGINE`** (RVA `0x1dc2236`, alongside
  `BUG171584_EXTERNAL_HDD_ACCESS_LATENCY`, `BUG180847_USE_RECRYPT_BLOCKS`) **[V]** — a per-title
  switch to an **older browser engine**, i.e. an engine-downgrade primitive that would re-open old
  WebKit n-days as entry bugs. No second engine binary exists in the dumped `/system/common/lib`
  **[V]**, so the old engine, if shipped, lives in `/system_ex` (another reason to re-dump it).

**First static step:** locate the `WorkaroundCtl` load path (start at the config initializer around
RVA `0xa5db00`–`0xa5de00`, follow the consumer of the selected path into
`title_workaround_parser.cpp`'s functions) and establish the order of
`FileUtil::ReadFile` → XML scan → `SecurityUtil::VerifySignature` → full parse. Only if a parse
precedes the verdict is this worth fuzzing.

---

## C6 — Persistence: nothing available, and the current state is actively unsafe

The debug-settings patch persists only within a boot: the page is remapped to a kernel `.bss`
donor so it survives WebContent exit (`MILESTONE-jit-enabled-14.00.md`, `P714DP step=post
pristine=1`) **[V-log]**, which is RAM. Nothing in the 318 dumped modules shows a boot-time loader
that reads code or script from attacker-writable persistent storage: all `*.prx`/`*.self` load
paths found in `SceShellCore.elf`/`SceSysCore.elf`/`mini-syscore.elf` resolve under
`/system`, `/system_ex` or an app's `/app0`, and the only writable-store inputs
(`/system_data/priv/**.env|json`, `/user/**`, `/mnt/usb0/separate_memory/separate_memory_config.json`)
are **data**, signature-gated where it matters **[V]**. The one non-data-looking hooks are factory
only (`/usb/manumode.elf`, `/usb/small_diag.elf`, `/mnt/mdiag/manumode.elf`) **[V]** and gated
behind manufacturing mode.

⇒ "Pay the lottery once, keep it forever" is not reachable today; C5 is the only candidate that
could become one (plant a crafted `.env` that is parsed at every boot), and only if §C5's ordering
question comes back the wrong way for Sony.

---

## Explicitly *not* a path (so nobody re-walks it)

- **Any JSC/JIT bug as an entry** — kernel cred gate, §C3 **[V-log]**.
- **Running the GPU stale-PTE kernel R/W from the Artemis/Lua game process** — container-disjoint,
  and the container switch is `priv_check(td,685)`-gated, §C4.2 **[V]**.
- **Re-scoring kernel bugs to speed up the current chain** — the kernel half already converts in one
  run; there is no time to buy there, §TL;DR **[V-log]**.
- **Hoping a different WebProcess *binary* (HeapLimited/MediaApp) behaves differently** — same build,
  §C1 **[V]**.
