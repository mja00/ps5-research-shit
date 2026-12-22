# ZigZagBoi1 research repo: 14.20+ status review (2026-12-20)

Source: https://github.com/ZigZagBoi1/V14.00-v14.23-Research (master `6f19ee97`, plus PR heads `refs/pull/N/head`).

## Warning: merged PRs dropped by a force push

GitHub reports PRs #396 and #397 as merged (2026-12-20 18:49Z), but neither is on `master`.
At 19:16Z ZigZagBoi1 force-pushed `master` to `6f19ee97` (probe757 fat-PS5 commit), and the
activity log shows `force_push refs/heads/master 6a449e53->6f19ee97`. That push removed 9 merged PRs:

| PR | Title |
|---|---|
| #404 | docs(webkit): 14.23 FontSeg ARW and JSC native-call primitive |
| #398 | 14.10: p924/p925 probes, bench runbook, validation criteria, 14.00-14.20 bracket note |
| #397 | FW 14.20 PS5 Pro: Debug Settings visible after physical LOAD2 security_flags write [M] |
| #396 | FW 14.20 PS5 Pro: Canvas2D UAF bidirectional R/W CONFIRMED [M] |
| #394 | docs: reconcile 14.00 status after MarHEN and second-bench evidence |
| #390 | docs(calibration): correct stale anchor-41 comment in both 14.00 copies |
| #388 | Independent retail 14.00 run: probe730 full-chain success |
| #386 | docs(state): retire stale fd-table harness blocker |
| #385 | fix(tools): keep progress rendering green after README rewrite |

Looks like a rebase accident rather than an intentional revert. Content is still reachable via
`git fetch origin pull/N/head`. Ziggy should re-merge them.

## PR #397: 14.20 PS5 Pro, Debug Settings unlocked [M]

Reporter: Unkown607. One retail PS5 Pro, FW 14.20, one boot session (`slide=0x5d320000`).

A GPU-DMA physical write to the kernel `LOAD2` `security_flags` page made **Debug Settings**
appear at the bottom of Settings; the menu opened. Field changes match the 14.00 milestone exactly:

| Field | Before | After |
|---|---|---|
| flags | `0x100000000000003` | `0x100000000000017` |
| target | `0xc20009202` | `0xc20008202` |
| qa | `0x0` | `0x10300` |
| utoken | `0x0` | `0x100000000` |

Mechanism (per the finding doc):

1. Kernel R/W via "WebKit FontFace/fontRanges userland exploit + stale-GPU-PTE fd-table reclaim".
2. Derive kernel slide from a leaked kernel object pointer.
3. Walk process CPU page tables to find `security_flags` and its physical frame (`sPhys=0x89efb4000`).
4. Patch an 8 KiB leaf in the process GPU vmid page table to point a copy page at that frame
   (`newLeaf=0x400089efb4177`).
5. GPU DMA `0x1000` from a modified page copy, restore the original leaf (verified `ok=1`).
6. Read back `LOAD2` and verify the four fields.

Same shape as the stale-GPU-PTE route used on 14.00/14.10.

Caveats:

- No exploit code committed; evidence is a selected beacon excerpt (runs 2 and 3 contain only
  readback lines).
- Individual Debug Settings options were not functionally tested.
- Volatile: resets on reboot.
- The "FontFace/fontRanges" kernel-entry claim conflicts with galberik's "14.20+ patched" stance
  and with #382 (FontFace `load()` path dead on 14.23). PR #404 explains the gap: the live bug is
  `CSSSegmentedFontFace::fontRanges()`, not the FontFace `load()` path.

## PR #396: 14.20 PS5 Pro, Canvas2D UAF R/W [M]

Reporter: elanonimo832 (original external 14.20 confirmer). Finding docs are partly in Spanish.

Works:

- f3 discriminator: `RW_CONFIRMED` 3/3 rounds, spray=80, zero crashes (same signature as 14.23).
- p629 offset map reproduces.

Negative result:

- devravik's V650 oracle (ArrayBuffer reclaim + forged `m_stateStack.m_buffer`) does **not** port to
  the Pro webview. The freed slot is zeroed (`m_canvas=0`), so the first read null-derefs and OOMs.
- Only same-type canvas reclaim reads cleanly (`LW-SAMETYPE lw=1.011`).
- No state field leaks pointers (`PTR-SCAN: 0`); lineDash OOB is a duplicated pattern, not heap.
- **addrof remains open** on the canvas route. Proposed next angle: force `m_buffer` into the
  context header through save/restore reallocation, then read C+112 (which holds C+128).

Also adds probes f4e through f4x under `probes/fw1423/`.

## PR #404: 14.23 FontSeg ARW and JSC native call [M] (also dropped)

Reporter: gringoestrangeiro. This changes the 14.23 picture.

- **WebProcess arbitrary R/W:** `CSSSegmentedFontFace::fontRanges()` reentrancy UAF is live on retail
  14.23 (upstream fix `425cd4e565` missing from Sony's WebKit-1400). Stages: heap pointer leaks,
  `StringImpl` read oracle, 16-byte controlled write, `Uint8Array` lens, byte-level ARW.
  Implementation: `recon/agent/phases/06_fontseg.js`, variant `sread2`. Reliable when the
  same-origin iframe is not created early.
- **Native call:** redirect `JSFunction+0x18 -> NativeExecutable+0x28 (m_function)` works.
  `cos -> sin` swap changes `Math.cos(0)` from 1 to 0; `m_function = GOT[14] getpid` runs and
  restores cleanly.
- Live 14.23 layouts: `JSGlobalObject+0x38 = m_vm`, `hostFunctionStructure` at structure base +
  `0x5b40`, `Structure->m_globalObject` at `+0x28`.
- Contradicts #382's "no info leak exists for 14.23"; #382 only exhausted the canvas channel and
  FontFace `load()` path.

Still open:

- RIP/RSP control (`setjmp` cannot return through the trampoline: saved R15 overwrites `m_vm` at
  `+0x38`; next step is an `m_scope`-based redirect).
- Controlled syscall arguments (rdi/rsi/rdx); setcontext/sigreturn not imported; libkernel `.text`
  is XOM with no 14.23 binary.
- Porting the 14.00 kernel route.

No kernel R/W, ELF loader, Debug Settings write, or jailbreak is claimed.

## Already on master

- **#382, 14.23 canvas UAF:** bidirectional R/W confirmed 11/11 (`findings/FW1423_CANVAS_RW_CONFIRMED_2026-12-18.md`).
  Every leak channel tried is dead: f4-E AB reclaim, f5 pixels/shadow/gradient/toDataURL/double-UAF,
  f6, f7 BMR side, f8 pre-spray read, f9 state-stack underflow, f10 APNG two-arm overread.
  Superseded on the leak question by #404.
- **#382, 14.23 FontFace `load()` entry:** NOLEAK across ~30 boots (`findings/FW1423_FONTFACE_ENTRY_NOLEAK_2026-12-18.md`).
  Trigger and reentrancy alive, but sprayed objects never reclaim the dangling field.
- **zecoxao prolapse gist:** kernel-side SceAIO `aio_multi_delete` double-free; reported patched in
  14.20+ (generation-id recheck), so dead on 14.20+.
- **#374, 14.22 symbol crosswalk:** two independent IDA maps (25,150 vs 8,319 rows) overlap on 5,934
  addresses but only 1,209 share names. Cite by address, not name.
- **#379, 14.22 EVF UAF return-path analysis:** offline field map of the 0x58-byte evf object and
  proposed bench probes E1 to E3. No UAF or kernel R/W demonstrated.
- **README** still lists 14.20/14.22/14.23 as "Analysis only", which is out of date once #397 and
  #404 are restored.

## Where 14.20+ stands

| Firmware | Userland | Kernel | Notes |
|---|---|---|---|
| 14.20 | Canvas UAF R/W [M]; FontSeg ARW implied by #397 | Physical write + Debug Settings [M] (no code) | PS5 Pro only, one session |
| 14.22 | Not measured | Static analysis only | Symbol maps, EVF analysis |
| 14.23 | Canvas UAF R/W [M]; FontSeg ARW + native call [M] | Not reached | Needs RIP/RSP control, syscall args |

Likely route for both 14.20 and 14.23:

```mermaid
flowchart LR
  A[fontRanges UAF ARW] --> B[native call / ROP]
  B --> C[stale GPU PTE fd-table reclaim]
  C --> D[GPU-DMA LOAD2 write]
```

Open risks:

- The stale-PTE kernel step on 14.20+ rests only on #397's claim, with no committed code. Ask
  Unkown607 for the p12fd probe.
- The prolapse/AIO kernel path is reported patched from 14.20 on.
