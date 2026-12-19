<img src="assets/icon.svg" width="64" height="64" alt="">

# ps5-exploration

Research toward **kernel read/write + root on PlayStation 5 firmware 14.00**, driven
entirely from artifacts dumped off the console itself. No vendor kernel dumps or SPRX
for 14.00 exist or are used; all static RE is done against the 14.22 kernel, whose
`.text` is byte-identical to 14.00.

> Private research notes. Everything here is for understanding the platform on hardware
> I own. Nothing in this repo is a turnkey exploit.

## The approach

Entry is the WebKit engine reachable through the console's **User's Guide** webview
(`manuals.playstation.net`), served locally by a fake-DNS + HTTPS host. From a WebKit
R/W primitive the chain (`probe722`):

1. Leaks the kernel **KASLR slide** and confirms arbitrary kernel read.
2. Grooms the process **file-descriptor table** onto controlled donor pages, then uses a
   **stale GPU PTE** (DMA via `/dev/gc`) to read/write kernel memory it shouldn't reach.
3. Locates the fdtable tail, forges a `file` struct, and swaps a file pointer so a
   forged fd yields attacker-controlled kernel reads.
4. Patches `ucred` (`uid = 0`, caps) for **root**, and writes the protected
   `security_flags` debug page **directly via GPU DMA** through a patched process GPU
   `vmid` 8 KB leaf — no CPU PTE remap, so it survives leaving the User's Guide.

An earlier approach (`probe714`) reclaimed a parked kernel stack and planted a
StableEpilogue ROP chain for a clean resume; it remains in the tree as an automatic
fallback. Static RE targets `14.22/kernel.elf` (unslid base `0xffffffff80210000`,
FreeBSD 11.0 base); analyses live under `14.22/`.

## Current state

- **Achieved on retail 14.00:** WebKit R/W, KASLR defeat, kernel read, **root**
  (`rootFinal=1`), and a **persistent ★Debug Settings** menu written directly via GPU
  DMA (`verifyOk=1 gpuDirect=1`) that survives closing the User's Guide (until reboot).
- **Reliability:** the fdtable-tail reclaim is probabilistic (~per-run groom luck); a
  cold power-cycle gives the cleanest heap. Alignment-independent hit, slot-flag, and
  `ROP_TOO_LONG` fixes are in; per-run time is ~2x cut by harness speedups.
- **Next:** first unsigned code execution via the enabled JIT, toward an ELF loader.
  Not a reboot-persistent jailbreak or Linux.

## Layout

| path | what |
|---|---|
| `14.22/` | static RE of the 14.22 kernel (== 14.00 `.text`): findings, the jailbreak plan, epilogue/frame analyses |
| `13.60/` | 13.60 kernel artifacts (earlier reference target) |
| `galberik-userland/` | submodule: the WebKit probe + on-console harness (`host.py` fake-DNS/HTTPS server, `document/en/ps5/src` probe incl. `payload.probe722.js`, beacon log) |
| `lua-probes/` | `remote_lua_loader` Lua probes used for loader-based kernel recon on older firmware |
| `ps5-14.00-kernel-read.md` | writeup of the kernel-read milestone |
| `ps5wiki/` | teardown/reference mirror (gitignored — large images) |

## Harness notes

- The console is driven with [`ps5nav`](https://github.com/mja00/ps5nav) over a
  USB-gadget pad; HDMI is captured for screen state.
- `galberik-userland/host.py` serves the probe (`manuals.playstation.net` → host) and
  collects `[LOG] beacon …` lines into `logs/host.log`; the on-console run is
  operator-driven.

## Excluded from this mirror

Regenerable or oversized artifacts are gitignored: IDA `*.i64` databases, the Ghidra
project, full-kernel `*.asm` disassembly, raw `*-live.bin` RAM dumps, the `ps5wiki`
image mirror, caches/venvs, and separately-tracked upstream clones.

## Credits

This work stands on a lot of other people's.

- The **PS5 Lua loader** lineage — [`n0llptr/remote_lua_loader`](https://github.com/n0llptr/remote_lua_loader)
  and everyone it credits in turn: **flatz** (lua primitives + ideas), **specter & chendo**
  (WebKit implementations referenced throughout), **null_ptr** (umtx work), **gezine**,
  **al-azif**, **horror**, **ufm42**, and the wider scene that publishes its findings.
- The original Lua-primitive writeup on [memorycorruption.net](https://memorycorruption.net/posts/rce-lua-factorio/).
- **Galberik** ([`Andrew-dll/galberik-userland`](https://github.com/Andrew-dll/galberik-userland), @Andriushkajs) — the WebKit userland harness this builds on.
- **MotoSquid** ([`MotoSquid/PS5-14.00-Debug-Menu`](https://github.com/MotoSquid/PS5-14.00-Debug-Menu)) —
  the 14.00 stale-GPU-PTE kernel R/W + fdtable-swap + PTE-remap debug-menu technique and the
  `probe714` chain that the current kernel-read, root, and persistent-menu work is ported from.
  Their published process, evidence, and winning-run logs were the reference throughout.
- [`Vicdara/ps5-webkit-1400-findings`](https://github.com/Vicdara/ps5-webkit-1400-findings) — WebKit 14.00 notes referenced here.
- Tooling: **Ghidra** (NSA), **IDA Pro** (Hex-Rays) for static RE, and
  [`ps5nav`](https://github.com/mja00/ps5nav) for console control.
- Everyone else who shared knowledge with the community.

Any mistakes, dead ends, or bad takes in this repo are mine, not theirs.
