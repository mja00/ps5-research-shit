<img src="assets/icon.svg" width="72" height="72" alt="">

# ps5-exploration

**Full homebrew enablement on PlayStation 5 firmware 14.00**, driven entirely from
artifacts dumped off the console itself. No vendor kernel dumps or SPRX for 14.00 exist
or are used — static RE is done against the 14.22 kernel, whose `.text` matches 14.00
only in the low entry region; everything else is checked against live 14.00 data.

> Private research notes on hardware I own. This documents *how the platform works*,
> not a turnkey exploit. Firmware binaries and large dumps are never committed.

---

## Status

The full chain lands on **retail firmware 14.00**, end to end:

```mermaid
flowchart LR
  WK[WebKit R/W<br/>User's Guide webview] --> KR[KASLR + kernel R/W<br/>stale-GPU-PTE]
  KR --> ROOT[root<br/>ucred patch]
  ROOT --> DBG[★Debug Settings<br/>persistent, GPU-DMA]
  ROOT --> CX[unsigned code exec<br/>jitshm]
  CX --> ELF[ELF64 loader]
  ELF --> D[elfldr daemon :9021<br/>persistent in SceRedisServer]
  D --> HEN[AniketosHEN Toolbox :9048]
```

| milestone | state | evidence |
|---|:---:|---|
| WebKit R/W + KASLR defeat | ✅ | reachable via `manuals.playstation.net` webview |
| Kernel read/write | ✅ | stale-GPU-PTE + IPv6-pktopts/pipe |
| **root** | ✅ | `rootFinal=1` |
| Persistent **★Debug Settings** | ✅ | `verifyOk=1 gpuDirect=1` (survives closing the Guide) |
| Unsigned **code execution** | ✅ | `CODEEXEC=1` (jitshm RX/RW) |
| **ELF64 loader** | ✅ | `elfOk=1` — loads real homebrew |
| **elfldr daemon** on TCP 9021 | ✅ | persistent in `SceRedisServer`, survives WebKit death |
| **AniketosHEN Toolbox** | ✅ | HEN control port `:9048` online |
| Decrypted system-module dump | ✅ | 326 modules incl. full WebKit/JSC stack |
| FPKG (fake-package install) | 🚧 | first backups boot with development `kstuff-ng` builds; licensing and legacy fPKG still open |
| Reboot-persistence / Linux | ❌ | out of scope |

**Reliability:** the WebKit RCE calibration and the fdtable-tail reclaim are
probabilistic (per-run groom luck). A cold power-cycle gives the cleanest heap. The
`firstDup`/alignment, donor-freshness, and `ROP_TOO_LONG` fixes land the hit far more
reliably; the full chain has been brought up to AniketosHEN multiple times.

---

## The approach

Entry is the WebKit engine reachable through the console's **User's Guide** webview,
served locally by a fake-DNS + HTTPS host (`manuals.playstation.net` → host). From a
WebKit R/W primitive the probe (`payload.probe750.js`) walks to a **stale-GPU-PTE**
kernel read/write, defeats KASLR, patches `ucred` for root, and writes the debug-flag
page directly via **GPU DMA** (no CPU PTE remap, so the ★Debug Settings menu survives
closing the Guide). From there it enables **jitshm** RX/RW for unsigned code, runs a
native ELF loader, and launches the stock **elfldr** (v0.28, 14.00-native) which
daemonizes a payload server on **TCP 9021** inside `SceRedisServer`. Sending
`AniketosHEN` over that socket brings up the full **HEN Toolbox**.

Static RE targets `14.22/kernel.elf` (unslid base `0xffffffff80210000`, FreeBSD 11.0
base); start at the [research index](14.22/README.md). Current state and next steps are in
[`HANDOFF.md`](HANDOFF.md).

---

## What was dumped from the console

With kernel R/W + root, the FTP payload reads modules through the kernel's own
self-decryption path, yielding **clean decrypted 14.00 ELFs**:

- **326 decrypted system modules** (`dumps/14.00/`, gitignored) — `libkernel`,
  `libSceLibcInternal`, the full network/web stack, and more.
- **The complete WebKit stack** — `libSceNKWebKit.sprx` (60 MB, WebKit 605.1.15),
  `libSceJsc.sprx` (JavaScriptCore), `NKWebProcess.self` — including the `SceNKBMalloc`
  / `IsoHeap` / `Gigacage` allocator internals that govern the RCE calibration geometry.
- Live kernel metadata (slid base, firmware word `0x14000039`).

---

## Payload toolkit

Small freestanding payloads sent to the live `:9021` daemon (all pure-userland, no
panic risk unless noted):

| payload | purpose |
|---|---|
| `ftpsrv-ps5.elf` | root FTP server — pull decrypted modules / configs |
| `klogtail` | stream `kern.msgbuf` to the PC (kstuff FPKG diagnosis) |
| `kdump` | panic-safe kernel `.data` dumper (4 KiB chunks) |
| `dbnuke` | recursive unlink of the WebView localStorage DB |
| `kstuff_1400*` | `kstuff-ng` FPKG enabler (14.00 build, in progress) |

---

## Layout

| path | what |
|---|---|
| [`14.22/`](14.22/README.md) | static RE of the 14.22 kernel and 14.00 on-console results, one document per topic |
| `13.60/` | 13.60 kernel artifacts (earlier reference target) |
| `galberik-userland/` | submodule: the WebKit probe + on-console harness (`host.py` fake-DNS/HTTPS server, `document/en/ps5/src/poc` probes, active one `payload.probe750.js`, beacon log) |
| `elfldr-bootstrap/` | ELF-loader bringup + the payload toolkit (sources; built `.elf` gitignored) |
| `kstuff-ng/` | submodule: `kstuff-ng` built for 14.00 (`FPKG_FW_14_PLUS=1`), toward FPKG |
| `dumps/14.00/` | decrypted module dump (gitignored — copyright + size) |
| `lua-probes/` | `remote_lua_loader` Lua probes for loader-based recon on older firmware |

---

## Harness notes

- The console is driven with [`ps5nav`](https://github.com/mja00/ps5nav) over a
  USB-gadget pad; HDMI is captured for screen state.
- `galberik-userland/host.py` serves the probe and collects `[LOG] beacon …` lines into
  `logs/host.log`; the on-console run is operator-driven.
- Regenerable/oversized artifacts are gitignored: IDA `*.i64` databases, the Ghidra
  project, full-kernel `*.asm`, raw `*-live.bin` RAM dumps, the `ps5wiki` image mirror,
  decrypted `dumps/`, built `*.elf` payloads, and transient capture logs.

---

## Credits

This work stands on a lot of other people's.

- **MotoSquid** ([`MotoSquid/PS5-14.00-Debug-Menu`](https://github.com/MotoSquid/PS5-14.00-Debug-Menu))
  — the 14.00 stale-GPU-PTE kernel R/W + fdtable-swap debug-menu technique, the
  `probe714`→`probe757` chain the current kernel-read/root/ELF-loader work is built on,
  and the published evidence + winning-run logs that were the reference throughout.
- **ZigZagBoi1** ([`ZigZagBoi1/V14.00-v14.23-Research`](https://github.com/ZigZagBoi1/V14.00-v14.23-Research))
  — the fat-PS5 / `firstDup` calibration and `fdAlign` reliability work.
- **Galberik** ([`Andrew-dll/galberik-userland`](https://github.com/Andrew-dll/galberik-userland), @Andriushkajs)
  — the WebKit userland harness this builds on.
- **xS3Cx** ([`xS3Cx/AniketosHEN`](https://github.com/xS3Cx/AniketosHEN)) — the HEN
  toolbox brought up over `:9021`.
- **EchoStretch** and the **ps5-payload-dev** project
  ([`kstuff-ng`](https://github.com/EchoStretch/kstuff-ng),
  [`elfldr`](https://github.com/ps5-payload-dev/elfldr)) — the ELF loader daemon and
  the FPKG/kernel-patch layer (14.00 FPKG work in progress here).
- The **PS5 Lua loader** lineage — [`n0llptr/remote_lua_loader`](https://github.com/n0llptr/remote_lua_loader)
  and everyone it credits: **flatz**, **specter & chendo**, **null_ptr**, **gezine**,
  **al-azif**, and the wider scene that publishes its findings. Original Lua-primitive
  writeup on [memorycorruption.net](https://memorycorruption.net/posts/rce-lua-factorio/).
- [`Vicdara/ps5-webkit-1400-findings`](https://github.com/Vicdara/ps5-webkit-1400-findings)
  — WebKit 14.00 notes referenced here.
- Tooling: **Ghidra** (NSA), **IDA Pro** (Hex-Rays), rizin, and
  [`ps5nav`](https://github.com/mja00/ps5nav) for console control.
- Everyone else who shared knowledge with the community.

Any mistakes, dead ends, or bad takes in this repo are mine, not theirs.
