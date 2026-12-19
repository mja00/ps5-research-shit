# Decrypted 14.00 WebKit stack

Source: `/system_ex/common_ex/lib` on retail PS5 14.00, pulled via ftpsrv-ps5
through the live AniketosHEN elfldr daemon (:9021). All read DECRYPTED through
the kernel's self-decrypt path (ftpsrv runs as root). Firmware build string:
`Neko.1400.PPR.Dist`. WebKit 605.1.15 / Safari 17.0.

| file | size | what |
|---|---|---|
| libSceNKWebKit.sprx | 60 MB | WebKit engine: WebCore + WTF + **SceNKBMalloc / bmalloc_IsoHeap / Gigacage** |
| libSceJsc.sprx | 13 MB | JavaScriptCore (JIT, DFG/FTL, the JS engine) |
| libSceNKWebKitRequirements.sprx | 2.8 MB | WebKit runtime requirements |
| libSceNKWeb.sprx | 1.9 MB | NK web layer |
| NKWebProcess.self | 94 KB | WebProcess binary (governs fd baseline / firstDup) |
| NKWebProcessHeapLimited.self | 94 KB | heap-limited WebProcess variant |
| NKWebProcessMediaApp.self | 94 KB | media-app WebProcess variant |
| libScePosixForWebKit.sprx | 79 KB | POSIX layer for WebKit |
| libSceNKWebCdlgInjectedBundle.sprx | 71 KB | injected bundle (common dialog) |

## Why these matter
- **bmalloc/IsoHeap/Gigacage in libSceNKWebKit** is the allocator that decides
  heap chunk placement — i.e. the firstDup=14-vs-17 / calibration geometry /
  groom behaviour we reverse-engineered by log inference. These binaries let us
  read it directly instead of guessing.
- **NKWebProcess.self** determines the WebProcess fd baseline (firstDup).
- **libSceJsc** is the JIT target for any future JSC-based bug.

All are FreeBSD ELF64 x86-64 DYN, ready for Ghidra/IDA.
(Binaries themselves are gitignored for size; re-dumpable via ftpsrv.)
