# What we have for a more reliable jailbreak (14.00)

## The two reliability killers and what governs each
| problem we fought | governed by | have it? |
|---|---|---|
| firstDup 14-vs-17, calibration geometry | bmalloc/IsoHeap/Gigacage in **libSceNKWebKit** + **NKWebProcess** | ✅ dumped (webkit/) |
| fd-table UAF reclaim lottery (the groom) | FreeBSD **kern_descrip.c** fdgrowtable + UMA zone allocator | ✅ 14.22 kernel.elf (.text == 14.00, slide-verified) |
| GPU-DMA kernel R/W primitive | **gc/dce** kernel driver (in kernel .text) + libSceGnmDriver userland | ✅ 14.22 .text + gpu-net/libSceGnmDriver |

## Dumps on hand
- `webkit/` — 9 modules, decrypted: NKWebKit 60MB (WebCore+WTF+bmalloc), Jsc 13MB (JIT), NKWebProcess, + reqs/posix/bundle
- `system/common/lib/` — 318 decrypted system modules (libkernel*, libSceNet, etc.)
- `gpu-net/` — libSceGnmDriver, libSceVideoOut, libSceNet, libSceLibcInternal (6)
- `14.22/kernel.elf` — full kernel (.text matches 14.00)

## The actual path to reliability — ANALYSIS, not more dumping
The entire multi-day grind was us EMPIRICALLY modeling the WebKit heap:
carrier sweeps, fdAlign, donor-freshness, the firstDup=14/17 ambiguity — all
guesses from log beacons. **We now have the real bmalloc.** From it we can COMPUTE:
1. Exactly where the CSSFontFace victim table seats -> calibration becomes
   deterministic (kill the carrier sweep).
2. The chunk geometry per heap size -> firstDup 14 vs 17 is derivable, not luck.
3. The reclaim page targeting -> the groom becomes deterministic, not a lottery.

Reading `WTF/FastMalloc` + `bmalloc/IsoHeap`/`Gigacage.cpp` in libSceNKWebKit
is the single highest-leverage reliability task. The kernel fd-table reclaim
side is readable in 14.22 kernel.elf (kern_descrip.c / UMA).

## What is NOT worth grabbing
- A live kernel dump: .text == our 14.22 proxy; only .data (per-boot runtime)
  is new, and it needs a kernel_copyout payload = panic risk that would cost
  the ~30-reload grind to rebuild the loader. Skip unless we specifically need
  a runtime constant.
