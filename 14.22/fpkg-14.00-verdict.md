# FPKG on 14.00 via kstuff-ng — RE verdict

## Question
Can we get FPKG (fake-package install) working on our 14.00 console? Our
kstuff_1400.elf (built with FPKG_FW_14_PLUS=1) PANICS the console on load.

## Static RE findings (vs 14.22 kernel proxy + dumped modules)
- 14.00 FPKG profile DATA_BASE 0xffffffff80ef0000 = TEXT+0xce0000 — CORRECT (matches our derivation)
- event_head 0xffffffff83bda778 = NULL list head in kernel — CORRECT
- phase3/4_callback 0x804655a0/a8 = clean CFI jump-thunks (jmp+int3, 8-byte aligned) — plausibly correct
- 14.10's thunk 0x80469ba0 also valid — large thunk table intact
- FPKG pre-validates simple patch targets (memcmp guard, fpkg_manager.c:369) -> a wrong SIMPLE
  offset BAILS gracefully, does NOT panic. So the panic is NOT a simple fixable table offset.

## Root cause: the A53 / SDBGP transport (not optional, not statically verifiable)
- kstuff-ng FPKG is built on the **A53 security co-processor** via **SDBGP** (DECI5 System Debug
  Protocol): SDBGP_READ_MEMORY/WRITE_MEMORY/GET_BACKTRACE/GET_MSGBUF (a53_transport.c).
- a53_transport_initialize() is the CORE install path (fpkg_manager.c:572/624), called
  unconditionally — there is NO non-A53 fallback. Modern PS5 FW moved pkg-sig verification so
  pure-kernel patches are insufficient; A53/SDBGP is required.
- fpkg_manager.c:702: "CRITICAL FPKG install error: A53 state may be modified; reboot is
  required before another attempt" == EXACTLY the panic-reboot we observed.
- The 14.00 A53/SDBGP offsets + protocol handling are EchoStretch's "not console-tested" part.
  A53 co-processor behavior is NOT verifiable against a kernel ELF — only on live hardware.

## Diagnostic tooling blocked
- klogsrv-ps5.elf (the kernel-log streamer that would show the exact panic step) will NOT bind
  :3232 under our elfldr kernel-R/W context (ftpsrv :2121 runs fine, so the daemon is healthy;
  klogsrv specifically fails — likely a /dev/klog access difference vs the SDK kernel setup).

## Verdict
FPKG on 14.00 is blocked on the **A53/SDBGP path**, which is:
(a) the core (non-optional) FPKG mechanism in kstuff-ng,
(b) not console-tested for 14.00 upstream (EchoStretch flagged it),
(c) statically unverifiable (depends on live A53 co-processor behavior),
(d) panic-on-failure with "reboot required" (what we hit).
This is NOT a quick offset fix. Getting it needs live SDBGP/A53 RE with repeated
panic-reboots, or waiting for upstream to console-test 14.00.

## What works instead (no A53)
AniketosHEN homebrew / FSELF launching is live on 14.00 (proven). The gap is ONLY
fake-package install. Payload-based homebrew (ELF/FSELF over :9021 + AniketosHEN) covers
most use cases without the A53 risk.
