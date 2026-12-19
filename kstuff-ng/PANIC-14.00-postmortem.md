# kstuff_1400.elf panicked 14.00 on load (expected-risk test)

## What happened
Sent our FPKG_FW_14_PLUS=1 kstuff build to the live :9021 elfldr (kstuff was
NOT otherwise loaded — autoload=false, no kstuff in daemon log, so this was the
supported single-kstuff path, not a double-patch). Console PANICKED during
kstuff kernel-patch application. Loader lost.

## Most likely cause (ranked)
1. The 14.00 kstuff KERNEL/shellcore offsets (EchoStretch source `{0x1400U,...}`
   profile) are NOT correct for THIS retail 14.00 build / console. The repo
   itself flags 14.xx FPKG as "not console-tested"; the offsets exist but are
   unverified. kstuff's prosper0gdb/core applies patches at these offsets with
   no bounds check once it recognizes the fw -> wrong write -> panic.
2. [less likely] kstuff's prosper0gdb kernel-RW re-bootstrap conflicted with the
   kernel state AniketosHEN left (even with kstuff autoload off, AniketosHEN's
   app-jailbreak byte patches are applied).

## Fix path before retrying (do NOT just resend)
1. VERIFY the 14.00 offsets in kstuff's `fpkg-firmware-profile.h` {0x1400,...}
   and the prosper0gdb/shellcore 14.00 tables AGAINST our kernel. We have
   14.22/kernel.elf (.text == 14.00). Resolve each offset symbol in our kernel
   and confirm kstuff's constant points at the right function/patch site. Any
   mismatch = the panic cause; correct it and rebuild.
2. Prefer testing kstuff FIRST on a fresh exploit (before AniketosHEN) to remove
   the conflict variable entirely.
3. Consider: the community 14.00 kstuff offsets may simply not be published/
   correct yet. etaHEN/kstuff officially cap at 13.60 for a reason. 14.00 FPKG
   is genuinely frontier - may need offsets derived from the real 14.00 kernel.

## Note
app-jailbreak (homebrew FSELF launching) via AniketosHEN worked fine on 14.00.
It's specifically the FPKG *kernel patches* that are unverified at 14.00.
