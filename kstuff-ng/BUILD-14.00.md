# kstuff-ng built for 14.00 (FPKG_FW_14_PLUS=1)

## Result
`elfldr-bootstrap/kstuff_1400.elf` — kstuff-ng v1.05 source, built with the
optional `FPKG_FW_14_PLUS=1` switch that raises the FPKG policy ceiling from
13.60 (stock) to 14.10. The 14.00 kernel/shellcore/prosper0gdb offsets already
exist in the official source (`fpkg-firmware-profile.h` has a complete `{0x1400U,
0x6a09b0U, ...}` entry); stock builds only *policy-cap* FPKG at 13.60. ELF64 DYN
x86-64, entry 0x0 — loads via the ps5-payload-dev elfldr (our :9021 daemon).

## Build recipe (reproduce)
1. SDK: ps5-payload-dev sdk (prospero-clang) at $PS5_PAYLOAD_SDK
2. yasm (UELF crt.asm) + nasm (isa-l_crypto) + system clang w/ ld.lld (aarch64 A53 blob)
3. SQLite 3.46.1 for PS5:
   prospero-clang -O2 -fPIC -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION -c sqlite3.c
   -> ar into $SDK/target/user/homebrew/lib/libsqlite3.a ; cp sqlite3.h $SDK/target/include/
4. git clone --recurse-submodules (BearSSL + intel/isa-l_crypto)
5. make FPKG_FW_14_PLUS=1 "FPKG_A53_LD=$SDK/bin/clang -fuse-ld=lld -Wl,--image-base=0"
   (the -fuse-ld=lld + --image-base=0 override is needed because system GNU ld
    lacks aarch64 emulation for the A53 security-processor FPKG bootstrap blob)

## IMPORTANT — how to test safely
kstuff applies KERNEL patches and expects to be the FIRST payload on a FRESH
exploit (its recommended order is: kstuff-ng -> shadowmountplus -> nanodns -> ftpsrv).
Do NOT load it on top of AniketosHEN (which already patched the kernel/ShellUI)
— double kernel patching risks a panic.

Clean test = fresh WebKit exploit -> send kstuff_1400.elf to :9021 FIRST ->
watch for "kstuff-ng ... welcome" (core patches OK) then
"FPKG patch installed successfully" (FPKG ready). Only then load HEN/ftpsrv/etc.

Graceful-bail strings ("your firmware is not supported (prosper0gdb)/(shellcore)",
"FPKG/resume disabled for this firmware/build") mean it fails cleanly rather than
panicking if a profile is missing — but 14.00 IS present, so it will apply patches.
