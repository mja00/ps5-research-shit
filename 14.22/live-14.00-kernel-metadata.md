# PS5 14.00 live kernel metadata (captured 2026-12-19)

Captured via the kdump payload header (before the .text copyout panicked):
- firmware   = `0x14000039` (14.00)
- text_base  = `0xffffffff96e70000` (SLID runtime kernel .text base)
- unslid     = `0xffffffff80210000` (matches 14.22/kernel.elf)
- KASLR slide= `0x16c60000`
- data_base  = `0xffffffff97b50000` (slid; = text + 0xce0000)

## kdump v1 panic
`kernel_copyout(TEXT_BASE, buf, 0x10000)` panicked the console on the first chunk.
Cause: 64 KB chunk overflowed the kernel pipe buffer, and/or kernel .text is
read-protected via that primitive. We already have full .text from
`14.22/kernel.elf` (slide-verified identical to live 14.00).

## kdump v2 (staged, safe)
`elfldr-bootstrap/kdump/kdump.c` now dumps the readable `.data` region from
DATA_BASE in 0x1000 (page) chunks -> streams to PC :9099. Fire via
`elfldr-bootstrap/DUMP-KERNEL.sh` once :9021 is live again.
