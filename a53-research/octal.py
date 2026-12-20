from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import (
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X9,
    UC_ARM64_REG_X15,
    UC_ARM64_REG_X18,
)
from unicorn import UC_PROT_ALL

# ==========================================
# Load original machine code from inner.elf
# ==========================================

data = Path("inner.elf").read_bytes()

CODE_BASE = 0x06000000
CODE_SIZE = 0x2000
CODE_FILE_OFFSET = 0x170000
CODE_LENGTH = 0x1140

code = data[CODE_FILE_OFFSET:CODE_FILE_OFFSET + CODE_LENGTH]

if len(code) != CODE_LENGTH:
    raise RuntimeError("Could not read complete code section")

# ==========================================
# Memory layout K I M U N A K I
# ==========================================

STACK_BASE = 0x70000000
STACK_SIZE = 0x4000

TABLE_BASE = 0x71000000
TABLE_SIZE = 0x1000

SP = STACK_BASE + 0x1000

BUFFER_START = SP + 0xA0
BUFFER_SIZE = 0x15
BUFFER_END = BUFFER_START + BUFFER_SIZE

# ==========================================
# Initialize Unicorn
# ==========================================

uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

uc.mem_map(CODE_BASE, CODE_SIZE, UC_PROT_ALL)
uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
uc.mem_map(TABLE_BASE, TABLE_SIZE, UC_PROT_ALL)

uc.mem_write(CODE_BASE, code)

# Synthetic digit table for this isolated loop test.
# The real table at 0x2000075d is absent from the dumps.
uc.mem_write(TABLE_BASE, b"01234567")

# Stack and buffer initialization
uc.mem_write(STACK_BASE, b"\xCC" * STACK_SIZE)

# Guard byte and buffer
uc.mem_write(BUFFER_START - 8, b"\xCC" * 8)
uc.mem_write(BUFFER_START, b"\xCC" * BUFFER_SIZE)

# The formatter normally loads this pointer from [sp + 0x18].
uc.mem_write(
    SP + 0x18,
    BUFFER_END.to_bytes(8, "little")
)

# ==========================================
# Register state at 0x06000874
# ==========================================

uc.reg_write(UC_ARM64_REG_SP, SP)
uc.reg_write(UC_ARM64_REG_PC, 0x06000874)

# Radix 8
uc.reg_write(UC_ARM64_REG_X9, 8)

# UINT64_MAX
uc.reg_write(UC_ARM64_REG_X18, 0xFFFFFFFFFFFFFFFF)

# Digit table
uc.reg_write(UC_ARM64_REG_X15, TABLE_BASE)

# ==========================================
# Monitor memory writes
# ==========================================

writes = []

def on_write(uc, access, address, size, value, user_data):
    writes.append((address, size, value))

uc.hook_add(UC_HOOK_MEM_WRITE, on_write)

# ==========================================
# Execute actual instructions
# Stop before 0x060008ec
# ==========================================

print("==========================================")
print("     K I M U N A K I")
print("==========================================")

print(f"Code source : inner.elf + {CODE_FILE_OFFSET:#x}")
print(f"Entry       : {0x06000874:#x}")
print(f"Stop        : {0x060008ec:#x}")
print(f"Input       : UINT64_MAX")
print(f"Buffer      : {BUFFER_START:#x} - {BUFFER_END - 1:#x}")
print(f"Guard       : {BUFFER_START - 1:#x}")
print()

try:
    uc.emu_start(0x06000874, 0x060008ec, count=1000)
    print("[+] Emulation completed")
except Exception as e:
    print("[!] Emulation error:", e)

# ==========================================
# Results
# ==========================================

guard = uc.mem_read(BUFFER_START - 1, 1)
buffer = uc.mem_read(BUFFER_START, BUFFER_SIZE)

print()
print("========== MEMORY WRITE REPORT ==========")

print(f"Total writes: {len(writes)}")

for address, size, value in writes:
    print(
        f"WRITE address={address:#x} "
        f"size={size} value={value:#x}"
    )

print()
print("========== BUFFER RESULT ==========")

print("Guard byte :", guard.hex())
print("Buffer     :", buffer.decode("ascii", errors="replace"))
print("Buffer hex :", buffer.hex(" "))

underflow = any(
    address < BUFFER_START
    for address, size, value in writes
)

print()
print("========== VERDICT ==========")

if underflow:
    print("[CONFIRMED] A write occurred before BUFFER_START")
else:
    print("[NOT CONFIRMED] No write before BUFFER_START")

print("Expected octal:", "1" + "7" * 21)
