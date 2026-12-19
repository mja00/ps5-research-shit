import struct

# تنظیمات بر اساس فایل JSON دامپ KIMUNAKI
DATA_BASE = 0xffffffff9f0b0000
TEXT_SIZE = 13369344 # 0xCC0000
DATA_OFFSET = 13369344

print("Loading kernel dump (this may take a few seconds)...")
with open('kernel-13.60-live.bin', 'rb') as f:
    data = f.read()

# 1. پیدا کردن رشته "mp40\0"
target = b'mp40\x00'
pos = data.find(target)
if pos == -1:
    print("[-] Exact 'mp40\\0' string not found, trying 'mp40'")
    target = b'mp40'
    pos = data.find(target)
    if pos == -1:
        print("[-] 'mp40' string not found!")
        exit()

# محاسبه آدرس مجازی (VA)
if pos < DATA_OFFSET:
    va_mp40 = 0xffffffff9e3f0000 + pos
else:
    va_mp40 = DATA_BASE + (pos - DATA_OFFSET)

print(f"[+] Found 'mp40' string at VA: {hex(va_mp40)}")

# 2. پیدا کردن پوینتری که به این رشته اشاره می‌کند (dev + 0x58)
ptr_bytes = struct.pack('<Q', va_mp40)
ptr_pos = data.find(ptr_bytes)

if ptr_pos == -1:
    print(f"[-] Pointer to {hex(va_mp40)} not found in dump.")
    exit()

print(f"[+] Found pointer to 'mp40' at file offset: {hex(ptr_pos)}")

# محاسبه آدرس ساختار device_t
if ptr_pos < DATA_OFFSET:
    dev_va = 0xffffffff9e3f0000 + ptr_pos - 0x58
else:
    dev_va = DATA_BASE + (ptr_pos - DATA_OFFSET) - 0x58

print(f"[+] Device struct (device_t) VA: {hex(dev_va)}")

# 3. پیدا کردن پوینتری که به ساختار device_t اشاره می‌کند (bus_data_devices)
dev_bytes = struct.pack('<Q', dev_va)
dev_pos = data.find(dev_bytes)

if dev_pos == -1:
    print(f"[-] Pointer to device struct {hex(dev_va)} not found. Maybe it's linked via next pointer.")
    exit()

print(f"[+] Found pointer to device struct at file offset: {hex(dev_pos)}")

# 4. محاسبه آفست نهایی
if dev_pos < DATA_OFFSET:
    print(f"[-] Found in text section? Something is wrong.")
else:
    bus_va = DATA_BASE + (dev_pos - DATA_OFFSET)
    offset_from_data_base = bus_va - DATA_BASE
    print("\n==============================================")
    print(f"[***] EXACT BUS_DATA_DEVICES OFFSET: {hex(offset_from_data_base)}")
    print("==============================================\n")
