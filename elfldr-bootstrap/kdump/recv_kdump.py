#!/usr/bin/env python3
# PC-side kernel dump receiver. Listens on :9099, saves the streamed kernel image.
# Run this FIRST, then send kdump.elf to the PS5 elfldr (:9021).
import socket, struct, sys, os

OUT = sys.argv[1] if len(sys.argv) > 1 else "../../dumps/14.00/kernel_14.00.bin"
PORT = 9099
os.makedirs(os.path.dirname(os.path.abspath(OUT)), exist_ok=True)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", PORT)); srv.listen(1)
print(f"[recv] listening on :{PORT} -> {OUT}")
print("[recv] now send kdump.elf to the PS5 :9021")

conn, addr = srv.accept()
print(f"[recv] connected from {addr}")
conn.settimeout(30)

# header: 8s magic, I fw, I pad, Q text_base, Q span
hdr = b""
while len(hdr) < 32:
    c = conn.recv(32 - len(hdr))
    if not c: break
    hdr += c
magic, fw, pad, text_base, span = struct.unpack("<8sIIQQ", hdr[:32])
print(f"[recv] magic={magic} fw=0x{fw:x} text_base=0x{text_base:x} span=0x{span:x}")

got = 0
with open(OUT, "wb") as f:
    try:
        while got < span:
            c = conn.recv(0x10000)
            if not c: break
            f.write(c); got += len(c)
            if got % (0x400000) < 0x10000:
                print(f"  {got//1048576} MB / {span//1048576} MB")
    except socket.timeout:
        print("[recv] timeout")
conn.close()
print(f"[recv] DONE: {got} bytes ({got/1048576:.1f} MB) -> {OUT}")
# write a sidecar with the load address for reconstruction
with open(OUT + ".info", "w") as f:
    f.write(f"fw=0x{fw:x}\ntext_base=0x{text_base:x}\nspan=0x{span:x}\nbytes={got}\n")
print(f"[recv] load address + fw written to {OUT}.info")
