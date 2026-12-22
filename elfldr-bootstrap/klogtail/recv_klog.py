#!/usr/bin/env python3
# PC-side kernel-log receiver for klogtail.
#
#   recv_klog.py [OUT]            # Option A (sysctl): default
#   recv_klog.py --krw [OUT]      # Option B (kernel R/W ring)
#   recv_klog.py --connect IP [OUT]  # klogtail_listen.elf: connect to the PS5 instead of listening
#
# Run this FIRST, then send klogtail.elf (or klogtail_krw.elf) to the PS5 :9021.
# It prints new klog lines live (tail -f style) and keeps OUT overwritten with
# the full latest snapshot. When the console panics/reboots the socket drops and
# OUT holds the complete klog trail up to the failing step.
import socket, struct, sys, os, time

args = sys.argv[1:]
CONNECT = None
if "--connect" in args:
    i = args.index("--connect")
    CONNECT = args[i + 1]
    del args[i:i + 2]
argv = [a for a in args if a != "--krw"]
KRW  = "--krw" in args
OUT  = argv[0] if argv else "klog_latest.txt"
PORT = 9099

if CONNECT:
    # klogtail_listen needs a moment after the send before :9099 accepts.
    for attempt in range(40):
        try:
            conn = socket.create_connection((CONNECT, PORT), timeout=3)
            conn.settimeout(None)
            break
        except OSError:
            time.sleep(0.5)
    else:
        sys.exit(f"[recv] could not connect to {CONNECT}:{PORT} (was klogtail_listen.elf sent?)")
    print(f"[recv] connected to {CONNECT}:{PORT} -> {OUT}")
else:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT)); srv.listen(1)
    print(f"[recv] listening on :{PORT} ({'KRW' if KRW else 'sysctl'}) -> {OUT}")
    print(f"[recv] now send {'klogtail_krw.elf' if KRW else 'klogtail.elf'} to the PS5 :9021")
    conn, addr = srv.accept()
    print(f"[recv] connected from {addr}")

def recvn(n):
    b = b""
    while len(b) < n:
        c = conn.recv(n - len(b))
        if not c: return None
        b += c
    return b

prev = b""
CUM = OUT + ".cumulative"   # never loses lines to ring rotation / reboot
_cf = open(CUM, "wb")

def emit(cur):
    # Overwrite OUT with the full snapshot; print + append only the NEW suffix.
    global prev
    with open(OUT, "wb") as f:
        f.write(cur)
    if cur.startswith(prev):
        new = cur[len(prev):]
    else:
        new = b"\n=== [resync: buffer wrapped or reset] ===\n" + cur
    if new:
        sys.stdout.buffer.write(new); sys.stdout.flush()
        _cf.write(new); _cf.flush()   # cumulative: append every new line ever seen
    prev = cur

try:
    if not KRW:
        hdr = recvn(16)
        if not hdr: sys.exit("[recv] no header")
        magic, fw, rc = struct.unpack("<8sIi", hdr)
        print(f"[recv] magic={magic} fw=0x{fw:x} first_sysctl_rc={rc}")
        if rc != 0:
            print("[recv] !! sysctl kern.msgbuf failed on the console "
                  "-> rebuild with Option B: make klogtail_krw.elf ; recv_klog.py --krw")
        while True:
            lb = recvn(4)
            if not lb: break
            (ln,) = struct.unpack("<I", lb)
            payload = recvn(ln) if ln else b""
            if payload is None: break
            emit(payload)
    else:
        hdr = recvn(24)
        if not hdr: sys.exit("[recv] no header")
        magic, fw, _pad, sva = struct.unpack("<8sIIQ", hdr)
        print(f"[recv] magic={magic} fw=0x{fw:x} msgbuf_struct_va=0x{sva:x}")
        while True:
            meta = recvn(8)
            if not meta: break
            wpos, size = struct.unpack("<II", meta)
            ring = recvn(size)
            if ring is None: break
            # No-wrap common case: ring[0:wpos] is linear oldest->newest.
            # If the tail region past wpos is non-zero the ring wrapped; splice it.
            tail = ring[wpos:].rstrip(b"\x00")
            cur = (tail + ring[:wpos]) if tail else ring[:wpos]
            emit(cur)
except KeyboardInterrupt:
    pass
finally:
    conn.close()
    _cf.close()
    print(f"\n[recv] DONE: {len(prev)} bytes latest -> {OUT}")
    print(f"[recv] cumulative (full history, nothing rotated out) -> {CUM}")
