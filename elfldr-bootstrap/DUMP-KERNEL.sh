#!/usr/bin/env bash
# One-shot: dump the PS5 14.00 kernel once :9021 (elfldr) is live.
# Starts the PC receiver, then sends kdump.elf to the console.
set -u
IP="${PS5_IP:-192.168.48.93}"
DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="$DIR/../dumps/14.00/kernel_14.00.bin"

echo "[*] starting receiver on :9099 ..."
python3 "$DIR/kdump/recv_kdump.py" "$OUT" &
RECV=$!
sleep 1

echo "[*] sending kdump.elf to $IP:9021 ..."
python3 - "$IP" "$DIR/kdump/kdump.elf" <<'PY'
import socket,sys,time
ip=sys.argv[1]; data=open(sys.argv[2],'rb').read()
s=socket.socket(); s.settimeout(30); s.connect((ip,9021)); s.sendall(data)
print(f"[*] sent kdump.elf ({len(data)} B)")
try:
    while True:
        c=s.recv(4096)
        if not c: break
        print("  elfldr:", c.decode('utf-8','replace').strip()[:120])
except Exception: pass
s.close()
PY

wait $RECV
echo "[*] kernel dump complete — see dumps/14.00/kernel_14.00.bin(.info)"
