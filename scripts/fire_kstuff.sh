#!/usr/bin/env bash
# Fire a kstuff diag ELF with klog streaming, refusing to send unless the klogtail stream is proven live.
#   scripts/fire_kstuff.sh <elf> <tag>      (WAIT=secs after send, default 60)
set -u
ELF=$(realpath "$1"); TAG=$2
cd "$(dirname "$0")/../elfldr-bootstrap" || exit 1
OUT=klogtail/${TAG}_klog.txt
CUM=$OUT.cumulative

python3 -u klogtail/recv_klog.py "$OUT" > "klogtail/${TAG}_recv.log" 2>&1 &
RECV=$!
trap 'kill $RECV 2>/dev/null' EXIT
sleep 1
# A stale receiver on :9099 would make every klogtail send land elsewhere, so stop before sending anything.
if ! kill -0 $RECV 2>/dev/null; then echo "klog receiver failed to start:"; cat "klogtail/${TAG}_recv.log"; exit 1; fi

# klogtail is sent exactly once: extra copies left running on the console preceded an install-time death.
./send-payload.sh -w 10 klogtail/klogtail.elf || exit 2
sleep 6

# A freshly booted console can be silent for a while, so provoke a line: a bare connect makes elfldr log a failed receive.
before=$(stat -c %s "$CUM" 2>/dev/null || echo 0)
nc -z -w2 192.168.48.93 9021 >/dev/null 2>&1
live=0
for _ in $(seq 10); do
  sleep 1
  if [ "$(stat -c %s "$CUM" 2>/dev/null || echo 0)" -gt "$before" ]; then live=1; break; fi
done
if [ $live = 0 ]; then echo "klog stream not live; NOT firing"; exit 3; fi
echo "klog stream live; firing $ELF"

./send-payload.sh -w 10 "$ELF" || exit 4
sleep "${WAIT:-60}"
grep -a 'kstuff-ng' "$CUM" | tail -30
# Probe last: a bare connect to elfldr is logged as a failed payload receive.
if nc -z -w2 192.168.48.93 9021; then echo LOADER_STILL_UP; else echo LOADER_DOWN; fi
