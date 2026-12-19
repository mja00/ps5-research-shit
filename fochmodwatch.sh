#!/usr/bin/env bash
# Watch dionysus host.log for 14.10 cred-write progress after the fo_chmod fix.
# Reconnecting tail; maps sid->firmware via HELLO, flags P730H/root/foOk for 14.10 sids.
while true; do
  ssh -o ServerAliveInterval=15 -o ServerAliveCountMax=3 dionysus \
    "tail -n0 -F ~/ps5-host/logs/host.log" 2>/dev/null
  echo "[watch] ssh tail dropped; reconnecting in 5s" >&2
  sleep 5
done | awk '
  /HELLO/ {
    if (match($0, /sid=[0-9a-f]+/)) { s=substr($0,RSTART+4,RLENGTH-4) }
    if ($0 ~ /PlayStation 5\.14\.10/ && s!="") { fw1410[s]=1 }
    next
  }
  {
    if (match($0, /sid=[0-9a-f]+/)) { s=substr($0,RSTART+4,RLENGTH-4) } else { next }
    if (!(s in fw1410)) next
    if ($0 ~ /foOk=1/)       print "[1410 foOk=1] " $0
    if ($0 ~ /P730H /)       print "[1410 P730H!!] " $0
    if ($0 ~ /rootOk=1/)     print "[1410 ROOT!!!] " $0
    fflush()
  }
'
