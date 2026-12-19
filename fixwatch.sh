#!/usr/bin/env bash
# Validate the 14.10 async-P730G fix. Only sids whose HELLO we see live (loaded
# post-fix). The real test: a 14.10 run with credOk=1 must now also emit P730GX
# (main thread survived the R17 beacon) instead of hanging. Also flags real root.
while true; do
  ssh -o ServerAliveInterval=15 -o ServerAliveCountMax=3 dionysus \
    "tail -n0 -F ~/ps5-host/logs/host.log" 2>/dev/null
  echo "[fixwatch] tail dropped; reconnecting" >&2; sleep 5
done | awk '
  function sidof(){ if(match($0,/sid=[0-9a-f]+/)) return substr($0,RSTART+4,RLENGTH-4); return "" }
  /HELLO/ { s=sidof(); if(s!="" && $0 ~ /\/14\.10\)/){ fw[s]=1 } next }
  { s=sidof(); if(s=="" || !(s in fw)) next
    if ($0 ~ /P730GX/) gx[s]=1
    # THE test: a credOk=1 run. Did the main thread survive R17 (P730GX present)?
    if ($0 ~ /P730G / && $0 ~ /credOk=1/ && !(creport[s])) {
      creport[s]=1
      printf "[14.10 credOk=1 TEST] sid=%s P730GX=%d  => fix-worked=%s\n", s, (s in gx)?1:0, (s in gx)?"YES (no hang)":"NO (still hung)"; fflush()
    }
    # Real root (cred must be nonzero in the P730$/P730H line, not the -2 untouched ones)
    if ($0 ~ /rootOk=1/ && $0 ~ /cred=0xffff/ && !(r[s])) { r[s]=1; printf "[14.10 ROOT!!!] sid=%s %s\n", s, $0; fflush() }
    if ($0 ~ /CODEEXEC=1/ && !(ce[s])) { ce[s]=1; printf "[14.10 CODEEXEC] sid=%s\n", s; fflush() }
  }
'
