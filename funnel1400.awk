/HELLO/ {
  if (match($0,/sid=[0-9a-f]+/)) { s=substr($0,RSTART+4,RLENGTH-4); if ($0 ~ /\/14\.00\)/) fw[s]=1 }
}
/sid=/ {
  if (match($0,/sid=[0-9a-f]+/)) s=substr($0,RSTART+4,RLENGTH-4); else next
  if (!(s in fw)) next
  seen[s]=1
  if ($0 ~ /P730F /) reachF[s]=1
  if ($0 ~ /credOk=1/) cred[s]=1
  if ($0 ~ /P730H /) H[s]=1
  if ($0 ~ /P730J0 /) J0[s]=1
  if ($0 ~ /rootOk=1/) root[s]=1
  if ($0 ~ /CODEEXEC=1/) ce[s]=1
}
END {
  for (s in seen){nS++; if(s in reachF)nF++; if(s in cred)nC++; if(s in H)nH++; if(s in J0)nJ++; if(s in root)nR++; if(s in ce)nE++}
  printf "14.10 sids:%d reachF:%d credOk:%d P730H:%d P730J0:%d ROOT:%d CODEEXEC:%d\n", nS,nF,nC,nH,nJ,nR,nE
  printf "ROOTED:"; for (s in root) printf " %s", s; print ""
  printf "credOk-no-root:"; n=0; for (s in cred) if(!(s in root)){printf " %s", s; n++; if(n>=12)break}; print ""
}
