#!/usr/bin/env python3
"""One-pass per-session aggregation of the public ps5-host beacon log.

Groups beacons by sid and cross-tabs root-success against firstDup, ready,
slot formation and the reclaim params, to find what actually predicts a hit.
"""
import re
import sys
from collections import defaultdict

LOG = sys.argv[1] if len(sys.argv) > 1 else "/opt/ps5-host/logs/host.log"

sid_re = re.compile(rb"sid=([0-9a-f]+)")
ip_re = re.compile(rb"ip=([0-9.]+)")


def num(line, key):
    m = re.search(rb"\b" + re.escape(key) + rb"=(-?\d+)", line)
    return int(m.group(1)) if m else None


class S:
    __slots__ = ("ip", "firstDup", "ready", "rootFinal", "loadEnter",
                 "slotHit", "p24max", "lines")

    def __init__(self):
        self.ip = None
        self.firstDup = None
        self.ready = 0
        self.rootFinal = 0
        self.loadEnter = 0
        self.slotHit = 0
        self.p24max = None
        self.lines = 0


sessions = defaultdict(S)

with open(LOG, "rb") as f:
    for line in f:
        m = sid_re.search(line)
        if not m:
            continue
        s = sessions[m.group(1)]
        s.lines += 1
        if s.ip is None:
            mi = ip_re.search(line)
            if mi:
                s.ip = mi.group(1).decode()
        fd = num(line, b"firstDup")
        if fd is not None and s.firstDup is None:
            s.firstDup = fd
        r = num(line, b"ready")
        if r:
            s.ready = max(s.ready, r if r <= 1 else 1)
        if b"rootFinal=1" in line:
            s.rootFinal = 1
        if b"LOAD_ENTER" in line:
            s.loadEnter = 1
        slot = num(line, b"slot")
        if slot is not None and slot >= 0:
            s.slotHit = 1
        p = num(line, b"p24")
        if p is not None:
            s.p24max = p if s.p24max is None else max(s.p24max, p)

tot = len(sessions)
root = sum(s.rootFinal for s in sessions.values())
ready = sum(1 for s in sessions.values() if s.ready)
slot = sum(s.slotHit for s in sessions.values())
load = sum(s.loadEnter for s in sessions.values())
print(f"sessions={tot} loadEnter={load} ready1={ready} slotHit={slot} rootFinal={root}")
print(f"net root rate      = {root/tot*100:.2f}%  ({root}/{tot})")
print(f"calibration(ready) = {ready/tot*100:.2f}%  ({ready}/{tot})")
if ready:
    print(f"ready->root conv   = {root/ready*100:.2f}%  ({root}/{ready})")


def rate(pred):
    grp = [s for s in sessions.values() if pred(s)]
    if not grp:
        return "n=0"
    n = len(grp)
    rt = sum(s.rootFinal for s in grp)
    rd = sum(1 for s in grp if s.ready)
    return (f"n={n:5d}  ready={rd/n*100:5.1f}%  root={rt/n*100:5.2f}%  "
            f"ready->root={(rt/rd*100 if rd else 0):5.1f}%")


print("\n=== by firstDup ===")
for fd in sorted({s.firstDup for s in sessions.values() if s.firstDup is not None}):
    print(f"firstDup={fd:3d}: {rate(lambda s, fd=fd: s.firstDup == fd)}")
print(f"firstDup=None: {rate(lambda s: s.firstDup is None)}")

print("\n=== conversion among ready=1 sessions, by firstDup ===")
for fd in sorted({s.firstDup for s in sessions.values() if s.firstDup is not None}):
    grp = [s for s in sessions.values() if s.firstDup == fd and s.ready]
    if grp:
        rt = sum(s.rootFinal for s in grp)
        print(f"firstDup={fd:3d}: ready-sessions={len(grp):5d}  root={rt:4d}  conv={rt/len(grp)*100:5.1f}%")

print("\n=== p24 (reclaim donor age) vs root, among ready=1 sessions ===")
ready_sessions = [s for s in sessions.values() if s.ready and s.p24max is not None]
for lo, hi in [(0, 50), (50, 100), (100, 150), (150, 200), (200, 10**9)]:
    grp = [s for s in ready_sessions if lo <= s.p24max < hi]
    if grp:
        rt = sum(s.rootFinal for s in grp)
        print(f"p24 [{lo:3d},{hi:<4d}): n={len(grp):5d}  root={rt:4d}  rate={rt/len(grp)*100:5.1f}%")

print("\n=== top consoles (by sessions) and their root success ===")
by_ip = defaultdict(lambda: [0, 0, 0])
for s in sessions.values():
    e = by_ip[s.ip]
    e[0] += 1
    e[1] += s.ready
    e[2] += s.rootFinal
for ip, (n, rd, rt) in sorted(by_ip.items(), key=lambda kv: -kv[1][0])[:15]:
    print(f"{ip:16s} sessions={n:4d} ready={rd:4d} root={rt:3d}")
