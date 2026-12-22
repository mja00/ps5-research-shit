#!/usr/bin/env python3
"""Among fd17 ready=1 sessions, find what separates the ~10% that form the R15
readback run (slot>=0 / root) from the ~90% that get slot=-1.

Reads the public ps5-host beacon log; groups P756F calibration attempts by sid.
"""
import re
import sys
from collections import defaultdict

LOG = sys.argv[1] if len(sys.argv) > 1 else "/opt/ps5-host/logs/host.log"
sid_re = re.compile(rb"sid=([0-9a-f]+)")


def num(line, key):
    m = re.search(rb"\b" + re.escape(key) + rb"=(-?\d+)", line)
    return __import__("builtins").int(m.group(1)) if m else None


class S:
    __slots__ = ("firstDup", "ready", "root", "slotHit",
                 "tbB", "ncand", "c2", "p24", "attempts")

    def __init__(self):
        self.firstDup = None
        self.ready = 0
        self.root = 0
        self.slotHit = 0
        self.tbB = []
        self.ncand = []
        self.c2 = []
        self.p24 = []
        self.attempts = 0


sess = defaultdict(S)
with open(LOG, "rb") as f:
    for line in f:
        m = sid_re.search(line)
        if not m:
            continue
        s = sess[m.group(1)]
        fd = num(line, b"firstDup")
        if fd is not None and s.firstDup is None:
            s.firstDup = fd
        if b"rootFinal=1" in line:
            s.root = 1
        if b"P756F" in line and b"ready=1" in line:
            s.ready = 1
            s.attempts += 1
            slot = num(line, b"slot")
            if slot is not None and slot >= 0:
                s.slotHit = 1
            for key, lst in ((b"tbB", s.tbB), (b"ncand", s.ncand),
                             (b"c2", s.c2), (b"p24", s.p24)):
                v = num(line, key)
                if v is not None:
                    lst.append(v)


def mean(xs):
    return sum(xs) / len(xs) if xs else float("nan")


def pct(xs, p):
    if not xs:
        return float("nan")
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))]


fd17 = [s for s in sess.values() if s.firstDup == 17 and s.ready]
hit = [s for s in fd17 if s.slotHit]
miss = [s for s in fd17 if not s.slotHit]
print(f"fd17 ready=1 sessions={len(fd17)}  formed-run(slot>=0)={len(hit)}  "
      f"no-run={len(miss)}  run-rate={len(hit)/len(fd17)*100:.1f}%")
print(f"fd17 ready=1 sessions that rooted={sum(s.root for s in fd17)}")

print("\n=== per-attempt field means: run-formers vs no-run (fd17) ===")
for name, get in (("tbB", lambda s: s.tbB), ("ncand", lambda s: s.ncand),
                  ("c2", lambda s: s.c2), ("p24", lambda s: s.p24)):
    hv = [v for s in hit for v in get(s)]
    mv = [v for s in miss for v in get(s)]
    print(f"{name:6s} HIT mean={mean(hv):8.1f} p50={pct(hv,0.5):6} p90={pct(hv,0.9):6} | "
          f"MISS mean={mean(mv):8.1f} p50={pct(mv,0.5):6} p90={pct(mv,0.9):6}")

print("\n=== attempts-per-session (does persistence pay off?) ===")
for name, grp in (("HIT", hit), ("MISS", miss)):
    at = [s.attempts for s in grp]
    print(f"{name}: attempts/session mean={mean(at):.1f} p50={pct(at,0.5)} p90={pct(at,0.9)} max={max(at) if at else 0}")

# Does ANY session eventually convert given enough ready=1 attempts?
print("\n=== conversion vs #ready attempts (fd17) ===")
buckets = defaultdict(lambda: [0, 0])
for s in fd17:
    b = min(s.attempts, 20)
    buckets[b][0] += 1
    buckets[b][1] += s.slotHit
for b in sorted(buckets):
    n, h = buckets[b]
    print(f"{b:2d} ready-attempts: n={n:4d} formed-run={h:3d} rate={h/n*100:5.1f}%")
