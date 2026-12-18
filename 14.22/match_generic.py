#!/usr/bin/env python3
"""Generic loose-token matcher: FreeBSD 11.0 -> target kernel ELF.
Usage: match_generic.py <target_elf> <target_funcs_audit.json> <out.json>
"""
import json, sys, importlib.util
from collections import defaultdict, Counter
spec = importlib.util.spec_from_file_location('m2', '14.22/fbsd_match2.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

TELF, TFUNCS, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
tdata, tsegs = m.load_segments(TELF)
fdata, fsegs = m.load_segments(m.FBSD_ELF)

ffuncs = []
for line in open(m.FBSD_NM):
    p = line.split()
    if len(p) >= 4 and p[2] in ('T', 't'):
        try: ffuncs.append((int(p[0], 16), int(p[1], 16), p[3]))
        except ValueError: pass
finfo = {}
for ea, sz, name in ffuncs:
    if sz <= 0: continue
    inf = m.analyze(fdata, fsegs, ea, sz)
    strs = set()
    for t in inf['targets']:
        s = m.clean_str(m.read_cstr(fdata, fsegs, t))
        if s: strs.add(s)
    inf['strings'] = strs
    finfo[ea] = (name, inf)
plist = sorted(set().union(*[i['strings'] for _, i in finfo.values()]))
ac = m.AC(plist)
str2f = defaultdict(set)
for ea, (name, inf) in finfo.items():
    for s in inf['strings']:
        if len(s) >= 6: str2f[s].add(ea)
print('fbsd done', len(finfo), flush=True)

def tstrings(inf):
    strs = set()
    for t in inf['targets']:
        raw = m.va_bytes(tdata, tsegs, t, 256)
        first = raw.split(b'\x00')[0]
        try: txt = first.decode('utf-8')
        except Exception: continue
        if len(txt) >= 4 and all(32 <= ord(c) < 127 or c in '\n\t\r' for c in txt):
            strs.add(txt)
            for idx in ac.find(txt): strs.add(plist[idx])
    return strs

d = json.load(open(TFUNCS))
raw_funcs = d['functions'] if isinstance(d, dict) else d
tlist = [(int(f["ea"], 16), f["size"]) for f in raw_funcs if not f.get("thunk") and f["size"] > 0]
tinfo = {}
for ea, sz in tlist:
    inf = m.analyze(tdata, tsegs, ea, sz)
    inf['strings'] = tstrings(inf)
    tinfo[ea] = inf
print('target done', len(tinfo), flush=True)

matches = {}
# Tier A: loose-token hash, unique both sides
thash = defaultdict(list); fhash = defaultdict(list)
for ea, inf in tinfo.items(): thash[inf['hash']].append(ea)
for ea, (name, inf) in finfo.items(): fhash[inf['hash']].append(ea)
for h, teas in thash.items():
    feas = fhash.get(h, [])
    if len(teas) == 1 and len(feas) == 1:
        matches[teas[0]] = {"name": finfo[feas[0]][0], "tier": "A", "score": 1.0}
print('tierA', len(matches), flush=True)

def run_round(round_no):
    added = {}
    for ea, inf in tinfo.items():
        if ea in matches: continue
        cand = set()
        for s in inf['strings']:
            feas = str2f.get(s, ())
            if 0 < len(feas) <= 16: cand.update(feas)
        if not cand: continue
        scored = []
        for fea in cand:
            fname, finf = finfo[fea]
            bj = m.jaccard(inf['bigrams'], finf['bigrams'])
            mj = m.jaccard(inf['mbigrams'], finf['mbigrams'])
            ratio = min(len(inf['toks']), len(finf['toks'])) / max(len(inf['toks']), len(finf['toks'])) if finf['toks'] else 0
            shared = len(inf['strings'] & finf['strings'])
            score = 0.45 * mj + 0.25 * bj + 0.2 * ratio + 0.08 * min(shared, 3)
            scored.append((score, mj, bj, ratio, shared, fea))
        scored.sort(reverse=True)
        if not scored: continue
        b = scored[0]
        bname = finfo[b[5]][0]
        second = 0.0
        for s in scored[1:]:
            if finfo[s[5]][0] != bname:
                second = s[0]; break
        tiny = len(inf['toks']) < 10
        if tiny:
            ok = b[0] >= 0.62 and b[0] - second >= 0.08 and b[4] >= 1
        else:
            ok = b[0] >= 0.58 and b[0] - second >= 0.06 and b[3] >= 0.65 and (b[4] >= 1 or b[1] >= 0.62)
        if ok:
            added[ea] = (b[5], round(b[0], 3))
    used = Counter(v[0] for v in added.values())
    n = 0
    for ea, (fea, sc) in added.items():
        if used[fea] == 1:
            matches[ea] = {"name": finfo[fea][0], "tier": f"B{round_no}", "score": sc}
            n += 1
    print(f'round{round_no} +{n}', flush=True)
    return n

run_round(0)
print('total', len(matches), Counter(v['tier'] for v in matches.values()))
json.dump({hex(ea): v for ea, v in matches.items()}, open(OUT, 'w'))
