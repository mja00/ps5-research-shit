#!/usr/bin/env python3
"""FreeBSD matching v3: fixed first-string anchors + relaxed scored tier."""
import json, importlib.util
from collections import defaultdict, Counter
spec = importlib.util.spec_from_file_location('m2', '14.22/fbsd_match2.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

pdata, psegs = m.load_segments(m.PS5_ELF)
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
print('fbsd done', len(finfo), 'strings', len(plist), flush=True)

def pstrings(inf):
    strs = set()
    for t in inf['targets']:
        raw = m.va_bytes(pdata, psegs, t, 256)
        first = raw.split(b'\x00')[0]
        try: txt = first.decode('utf-8')
        except Exception: continue
        if len(txt) >= 4 and all(32 <= ord(c) < 127 or c in '\n\t\r' for c in txt):
            strs.add(txt)
            for idx in ac.find(txt): strs.add(plist[idx])
    return strs

d = json.load(open(m.PS5_FUNCS))
matches = {}
try:
    seed = json.load(open('14.22/fbsd_matches2.json'))
    for k, v in seed.items():
        matches[int(k, 16)] = {"name": v["name"], "tier": "seed", "score": v.get("score", 1.0)}
except Exception as e:
    print('no seed', e)
print('seed', len(matches), flush=True)

# fbsd callee-name index for propagation rounds
faddr2name = {ea: name for ea, (name, _) in finfo.items()}
callee2f = defaultdict(set)
for ea, (name, inf) in finfo.items():
    for c in inf['calls']:
        if c in faddr2name:
            callee2f[faddr2name[c]].add(ea)

def process(pfuncs_iter, round_no):
    added = {}
    for ea, sz in pfuncs_iter:
        if ea in matches: continue
        inf = m.analyze(pdata, psegs, ea, sz)
        strs = pstrings(inf)
        inf['strings'] = strs
        cand = set()
        for s in strs:
            feas = str2f.get(s, ())
            if 0 < len(feas) <= 16: cand.update(feas)
        if round_no >= 1:
            cn = Counter(matches[c]["name"] for c in inf['calls'] if c in matches)
            if sum(cn.values()) >= 2:
                fset = Counter()
                for cn_name in cn:
                    for fea in callee2f.get(cn_name, ()):
                        fset[fea] += 1
                for fea, n in fset.items():
                    if n >= 2: cand.add(fea)
        if not cand: continue
        scored = []
        for fea in cand:
            fname, finf = finfo[fea]
            bj = m.jaccard(inf['bigrams'], finf['bigrams'])
            mj = m.jaccard(inf['mbigrams'], finf['mbigrams'])
            ratio = min(len(inf['toks']), len(finf['toks'])) / max(len(inf['toks']), len(finf['toks'])) if finf['toks'] else 0
            shared = len(strs & finf['strings'])
            # callee-name overlap
            pcn = Counter(matches[c]["name"] for c in inf['calls'] if c in matches)
            fcn = Counter(faddr2name[c] for c in finf['calls'] if c in faddr2name)
            cj = m.jaccard(pcn, fcn) if pcn and fcn else 0.0
            score = 0.45 * mj + 0.25 * bj + 0.2 * ratio + 0.1 * cj + 0.08 * min(shared, 3)
            scored.append((score, mj, bj, ratio, shared, cj, fea))
        scored.sort(reverse=True)
        if not scored: continue
        b = scored[0]
        bname = finfo[b[6]][0]
        second = 0.0
        for s in scored[1:]:
            if finfo[s[6]][0] != bname:
                second = s[0]; break
        tiny = len(inf['toks']) < 10
        ok = False
        if tiny:
            ok = b[0] >= 0.62 and b[0] - second >= 0.08 and (b[4] >= 1 or cj_ok(inf, finfo[b[6]][1], matches, faddr2name))
        else:
            ok = b[0] >= 0.58 and b[0] - second >= 0.06 and b[3] >= 0.65 and (b[4] >= 1 or b[1] >= 0.62 or b[5] >= 0.5)
        if ok:
            added[ea] = (b[6], round(b[0], 3))
    used = Counter(v[0] for v in added.values())
    n = 0
    for ea, (fea, sc) in added.items():
        if used[fea] == 1:
            matches[ea] = {"name": finfo[fea][0], "tier": f"v3r{round_no}", "score": sc}
            n += 1
    print(f'round{round_no} +{n}', flush=True)
    return n

def cj_ok(pinf, finf, matches, faddr2name):
    pcn = Counter(matches[c]["name"] for c in pinf['calls'] if c in matches)
    fcn = Counter(faddr2name[c] for c in finf['calls'] if c in faddr2name)
    return pcn and fcn and m.jaccard(pcn, fcn) >= 0.5

pfuncs = [(int(f["ea"], 16), f["size"]) for f in d["functions"] if not f["thunk"] and f["size"] > 0]
process(pfuncs, 0)
for r in (1, 2):
    if process(pfuncs, r) == 0: break
print('total', len(matches), Counter(v['tier'] for v in matches.values()))
json.dump({hex(ea): v for ea, v in matches.items()}, open('14.22/fbsd_matches3.json', 'w'))
