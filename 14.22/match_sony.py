#!/usr/bin/env python3
"""Transfer names 13.60 -> 14.22: loose-hash tier + string/score tier.
Usage: match_sony.py <1360_matches.json> <out.json>
1360_matches: {ea13_hex: {name, tier, score}} (names to transfer)
Target funcs/boundaries from 14.22/named_final.json; current names kept for conflict report.
"""
import json, sys, importlib.util
from collections import defaultdict, Counter
spec = importlib.util.spec_from_file_location('m2', '14.22/fbsd_match2.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

SRC_MATCHES, OUT = sys.argv[1], sys.argv[2]
sdata, ssegs = m.load_segments('13.60/kernel.elf')
tdata, tsegs = m.load_segments(m.PS5_ELF)

src_names = {int(k, 16): v['name'] for k, v in json.load(open(SRC_MATCHES)).items()}
# 13.60 boundaries from its audit json
saudit = {int(f['ea'], 16): f['size'] for f in json.load(open('13.60/kernel_audit_named.json'))['functions']}
sinfo = {}
for ea in src_names:
    sz = saudit.get(ea, 0)
    if sz <= 0: continue
    inf = m.analyze(sdata, ssegs, ea, sz)
    strs = set()
    for t in inf['targets']:
        s = m.clean_str(m.read_cstr(sdata, ssegs, t))
        if s: strs.add(s)
    inf['strings'] = strs
    sinfo[ea] = inf
print('source named analyzed', len(sinfo), flush=True)

splist = sorted(set().union(*[i['strings'] for i in sinfo.values()])) if sinfo else []
sac = m.AC(splist)
str2s = defaultdict(set)
for ea, inf in sinfo.items():
    for s in inf['strings']:
        if len(s) >= 6: str2s[s].add(ea)

tfin = json.load(open('14.22/named_final.json'))
tinfo = {}; tcur = {}
for f in tfin['functions']:
    if f['thunk'] or f['size'] <= 0: continue
    ea = int(f['ea'], 16)
    inf = m.analyze(tdata, tsegs, ea, f['size'])
    strs = set()
    for t in inf['targets']:
        raw = m.va_bytes(tdata, tsegs, t, 256)
        first = raw.split(b'\x00')[0]
        try: txt = first.decode('utf-8')
        except Exception: continue
        if len(txt) >= 4 and all(32 <= ord(c) < 127 or c in '\n\t\r' for c in txt):
            strs.add(txt)
            for idx in sac.find(txt): strs.add(splist[idx])
    inf['strings'] = strs
    tinfo[ea] = inf
    tcur[ea] = f['name']
print('target analyzed', len(tinfo), flush=True)

matches = {}
# Tier A: loose hash unique both
thash = defaultdict(list); shash = defaultdict(list)
for ea, inf in tinfo.items(): thash[inf['hash']].append(ea)
for ea, inf in sinfo.items(): shash[inf['hash']].append(ea)
for h, teas in thash.items():
    seas = shash.get(h, [])
    if len(teas) == 1 and len(seas) == 1:
        matches[teas[0]] = {"name": src_names[seas[0]], "tier": "A", "score": 1.0, "ea13": hex(seas[0])}
print('tierA', len(matches), flush=True)

# Tier B: string-anchored scoring (per target, best source)
added = {}
for ea, inf in tinfo.items():
    if ea in matches: continue
    cand = set()
    for s in inf['strings']:
        seas = str2s.get(s, ())
        if 0 < len(seas) <= 8: cand.update(seas)
    if not cand: continue
    scored = []
    for sea in cand:
        sinf = sinfo[sea]
        bj = m.jaccard(inf['bigrams'], sinf['bigrams'])
        mj = m.jaccard(inf['mbigrams'], sinf['mbigrams'])
        ratio = min(len(inf['toks']), len(sinf['toks'])) / max(len(inf['toks']), len(sinf['toks'])) if sinf['toks'] else 0
        shared = len(inf['strings'] & sinf['strings'])
        score = 0.45 * mj + 0.25 * bj + 0.2 * ratio + 0.08 * min(shared, 3)
        scored.append((score, mj, bj, ratio, shared, sea))
    scored.sort(reverse=True)
    if not scored: continue
    b = scored[0]
    bname = src_names[b[5]]
    second = 0.0
    for s in scored[1:]:
        if src_names[s[5]] != bname:
            second = s[0]; break
    ok = b[0] >= 0.60 and b[0] - second >= 0.06 and b[3] >= 0.7 and (b[4] >= 1 or b[1] >= 0.65)
    if ok:
        added[ea] = (b[5], round(b[0], 3))
used = Counter(v[0] for v in added.values())
nB = 0
for ea, (sea, sc) in added.items():
    if used[sea] == 1:
        matches[ea] = {"name": src_names[sea], "tier": "B", "score": sc, "ea13": hex(sea)}
        nB += 1
print('tierB', nB, flush=True)

same = sum(1 for ea, v in matches.items() if tcur.get(ea) == v['name'])
diff = [(hex(ea), tcur.get(ea), v['name'], v['tier']) for ea, v in matches.items() if tcur.get(ea) != v['name']]
print(f"total={len(matches)} same_as_current={same} diff={len(diff)}")
for d in diff[:15]: print(d)
json.dump({hex(ea): v for ea, v in matches.items()}, open(OUT, 'w'))
# current FreeBSD-direct names for conflict arbitration
fb = {int(k, 16): v['name'] for k, v in json.load(open('14.22/fbsd_matches3.json')).items()}
conf = [(hex(ea), fb[ea], v['name']) for ea, v in matches.items() if ea in fb and fb[ea] != v['name']]
print('conflicts_vs_direct_fbsd:', len(conf))
for c in conf[:10]: print(c)
