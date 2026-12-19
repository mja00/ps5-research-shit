#!/usr/bin/env python3
"""Aggregate quality-wave subagent outputs -> apply map for primary DB.
Rules: action=rename, confidence>=0.55, never touch FreeBSD-exact eas,
skip name collisions (against current DB names or within wave).
"""
import json, re, glob

fin = json.load(open('14.22/quality3/named_quality3.json'))
cur = {f['ea']: f['name'] for f in fin['functions']}
existing = set(cur.values())

protected = set()
for src in ('14.22/fbsd_matches3.json',):
    for k in json.load(open(src)):
        protected.add(k)
# 9 Sony two-hop upgrades retained earlier
try:
    kept_sony = {k: v for k, v in json.load(open('14.22/names_sony_upgrade.json')).items()
                 if cur.get(k) == v}
    protected.update(kept_sony.keys())
except Exception:
    kept_sony = {}

cands = []  # (ea, name, conf, why, src)
for path in sorted(glob.glob('14.22/quality4/names_q*.json')):
    data = json.load(open(path))
    for ea, rec in data.items():
        if rec.get('action') != 'rename':
            continue
        nm = re.sub(r'[^A-Za-z0-9_]', '_', rec.get('name', '')).strip('_')[:56]
        conf = float(rec.get('confidence', 0))
        cands.append((ea, nm, conf, rec.get('why', ''), path))

apply_map = {}
skipped = {'low_conf': [], 'protected': [], 'same': [], 'collision_db': [], 'collision_wave': [], 'invalid': []}
# sort by confidence desc for wave-collision resolution
cands.sort(key=lambda x: -x[2])
wave_names = {}
for ea, nm, conf, why, src in cands:
    if not nm or nm[0].isdigit():
        skipped['invalid'].append((ea, nm)); continue
    if conf < 0.55:
        skipped['low_conf'].append((ea, nm, conf)); continue
    if ea in protected:
        skipped['protected'].append((ea, nm)); continue
    if cur.get(ea) == nm:
        skipped['same'].append((ea, nm)); continue
    if nm in existing:
        skipped['collision_db'].append((ea, nm)); continue
    if nm in wave_names:
        skipped['collision_wave'].append((ea, nm)); continue
    wave_names[nm] = ea
    apply_map[ea] = nm

json.dump(apply_map, open('14.22/quality4/names_quality4_apply.json', 'w'), indent=1)
report = {"apply": len(apply_map), "protected_exact": len(protected),
          "skipped": {k: len(v) for k, v in skipped.items()},
          "details": skipped}
json.dump(report, open('14.22/quality4/quality4_report.json', 'w'), indent=1)
print(json.dumps(report["skipped"], indent=1))
print("APPLY:", len(apply_map))
for ea, nm in list(apply_map.items())[:15]:
    print(ea, cur.get(ea), "->", nm)
