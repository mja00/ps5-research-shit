# Executed inside eval kernel: globals PARAMS dict may be predefined.
import json, re, time
from concurrent.futures import ThreadPoolExecutor

P = globals().get("PARAMS", {})
LIMIT = P.get("limit", 4000)          # max funcs this run
MODEL = P.get("model", "smol")
OUT = P.get("outfile", "14.22/names_llm.json")
INFILE = P.get("infile", "14.22/decomp_all.jsonl")

seed_names = {}
try:
    seed_names = json.load(open(OUT))
except Exception:
    pass
done_eas = set(seed_names.keys())

def trunc_for(size):
    if size < 250: return 1100
    if size < 900: return 2000
    if size < 3000: return 3200
    return 5200

def max_funcs(size):
    if size < 250: return 48
    if size < 900: return 32
    if size < 3000: return 18
    return 10

def build_prompt(batch):
    lines = []
    for r in batch:
        lines.append(f"=== {r['ea']} size={r['size']} cpath={r['cpath'] or '-'} callers={r['ncallers']}")
        if r['strings']:
            ss = [s for s in r['strings'] if len(s) >= 3][:5]
            if ss: lines.append("strings: " + " | ".join(s[:70] for s in ss))
        cn = [c['name'] for c in r['callees'] if c['name']]
        if cn: lines.append("known callees: " + ", ".join(sorted(set(cn))[:10]))
        lines.append(r['decomp'][:trunc_for(r['size'])])
    return ("Name stripped functions from a FreeBSD-derived PS5 kernel. For EACH function below give the most "
            "accurate snake_case FreeBSD-kernel-style name (subsystem_verb_object), inferred from logic, strings, callees and constants. "
            "Be specific (name the subsystem and operation), never generic like handle_func. "
            "If a function is a thin wrapper, name it for what it wraps. "
            "Reply ONLY with a JSON object mapping each ea (exactly as shown) to its name. No prose.\n\n" + "\n".join(lines))

recs = [json.loads(l) for l in open(INFILE)]
recs = [r for r in recs if r['ea'] not in done_eas and '__debugbreak' not in r['decomp'][:2000]]
recs.sort(key=lambda r: int(r['ea'], 16))
print(f"candidates={len(recs)} already={len(done_eas)} model={MODEL} par={PAR}", flush=True)

batches = []
cur = []; cur_chars = 0
for r in recs:
    add = len(r['decomp'][:trunc_for(r['size'])]) + 220
    if cur and (cur_chars + add > 15000 or len(cur) >= max_funcs(r['size'])):
        batches.append(cur); cur = []; cur_chars = 0
    cur.append(r); cur_chars += add
if cur: batches.append(cur)
print(f"batches={len(batches)}", flush=True)
batches = batches[: max(1, LIMIT // 30)]
print(f"running {len(batches)} batches", flush=True)

def one_batch(batch):
    h = completion(build_prompt(batch), model=MODEL)
    txt = h.wait()
    if not isinstance(txt, str):
        txt = json.dumps(txt)
    m = re.search(r'\{.*\}', txt, re.S)
    if not m:
        return {}
    try:
        obj = json.loads(m.group(0))
    except Exception:
        return {}
    valid_eas = {r['ea'] for r in batch}
    out = {}
    for ea, nm in obj.items():
        if ea in valid_eas and isinstance(nm, str):
            nm = re.sub(r'[^A-Za-z0-9_]', '_', nm).strip('_')[:64]
            if nm and not nm[0].isdigit():
                out[ea] = nm
    return out

t0 = time.time()
named_now = 0
with ThreadPoolExecutor(max_workers=PAR) as ex:
    futs = [ex.submit(one_batch, b) for b in batches]
    for i, fut in enumerate(futs):
        try:
            got = fut.result()
        except Exception as e:
            got = {}
            print("batch err", e, flush=True)
        seed_names.update(got)
        named_now += len(got)
        if (i + 1) % 20 == 0 or i == len(futs) - 1:
            json.dump(seed_names, open(OUT, "w"))
            print(f"[{i+1}/{len(futs)}] named_total={len(seed_names)} elapsed={time.time()-t0:.0f}s", flush=True)
json.dump(seed_names, open(OUT, "w"))
print(f"DONE named_total={len(seed_names)} elapsed={time.time()-t0:.0f}s")
