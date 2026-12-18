#!/usr/bin/env python3
"""FreeBSD 11.0 -> PS5 14.22 function matching v2 (loose tokens + AC strings)."""
import json, struct, hashlib, re, sys
from collections import defaultdict, Counter, deque
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import *

PS5_ELF = "14.22/kernel.elf"
FBSD_ELF = "14.22/freebsd11/boot/kernel/kernel"
PS5_FUNCS = "14.22/named_baseline.json"
FBSD_NM = "14.22/freebsd11/nm.txt"
SEED = "14.22/fbsd_matches.json"

def load_segments(path):
    data = open(path, "rb").read()
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    segs = []
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, = struct.unpack_from("<I", data, off)
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from("<QQQQQ", data, off + 8)
        if p_type == 1 and p_filesz:
            segs.append((p_vaddr, p_offset, p_filesz))
    return data, segs

def va_bytes(data, segs, va, n):
    for v, o, sz in segs:
        if v <= va < v + sz:
            return data[o + (va - v): o + (va - v) + n]
    return b""

def in_segs(segs, va):
    return any(v <= va < v + sz for v, o, sz in segs)

md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
BRANCH = {"call","jmp","je","jne","ja","jae","jb","jbe","jg","jge","jl","jle","js","jns","jo","jno","jp","jnp","jcxz","jecxz","jrcxz","loop","loope","loopne"}

def analyze(data, segs, ea, size, collect_strings=True):
    code = va_bytes(data, segs, ea, size)
    toks = []      # loose tokens
    mtoks = []     # mnemonic-only
    targets = []   # rip-rel target VAs
    calls = []
    for insn in md.disasm(code, ea):
        mt = insn.mnemonic
        mtoks.append(mt)
        parts = [mt]
        for op in insn.operands:
            if op.type == X86_OP_REG:
                parts.append("r")
            elif op.type == X86_OP_IMM:
                if mt in BRANCH:
                    parts.append("T")
                    if mt == "call":
                        calls.append(op.imm)
                elif mt == "lea":
                    parts.append("A")
                elif in_segs(segs, op.imm & 0xFFFFFFFFFFFFFFFF):
                    targets.append(op.imm & 0xFFFFFFFFFFFFFFFF)
                    parts.append("A")
                else:
                    parts.append("iz" if op.imm == 0 else "in")
            elif op.type == X86_OP_MEM:
                m = op.mem
                base = insn.reg_name(m.base) if m.base else "-"
                if base == "rip":
                    targets.append(insn.address + insn.size + m.disp)
                    parts.append("R")
                elif not m.base and in_segs(segs, m.disp & 0xFFFFFFFFFFFFFFFF):
                    targets.append(m.disp & 0xFFFFFFFFFFFFFFFF)
                    parts.append("R")
                else:
                    parts.append("m" + ("s" if m.scale != 1 else ""))
            else:
                parts.append("?")
        toks.append(" ".join(parts))
        if insn.address + insn.size >= ea + size:
            break
    def h(seq):
        return hashlib.sha1("\n".join(seq).encode()).hexdigest()
    return {"hash": h(toks), "mhash": h(mtoks), "toks": toks, "mtoks": mtoks,
            "bigrams": Counter(zip(toks, toks[1:])),
            "mbigrams": Counter(zip(mtoks, mtoks[1:])),
            "targets": targets, "calls": calls}

def read_cstr(data, segs, va, n=200):
    raw = va_bytes(data, segs, va, n)
    return raw.split(b"\x00")[0]

def clean_str(b):
    try:
        t = b.decode("utf-8")
    except Exception:
        return None
    if len(t) >= 5 and all(32 <= ord(c) < 127 or c in "\n\t\r" for c in t):
        return t
    return None

class AC:
    def __init__(self, patterns):
        self.next = [dict()]; self.fail = [0]; self.out = [[]]
        for pi, pat in enumerate(patterns):
            node = 0
            for ch in pat:
                nxt = self.next[node].get(ch)
                if nxt is None:
                    nxt = len(self.next)
                    self.next[node][ch] = nxt
                    self.next.append({}); self.fail.append(0); self.out.append([])
                node = nxt
            self.out[node].append(pi)
        q = deque()
        for ch, node in self.next[0].items():
            self.fail[node] = 0; q.append(node)
        while q:
            node = q.popleft()
            for ch, nxt in self.next[node].items():
                q.append(nxt)
                f = self.fail[node]
                while f and ch not in self.next[f]:
                    f = self.fail[f]
                self.fail[nxt] = self.next[f].get(ch, 0)
                self.out[nxt] += self.out[self.fail[nxt]]
    def find(self, text):
        node = 0; hits = set()
        for ch in text:
            while node and ch not in self.next[node]:
                node = self.fail[node]
            node = self.next[node].get(ch, 0)
            hits.update(self.out[node])
        return hits

def jaccard(a, b):
    if not a or not b: return 0.0
    keys = set(a) | set(b)
    return sum(min(a[k], b.get(k, 0)) for k in keys) / max(1, sum(max(a[k], b.get(k, 0)) for k in keys))

def main():
    pdata, psegs = load_segments(PS5_ELF)
    fdata, fsegs = load_segments(FBSD_ELF)
    d = json.load(open(PS5_FUNCS))
    pfuncs = [(int(f["ea"], 16), f["size"]) for f in d["functions"] if not f["thunk"] and f["size"] > 0]
    ffuncs = []
    for line in open(FBSD_NM):
        parts = line.split()
        if len(parts) >= 4 and parts[2] in ("T", "t"):
            try: ffuncs.append((int(parts[0], 16), int(parts[1], 16), parts[3]))
            except ValueError: pass
    print(f"ps5={len(pfuncs)} fbsd={len(ffuncs)}", flush=True)

    finfo = {}
    fstrings_all = set()
    for ea, sz, name in ffuncs:
        if sz <= 0: continue
        inf = analyze(fdata, fsegs, ea, sz)
        strs = set()
        for t in inf["targets"]:
            s = clean_str(read_cstr(fdata, fsegs, t))
            if s: strs.add(s)
        inf["strings"] = strs
        finfo[ea] = (name, inf)
        fstrings_all |= strs
    print("fbsd analyzed; distinct ref strings:", len(fstrings_all), flush=True)
    plist = sorted(fstrings_all)
    ac = AC(plist)

    pinfo = {}
    for ea, sz in pfuncs:
        inf = analyze(pdata, psegs, ea, sz)
        strs = set()
        for t in inf["targets"]:
            raw = va_bytes(pdata, psegs, t, 192)
            try: text = raw.decode("utf-8", "replace")
            except Exception: text = ""
            for idx in ac.find(text):
                strs.add(plist[idx])
            s = clean_str(raw.split(b"\x00")[0])
            if s: strs.add(s)
        inf["strings"] = strs
        # call targets that are function starts stay as-is
        pinfo[ea] = inf
    print("ps5 analyzed", flush=True)

    seed = {}
    try:
        for k, v in json.load(open(SEED)).items():
            seed[int(k, 16)] = v
    except Exception:
        pass
    matches = {ea: {"name": v["name"], "tier": "A1", "score": 1.0} for ea, v in seed.items()}

    # indexes
    str2f = defaultdict(set)
    for ea, (name, inf) in finfo.items():
        for s in inf["strings"]:
            if len(s) >= 6:
                str2f[s].add(ea)
    mh2f = defaultdict(list)
    for ea, (name, inf) in finfo.items():
        mh2f[inf["mhash"]].append(ea)
    faddr2name = {ea: name for ea, (name, _) in finfo.items()}

    def score_pair(pinf, finf, shared_strs):
        bj = jaccard(pinf["bigrams"], finf["bigrams"])
        mj = jaccard(pinf["mbigrams"], finf["mbigrams"])
        n1, n2 = len(pinf["toks"]), len(finf["toks"])
        ratio = min(n1, n2) / max(n1, n2) if max(n1, n2) else 0
        ss = 0.0
        if shared_strs:
            ss = len(shared_strs) / max(1, min(len(pinf["strings"]), len(finf["strings"])))
        return 0.35 * bj + 0.20 * mj + 0.30 * ss + 0.15 * ratio, bj, mj, ratio

    def run_round(round_no, use_callees):
        added = []
        callee2f = defaultdict(set)
        if use_callees:
            for ea, (name, inf) in finfo.items():
                for c in inf["calls"]:
                    if c in faddr2name:
                        callee2f[faddr2name[c]].add(ea)
        for pea, pinf in pinfo.items():
            if pea in matches: continue
            cand = {}
            for s in pinf["strings"]:
                if len(s) < 6: continue
                feas = str2f.get(s, ())
                if 0 < len(feas) <= 40:
                    for fea in feas: cand[fea] = cand.get(fea, 0) + 1
            for fea in mh2f.get(pinf["mhash"], ())[:60]:
                cand.setdefault(fea, 0)
            if use_callees:
                cn = Counter()
                for c in pinf["calls"]:
                    m = matches.get(c)
                    if m: cn[m["name"]] += 1
                if sum(cn.values()) >= 2:
                    fset = Counter()
                    for cn_name in cn:
                        for fea in callee2f.get(cn_name, ()):
                            fset[fea] += 1
                    for fea, n in fset.items():
                        if n >= 2: cand[fea] = cand.get(fea, 0)
            if not cand: continue
            scored = []
            for fea in cand:
                fname, finf = finfo[fea]
                shared = pinf["strings"] & finf["strings"]
                sc, bj, mj, ratio = score_pair(pinf, finf, shared)
                if use_callees:
                    # callee name jaccard bonus
                    pcn = Counter(matches[c]["name"] for c in pinf["calls"] if c in matches)
                    fcn = Counter(faddr2name[c] for c in finf["calls"] if c in faddr2name)
                    cj = jaccard(pcn, fcn) if pcn and fcn else 0.0
                    sc = sc * 0.75 + cj * 0.25
                scored.append((sc, bj, mj, len(shared), fea))
            scored.sort(reverse=True)
            if not scored: continue
            best = scored[0]
            # guard against two different fbsd addrs with same name (statics): group by name
            bestname = finfo[best[4]][0]
            second = 0.0
            for s in scored[1:]:
                if finfo[s[4]][0] != bestname:
                    second = s[0]; break
            tiny = len(pinf["toks"]) < 8
            ok = best[0] >= 0.72 and best[0] - second >= 0.06 and best[3] >= 0
            if tiny:
                ok = ok and (best[3] >= 1 or pinf["mhash"] == finfo[best[4]][1]["mhash"])
            else:
                ok = ok and (best[3] >= 1 or best[1] >= 0.75 or pinf["mhash"] == finfo[best[4]][1]["mhash"])
            if ok:
                added.append((pea, best[4], round(best[0], 3)))
        # 1:1 on fbsd ea
        used = Counter(f for _, f, _ in added)
        n = 0
        for pea, fea, sc in added:
            if used[fea] == 1 and pea not in matches:
                matches[pea] = {"name": finfo[fea][0], "tier": f"R{round_no}", "score": sc}
                n += 1
        print(f"round{round_no}: +{n} (candidates {len(added)})", flush=True)
        return n

    total0 = len(matches)
    run_round(0, False)
    for r in (1, 2, 3):
        if run_round(r, True) == 0:
            break
    print(f"seed={total0} total={len(matches)}")
    out = {hex(ea): v for ea, v in matches.items()}
    json.dump(out, open("14.22/fbsd_matches2.json", "w"))
    names = Counter(v["name"] for v in matches.values())
    print("dup names:", sum(1 for n, c in names.items() if c > 1))
    print("tiers:", Counter(v["tier"] for v in matches.values()))

if __name__ == "__main__":
    main()
