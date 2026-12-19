#!/usr/bin/env python3
"""Match PS5 14.22 kernel functions to stock FreeBSD 11.0 kernel symbols.

Normalized instruction-token hashing (Diaphora-lite) + string anchors.
Outputs 14.22/fbsd_matches.json: {ps5_ea_hex: {"name":..., "tier":..., "score":...}}
"""
import json, struct, hashlib, re, sys
from collections import defaultdict, Counter
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import *

PS5_ELF = "14.22/kernel.elf"
FBSD_ELF = "14.22/freebsd11/boot/kernel/kernel"
PS5_FUNCS = "14.22/named_baseline.json"
FBSD_NM = "14.22/freebsd11/nm.txt"

def load_segments(path):
    data = open(path, "rb").read()
    assert data[:4] == b"\x7fELF" and data[4] == 2
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    segs = []
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from("<QQQQQ", data, off + 8)
        if p_type == 1 and p_filesz:
            segs.append((p_vaddr, p_offset, p_filesz))
    return data, segs

def va_bytes(data, segs, va, n):
    for v, o, sz in segs:
        if v <= va < v + sz:
            return data[o + (va - v): o + (va - v) + n]
    return b""

def va_offset(segs, va):
    for v, o, sz in segs:
        if v <= va < v + sz:
            return o + (va - v)
    return None

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def imm_bucket(v):
    if v == 0: return "0"
    if v == 1: return "1"
    if v == -1: return "-1"
    a = abs(v)
    if a <= 0x7f: return "S"
    if a <= 0xffff: return "M"
    return "L"

def analyze(data, segs, ea, size):
    code = va_bytes(data, segs, ea, size)
    toks = []
    strings = set()
    calls = []
    ok = True
    for insn in md.disasm(code, ea):
        parts = [insn.mnemonic]
        for op in insn.operands:
            if op.type == X86_OP_REG:
                parts.append("r:" + insn.reg_name(op.reg))
            elif op.type == X86_OP_IMM:
                if insn.mnemonic in ("call", "jmp", "je", "jne", "ja", "jae", "jb", "jbe",
                                     "jg", "jge", "jl", "jle", "js", "jns", "jo", "jno",
                                     "jp", "jnp", "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne"):
                    parts.append("TGT")
                    if insn.mnemonic == "call":
                        calls.append(op.imm)
                elif insn.mnemonic == "lea":
                    parts.append("ADDR")
                else:
                    parts.append("i:" + imm_bucket(op.imm))
            elif op.type == X86_OP_MEM:
                m = op.mem
                base = insn.reg_name(m.base) if m.base else "-"
                idx = insn.reg_name(m.index) if m.index else "-"
                if base == "rip":
                    tgt = insn.address + insn.size + m.disp
                    raw = va_bytes(data, segs, tgt, 96)
                    s = raw.split(b"\x00")[0]
                    try:
                        txt = s.decode("utf-8")
                    except Exception:
                        txt = ""
                    if len(txt) >= 4 and all(32 <= ord(c) < 127 or c in "\n\t" for c in txt):
                        strings.add(txt)
                        parts.append("STR")
                    else:
                        parts.append("rip:" + imm_bucket(m.disp))
                else:
                    parts.append(f"m:{base}:{idx}:{m.scale}:{imm_bucket(m.disp)}")
        toks.append(" ".join(parts))
        if insn.address + insn.size >= ea + size:
            break
    if not toks:
        ok = False
    h = hashlib.sha1("\n".join(toks).encode()).hexdigest()
    bigrams = Counter(zip(toks, toks[1:]))
    return {"hash": h, "toks": toks, "bigrams": bigrams, "strings": strings,
            "calls": calls, "ok": ok, "ninstr": len(toks)}

def get_ps5_funcs():
    d = json.load(open(PS5_FUNCS))
    out = []
    for f in d["functions"]:
        if f["thunk"]:
            continue
        out.append((int(f["ea"], 16), f["size"]))
    return out

def get_fbsd_funcs():
    out = []
    for line in open(FBSD_NM):
        parts = line.split()
        if len(parts) >= 4 and parts[2] in ("T", "t"):
            try:
                out.append((int(parts[0], 16), int(parts[1], 16), parts[3]))
            except ValueError:
                pass
    return out

def main():
    pdata, psegs = load_segments(PS5_ELF)
    fdata, fsegs = load_segments(FBSD_ELF)
    pfuncs = get_ps5_funcs()
    ffuncs = get_fbsd_funcs()
    print(f"ps5 funcs(non-thunk)={len(pfuncs)} fbsd funcs={len(ffuncs)}", flush=True)

    pinfo = {}
    for ea, sz in pfuncs:
        if sz > 0:
            pinfo[ea] = analyze(pdata, psegs, ea, sz)
    print("ps5 analyzed", len(pinfo), flush=True)
    finfo = {}
    for ea, sz, name in ffuncs:
        if sz > 0:
            finfo[ea] = (name, analyze(fdata, fsegs, ea, sz))
    print("fbsd analyzed", len(finfo), flush=True)

    matches = {}

    # Tier A: exact normalized-hash, unique both sides
    phash = defaultdict(list)
    for ea, inf in pinfo.items():
        phash[inf["hash"]].append(ea)
    fhash = defaultdict(list)
    for ea, (name, inf) in finfo.items():
        fhash[inf["hash"]].append((ea, name))
    tierA = 0
    for h, peas in phash.items():
        feas = fhash.get(h, [])
        if len(peas) == 1 and len(feas) == 1:
            pea, fea = peas[0], feas[0][0]
            name = finfo[fea][0]
            # require same-ish size (hash equal but sizes same token count; byte size may differ slightly)
            matches[pea] = {"name": name, "tier": "A", "score": 1.0}
            tierA += 1
    print("tierA:", tierA, flush=True)

    # Tier B: shared rare string + token-bigram Jaccard
    # string -> fbsd eas
    str2f = defaultdict(set)
    for ea, (name, inf) in finfo.items():
        for s in inf["strings"]:
            str2f[s].add(ea)
    # rarity: strings in <=24 fbsd funcs
    def jaccard(a, b):
        if not a or not b:
            return 0.0
        keys = set(a) | set(b)
        return sum(min(a[k], b.get(k, 0)) for k in keys) / sum(max(a[k], b.get(k, 0)) for k in keys)

    cand = {}
    for ea, inf in pinfo.items():
        if ea in matches:
            continue
        fset = Counter()
        for s in inf["strings"]:
            feas = str2f.get(s, set())
            if 0 < len(feas) <= 24:
                for fea in feas:
                    fset[fea] += 1
        scored = []
        for fea, nshared in fset.items():
            fname, finf = finfo[fea]
            psz, fsz = len(inf["toks"]), len(finf["toks"])
            if psz == 0 or fsz == 0:
                continue
            ratio = min(psz, fsz) / max(psz, fsz)
            if ratio < 0.55:
                continue
            j = jaccard(inf["bigrams"], finf["bigrams"])
            scored.append((j + 0.15 * nshared, j, fea))
        if scored:
            scored.sort(reverse=True)
            best = scored[0]
            second = scored[1][0] if len(scored) > 1 else 0.0
            if best[1] >= 0.65 and best[0] - second >= 0.08:
                cand[ea] = (best[2], best[1])
    # enforce 1:1
    used = Counter(v[0] for v in cand.values())
    tierB = 0
    for pea, (fea, j) in cand.items():
        if used[fea] == 1:
            matches[pea] = {"name": finfo[fea][0], "tier": "B", "score": round(j, 3)}
            tierB += 1
    print("tierB:", tierB, flush=True)

    # Tier C: propagation by matched callee names.
    # ps5 callee ea -> matched name; fbsd callee ea -> symbol name table
    faddr2name = {ea: name for ea, (name, inf) in finfo.items()}
    # build fbsd index by (callee-name-multiset signature bucket, size bucket)
    def callee_names(inf, addr2name, matchmap=None):
        out = []
        for c in inf["calls"]:
            if matchmap is not None:
                m = matchmap.get(c)
                if m:
                    out.append(m["name"])
            elif c in addr2name:
                out.append(addr2name[c])
        return Counter(out)

    # fbsd candidates keyed by frozenset of callee names (subsets too big; use inverted by each callee name)
    callee2f = defaultdict(set)
    fcallee = {}
    for ea, (name, inf) in finfo.items():
        cn = callee_names(inf, faddr2name)
        fcallee[ea] = cn
        for cn_name in cn:
            callee2f[cn_name].add(ea)

    tierC = 0
    for round_ in range(3):
        added = 0
        for ea, inf in pinfo.items():
            if ea in matches:
                continue
            cn = callee_names(inf, None, matches)
            if sum(cn.values()) < 2:
                continue
            fset = Counter()
            for cn_name, cnt in cn.items():
                for fea in callee2f.get(cn_name, ()):
                    fset[fea] += 1
            scored = []
            for fea, nshared in fset.items():
                if fea in {int(k, 16) if isinstance(k, str) else k for k in []}:
                    pass
                psz, fsz = len(inf["toks"]), len(finfo[fea][1]["toks"])
                if psz == 0:
                    continue
                ratio = min(psz, fsz) / max(psz, fsz)
                if ratio < 0.6:
                    continue
                fcn = fcallee[fea]
                inter = sum(min(cn[k], fcn.get(k, 0)) for k in cn)
                union = sum(max(cn[k], fcn.get(k, 0)) for k in set(cn) | set(fcn))
                cj = inter / union if union else 0.0
                j = jaccard(inf["bigrams"], finfo[fea][1]["bigrams"])
                scored.append((cj * 0.6 + j * 0.4, cj, j, fea))
            if scored:
                scored.sort(reverse=True)
                b, second = scored[0], (scored[1][0] if len(scored) > 1 else 0.0)
                if b[1] >= 0.5 and b[2] >= 0.5 and b[0] - second >= 0.07:
                    matches[ea] = {"name": finfo[b[3]][0], "tier": "C", "score": round(b[0], 3)}
                    added += 1
        tierC += added
        print(f"tierC round{round_}: +{added}", flush=True)
        if added == 0:
            break

    out = {hex(ea): v for ea, v in matches.items()}
    # dedupe report: same fbsd name matched to multiple ps5?
    names = Counter(v["name"] for v in matches.values())
    dup = {n: c for n, c in names.items() if c > 1}
    print("dups (name matched >1 ps5 func):", len(dup), list(dup.items())[:10])
    json.dump(out, open("14.22/fbsd_matches.json", "w"), indent=0)
    print(f"TOTAL matches={len(matches)} of {len(pinfo)} ps5 non-thunk")
    for ea in list(matches)[:15]:
        print(hex(ea), matches[ea])

if __name__ == "__main__":
    main()
