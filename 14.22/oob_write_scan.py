#!/usr/bin/env python3
"""Heap OOB-write candidate scan over decomp_all.jsonl (14.22 Hex-Rays dump).

Shapes (option 2: OOB write with attacker-controlled index/length):
  A  copyin(src, dst+expr, len)        -- computed heap destination
  B  copyin(src, dst, var_len)         -- variable length into heap/stack buf
  C  memcpy/memmove/qmemcpy(dst+expr, src, var_len)
  D  indexed store through a pointer with a non-constant index in a function
     that also allocates a 257..512 buffer (same-function approx only)

Rank: computed dst + variable len highest; functions with a 257..512 malloc
boosted (cap-62 cred-alias bucket). Manual asm verification still required:
Hex-Rays drops tail-call args and mislabels helpers.
"""
import json
import re
import sys

COPYIN = 'sub_FFFFFFFF80460EB0'
MEMCPYS = ('sub_FFFFFFFF8064FEF0', 'memmove', 'qmemcpy')
MALLOC = re.compile(r'sub_FFFFFFFF80E34BD0\(\s*(0x[0-9A-Fa-f]+|\d+)(?:[uU][lL]{0,2}|[lL]{1,2})?\s*,')
CALL = re.compile(r'\b(sub_FFFFFFFF80460EB0|sub_FFFFFFFF8064FEF0|memmove|qmemcpy)\(')


def split_args(s):
    args, depth, cur = [], 0, ''
    for ch in s:
        if ch in '([':
            depth += 1
        elif ch in ')]':
            depth -= 1
        if ch == ',' and depth == 0:
            args.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        args.append(cur.strip())
    return args


def is_num(s):
    return bool(re.fullmatch(r'(0x[0-9A-Fa-f]+|\d+)([uU][lL]{0,2}|[lL]{1,2})?', s.strip()))


def to_int(s):
    s = re.sub(r'([uU][lL]{0,2}|[lL]{1,2})$', '', s.strip())
    return int(s, 16) if s.lower().startswith('0x') else int(s)


def computed(a):
    """Destination has non-trivial arithmetic (not plain var or var+const)."""
    a = a.strip()
    if not re.search(r'[+\-]', a):
        return False
    # var + small constant = normal field/element access, not attacker index
    simple = re.fullmatch(r'\(?\s*\w+\s*\)?\s*[+\-]\s*(0x[0-9A-Fa-f]+|\d+)', a)
    return not simple


def main(path):
    out = []
    with open(path) as f:
        for line in f:
            d = json.loads(line)
            t = d['decomp']
            if '<decompile failed>' in t:
                continue
            sizes = [to_int(m.group(1)) for m in MALLOC.finditer(t)]
            bucket512 = any(257 <= s <= 512 for s in sizes)
            for m in CALL.finditer(t):
                name = m.group(1)
                # extract balanced arg list
                i = m.end()
                depth = 1
                j = i
                while j < len(t) and depth:
                    if t[j] == '(':
                        depth += 1
                    elif t[j] == ')':
                        depth -= 1
                    j += 1
                args = split_args(t[i:j - 1])
                if len(args) < 3:
                    continue
                dst, ln = args[1], args[2]
                if name != COPYIN:
                    dst, ln = args[0], args[2]
                cdst, clen = computed(dst), not is_num(ln)
                if not (cdst or clen):
                    continue
                score = (3 if cdst else 0) + (2 if clen else 0) + (2 if bucket512 else 0)
                line_no = t.count('\n', 0, m.start()) + 1
                ctx = t.splitlines()[line_no - 1].strip()
                out.append({
                    'ea': d['ea'], 'fn_size': d['size'], 'score': score,
                    'helper': name, 'computed_dst': cdst, 'var_len': clen,
                    'bucket512': bucket512, 'malloc_sizes': sizes[:6],
                    'line': ctx[:220],
                })
    out.sort(key=lambda r: -r['score'])
    with open('oob_candidates.jsonl', 'w') as f:
        for r in out:
            f.write(json.dumps(r) + '\n')
    print(f'{len(out)} candidates -> oob_candidates.jsonl')
    for r in out[:45]:
        print(f"{r['score']} {r['ea']} {r['helper']} cdst={int(r['computed_dst'])} "
              f"vlen={int(r['var_len'])} b512={int(r['bucket512'])} {r['line'][:150]}")


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'decomp_all.jsonl')
