#!/usr/bin/env python3
"""OOB zero/copy scan for the two helpers the first sweep missed.

Verified signatures (raw asm 2026-12-12):
  sub_FFFFFFFF80460C20 = bzero(dst=arg0, len=arg1)        -- rep stosq/stosb
  sub_FFFFFFFF80460CE0 = memcpy(dst=arg0, src=arg1, len=arg2) -- rep movsq/movsb
Hex-Rays appends phantom args on these (tail-call ABI noise); only the leading
real args matter. Flag: non-constant length, or computed destination offset.
"""
import json
import re
import sys

BZERO = 'sub_FFFFFFFF80460C20'
MCPY = 'sub_FFFFFFFF80460CE0'
CALL = re.compile(r'\b(sub_FFFFFFFF80460C20|sub_FFFFFFFF80460CE0)\(')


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
    return bool(re.fullmatch(r'\(?\s*(?:unsigned\s+int|_?[A-Za-z]+)?\s*\)?\s*'
                             r'(0x[0-9A-Fa-f]+|\d+)([uU][lL]{0,2}|[lL]{1,2})?', s.strip()))


def computed(a):
    a = a.strip()
    if not re.search(r'[+\-]', a):
        return False
    return not re.fullmatch(r'\(?\s*\(?\s*(?:char|void|_?\w+)?\s*\*?\)?\s*\(?\s*\w+\s*\)?'
                            r'\s*[+\-]\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\)?', a)


def main(path):
    out = []
    with open(path) as f:
        for line in f:
            d = json.loads(line)
            t = d['decomp']
            if '<decompile failed>' in t:
                continue
            for m in CALL.finditer(t):
                name = m.group(1)
                i = m.end()
                depth, j = 1, m.end()
                while j < len(t) and depth:
                    if t[j] == '(':
                        depth += 1
                    elif t[j] == ')':
                        depth -= 1
                    j += 1
                args = split_args(t[i:j - 1])
                if name == BZERO:
                    if len(args) < 2:
                        continue
                    dst, ln = args[0], args[1]
                else:
                    if len(args) < 3:
                        continue
                    dst, ln = args[0], args[2]
                cdst, clen = computed(dst), not is_num(ln)
                if not (cdst or clen):
                    continue
                score = (3 if cdst else 0) + (2 if clen else 0)
                ln_no = t.count('\n', 0, m.start()) + 1
                ctx = t.splitlines()[ln_no - 1].strip()
                out.append({'ea': d['ea'], 'score': score,
                            'helper': 'bzero' if name == BZERO else 'memcpy_ce0',
                            'computed_dst': cdst, 'var_len': clen,
                            'line': ctx[:200]})
    out.sort(key=lambda r: -r['score'])
    with open('oob_sz_candidates.jsonl', 'w') as f:
        for r in out:
            f.write(json.dumps(r) + '\n')
    print(f'{len(out)} candidates -> oob_sz_candidates.jsonl '
          f"(bzero={sum(1 for r in out if r['helper']=='bzero')}, "
          f"memcpy_ce0={sum(1 for r in out if r['helper']=='memcpy_ce0')})")
    for r in out[:60]:
        print(f"{r['score']} {r['ea']} {r['helper']} "
              f"cdst={int(r['computed_dst'])} vlen={int(r['var_len'])} {r['line'][:140]}")


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'decomp_all.jsonl')
