import json,sys,re
r=[json.loads(l) for l in open('dump_1.jsonl')]
a,b=int(sys.argv[1]),int(sys.argv[2])
for i,x in enumerate(r[a:b],a):
    d=x['decomp'].split('\n')
    body=[l.strip() for l in d[1:] if not re.search(r'; //',l) and l.strip() not in('{','}')]
    s=' '.join(body)[:0]
    st=[re.sub(r'\s+',' ',str(t))[:38] for t in x['strings'][:1] if len(str(t))>3]
    c=[(t['name'] if isinstance(t,dict) else str(t))[:26] for t in x['callees'][:3]]
    print(f"#{i} {x['ea'][-6:]} {x['name']} S:{st} C:{c} {s}")
