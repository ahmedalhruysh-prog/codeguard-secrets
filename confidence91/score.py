"""دمج الدفعات لكل أداة بعد التحقق من التصنيفات واكتمال السجل."""
import hashlib,json,sys
from pathlib import Path
from collections import Counter,defaultdict
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'benchmark'))
import metrics
old,fresh,trial,blind,log=map(Path,sys.argv[1:6])
labels={}
for root,expected in [(old,json.loads((here.parent/'benchmark/manifest.json').read_text())['labels']),
                     (fresh,(here.parent/'evaluation91/frozen.txt').read_text().split()[1]),
                     (trial,(here.parent/'review91/frozen.txt').read_text().split()[1]),
                     (blind,(here/'frozen.txt').read_text().split()[1])]:
    wire=(root/'labels.json').read_bytes()
    assert hashlib.sha256(wire).hexdigest()==expected
    labels.update(json.loads(wire))
digest=hashlib.sha256()
for batch in range(250):
    for i in range(4):
        g=f'trial{i}'
        for name in list(labels[g])[20*batch:20*batch+20]:
            digest.update(g.encode()+name.encode()+(trial/g/name).read_bytes())
assert digest.hexdigest()==(here.parent/'review91/frozen.txt').read_text().split()[0]
digest=hashlib.sha256()
for g in sorted(k for k in labels if k.startswith('blind')):
    assert set(labels[g])=={p.name for p in (blind/g).iterdir()}
    for name in sorted(labels[g]):
        digest.update(g.encode()+name.encode()+(blind/g/name).read_bytes())
assert digest.hexdigest()==(here/'frozen.txt').read_text().split()[0]
tools=['original','before','codeguard','gitleaks','trufflehog','detect-secrets']
counts=defaultdict(Counter)
perf=[]
records=[]
seen=set()
required=set()
for g in labels:
    n=5 if g=='history' else 6 if g.startswith('blind') or g in ('public','noise','holdout') else 3
    required.update((g,t,0) for t in tools[1:n])
for g in ('links','limit','malformed','many','huge'):
    required.update((g,t,0) for t in tools[1:3])
for g in ('project','clean23','mixed23','history'):
    required.update((g,t,i) for t in tools[:3] for i in range(1,11))
    if g in ('project','mixed23'):
        required.update((g,t,1) for t in tools[3:])
for r in map(json.loads,log.read_text().splitlines()):
    idx,i=divmod(r['iteration'],100)
    t=tools[idx]
    g=r['group']
    assert (g,t,i) not in seen
    seen.add((g,t,i))
    r.update(tool=t,iteration=i)
    records.append(r)
    hits=r.pop('hits',None)
    if i:
        perf.append(r)
    elif g in labels and g!='long':
        assert r['status']=='ok' and hits is not None
        if idx<3 and g!='history':
            assert r['complete'] and r['scanned']==len(labels[g])
        views={'all':hits}
        if idx<3:
            evidence=r.pop('evidence')
            assert {tuple(hit) for hit in hits}=={(file,line) for file,line,_ in evidence}
            levels=['low','medium','high']
            for j,level in enumerate(levels):
                views[level]=[(file,line) for file,line,v in evidence if v in levels[j:]]
        for level,selected in views.items():
            for cat,unit,stat in metrics.score(labels[g],selected):
                for c in (cat,'all'):
                    counts[g.rstrip('0123'),t,level,c,unit][stat]+=1
assert seen==required,(seen-required,required-seen)
metrics.save(here,'scores',[dict(group=g,tool=t,threshold=level,category=c,unit=u,**metrics.rates(v)) for (g,t,level,c,u),v in sorted(counts.items())])
metrics.save(here,'timing',metrics.performance(perf))
(here/'runs.jsonl').write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in records))
history=[json.loads(s) for s in Path(sys.argv[6]).read_text().splitlines()]
assert len(history)==30 and {r['iteration'] for r in history}=={w*100+i for w in (1,2,4) for i in range(10)}
for r in history:
    workers,i=divmod(r['iteration'],100)
    assert r['complete'] and r['status']=='ok' and r['distinct']==30
    r.update(tool=f'workers-{workers}',iteration=i+1)
metrics.save(here,'workers',metrics.performance(history))
(here/'workers.jsonl').write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in history))
