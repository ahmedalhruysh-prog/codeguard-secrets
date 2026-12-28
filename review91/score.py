"""دمج الدفعات لكل أداة بعد التحقق من التصنيفات واكتمال السجل."""
import hashlib,json,sys
from pathlib import Path
from collections import Counter,defaultdict
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'benchmark'))
import metrics
old,fresh,trial,log=map(Path,sys.argv[1:])
labels={}
for root,expected in [(old,json.loads((here.parent/'benchmark/manifest.json').read_text())['labels']),
                     (fresh,(here.parent/'evaluation91/frozen.txt').read_text().split()[1]),
                     (trial,(here/'frozen.txt').read_text().split()[1])]:
    wire=(root/'labels.json').read_bytes()
    assert hashlib.sha256(wire).hexdigest()==expected
    labels.update(json.loads(wire))
digest=hashlib.sha256()
for batch in range(250):
    for i in range(4):
        g=f'trial{i}'
        for name in list(labels[g])[20*batch:20*batch+20]:
            digest.update(g.encode()+name.encode()+(trial/g/name).read_bytes())
assert digest.hexdigest()==(here/'frozen.txt').read_text().split()[0]
tools=['original','before','codeguard','gitleaks','trufflehog','detect-secrets']
counts=defaultdict(Counter)
perf=[]
records=[]
seen=set()
required=set()
for g in labels:
    n=5 if g=='history' else 6 if g.startswith('trial') or g in ('public','noise','holdout') else 3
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
        for cat,unit,stat in metrics.score(labels[g],hits):
            for c in (cat,'all'):
                counts[g.rstrip('0123'),t,c,unit][stat]+=1
assert seen==required,(seen-required,required-seen)
metrics.save(here,'scores',[dict(group=g,tool=t,category=c,unit=u,**metrics.rates(v)) for (g,t,c,u),v in sorted(counts.items())])
metrics.save(here,'timing',metrics.performance(perf))
(here/'runs.jsonl').write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in records))
