"""تلخيص السجلات المنقحة مع رفض الجولات الناقصة أو المكررة."""
from pathlib import Path
import hashlib, json, sys
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'benchmark'))
import metrics

old, fresh, log = map(Path,sys.argv[1:4])
manifest=json.loads((here.parent/'benchmark/manifest.json').read_text())
files=(old/'labels.json').read_bytes()
assert hashlib.sha256(files).hexdigest()==manifest['labels']
labels=json.loads(files)
wire=(fresh/'labels.json').read_bytes()
expected=(here/'frozen.txt').read_text().split()
assert hashlib.sha256(wire).hexdigest()==expected[1]
extra=json.loads(wire)
h=hashlib.sha256()
for row in range(0,5000,20):
    for group in sorted(extra):
        # ترتيب الإنشاء عشرون ملفاً لكل دفعة بالتناوب بين الأجزاء.
        for name in list(extra[group])[row:row+20]:
            h.update(group.encode()+name.encode()+(fresh/group/name).read_bytes())
assert h.hexdigest()==expected[0]
for group in ['synthetic'+str(i) for i in range(4)]+['holdout','public','noise','mixed23','clean23','challenge']:
    h=hashlib.sha256()
    for p in sorted((old/group).iterdir()):
        h.update(p.name.encode()+b'\0'+hashlib.sha256(p.read_bytes()).digest())
    assert h.hexdigest()==manifest[group]
labels.update(extra)
records=[json.loads(s) for s in log.read_text().splitlines()]
tools=['baseline','codeguard','gitleaks','trufflehog','detect-secrets']
expected=set()
def require(groups, engines, rounds=1):
    for group in groups:
        for tool in engines:
            if group=='history' and tool==tools[-1]:
                continue
            for i in range(1,rounds+1):
                expected.add((group,tool,i))
require(list(extra)+['synthetic'+str(i) for i in range(4)]+['holdout','public','noise','project'],tools)
require(['clean23','mixed23','history'],tools,3)
require(['links','limit','malformed','long','many','huge','challenge'],tools[:2])
# نتأكد من أن مجموعات القياس الأساسية لم تفقد ملفات أو تسجّل نجاحاً جزئياً.
for group in list(extra)+['synthetic'+str(i) for i in range(4)]:
    assert len(labels[group])==5000
    assert sum(row[1] for row in labels[group].values())==2500
    assert all(row[2:]==[1,1] for row in labels[group].values())
    root=fresh if group in extra else old
    assert set(labels[group])=={p.name for p in (root/group).iterdir()}
seen=set()
accuracy=[]
perf=[]
for r in records:
    if r['iteration']<0:
        r.update(tool='baseline',iteration=-r['iteration']-1)
    group=r['group']
    if group in labels and group!='long' and r['tool'] in tools[:2] and group!='history':
        assert r['complete'] and r['scanned']==len(labels[group])
    key=(group,r['tool'],r['iteration'])
    if key in seen:
        if group!='history' or key[2]!=1:
            raise ValueError('تكرار غير متوقع')
    else:
        seen.add(key)
        if group in labels and group!='long':
            accuracy.append(r.copy())
        if group=='history':
            continue
    if group in ('clean23','mixed23','history','project'):
        perf.append(r)
assert seen==expected and len(records)==len(expected)+4
# دمج أجزاء التحقق الجديد مع إبقاء مجموعات الانحدار منفصلة.
def scores(rows):
    selected=[r for r in accuracy if r['group'] in rows]
    for r in selected:
        if r['group'] in extra:
            r['group']='synthetic'+r['group']
    result=metrics.accuracy(selected,{'synthetic'+k if k in extra else k:v for k,v in rows.items()})
    if rows is extra:
        for d in result:
            d['group']='fresh'
    return result
metrics.save(here,'scores',scores({k:v for k,v in labels.items() if k not in extra})+scores(extra))
metrics.save(here,'timing',metrics.performance(perf))
with (here/'runs.jsonl').open('w') as f:
    for r in records:
        r.pop('hits',None)
        print(json.dumps(r,separators=(',',':')),file=f)
pairs=[json.loads(s) for s in Path(sys.argv[4]).read_text().splitlines()]
assert len(pairs)==80 and {(r['group'],r['iteration']) for r in pairs}=={(g,i) for g in ('clean23','mixed23','history','project') for i in range(-10,11) if i}
for r in pairs:
    if r['iteration']<0:
        r.update(tool='baseline',iteration=-r['iteration'])
metrics.save(here,'paired',metrics.performance(pairs))
(here/'pairs.jsonl').write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in pairs))
