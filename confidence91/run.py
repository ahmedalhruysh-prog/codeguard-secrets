"""محولات المرحلة التاسعة نفسها في حاوية معزولة."""
import hashlib,os,json,sys,shutil
from pathlib import Path
sys.path.insert(0,'/bench')
import run
os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:2])
lock=json.loads(Path('/bench/lock.json').read_text())
for name,digest in lock['binary'].items():
    assert hashlib.sha256(Path(shutil.which(name)).read_bytes()).hexdigest()==digest
# نحفظ أزواج الموضع والثقة فقط دون محتوى الكاشف، ونطبّق العتبات بعد القياس.
base_parse=run.parse
def parse(tool,group,data,names):
    rows,meta=base_parse(tool,group,data,names)
    if tool=='codeguard' and group in run.LABELS and group!='long':
        levels=[f['confidence'] for f in json.loads(data)['findings']]
        assert len(levels)==len(rows) and set(levels)<={'low','medium','high'}
        meta['evidence']=[[*row,level] for row,level in zip(rows,levels)]
    return rows,meta
run.parse=parse
original=run.command
tools=['original','before','codeguard',*run.TOOLS[1:]]
def measure(t,g,i):
    def command(*args):
        cmd=original(*args)
        if t in ['before','codeguard']:
            cmd[0]='/'+t
        return cmd
    run.command=command
    run.execute('codeguard' if t in tools[:3] else t,g,iteration=100*tools.index(t)+i,timeout=120)

for folder,groups in [
    ('blind',['blind'+str(i) for i in range(4)]),
    ('trial',['trial'+str(i) for i in range(4)]),
    ('data',['holdout','public','noise','history','challenge','links','limit','malformed','long','many','huge']+['synthetic'+str(i) for i in range(4)]),
    ('fresh',['fresh'+str(i) for i in range(4)])]:
    run.ROOT=Path('/'+folder)
    wire=(run.ROOT/'labels.json').read_bytes()
    expected={'blind':'/review/frozen.txt','trial':'/trialcode/frozen.txt','fresh':'/previous/frozen.txt'}
    assert hashlib.sha256(wire).hexdigest()==(Path(expected[folder]).read_text().split()[1] if folder in expected else json.loads(Path('/bench/manifest.json').read_text())['labels'])
    run.LABELS=json.loads(wire)
    for g in groups:
        choices=tools[1:] if folder=='blind' or g in ('holdout','public','noise') else tools[1:-1] if g=='history' else tools[1:3]
        for t in choices:
            measure(t,g,0)
run.LABELS={}
for g in ('clean23','mixed23','project','history'):
    run.ROOT=Path('/fresh' if g=='project' else '/data')
    for i in range(10):
        j=i%3
        for t in tools[j:3]+tools[:j]:
            measure(t,g,i+1)
    if g in ('project','mixed23'):
        for t in tools[3:]:
            measure(t,g,1)
