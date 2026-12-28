"""إعادة استخدام محولات المرحلة التاسعة دون تغيير معاييرها."""
import os,sys,json,hashlib,shutil
from pathlib import Path
sys.path.insert(0,'/bench')
import run

os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:2])
for tool,h in json.loads(Path('/bench/lock.json').read_text())['binary'].items():
    assert hashlib.sha256(Path(shutil.which(tool)).read_bytes()).hexdigest()==h
old=run.command
tools=['baseline']+run.TOOLS
for mode in sys.argv[1:]:
    fresh=mode in ['fresh','project']
    run.ROOT=Path('/fresh' if fresh else '/data')
    wire=(run.ROOT/'labels.json').read_bytes()
    assert hashlib.sha256(wire).hexdigest()==(Path('/review/frozen.txt').read_text().split()[1] if fresh else json.loads(Path('/bench/manifest.json').read_text())['labels'])
    run.LABELS=json.loads(wire)
    groups={'fresh':list(run.LABELS),'regression':['synthetic'+str(i) for i in range(4)]+['holdout','noise','public','history'],
            'perf':['clean23','mixed23','history'],'project':['project'],'stress':['links','limit','malformed','long','many','huge','challenge']}[mode]
    for g in groups:
        choices=tools[:2] if mode=='stress' else tools[:-1] if g in run.GIT else tools
        for i in range({'perf':3,'project':1}.get(mode,1)):
            for t in choices[i:]+choices[:i]:
                def command(*args):
                    cmd=old(*args)
                    if t=='codeguard':
                        cmd[0]='/new91'
                    return cmd
                run.command=command
                run.execute('codeguard' if t=='baseline' else t,g,iteration=-2-i if t=='baseline' else i+1,timeout=120)
