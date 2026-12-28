"""قياس إضافي للمحركين فقط مع تبديل ترتيب البدء وعدم حذف أي جولة."""
import sys,os
from pathlib import Path
sys.path.insert(0,'/bench')
import run
os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:2])
run.LABELS={}
original=run.command
for group in ('clean23','mixed23','history','project'):
    run.ROOT=Path('/fresh' if group=='project' else '/data')
    for i in range(1,11):
        for new in (i%2==0,i%2==1):
            def cmd(*args):
                command=original(*args)
                if new:
                    command[0]='/new91'
                return command
            run.command=cmd
            run.execute('codeguard',group,iteration=i if new else -i)
