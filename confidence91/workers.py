"""قياس أثر توازي عمليات Git في مستودع المرحلة التاسعة نفسه."""
import os,sys
sys.path.insert(0,'/bench')
import run
os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:2])
run.LABELS={}
def history_command(*args):
    return ['/codeguard','git','--all','--workers',str(workers),'.']
run.command=history_command
for i in range(10):
    order=[1,2,4]
    j=i%3
    for workers in order[j:]+order[:j]:
        run.execute('codeguard','history',iteration=workers*100+i)
