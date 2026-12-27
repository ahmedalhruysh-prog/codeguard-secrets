"""عينة مستقلة ثابتة. وحدة القياس سطر اصطناعي، ولا ننشر المدخلات."""
import base64
import json
import random
import string
import subprocess
import sys

rng = random.Random(82041)
rows = []
for _ in range(100):
    def word(n):
        return ''.join(rng.choices(string.ascii_letters + string.digits, k=n))
    key = word(36)
    for positive, negative in [
        ('auth_token="'+key+'"', 'auth_token=settings.value'),
        ('Set-Cookie: session_id='+str(rng.randrange(10000, 99999)), 'session_id: 427192'),
        ('TOKEN=glpat-'+key*5, 'build_id='+key),
        ('password="'+word(4)+'"', 'password=getenv("ID")'),
        ("pwd='"+word(5)+"'", 'pwd=none'),
        ('password='+word(6), 'password=object'),
        ('# مثال ghp_'+key, 'checksum='+key),
        ('gh%70_'+key, 'session_id: '+key[:20]),
        (base64.b64encode(('ghp_'+key).encode()).decode(), 'client_secret=process.env.MY_SECRET'),
        ('postgresql://demo:'+word(12)+'@db.invalid/app', 'postgresql://db.invalid/app'),
        ('GEMINI_API_KEY='+key, 'api_key=YOUR_API_KEY'),
        ('hf_'+key, 'trace_id='+key)
    ]:
        rows.extend([(True, positive), (False, negative)])
rng.shuffle(rows)
p = subprocess.run([sys.argv[1], 'scan', '-'], input='\n'.join(v for _, v in rows).encode(),
                   capture_output=True, timeout=60)
if p.returncode != 1 or p.stderr:
    raise RuntimeError("تغطية غير مكتملة")
hits = {h['line'] for h in json.loads(p.stdout)['findings']}
tp, fp, tn, fn = (sum(t == truth and (i in hits) == seen for i,(t,_) in enumerate(rows,1))
                  for truth, seen in [(True,True),(False,True),(False,False),(True,False)])
print("TP FP TN FN Precision Recall F1 FPR")
print(tp,fp,tn,fn,*(round(100*x,3) for x in (tp/(tp+fp),tp/(tp+fn),2*tp/(2*tp+fp+fn),fp/(fp+tn))))
