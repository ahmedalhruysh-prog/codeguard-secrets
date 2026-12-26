"""تحقق مستقل لاحق لتثبيت الإصلاحات، حالة واحدة متوقعة لكل سطر موجب."""
import json
import random
import string
import subprocess
import sys
from collections import Counter

rng = random.Random(928407)
rows = []
for run in range(24):
    token = "".join(rng.choices(string.ascii_letters + string.digits, k=48))
    for rule, positive, negative in [
        ("credential-assignment", 'client_secret="local.'+token[:11]+'"', "client_secret=local.client_secret"),
        ("credential-assignment", "Cookie: lang=ar; session-id="+str(620000+run), "session-id: "+str(620000+run)),
        ("credential-assignment", "password="+token[:5].swapcase(), "password=enabled"),
        ("credential-assignment", "passwd='"+token[:4]+"'", "passwd=object"),
        ("credential-assignment", 'password="secrets.'+token[:7]+'"', "password=os.environ['KEY']"),
        ("cohere-key", "CO_API_KEY='settings."+token+"'", "CO_API_KEY=settings.provider"),
        ("gitlab-token", "glpat-"+token*6, "glpat-"+token[:7]),
        ("openai-key", "sk-proj-"+token*7, "sk-proj-"+token[:5]),
        ("npm-token", "npm_"+token*3, "npm_"+token[:14]),
        ("docker-token", "dckr_pat_"+token+"%31", "dckr_pat_"+token[:8]),
        ("github-token", r"\ud83e\uddea %67\x68p_"+token, r"\ud83e\uddea %67\x68p_public"),
        ("telegram-token", "bot1849223:"+token[:35], "bot1849223:"+token[:8]),
        ("azure-client-secret", 'AZURE_CLIENT_SECRET="env.'+token+'"', "AZURE_CLIENT_SECRET=env.cloud.password"),
        ("high-entropy", "signing_material="+token, "checksum="+token),
    ]:
        rows.extend([(rule, positive), (None, negative)])
rng.shuffle(rows)
data = "\n".join(line for _, line in rows).encode()
result = subprocess.run([sys.argv[1], "scan", "-"], input=data, capture_output=True, timeout=30)
if result.returncode != 1 or result.stderr:
    raise RuntimeError("الفحص غير مكتمل")
hits = [Counter() for _ in rows]
for hit in json.loads(result.stdout)["findings"]:
    hits[hit["line"]-1][hit["rule"]] += 1
print("rule TP FP TN FN Precision Recall F1 FPR")
for rule in ["any"] + sorted({r for r,_ in rows if r} | {k for hit in hits for k in hit}):
    tp = fp = tn = fn = 0
    for (expected,_), observed in zip(rows,hits):
        yes = bool(expected) if rule=="any" else expected==rule
        n = sum(observed.values()) if rule=="any" else observed[rule]
        tp += int(yes and n>0)
        fp += max(0, n-int(yes))
        tn += int(not yes and n==0)
        fn += int(yes and n==0)
    print(rule,tp,fp,tn,fn,*(f"{100*n/d:.2f}" if d else "NA" for n,d in
          [(tp,tp+fp),(tp,tp+fn),(2*tp,2*tp+fp+fn),(fp,fp+tn)]))
