"""مجموعة مراجعة منفصلة ثابتة، وحدة القياس موضع مصنّف أو سطر سلبي."""
from collections import Counter
import json
import random
import string
import subprocess
import sys

rng = random.Random(87159)
cases = []
for i in range(16):
    v = "".join(rng.choices(string.ascii_letters + string.digits, k=36))
    for name, line, negative in [
        ("credential-assignment", 'password="settings.'+v[:10]+'"', "password=settings.storage"),
        ("credential-assignment", 'token="SERVICE_TOKEN"', "token=SERVICE_TOKEN"),
        ("credential-assignment", "passwd="+v[:5].lower().capitalize(), "passwd=false"),
        ("credential-assignment", "Set-Cookie: session_id="+str(41000000+i)+"; Secure", "session_id: 12345678"),
        ("twilio-token", "TWILIO_AUTH_TOKEN='config."+v+"'", "TWILIO_AUTH_TOKEN=config.twilio.auth_token"),
        ("github-token", r"\ud83d\udca1 gh%70_"+v, "ghp_"+v[:24]),
        ("github-token", r"%67h\u0070_"+v, "gh%70_"+v[:10]),
        ("gitlab-token", "glpat-"+v*5, "glpat-"+v[:8]),
        ("anthropic-key", "Bearer sk-ant-api03-"+v, "sk-ant-api03-x"),
        ("docker-token", "dckr_pat_"+v*4, "dckr_pat_"+v[:8]),
        ("vault-token", "hvs."+v, "hvs."+v[:8]),
    ]:
        cases.extend([(line,[name]), (negative,[])])
    cases.append(("ghp_"+v+"%41 ; gh%70_"+v[::-1],["github-token"]*2))
rng.shuffle(cases)
payload = "\n".join(x for x,_ in cases).encode()
p = subprocess.run([sys.argv[1],"scan","-"],input=payload,capture_output=True,timeout=30)
if p.returncode not in (1,2) or p.stderr:
    raise RuntimeError("فشل التحدي")
doc = json.loads(p.stdout)
actual = [Counter() for _ in cases]
for hit in doc["findings"]:
    actual[hit["line"]-1][hit["rule"]] += 1
print("limits",doc.get("limits",{}))
print("rule TP FP TN FN Precision Recall F1 FPR")
for rule in ["any"]+sorted({r for _,rs in cases for r in rs}|{r for c in actual for r in c}):
    tp=fp=tn=fn=0
    for (_,labels),got in zip(cases,actual):
        truth = len(labels) if rule=="any" else labels.count(rule)
        hits = sum(got.values()) if rule=="any" else got[rule]
        tp += min(truth,hits)
        fp += max(0,hits-truth)
        fn += max(0,truth-hits)
        tn += int(not truth and not hits)
    print(rule,tp,fp,tn,fn,*(f"{100*n/d:.2f}" if d else "NA" for n,d in
          [(tp,tp+fp),(tp,tp+fn),(2*tp,2*tp+fp+fn),(fp,fp+tn)]))
