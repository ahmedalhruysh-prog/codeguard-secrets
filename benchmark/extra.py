"""اختبارات مكملة. لا تستبدل نتائج الاختبارات الأصلية."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import run

cpus=sorted(os.sched_getaffinity(0))[:2]
os.sched_setaffinity(0,cpus)
run.LABELS=json.loads((run.ROOT/"labels.json").read_bytes())
if sys.argv[1]=="scale":
    for i in range(10):
        for n in (1,2) if i%2==0 else (2,1):
            os.sched_setaffinity(0,cpus[:n])
            for tool in run.TOOLS[i%4:]+run.TOOLS[:i%4]:
                run.execute(tool,"mixed20",True,i+1 if n==2 else -(i+1),timeout=35)
elif sys.argv[1]=="split":
    old=run.ROOT
    with tempfile.TemporaryDirectory() as tmp:
        run.ROOT=Path(tmp)
        for name in ["boundary","other"]:
            (run.ROOT/name).mkdir()
            cohort={k:v for k,v in run.LABELS["challenge"].items() if (v[0]=="boundary")==(name=="boundary")}
            run.LABELS[name]=cohort
            for file in cohort:
                shutil.copyfile(old/"challenge"/file,run.ROOT/name/file)
            for tool in run.TOOLS:
                run.execute(tool,name,timeout=15)
elif sys.argv[1]=="features":
    for tool in run.TOOLS:
        report={"tool":tool}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            shutil.copyfile(run.ROOT/"history"/".git"/"HEAD",root/"control.txt")
            import hashlib
            (root/"sample.env").write_text("token=ghp_"+hashlib.sha256(b"isolated-example").hexdigest()[:36]+"\n")
            def invoke(args):
                return subprocess.run([tool,*args],capture_output=True,cwd=root,timeout=25)
            options={"codeguard":["report","generate","--format","sarif"],
                     "gitleaks":["dir","--report-path=-","--report-format=sarif","--exit-code=10","."],
                     "trufflehog":["filesystem","--no-verification","--no-update","--sarif","."]}
            if tool in options:
                p=invoke(options[tool])
                try:
                    doc=json.loads(p.stdout)
                    report["sarif"]=doc["version"]=="2.1.0" and bool(doc["runs"])
                    report["rawSarif"]=bool(run.CANARY.search(p.stdout))
                except (KeyError,ValueError,TypeError):
                    report["sarif"]=False
            if tool=="detect-secrets":
                p=invoke(["scan","--all-files","--no-verify","."])
                report["baseline"]=bool(json.loads(p.stdout)["results"])
            if tool=="gitleaks":
                p=invoke(run.command(tool,"noise")[1:])
                (root.parent/(root.name+".json")).write_bytes(p.stdout)
                q=invoke(["dir","--baseline-path",str(root)+".json","--report-path=-","."])
                report["baseline"]=bool(json.loads(p.stdout)) and q.returncode==0 and not json.loads(q.stdout)
            if tool=="codeguard":
                with tempfile.TemporaryDirectory() as control:
                    args=["--store",control+"/state"]
                    a=invoke(["baseline","init",*args])
                    b=invoke(["baseline","create",*args])
                    c=invoke(["baseline","compare",*args])
                    report["baseline"]=a.returncode==0 and b.returncode in (0,1) and c.returncode==0 and json.loads(c.stdout)["known"]==1
            print(json.dumps(report),flush=True)
