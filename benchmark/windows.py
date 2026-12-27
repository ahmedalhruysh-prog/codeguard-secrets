"""اختبار توافق Windows بمدخل محلي اصطناعي واحد. لا تُنشر المخرجات."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

def diagnose(kind, value, trace):
    while trace.tb_next:
        trace=trace.tb_next
    print(f"::error::type={kind.__name__} line={trace.tb_lineno}")


sys.excepthook = diagnose
lock = json.loads(Path(__file__).with_name("lock.json").read_text())
tool = sys.argv[1]
with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    exe = work/(tool+".exe")
    args = []
    if tool == "codeguard":
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-o", exe, "./cmd/codeguard"], check=True)
        args = ["scan", "."]
    elif tool == "detect-secrets":
        wheel = next(k for k in lock["wheels"] if k.startswith("detect_secrets-"))
        subprocess.run([sys.executable,"-m","pip","download","--no-deps","-d",work,"detect-secrets==1.5.0"],check=True)
        if hashlib.sha256((work/wheel).read_bytes()).hexdigest()!=lock["wheels"][wheel]:
            raise ValueError("بصمة غير متطابقة")
        subprocess.run([sys.executable,"-m","pip","install",work/wheel],check=True)
        exe="detect-secrets"
        args=["scan","--all-files","--no-verify","."]
    else:
        url,digest=lock[tool]["assets"]["windows"]
        archive=work/"download"
        urllib.request.urlretrieve(url,archive)
        if hashlib.sha256(archive.read_bytes()).hexdigest()!=digest:
            raise ValueError("بصمة غير متطابقة")
        if tool=="gitleaks":
            with zipfile.ZipFile(archive) as z:
                exe.write_bytes(z.read(exe.name))
            args=["dir","--report-path=-","--report-format=json","--exit-code=10","."]
        else:
            with tarfile.open(archive) as z:
                exe.write_bytes(z.extractfile(exe.name).read())
            args=["filesystem","--no-update","--no-verification","--json","--fail-on-scan-errors","."]
    case=work/"sample"
    case.mkdir()
    (case/"input.env").write_text("token=ghp_"+hashlib.sha256(b"synthetic-windows").hexdigest()[:36]+"\n")
    p=subprocess.run([exe,*args],cwd=case,capture_output=True,timeout=60)
    if p.returncode not in {"codeguard":[0,1],"gitleaks":[0,10]}.get(tool,[0]):
        raise RuntimeError("فشل تشغيل الأداة")
    try:
        if tool=="trufflehog":
            hits=len([json.loads(x) for x in p.stdout.splitlines()])
        elif tool=="detect-secrets":
            hits=len(json.loads(p.stdout)["results"])
        elif tool=="codeguard":
            doc=json.loads(p.stdout)
            if not doc["complete"]:
                raise ValueError()
            hits=len(doc["findings"])
        else:
            hits=len(json.loads(p.stdout) or [])
    except (ValueError,KeyError,TypeError):
        raise RuntimeError("تعذر تحليل التقرير") from None
    print(tool, "نجح التشغيل وعدد النتائج", hits)
