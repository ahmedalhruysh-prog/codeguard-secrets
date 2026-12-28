"""التحقق من مرجع Gitleaks في وضع التاريخ كما في وثائقه."""
import json
from pathlib import Path
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as tmp:
    report=Path(tmp)/"baseline.json"
    args=["gitleaks","git","--log-opts=--all","--no-banner","--report-format=json","--exit-code=10"]
    p=subprocess.run([*args,"--report-path",report,"."],cwd="/data/history",capture_output=True,timeout=30)
    q=subprocess.run([*args,"--baseline-path",report,"--report-path=-","."],
                     cwd="/data/history",capture_output=True,timeout=30)
    print(json.dumps(dict(tool="gitleaks",group="history",first=p.returncode,second=q.returncode,
                          initial=len(json.loads(report.read_bytes()) or []),
                          remaining=len(json.loads(q.stdout) or []))))
