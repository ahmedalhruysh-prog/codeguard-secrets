"""تاريخ اصطناعي محلي متفرع ومضغوط. لا نطبع رسائل Git أو قيم الملفات."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

binary = Path(sys.argv[1]).resolve()


def git(*args, data=None):
    p = subprocess.run(["git", "-c", "gc.auto=0", *args], input=data, cwd=root,
                       capture_output=True, timeout=90)
    if p.returncode:
        raise RuntimeError("فشل إعداد تاريخ الاختبار")


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    git("init", "-q", "-b", "base")
    content = bytearray()
    for i in range(3000):
        branch = "base" if i < 1500 else "second"
        content.extend(f"commit refs/heads/{branch}\nmark :{i+1}\ncommitter demo <demo@example.invalid> {1700000000+i} +0000\ndata 1\nx\n".encode())
        if i == 1500:
            content.extend(b"from :1000\n")
        if i % 250 == 0:
            data = f"password=synthetic-canary-{i}\n".encode()
            content.extend(f"M 100644 inline sample\ndata {len(data)}\n".encode()+data+b"\n")
        content.extend(b"\n")
    git("fast-import", "--quiet", data=content)
    git("repack", "-adf", "--window=64", "--depth=50")
    previous = None
    for workers in (1, 2, 4, 8):
        start = time.monotonic()
        p = subprocess.run([binary, "git", "--all", "--workers", str(workers),
                            "--max-commits", "3000", "."], cwd=root, capture_output=True, timeout=120)
        elapsed = time.monotonic()-start
        if p.returncode!=1 or b"synthetic-canary" in p.stdout+p.stderr:
            raise RuntimeError("فشل الفحص أو الخصوصية")
        r = json.loads(p.stdout)
        if not r["complete"] or r["objects"]!=12 or r["commits"]!=3000 or len(r["findings"])!=3000:
            raise RuntimeError("نقص تغطية الفروع")
        if previous is not None and previous!=r["findings"]:
            raise RuntimeError("اختلاف النتائج عند تغيير عدد العمال")
        previous = r["findings"]
        print(workers,r["commits"],r["objects"],len(previous),round(elapsed,4),flush=True)
