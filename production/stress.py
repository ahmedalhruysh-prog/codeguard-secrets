"""ضغط محدود على Linux بأحمال محلية اصطناعية، دون نشر مدخلات أو مخرجات خام."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

binary = Path(sys.argv[1]).resolve()
marker = b"synthetic-load-marker"


def measure(case, folder, args, expected, count):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as diag:
        start = time.monotonic()
        p = subprocess.Popen([binary, "scan", *args, "."], cwd=folder, stdout=out,
                             stderr=diag, stdin=subprocess.DEVNULL)
        try:
            while True:
                pid, status, usage = os.wait4(p.pid, os.WNOHANG)
                if pid:
                    p.returncode = os.waitstatus_to_exitcode(status)
                    break
                if time.monotonic()-start > 120:
                    raise RuntimeError("تجاوز مهلة الاختبار")
                time.sleep(.005)
        finally:
            if p.returncode is None:
                p.kill()
                p.wait()
        elapsed = time.monotonic()-start
        out.seek(0)
        diag.seek(0)
        wire = out.read()
        if marker in wire+diag.read() or p.returncode != expected:
            raise RuntimeError("تسرب أو رمز غير متوقع")
        doc = json.loads(wire)
        if doc["complete"] != (expected != 2) or len(doc["findings"]) != count:
            raise RuntimeError("نقص التغطية أو فقد النتائج")
        return dict(case=case, seconds=round(elapsed, 4), peakKiB=usage.ru_maxrss,
                    cpu=round(usage.ru_utime+usage.ru_stime, 4), scanned=doc["scanned"],
                    findings=count, complete=doc["complete"], errors=doc["errors"])


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    for i in range(32):
        folder = root / str(i)
        folder.mkdir()
        for j in range(512):
            (folder/str(j)).write_bytes(b"password="+marker+b"\n" if j % 8 == 0 else b"clean\n")
    rows = [measure("files", root, ["--max-files", "20000", "--workers", str(w)], 1, 2048)
            | {"workers": w} for w in (1, 4, 8)]
    if not all(row["scanned"] == 16384 for row in rows):
        raise RuntimeError("لم تُقرأ كل الملفات")
    rows.append(measure("file-limit", root, ["--max-files", "512"], 2, 64))
    rows.append(measure("result-limit", root, ["--max-findings", "50"], 2, 50))
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows.extend(pool.map(lambda i: measure("parallel", root/str(i%32), ["--workers","2"], 1, 64),
                             range(40)))
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    block = (b"normal source line".ljust(63)+b"\n")*16384
    for i in range(32):
        with (root/str(i)).open("wb") as f:
            for _ in range(8):
                f.write(block)
            f.write(b"password="+marker+b"\n")
    for _ in range(5):
        rows.append(measure("256MiB",root,[],1,32))
print(json.dumps(rows,indent=1))
