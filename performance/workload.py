"""مقارنة محلية على Linux. لا ننشر المخرجات الخام أو أسماء الملفات."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

old, new = [Path(x).resolve() for x in sys.argv[1:3]]
clean = (b"ordinary text " * 4 + b"       \n") * 16384
assert len(clean) == 1 << 20


def check(ok):
    if not ok:
        raise RuntimeError("فشل تحقق حمل اصطناعي")


def scan(exe, workers, code, *flags):
    with tempfile.TemporaryFile() as out:
        start = time.monotonic()
        proc = subprocess.Popen([exe, "scan", "--workers", str(workers), *flags, "."],
                                cwd=root, stdout=out, stderr=subprocess.DEVNULL)
        peak = 0
        status = Path(f"/proc/{proc.pid}/status")
        while True:
            pid, result, usage = os.wait4(proc.pid, os.WNOHANG)
            if pid:
                proc.returncode = os.waitstatus_to_exitcode(result)
                break
            if time.monotonic() - start > 120:
                proc.kill()
                proc.wait()
                raise RuntimeError("تجاوز زمن الاختبار")
            for row in status.read_text().splitlines():
                if row.startswith("VmHWM:"):
                    peak = max(peak, int(row.split()[1]))
            time.sleep(.002)
        duration = time.monotonic() - start
        check(proc.returncode == code)
        out.seek(0)
        wire = out.read()
        check(b"synthetic-canary" not in wire)
        doc = json.loads(wire)
        check(doc["complete"] == (code != 2))
        return doc, [round(doc["readBytes"]/duration/1e6, 3), round(duration, 5),
                     round(usage.ru_utime+usage.ru_stime, 5), peak]


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    for i in range(96):
        content = clean[:(1 << (10 + i % 11))]
        (root / str(i)).write_bytes(content + b"password=synthetic-canary\n" * 32)
    reference = scan(old, 4, 1)[0]["findings"]
    check(len(reference) == 3072)
    print("workers version run MB/s seconds cpuSeconds peakKiB")
    for w in (1, 2, 4, 8, 16):
        for turn in range(6):
            for idx in [turn % 2, 1-turn % 2]:
                report, metrics = scan((old, new)[idx], w, 1)
                check(report["findings"] == reference)
                if turn:
                    print(w, ("before", "after")[idx], turn, *metrics, flush=True)
    with ThreadPoolExecutor(max_workers=3) as pool:
        check(all(pool.map(lambda _: scan(new, 4, 1)[0]["findings"] == reference, range(12))))
    print("parallel 12 ok")

if sys.argv[3:] == ["--stress"]:
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        st = os.statvfs(root)
        check(st.f_bavail * st.f_frsize > 3 << 30 and st.f_favail > 300000)
        for size in [1, 64, 1024]:
            with (root / "large").open("wb") as f:
                for _ in range(size):
                    f.write(clean)
            doc, metrics = scan(new, 4, 0, "--max-file-size", "2GB", "--max-total-size", "2GB")
            check(doc["readBytes"] == size << 20)
            print("MiB", size, *metrics, flush=True)
        doc, _ = scan(new, 4, 2, "--timeout", "5ms", "--max-file-size", "2GB", "--max-total-size", "2GB")
        check(doc["errors"].get("cancelled"))
        print("cancel ok")
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for i in range(200):
            directory = root / str(i)
            directory.mkdir()
            for n in range(1000):
                (directory / str(n)).touch()
            if i in (9, 99, 199):
                doc, metrics = scan(new, 4, 0 if i<100 else 2, "--max-files", "100000")
                check(doc["scanned"] == min((i+1)*1000,100000))
                if i==199:
                    check(doc["errors"].get("files"))
                print("files", (i+1)*1000, doc["scanned"], doc["errors"], *metrics, flush=True)
