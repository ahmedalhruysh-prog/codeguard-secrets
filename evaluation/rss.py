"""قياس ذروة عملية الفحص فقط على Linux بنفس تركيب عينة إدارة النتائج."""
import json
from pathlib import Path
import random
import statistics
import string
import subprocess
import sys
import tempfile
import time

versions = [Path(arg).resolve() for arg in sys.argv[1:]]
if len(versions) != 2:
    raise SystemExit("مرّر مساري الملفين التنفيذيين السابق ثم الحالي")
rng = random.Random(71393)
values = ["".join(rng.choices(string.ascii_letters + string.digits, k=36)) for _ in range(100)]


def sample(binary, workers):
    cmd = [binary, "baseline", "scan", "--store", store, "--workers", str(workers), "."]
    peak = 0
    with tempfile.TemporaryFile() as output, subprocess.Popen(
        cmd, cwd=root, stdout=output, stderr=subprocess.DEVNULL
    ) as process:
        status = Path(f"/proc/{process.pid}/status")
        start = time.monotonic()
        while process.poll() is None:
            if time.monotonic() - start > 30:
                process.kill()
                raise RuntimeError("انتهت المهلة")
            try:
                for row in status.read_text().splitlines():
                    if row.startswith("VmHWM:"):
                        peak = max(peak, int(row.split()[1]))
            except (FileNotFoundError, ProcessLookupError):
                break
            time.sleep(0.002)
        if process.wait() != 1 or not peak:
            raise RuntimeError("لم يكتمل القياس")
        output.seek(0)
        doc = json.load(output)
        if not doc["complete"] or doc["unique"] != 100 or doc["occurrences"] != 4000:
            raise RuntimeError("نتائج غير متكافئة")
    return peak


with tempfile.TemporaryDirectory() as temp:
    root = Path(temp) / "project"
    root.mkdir()
    store = Path(temp) / "store"
    for i in range(80):
        rows = []
        for j in range(50):
            value = values[(i * 31 + j) % 100]
            rows.extend([("password=" if i % 2 else "Bearer ") + value, "checksum=" + value])
        (root / f"{i:04d}").write_bytes(("\n".join(rows) + "\n" + "ordinary line\n" * 5000).encode())
    subprocess.run([versions[0], "baseline", "init", "--store", store],
                   cwd=root, capture_output=True, check=True)
    for workers in (1, 4):
        results = [[], []]
        for turn in range(7):
            for idx in (turn % 2, 1 - turn % 2):
                peak = sample(versions[idx], workers)
                if turn:
                    results[idx].append(peak)
        for tag, peaks in zip(("before", "after"), results):
            print(workers, tag, statistics.median(peaks), *peaks)
