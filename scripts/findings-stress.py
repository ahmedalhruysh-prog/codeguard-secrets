"""قياس ذروة ذاكرة العملية على Linux مع تداخل الأدلة وبلوغ سقف المواضع."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

binary = Path(sys.argv[1] if len(sys.argv) > 1 else "bin/codeguard").resolve()


def check(condition):
    if not condition:
        raise RuntimeError("إخفاق اختبار ضغط المواضع")


def run(action, expected):
    with tempfile.TemporaryFile() as out:
        start = time.monotonic()
        p = subprocess.Popen([binary, "baseline", action, "--store", store],
                             cwd=root, stdout=out, stderr=subprocess.DEVNULL)
        _, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
        elapsed = time.monotonic() - start
        check(p.returncode == expected)
        check(usage.ru_maxrss < 192 * 1024)  # سقف انحدار لهذه العينة على Linux فقط.
        if action == "init":
            return
        out.seek(0)
        wire = out.read()
        check(b"ghp_" not in wire)
        report = json.loads(wire)
        check(report["complete"] == (expected != 2))
        check(report["unique"] == 5000 and report["occurrences"] == 10000 and report["raw"] == 20000)
        check(all(len(g["locations"]) == 2 and all(len(x["evidence"]) == 2 for x in g["locations"])
                  for g in report["groups"]))
        if action == "compare" and expected == 0:
            check(report["known"] == 5000 and report["active"] == 0)
        print(action, expected, "ذروة الذاكرة بالكيبيبايت", usage.ru_maxrss, "الثواني", round(elapsed, 3))


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory) / "project"
    root.mkdir()
    store = Path(directory) / "state"
    for i in range(100):
        rows = [f"Bearer ghp_{n:036d}\n" for n in range(i*50, i*50+50)]
        (root / f"{i:03}").write_bytes("".join(rows * 2).encode())
    run("init", 0)
    run("create", 1)
    print("حجم الخط بالبايت", (store / "baseline.json").stat().st_size)
    run("compare", 0)
    (root / "extra").write_bytes(b"password=synthetic-extra")
    run("compare", 2)
