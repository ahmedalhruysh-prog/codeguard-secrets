"""قياس ذروة RSS لكل صيغة في عملية اختبار مستقلة على Linux."""
import os
from pathlib import Path
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as directory:
    exe = Path(directory) / "report.test"
    subprocess.run(["go", "test", "-c", "-o", exe, "./reporting"], check=True)
    failed = False
    for fmt in ["json", "sarif", "csv", "html", "text"]:
        proc = subprocess.Popen([exe, "-test.v", "-test.run", "^TestRenderBudget$/^"+fmt+"$"])
        _, status, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
        print(fmt, "ذروة الذاكرة بالكيبيبايت", usage.ru_maxrss, flush=True)
        failed |= proc.returncode != 0 or usage.ru_maxrss > 96 * 1024
    if failed:
        raise SystemExit("فشل ضبط ذاكرة التقرير")
