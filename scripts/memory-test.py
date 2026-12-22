"""قياس ذروة الذاكرة المقيمة لعملية الفحص وحدها على Linux باستخدام بيانات اصطناعية."""
import json
import os
import subprocess
import tempfile
from pathlib import Path

binary = Path("bin/codeguard").resolve()
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    block = b"password=synthetic-canary\n" * 20000
    for index in range(100):
        (root / str(index)).write_bytes(block)
    for workers in (1, 4, 32):
        with tempfile.TemporaryFile() as output:
            process = subprocess.Popen(
                [binary, "scan", "--workers", str(workers), "."],
                cwd=root, stdout=output, stderr=subprocess.DEVNULL,
            )
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
            output.seek(0)
            report = json.load(output)
        if not (
            process.returncode == 2 and not report["complete"]
            and report["errors"].get("findings")
            and report["secrets"] == len(report["findings"]) == 10000
            and report["scanned"] == 100 and report["readBytes"] == len(block) * 100
        ):
            raise RuntimeError("فشل حد النتائج أو محاسبة القراءة")
        print(f"العمال {workers}، الذروة {usage.ru_maxrss} كيبيبايت، المدة {report['durationMs']} مللي ثانية")
