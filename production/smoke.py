"""اختبار النسخة التنفيذية الموزعة من خارج شجرة المشروع."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
marker = b"synthetic-distribution-marker"


def check(args, data, expected):
    process = subprocess.run([binary, *args], cwd=work, input=data, capture_output=True, timeout=30)
    if process.returncode != expected or marker in process.stdout + process.stderr:
        raise RuntimeError("خروج غير متوقع أو تسريب علامة الاختبار")
    return process.stdout


with tempfile.TemporaryDirectory() as work:
    if check(["version"], b"", 0).strip() != b"codeguard 0.10.0":
        raise RuntimeError("نسخة غير متوافقة")
    clean = json.loads(check(["scan", "-"], b"clean\n", 0))
    if clean != {"version": "2", "findings": []}:
        raise RuntimeError("اختلال عقد الفحص النظيف")
    line = b"password=" + marker + b"\n"
    hit = json.loads(check(["scan", "-"], line, 1))
    if len(hit["findings"]) != 1 or hit["findings"][0]["rule"] != "credential-assignment":
        raise RuntimeError("اختلال الكشف")
    for args, data, version in [
        (["scan", "--max-findings", "1", "-"], line*3, "partial-1"),
        (["scan", "-"], line+b"x"*1048580, "partial-2"),
    ]:
        report = json.loads(check(args, data, 2))
        if report["complete"] is not False or report["version"] != version or len(report["findings"]) != 1:
            raise RuntimeError("فقدان نتائج جزئية")
    check(["scan", "--workers", marker.decode()], line, 2)
    check(["policy", "validate", "--policy", marker.decode()], b"", 3)
