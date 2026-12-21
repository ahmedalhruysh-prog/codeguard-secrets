"""اختبار قراءة مجلد اصطناعي دون صلاحيات كتابة أو شبكة."""
import json
import subprocess
import tempfile
from pathlib import Path


def check(ok):
    if not ok:
        raise RuntimeError("فشل اختبار الحاوية")


image = "codeguard:local"
user = subprocess.check_output(["docker", "image", "inspect", image, "--format", "{{.Config.User}}"])
check(user.strip() == b"65532:65532")
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    root.chmod(0o755)
    source = root / ".env"
    data = b"password=synthetic-canary"
    source.write_bytes(data)
    source.chmod(0o444)
    result = subprocess.run([
        "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--mount", f"type=bind,src={root},dst=/project,readonly", "-w", "/project",
        image, "scan", "--include-path", "."
    ], capture_output=True, timeout=30)
    check(result.returncode == 1 and data.split(b"=")[1] not in result.stdout + result.stderr)
    report = json.loads(result.stdout)
    check(report["complete"] and report["scanned"] == report["secrets"] == 1)
    check(report["findings"][0]["path"] is None and source.read_bytes() == data)
print("نجح فحص المجلد المركب للقراءة فقط")

# نركّب مجلداً آخر داخل المشروع للتأكد من عدم عبور حدود التركيب.
with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as external:
    root = Path(directory)
    root.chmod(0o755)
    (root / "nested").mkdir()
    Path(external).chmod(0o755)
    (Path(external) / ".env").write_bytes(data)
    result = subprocess.run([
        "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--mount", f"type=bind,src={root},dst=/project,readonly",
        "--mount", f"type=bind,src={external},dst=/project/nested,readonly",
        "-w", "/project", image, "scan", "."
    ], capture_output=True, timeout=30)
    check(result.returncode == 2)
    report = json.loads(result.stdout)
    check(not report["complete"] and report["errors"] == {"mount": 1})
    check(report["readBytes"] == 0 and report["secrets"] == 0)
print("نجح رفض التركيب الداخلي دون قراءة محتواه")
