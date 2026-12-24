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

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    root.chmod(0o755)
    (root / "private-path").write_text("password=synthetic-canary\n")
    for args in [["init", "-q"], ["add", "."], ["commit", "-qm", "private-message"]]:
        check(subprocess.run(["git", "-c", "user.name=private-author", "-c",
                              "user.email=test@example.invalid", *args], cwd=root,
                             capture_output=True).returncode == 0)
    for path in root.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    result = subprocess.run([
        "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--mount", f"type=bind,src={root},dst=/project,readonly", "-w", "/project",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", image, "git", "--all", "."
    ], capture_output=True, timeout=30)
    check(result.returncode == 1 and b"synthetic-canary" not in result.stdout + result.stderr)
    report = json.loads(result.stdout)
    check(report["complete"] and report["objects"] == len(report["findings"]) == 1)

    # نقطة تركيب داخل مجلد الكائنات حتى عندما يكون الجهاز واحداً.
    with tempfile.TemporaryDirectory() as external:
        Path(external).chmod(0o755)
        result = subprocess.run([
            "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--mount", f"type=bind,src={root},dst=/project,readonly",
            "--mount", f"type=bind,src={external},dst=/project/.git/objects/info,readonly",
            "-w", "/project", image, "git", "."
        ], capture_output=True, timeout=30)
        check(result.returncode == 2 and json.loads(result.stdout)["errors"].get("repository"))
print("نجح رفض التركيب داخل مخزن Git")

# يحفظ المخزن خارج المشروع ويظل جذر الحاوية والمشروع للقراءة فقط.
with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as external:
    root = Path(directory)
    root.chmod(0o755)
    Path(external).chmod(0o777)
    source = root / "sensitive-name"
    source.write_text("password=synthetic-canary\n")
    source.chmod(0o444)
    try:
        for action, code in [("init", 0), ("create", 1), ("validate", 0), ("compare", 0)]:
            p = subprocess.run([
                "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--mount", f"type=bind,src={root},dst=/project,readonly",
                "--mount", f"type=bind,src={external},dst=/control", "-w", "/project",
                image, "baseline", action, "--store", "/control/state"
            ], capture_output=True, timeout=30)
            check(p.returncode == code and all(v not in p.stdout + p.stderr for v in
                  [b"synthetic-canary", b"sensitive-name"]))
            if action == "compare":
                check(json.loads(p.stdout)["known"] == 1)
    finally:
        # في Docker عديم الجذر يختلف مالك الملفات عن مستخدم المضيف.
        # نزيل فقط ملفي الاختبار بمستخدم الحاوية دون فتح صلاحيات المخزن.
        helper = next(line.split()[1] for line in Path("Dockerfile").read_text().splitlines()
                      if line.startswith("FROM alpine/git@"))
        subprocess.run([
            "docker", "run", "--rm", "--network", "none", "--read-only",
            "--user", "65532:65532", "--cap-drop", "ALL", "--entrypoint", "/bin/rm",
            "--mount", f"type=bind,src={external},dst=/control",
            helper, "-f", "/control/state/key", "/control/state/baseline.json"
        ], check=True, timeout=30)
        if (Path(external) / "state").exists():
            (Path(external) / "state").rmdir()
print("نجحت إدارة النتائج في حاوية دون شبكة")
