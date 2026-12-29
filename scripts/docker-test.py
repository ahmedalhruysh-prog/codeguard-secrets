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
    result = subprocess.run([
        "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--mount", f"type=bind,src={root},dst=/project,readonly", "-w", "/project",
        image, "report", "generate", "--format", "sarif", "."
    ], capture_output=True, timeout=30)
    check(result.returncode == 1 and data.split(b"=")[1] not in result.stdout + result.stderr)
    check(json.loads(result.stdout)["runs"][0]["properties"]["unique"] == 1)
print("نجح فحص المجلد المركب للقراءة فقط وإنتاج SARIF")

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
    helper = next(line.split()[1] for line in Path("Dockerfile").read_text().splitlines()
                  if line.startswith("FROM alpine/git@"))

    def control(command, *args):
        subprocess.run([
            "docker", "run", "--rm", "--network", "none", "--read-only",
            "--user", "65532:65532", "--cap-drop", "ALL", "--entrypoint", "/bin/"+command,
            "--mount", f"type=bind,src={external},dst=/control", helper, *args
        ], check=True, timeout=30)

    control("mkdir", "/control/private")
    try:
        for action, code in [("init", 0), ("create", 1), ("validate", 0), ("compare", 0)]:
            p = subprocess.run([
                "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--mount", f"type=bind,src={root},dst=/project,readonly",
                "--mount", f"type=bind,src={external},dst=/control", "-w", "/project",
                image, "baseline", action, "--store", "/control/private/state"
            ], capture_output=True, timeout=30)
            check(p.returncode == code and all(v not in p.stdout + p.stderr for v in
                  [b"synthetic-canary", b"sensitive-name"]))
            if action == "compare":
                check(json.loads(p.stdout)["known"] == 1)
        # تركيب على الجهاز نفسه أسفل الأب الموثوق.
        p = subprocess.run([
            "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--mount", f"type=bind,src={root},dst=/project,readonly",
            "--mount", f"type=bind,src={external},dst=/control",
            "--mount", f"type=bind,src={external}/private/state,dst=/control/private/state,readonly",
            "-w", "/project", image, "baseline", "validate", "--store", "/control/private/state"
        ], capture_output=True, timeout=30)
        check(p.returncode == 2)
    finally:
        control("rm", "-f", "/control/private/state/key", "/control/private/state/baseline.json")
        if (Path(external) / "private/state").exists():
            control("rmdir", "/control/private/state")
        control("rmdir", "/control/private")
print("نجحت إدارة النتائج في حاوية دون شبكة")

# نفحص اعتماداً محذوفاً دون إتاحة الكتابة إلى المشروع أو الوصول للشبكة.
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    root.chmod(0o755)

    def git(*args):
        result = subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                                 *args], cwd=root, capture_output=True, timeout=15)
        check(result.returncode == 0)

    git("init", "-q")
    (root / "sample").write_text("password=synthetic-docker-canary\n")
    git("add", "sample")
    git("commit", "-qm", "one")
    git("rm", "sample")
    git("commit", "-qm", "two")
    for path in root.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    result = subprocess.run([
        "docker", "run", "--rm", "--read-only", "--network", "none", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
        "--mount", f"type=bind,src={root},dst=/project,readonly", "-w", "/project",
        image, "git", "--all", "."
    ], capture_output=True, timeout=30)
    check(result.returncode == 1 and b"synthetic-docker-canary" not in result.stdout+result.stderr)
    history = json.loads(result.stdout)
    check(history["complete"] and history["commits"] == 2 and len(history["findings"]) == 1)
print("نجح فحص الاعتماد المحذوف في تاريخ مركب للقراءة فقط")
