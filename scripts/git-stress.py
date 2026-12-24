"""اختبارات ضغط محلية محددة البذرة. لا نطبع مخرجات Git أو قيم العينة."""
import json
from pathlib import Path
import random
import subprocess
import tempfile
import time

binary = Path("bin/codeguard").resolve()


def check(ok):
    if not ok:
        raise RuntimeError("إخفاق اختبار الضغط")


def git(*args, data=None):
    cmd = ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
           "-c", "gc.auto=0", *args]
    p = subprocess.run(cmd, cwd=root, input=data, capture_output=True, timeout=120)
    check(p.returncode == 0)
    return p.stdout


def scan(*args, code=0):
    start = time.monotonic()
    result = subprocess.run([binary, "git", *args, "."], cwd=root, capture_output=True, timeout=180)
    check(result.returncode == code)
    report = json.loads(result.stdout)
    check(report["complete"] == (code != 2))
    print(report["commits"], report["entries"], report["objects"], report["readBytes"],
          report["errors"], round(time.monotonic() - start, 3))
    return report


def commit():
    git("add", ".")
    git("commit", "-qm", "test")


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    git("init", "-q")
    (root / "large").write_bytes(b"short clean line\n" * 1000000)
    commit()
    git("gc", "--quiet")
    check(scan(code=2)["errors"]["size"] == 1)
    check(scan("--max-file-size", "20MB")["readBytes"] == 17000000)

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    git("init", "-q")
    rng = random.Random(4917)
    payload = [f"item {rng.randrange(10**8)}\n" for _ in range(6000)]
    for i in range(96):
        payload[i * 57] = f"changed {i}\n"
        (root / "data").write_text("".join(payload))
        commit()
    git("repack", "-adf", "--window=96", "--depth=50")
    idx = next((root / ".git/objects/pack").glob("*.idx"))
    rows = git("verify-pack", "-v", str(idx)).splitlines()
    depth = max([0] + [int(row.split()[5]) for row in rows
                       if len(row.split()) == 7 and row.split()[1] == b"blob"])
    print("عمق الفروق الفعلي", depth)
    check(depth > 1 and scan()["objects"] == 96)

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    git("init", "-q")
    for i in range(5000):
        (root / str(i)).write_text("ordinary text")
    commit()
    check(scan()["entries"] == 5000)
    # نستخدم شجرة صغيرة متكررة لعزل تكلفة تعداد الالتزامات.
    parent = git("rev-parse", "HEAD").strip()
    tree = git("mktree", data=git("ls-tree", "HEAD").splitlines()[0] + b"\n").strip()
    for _ in range(1000):
        parent = git("commit-tree", tree, "-p", parent, "-m", "test").strip()
    git("update-ref", "HEAD", parent)
    check(scan(code=2)["errors"]["commits"] == 1)
    r = scan("--max-commits", "1100")
    check(r["commits"] == 1001 and r["entries"] == 6000 and r["objects"] == 1)
