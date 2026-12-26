"""قرارات معلومة مسبقاً على عينات اصطناعية محلية."""
import json
import subprocess
import tempfile
from pathlib import Path

binary = Path("bin/codeguard").resolve()
passed = 0


def check(ok):
    if not ok:
        raise RuntimeError("أخفق قرار سياسة")


def invoke(*args):
    p = subprocess.run([binary, *args], cwd=root, capture_output=True, timeout=20)
    check(b"synthetic-test" not in p.stdout + p.stderr)
    return p


def decide(code, violations, *args):
    global passed
    p = invoke("policy", "evaluate", "--store", str(store), *args)
    check(p.returncode == code)
    if code == 3:
        check(not p.stdout)
    else:
        d = json.loads(p.stdout)["summary"]["decision"]
        check(d["code"] == code and d["violations"] == violations)
    passed += 1


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory) / "work"
    store = Path(directory) / "state"
    root.mkdir()
    check(invoke("baseline", "init", "--store", str(store)).returncode == 0)
    decide(0, 0)
    source = root / "test"
    source.write_bytes(b"password=synthetic-test-one\n" * 2)
    decide(1, 2, "--policy", "strict")
    decide(1, 2, "--policy", "balanced")
    decide(0, 0, "--policy", "permissive")
    custom = ["--policy", "custom", "--min-severity", "high", "--min-confidence", "medium"]
    decide(0, 2, *custom, "--max-new", "2")
    decide(1, 2, *custom, "--max-new", "1")
    decide(3, 0, "--policy", "custom")
    decide(2, 0, "--max-findings", "1", "--policy", "permissive")
    decide(1, 2, "--create-baseline")
    decide(0, 0, "--compare")
    baseline = json.loads((store / "baseline.json").read_bytes())
    control = store / "allowlist.json"
    control.write_text(json.dumps({"version": "allowlist-1", "scope": baseline["scope"], "entries": [
        {"rule": "credential-assignment", "reason": "synthetic", "expires": "2099-01-01"}]}))
    control.chmod(0o600)
    decide(3, 0, "--compare", "--allowlist")
    flags = ["--compare", "--allowlist", "--allow-rule-wide"]
    decide(0, 0, *flags)
    source.write_bytes(b"password=synthetic-test-one\n" * 3 + b"password=synthetic-test-two")
    decide(1, 2, *flags)
    decide(2, 0, *flags, "--max-findings", "1")
    decide(3, 0, "--disabled-rules", "credential-assignment")
print("عدد قرارات السياسة المطابقة للتوقعات", passed)
