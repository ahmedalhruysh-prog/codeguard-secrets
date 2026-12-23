"""اختبار عقد التقارير باستخدام مدخلات اصطناعية فقط."""

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from jsonschema import Draft202012Validator


def validator(version):
    schema = json.loads(Path(__file__).with_name(f"report-v{version}.json").read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def check(condition):
    if not condition:
        raise RuntimeError("فشل التحقق من عقد التقرير")


legacy = validator(1)
current = validator(2)
check(legacy.is_valid({"version": "1", "findings": [{"rule": "other", "line": 1}]}))
for code, data in enumerate([b"hello", b"password=synthetic-canary"]):
    result = subprocess.run(sys.argv[1:] + ["scan", "--explain"], input=data, capture_output=True)
    check(result.returncode == code and b"synthetic-canary" not in result.stdout + result.stderr)
    report = json.loads(result.stdout)
    check(current.is_valid(report) and len(report["findings"]) == code)

finding = report["findings"][0]


def valid(item):
    return current.is_valid({"version": "2", "findings": [item]})


check(valid(dict(finding, rule="another-rule", path="src/config.env")))
for key in finding:
    check(not valid({k: v for k, v in finding.items() if k != key}))
for key, value in [
    ("path", "../private"), ("path", "/root"), ("path", "src/../file"),
    ("path", "a//b"), ("path", "x\n"), ("rule", "bad rule"),
    ("severity", "unknown"), ("confidence", 3), ("line", 0),
    ("fingerprint", "abc"), ("secret", "forbidden"),
]:
    check(not valid(dict(finding, **{key: value})))
check(not current.is_valid(dict(report, extra=True)))

tree = validator(3)
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    (root / ".env").write_bytes(b"password=synthetic-canary")
    (root / "binary").write_bytes(b"\0")
    for expected, options in [(1, []), (2, ["--max-files", "1"])]:
        result = subprocess.run([str(Path(sys.argv[1]).resolve()), "scan", *options, "."],
                                cwd=root, capture_output=True, timeout=15)
        check(result.returncode == expected and b"synthetic-canary" not in result.stdout + result.stderr)
        report = json.loads(result.stdout)
        check(tree.is_valid(report) and report["complete"] == (expected == 1))
        check(report["secrets"] == 1 and report["findings"][0]["file"] == 1)
        check(not tree.is_valid(dict(report, errors={"private": 1})))
        check(not tree.is_valid(dict(report, extra=True)))
    (root / "مجلد تجريبي").mkdir()
    (root / "مجلد تجريبي" / "برنامج تجريبي.py").write_bytes(b"password=synthetic-canary")
    for option, value, reason in [
        ("--max-file-size", "1", "size"), ("--max-total-size", "1", "total"),
        ("--max-files", "1", "files"), ("--max-depth", "0", "depth"),
        ("--max-findings", "1", "findings"),
    ]:
        result = subprocess.run([str(Path(sys.argv[1]).resolve()), "scan", option, value, "."],
                                cwd=root, capture_output=True, timeout=15)
        report = json.loads(result.stdout)
        check(result.returncode == 2 and tree.is_valid(report))
        check(not report["complete"] and report["errors"].get(reason, 0) > 0)
        check(not tree.is_valid(dict(report, complete=True)))
    # تجاوز الحدود لا يمحو النتائج الصحيحة ولا يسمح بإظهار المدخلات.
    raw = b"glpat-" + b"SyntheticMarker" * 2
    encoded = base64.b64encode(raw)
    wrapped = encoded.hex().encode()
    for excess in (b" password=synthetic-canary" * 65, b" " + b"A" * 4100):
        data = wrapped + b" " + raw + b" glpat-" + b"OtherMarker" * 3 + excess
        (root / "private-name").write_bytes(data)
        for source in ["-", "private-name", "."]:
            command = [str(Path(sys.argv[1]).resolve()), "scan", "--include-path", "--explain", source]
            result = subprocess.run(command, input=data, cwd=root, capture_output=True, timeout=15)
            check(result.returncode == 2 and "تغطية جزئية" in result.stderr.decode())
            report = json.loads(result.stdout)
            check((tree if source == "." else current).is_valid(report))
            if source == ".":
                check(not report["complete"] and report["errors"].get("scan") == 1)
            check(all(marker not in result.stdout + result.stderr for marker in
                      [b"SyntheticMarker", b"OtherMarker", b"private-name", encoded, wrapped, b"synthetic-canary"]))
            values = [hit["fingerprint"] for hit in report["findings"] if hit["rule"] == "gitlab-token"]
            check(len(values) == len(set(values)) == 2)
print("نجح التحقق من المخططات الثلاثة وحالات القبول والرفض")

history = Draft202012Validator(json.loads(Path(__file__).with_name("report-git-v1.json").read_text()))
Draft202012Validator.check_schema(history.schema)
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    data = b"password=synthetic-canary"
    (root / "private-path").write_bytes(data)
    for args in [["init", "-q"], ["add", "."], ["commit", "-qm", "private-message"]]:
        check(subprocess.run(["git", "-c", "user.name=private-author", "-c",
                              "user.email=test@example.invalid", *args], cwd=root,
                             capture_output=True).returncode == 0)
    for args, code in [([], 1), (["--max-file-size", "1"], 2)]:
        result = subprocess.run([sys.argv[1], "git", "--explain", *args, directory],
                                capture_output=True, timeout=20)
        check(result.returncode == code)
        check(all(v not in result.stdout + result.stderr for v in [b"private-", b"synthetic-canary"]))
        report = json.loads(result.stdout)
        check(history.is_valid(report) and report["complete"] == (code == 1))
        check(not history.is_valid(dict(report, author="x")))
        if code == 1:
            hit = report["findings"][0]
            for field in [{"path": "name"}, {"commit": "bad"}, {"fileId": 0}, {"value": "x"}]:
                check(not history.is_valid(dict(report, findings=[dict(hit, **field)])))
print("نجح التحقق من مخطط سجل Git وحجب البيانات")
