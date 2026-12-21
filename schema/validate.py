"""اختبار عقد التقارير باستخدام مدخلات اصطناعية فقط."""

import json
import subprocess
import sys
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
print("نجح التحقق من المخططين وحالات القبول والرفض")
