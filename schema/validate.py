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

# العقود الجديدة مستقلة عن إصدارات الفحص السابقة.
def contract(name, version="1"):
    schema = json.loads(Path(__file__).with_name(name + "-v"+version+".json").read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


contract("report-findings")
contract("baseline")
managed = contract("report-findings","2")
saved = contract("baseline","2")
policy = contract("allowlist")
with tempfile.TemporaryDirectory() as directory:
    project = Path(directory) / "project"
    project.mkdir()
    store = Path(directory) / "local"

    def execute(action, code, *options):
        args = [str(Path(sys.argv[1]).resolve()), "baseline", action, "--store", str(store), *options]
        p = subprocess.run(args, cwd=project, capture_output=True, timeout=20)
        check(p.returncode == code and all(v not in p.stdout + p.stderr for v in
              [b"synthetic-canary", b"private-name", b"second-canary"]))
        return p.stdout

    execute("init", 0)
    (project / "private-name").write_text("password=synthetic-canary\npassword=second-canary")
    partial = json.loads(execute("create", 2, "--max-findings", "1"))
    check(managed.is_valid(partial) and not partial["complete"] and not (store / "baseline.json").exists())
    r = json.loads(execute("create", 1))
    check(managed.is_valid(r) and r["unique"] == 2 and not managed.is_valid(dict(r, rawSecret="x")))
    b = json.loads(execute("show", 0))
    check(saved.is_valid(b) and not saved.is_valid(dict(b, version="baseline-1")))
    execute("validate", 0,"--expected-mac",b["mac"])
    execute("compare",2,"--expected-mac","0"*64)
    a = {"version": "allowlist-1", "scope": r["scope"], "entries": [
        {"fingerprint": b["ids"][0], "reason": "synthetic", "expires": "2099-01-01"}]}
    check(policy.is_valid(a) and not policy.is_valid(dict(a, entries=[{}])))
    control = store / "allowlist.json"
    control.write_text(json.dumps(a))
    control.chmod(0o600)
    compared = json.loads(execute("compare", 0, "--allowlist"))
    check(managed.is_valid(compared) and compared["known"] == 2 and compared["suppressed"] == 1)
    control.write_text('{"raw":"synthetic-canary"}')
    execute("compare", 2, "--allowlist")
print("نجحت مخططات إدارة النتائج وخط الأساس والاستثناءات")

# اختبار الصيغ على فحص حقيقي واختبار الثبات بعد استبعاد المدة وعدد العمال.
import csv
import io
import os
from jsonschema import Draft4Validator

settings = contract("config")
rendered = contract("reporting")
binary = str(Path(sys.argv[1]).resolve())
defaults = json.loads(subprocess.check_output([binary, "config", "init"]))
check(settings.is_valid(defaults) and not settings.is_valid(dict(defaults, workers=0)))
check(not settings.is_valid(dict(defaults, profile="custom")))
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    (root / "=sensitive-name").write_bytes(b"password=synthetic-canary\npassword=synthetic-canary")
    (root / "config.json").write_bytes(b'{"version":"config-1","profile":"permissive"}')

    def generate(fmt, *options, code=1):
        p = subprocess.run([binary, "report", "generate", "--format", fmt, *options, "."],
                           cwd=root, capture_output=True, timeout=20)
        check(p.returncode == code and all(v not in p.stdout + p.stderr for v in
              [b"synthetic-canary", b"sensitive-name", b"\x1b"]))
        return p.stdout

    def stable(workers):
        r = json.loads(generate("json", "--workers", str(workers)))
        check(rendered.is_valid(r) and len(r["rows"]) == 2 and r["summary"]["unique"] == 1)
        check(not rendered.is_valid(dict(r, secret="bad")))
        del r["summary"]["durationMs"], r["summary"]["options"]["workers"]
        return r

    check(stable(1) == stable(8))
    check(not json.loads(generate("json", "--summary-only"))["rows"])
    check(rendered.is_valid(json.loads(generate("json", "--max-findings", "1", code=2))))
    sarif = json.loads(generate("sarif"))
    check(sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 2)
    if os.environ.get("SARIF_SCHEMA"):
        validator = Draft4Validator(json.loads(Path(os.environ["SARIF_SCHEMA"]).read_text()))
        check(validator.is_valid(sarif) and validator.is_valid(json.loads(generate("sarif", "--summary-only"))))
        check(validator.is_valid(json.loads(generate("sarif", "--max-findings", "1", code=2))))
        print("نجح التحقق بمخطط OASIS المحلي")
    lines = list(csv.reader(io.StringIO(generate("csv").decode())))
    check(len(lines) == 4 and all(len(row) == 13 for row in lines))
    check(all(not cell.startswith(("=", "+", "-", "@", "\t", "\r")) for row in lines for cell in row))
    html = generate("html")
    check(b"default-src 'none'" in html and b"<script" not in html and b"http" not in html.replace(b"http-equiv", b""))
    check("مواضع" in generate("text").decode())
print("نجح اختبار الإعدادات وصيغ التقرير الخمس")

# نتحقق من فصل الاستثناء عن الموضع الجديد في جميع صيغ العرض.
with tempfile.TemporaryDirectory() as directory:
    store = Path(directory) / "state"
    root = Path(directory) / "project"
    root.mkdir()
    path = root / "@private-name"
    path.write_bytes(b"password=synthetic-canary")
    check(subprocess.run([binary, "baseline", "init", "--store", str(store)], cwd=root,
                         capture_output=True).returncode == 0)
    flags = ["--store", str(store)]
    generate("json", *flags, "--create-baseline")
    old = json.loads((store / "baseline.json").read_bytes())
    control = store / "allowlist.json"
    control.write_text(json.dumps({"version": "allowlist-1", "scope": old["scope"], "entries": [
        {"rule": "credential-assignment", "reason": "synthetic", "expires": "2099-01-01"}]}))
    control.chmod(0o600)
    path.write_bytes(b"password=synthetic-canary\npassword=second-canary")
    flags.extend(["--compare", "--allowlist", "--allow-rule-wide"])
    for fmt in ("csv", "html", "text", "json", "sarif"):
        payload = generate(fmt, *flags)
        check(all(x not in payload for x in [b"private-name", b"second-canary", old["ids"][0].encode()]))
        if fmt == "sarif":
            report = json.loads(payload)
            hits = report["runs"][0]["results"]
            check(len(hits) == 2 and "suppressions" in hits[0] and "suppressions" not in hits[1])
            if os.environ.get("SARIF_SCHEMA"):
                check(validator.is_valid(report))
print("نجح فصل المواضع الجديدة عن المستثناة في الصيغ الخمس")

partial_schema = json.loads(Path(__file__).with_name("report-partial-v1.json").read_text())
Draft202012Validator.check_schema(partial_schema)
partial = subprocess.run(sys.argv[1:] + ["scan", "--max-findings", "1", "-"],
                         input=b"password=synthetic-canary\n" * 3, capture_output=True)
check(partial.returncode == 2 and b"synthetic-canary" not in partial.stdout + partial.stderr)
payload = json.loads(partial.stdout)
check(Draft202012Validator(partial_schema).is_valid(payload) and len(payload["findings"]) == 1)
check(not current.is_valid(payload))

# فشل القراءة لا يسقط النتائج المكتملة ولا يسمح بضم السطر المبتور.
read_schema = contract("report-partial", "2")
interrupted = subprocess.run(sys.argv[1:] + ["scan", "-"], capture_output=True,
    input=b"password=synthetic-canary\npassword="+b"x"*(1024*1024+1), timeout=15)
check(interrupted.returncode == 2 and b"synthetic-canary" not in interrupted.stdout+interrupted.stderr)
read_report = json.loads(interrupted.stdout)
check(read_schema.is_valid(read_report) and len(read_report["findings"]) == 1)
check(not read_schema.is_valid(dict(read_report, complete=True)))
