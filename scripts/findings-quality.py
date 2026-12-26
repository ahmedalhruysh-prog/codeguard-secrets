"""قياس اصطناعي موحّد على Linux. لا تُطبع القيم أو المخرجات الخام."""
import json
import os
from pathlib import Path
import random
import statistics
import string
import subprocess
import sys
import tempfile
import time

binary = Path(os.environ.get("CODEGUARD_BINARY", "bin/codeguard")).resolve()
reporting = sys.argv[1:] == ["--report"]
legacy = sys.argv[1:] == ["--legacy"]
rng = random.Random(71393)
values = ["".join(rng.choices(string.ascii_letters + string.digits, k=36)) for _ in range(120)]


def check(ok):
    if not ok:
        raise RuntimeError("فشل التحقق من عينة إدارة النتائج")


def run(action, exe=binary, as_report=reporting, workers=4):
    args = (["scan", "."] if legacy else
            ["baseline", action, "--store", str(store), "."])
    if as_report:
        args = ["report", "generate", "."]
    args[-1:-1] = ["--workers", str(workers)]
    with tempfile.TemporaryFile() as output:
        start = time.monotonic()
        p = subprocess.Popen([exe, *args], cwd=root, stdout=output, stderr=subprocess.STDOUT)
        _, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
        elapsed = time.monotonic() - start
        output.seek(0)
        wire = output.read()
    check(p.returncode == 1 and all(v.encode() not in wire for v in values))
    report = json.loads(wire)
    if as_report:
        check(report["summary"]["complete"] and report["summary"]["decision"]["violations"] == 4000)
    else:
        check(report["complete"])
    return report, total / elapsed / 1e6, usage.ru_maxrss, usage.ru_utime + usage.ru_stime, elapsed, len(wire)


with tempfile.TemporaryDirectory() as temp:
    root = Path(temp) / "project"
    root.mkdir()
    store = Path(temp) / "state"
    total = 0
    expected = {}
    for i in range(80):
        rows = []
        for j in range(50):
            n = (i * 31 + j) % 100
            expected[i + 1, len(rows) + 1] = n
            rows.append(("password=" if i % 2 else "Bearer ") + values[n])
            rows.append("checksum=" + values[n])
        payload = ("\n".join(rows) + "\n" + "ordinary line\n" * 5000).encode()
        (root / f"{i:04d}").write_bytes(payload)
        total += len(payload)
    if not legacy and not reporting:
        check(subprocess.run([binary, "baseline", "init", "--store", str(store)],
                             cwd=root, capture_output=True).returncode == 0)
    if sys.argv[1:2] == ["--matrix"]:
        # ندوّر ترتيب النسخ على الملفات نفسها ونستبعد جولة الإحماء.
        old, initial = (Path(x).resolve() for x in sys.argv[2:])
        cases = [("base",old,False),("initial",initial,False),("review",binary,False),
                 ("report-initial",initial,True),("report-review",binary,True)]
        for workers in [1,4]:
            samples = {name:[] for name,_,_ in cases}
            for turn in range(11):
                for name,exe,mode in cases:
                    doc,*metrics = run("scan",exe,mode,workers)
                    summary = doc["summary"] if mode else doc
                    check(summary["unique"] == 100 and summary["occurrences"] == 4000)
                    if turn:
                        samples[name].append(metrics)
                cases = cases[1:] + cases[:1]
            for name, rows in samples.items():
                speeds = [x[0] for x in rows]
                print(workers,name,*(round(statistics.median(v),4) for v in zip(*rows)),
                      round(min(speeds),2),round(max(speeds),2),flush=True)
        sys.exit(0)
    rounds = [run("scan") for _ in range(3)]
    r = rounds[-1][0]
    print(total, "بايت، وسيط السرعة والذاكرة", *(round(statistics.median(x[i] for x in rounds), 2) for i in (1, 2)))
    if reporting:
        items = r["rows"]
        hits = {(x["file"], x["line"]) for x in items}
        check(r["summary"]["raw"] == r["summary"]["occurrences"] == len(items) == 4000)
        check(len({x["group"] for x in items}) == r["summary"]["unique"] == 100)
    elif legacy:
        items = r["findings"]
        hits = {(x["file"], x["line"]) for x in items}
    else:
        items = [(g["secretId"], x) for g in r["groups"] for x in g["locations"]]
        hits = {(x["fileId"], x["line"]) for _, x in items}
        check(r["raw"] == r["occurrences"] == len(items) and r["unique"] == 100)
    tp = len(hits & expected.keys())
    fp = len(hits - expected.keys())
    fn = len(expected) - tp
    tn = 4000 - fp
    print(len(items), f"TP={tp} TN={tn} FP={fp} FN={fn} Precision={tp/(tp+fp):.2%}",
          f"Recall={tp/(tp+fn):.2%} F1={2*tp/(2*tp+fp+fn):.2%}")
    check(tp == tn == 4000 and fp == fn == 0)
    if not legacy and not reporting:
        assigned, origins = {}, {}
        for identity, loc in items:
            n = expected[loc["fileId"], loc["line"]]
            assigned.setdefault(n, set()).add(identity)
            origins.setdefault(identity, set()).add(n)
        merged = sum(len(v) > 1 for v in origins.values())
        split = sum(len(v) > 1 for v in assigned.values())
        print("الهويات والدمج الخاطئ والانقسام", len(origins), merged, split)
        check(merged == split == 0)
        run("create")
        (root / "extra").write_text("\n".join("password=" + v for v in values[100:]))
        report = run("compare")[0]
        fresh = {g["secretId"] for g in report["groups"] if g["status"] == "new"}
        known = {g["secretId"] for g in report["groups"] if g["status"] == "known"}
        check(known == origins.keys() and len(fresh) == 20 and not fresh & known)
        check(all(x["fileId"] == 81 for g in report["groups"] if g["status"] == "new" for x in g["locations"]))
        print("الجديدة", len(fresh), "المعروفة", len(known))
