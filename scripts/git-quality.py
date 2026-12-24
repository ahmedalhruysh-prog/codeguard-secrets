"""تقييم لقطات سجل اصطناعي مستقل على Linux مع أخذ عينات للذاكرة المقيمة."""
import base64
import json
from pathlib import Path
import random
import string
import subprocess
import tempfile
import time

binary = Path("bin/codeguard").resolve()
rng = random.Random(48931)


def check(condition):
    if not condition:
        raise RuntimeError("إخفاق التحقق من عينة السجل")


def git(*args):
    p = subprocess.run(["git", "-c", "user.name=private-author",
                        "-c", "user.email=synthetic@example.invalid",
                        "-c", "gc.auto=0", *args], cwd=root, capture_output=True, timeout=30)
    check(p.returncode == 0)
    return p.stdout.strip().decode()


def rss(pid):
    """مجموع صفحات RSS للعملية وأبنائها. قد تُحسب الصفحات المشتركة أكثر من مرة."""
    kb = 0
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            if int(stat.read_bytes().rsplit(b") ", 1)[1].split()[3]) == pid:
                data = stat.with_name("status").read_bytes()
                kb += int(data.split(b"VmRSS:")[1].split()[0])
        except (OSError, IndexError, ValueError):
            continue
    return kb


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    git("init", "-q")
    expected = {}
    markers = [b"private-"]
    total = 0
    for i in range(100):
        value = "".join(rng.choices(string.ascii_letters + string.digits, k=36))
        token = "ghp_" + value
        encoded = base64.b64encode(token.encode()).decode()
        markers.extend([value.encode(), encoded.encode()])
        rows = [
            ("password=" + value, True), ("token=" + token, True),
            (encoded, True), ("glpat-" + value[:20], True),
            ("checksum=" + value, False), ("password=process.env.PASSWORD", False),
            ("trace_id=" + value, False), ("ordinary text", False),
        ]
        rng.shuffle(rows)
        payload = ("\n".join(line for line, _ in rows) + "\n" + "ordinary data\n" * 10000).encode()
        total += len(payload)
        (root / "private-name").write_bytes(payload)
        git("add", ".")
        git("commit", "-qm", "private-message")
        commit = git("rev-parse", "HEAD")
        for n, (_, truth) in enumerate(rows, 1):
            expected[commit, n] = truth
    git("gc", "--quiet")
    with tempfile.TemporaryFile() as output:
        start = time.monotonic()
        process = subprocess.Popen([binary, "git", "--workers", "4", "--all", "."],
                                   cwd=root, start_new_session=True, stdout=output, stderr=subprocess.STDOUT)
        peak = 0
        while process.poll() is None:
            peak = max(peak, rss(process.pid))
            time.sleep(0.005)
        elapsed = time.monotonic() - start
        output.seek(0)
        data = output.read()
    check(process.returncode == 1 and all(v not in data for v in markers))
    report = json.loads(data)
    check(report["complete"] and report["objects"] == report["commits"] == 100)
    check(report["readBytes"] == total)
    hits = {(f["commit"], f["line"]) for f in report["findings"]}
    check(hits <= expected.keys())
    tp = sum(expected[k] for k in hits)
    fp = len(hits) - tp
    fn = sum(expected.values()) - tp
    tn = len(expected) - tp - fp - fn
    print(f"TP={tp} FP={fp} TN={tn} FN={fn} Precision={tp/max(1,tp+fp):.2%} "
          f"Recall={tp/(tp+fn):.2%} F1={2*tp/(2*tp+fp+fn):.2%} FPR={fp/(fp+tn):.2%}")
    print(f"{total} بايت، {elapsed:.3f} ثانية، {total/elapsed/1e6:.2f} ميغابايت/ث، "
          f"{100/elapsed:.2f} التزام/ث، ذروة مرصودة {peak} كيبيبايت")
    check(fp == fn == 0)
