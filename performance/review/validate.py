"""تحقق منفصل بعد تثبيت الإصلاحات. نقيس وجود نتيجة على السطر دون طباعة القيم."""
import base64
import json
import random
import string
import subprocess
import sys

rng = random.Random(2197104)
alphabet = string.ascii_letters + string.digits
rows = []


def word(size):
    return "".join(rng.choices(alphabet, k=size))


for _ in range(125):
    value = word(rng.choice([32, 37, 43, 52, 60]))
    token = "ghp_" + word(36)
    cases = [
        ("metadata", "BUILD_ID=" + token, 'const buildId = "' + value + '";'),
        ("adjacent", "pipeline_id=" + value + "; password=" + word(14), "pipeline_id=" + value),
        ("short", 'passwd="' + word(4) + '"', 'passwd="null"'),
        ("plain", "pwd=" + word(5), "pwd=local.passwd"),
        ("session", "Cookie: session-id=2020", "session-id: 2020"),
        ("encoded", base64.b64encode(token.encode()).decode(), "digest=" + word(48)),
        ("provider", "# اختبار glpat-" + word(30), "request_id=" + word(44)),
        ("uri", "redis://app:" + word(18) + "@cache.invalid:6379", "redis://cache.invalid:6379"),
        ("sensitive", "signing_material=" + word(48), '{"workflow_run_id":"' + value + '"}'),
        ("reference", 'password="config.' + word(8) + '"', "password=config.user"),
    ]
    for category, positive, negative in cases:
        rows.extend([(category, True, positive), (category, False, negative)])
rng.shuffle(rows)
proc = subprocess.run([sys.argv[1], "scan", "-"], capture_output=True, timeout=60,
                      input="\n".join(line for _, _, line in rows).encode())
if proc.returncode != 1 or proc.stderr:
    raise RuntimeError("فحص غير مكتمل")
hits = {f["line"] for f in json.loads(proc.stdout)["findings"]}
print("class TP FP TN FN Precision Recall F1 FPR")
for category in ["all"] + sorted({c for c, _, _ in rows}):
    tp, fp, tn, fn = (sum(1 for n, (c, t, _) in enumerate(rows, 1)
                          if category in (c, "all") and t == truth and (n in hits) == seen)
                      for truth, seen in [(True, True), (False, True), (False, False), (True, False)])
    print(category, tp, fp, tn, fn, *(round(100 * a / b, 3) if b else "NA" for a, b in [
        (tp, tp + fp), (tp, tp + fn), (2 * tp, 2 * tp + fp + fn), (fp, fp + tn)]))
