"""تقييم مستقل لمشاريع اصطناعية متعددة اللغات على مستوى السطر."""
import base64
import json
from pathlib import Path
import random
import string
import subprocess
import tempfile

rng = random.Random(843159)
binary = Path("bin/codeguard").resolve()


def word(n):
    return "".join(rng.choices(string.ascii_letters + string.digits, k=n))


tp = fp = tn = fn = 0
for lang, template in [
    ("py", '{} = "{}"'), ("js", 'const {} = "{}";'),
    ("go", 'var {} = "{}"'), ("rb", '{} = "{}"'),
    ("yaml", '{}: "{}"'), ("php", '${} = "{}";'),
]:
    rows = []
    markers = []
    for i in range(30):
        prefix = rng.choice(["mock", "sample", "example", "prod", "مثال"])
        token = "ghs_" + word(36)
        encoded = base64.b64encode(("Bearer " + token).encode()).decode()
        markers.extend([token, encoded])
        rows.extend([
            (True, prefix + "_key", token),
            (True, prefix + "_password", word(rng.randint(5, 9))),
            (True, prefix + "_session", word(rng.randint(20, 35))),
            (True, "header", "Bearer " + word(rng.randint(8, 17))),
            (True, "payload", encoded),
            (True, "oauth", "ya29." + word(rng.randint(15, 25))),
            (False, "resource_id", word(40)), (False, "traceId", word(42)),
            (False, "password", "change_me"), (False, "api_key", "YOUR_API_KEY"),
            (False, "checksum", word(48)), (False, "color", word(12)),
        ])
    rng.shuffle(rows)
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory) / "مشروع تجريبي"
        folder.mkdir()
        (folder / ("ملف تجريبي." + lang)).write_text(
            "\n".join(template.format(k, v) for _, k, v in rows), encoding="utf-8")
        run = subprocess.run([binary, "scan", "--explain", "."], cwd=directory,
                             capture_output=True, timeout=30)
    if run.returncode != 1 or any(m.encode() in run.stdout + run.stderr for m in markers):
        raise RuntimeError("إخفاق الفحص أو حجب القيم")
    report = json.loads(run.stdout)
    if not report["complete"] or report["scanned"] != 1:
        raise RuntimeError("تغطية ناقصة")
    hits = {item["line"] for item in report["findings"]}
    for n, (positive, _, _) in enumerate(rows, 1):
        tp += positive and n in hits
        fp += not positive and n in hits
        tn += not positive and n not in hits
        fn += positive and n not in hits
print("المشاريع الستة", tp, fp, tn, fn,
      f"Precision={tp/(tp+fp):.2%} Recall={tp/(tp+fn):.2%}",
      f"F1={2*tp/(2*tp+fp+fn):.2%} FPR={fp/(fp+tn):.2%}")
