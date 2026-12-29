"""إعادة قياس المحرك وحده بالبيانات المثبتة دون نشر المواضع."""
from collections import Counter
from pathlib import Path
import hashlib
import json
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "benchmark"))
from metrics import rates, score

binary, data = (Path(arg).resolve() for arg in sys.argv[1:])
expected, reference = (root / "confidence91/frozen.txt").read_text().split()
wire = (data / "labels.json").read_bytes()
if hashlib.sha256(wire).hexdigest() != reference:
    raise ValueError("تغيرت التصنيفات")
labels = json.loads(wire)
digest = hashlib.sha256()
for group, rows in sorted(labels.items()):
    for name in sorted(rows):
        digest.update(group.encode() + name.encode() + (data/group/name).read_bytes())
if digest.hexdigest() != expected:
    raise ValueError("تغيرت العينات")

levels = ["low", "medium", "high"]
counts = {level: Counter() for level in levels}
for group, rows in sorted(labels.items()):
    names = sorted(rows)
    if sorted(p.name for p in (data/group).iterdir()) != names:
        raise ValueError("ملفات خارج العينة")
    process = subprocess.run([binary, "scan", "."], cwd=data/group, capture_output=True, timeout=120)
    doc = json.loads(process.stdout)
    if process.returncode not in (0, 1) or not doc["complete"] or doc["scanned"] != len(rows):
        raise RuntimeError("فحص ناقص")
    hits = {level: [] for level in levels}
    for hit in doc["findings"]:
        if not 1 <= hit["file"] <= len(names):
            raise ValueError("معرف خارج النطاق")
        for level in levels[:levels.index(hit["confidence"])+1]:
            hits[level].append((names[hit["file"]-1], hit["line"]))
    for level in levels:
        counts[level].update(stat for _, unit, stat in score(rows, hits[level]) if unit == "case")
print(json.dumps({level: rates(count) for level, count in counts.items()}, indent=2))
