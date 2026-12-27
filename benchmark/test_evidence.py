"""اختبارات اتساق الآثار المحفوظة دون إعادة تنزيل أي أدوات."""
import hashlib
import json
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET
from metrics import accuracy,performance,read

BASE=Path(__file__).parent
DATA=BASE/"results"


class TestEvidence(unittest.TestCase):
    def test_sources(self):
        manifest=json.loads((BASE/"manifest.json").read_bytes())
        wire=(DATA/"labels.json").read_bytes()
        self.assertEqual(hashlib.sha256(wire).hexdigest(),manifest["labels"])
        labels=json.loads(wire)
        cases=[v for k,g in labels.items() if k.startswith("synthetic") for v in g.values()]
        self.assertEqual((len(cases),sum(x[1] for x in cases)),(20000,10000))
        self.assertEqual(len({x[0] for x in cases}),25)
        for row in read(DATA,"accuracy")+read(DATA,"holdout"):
            for name,n in row.get("hits",[]):
                self.assertIn(name,labels[row["group"]])
                self.assertGreater(n,0)
        self.assertEqual(accuracy(read(DATA,"accuracy")+read(DATA,"holdout"),labels),
                         json.loads((DATA/"scores.json").read_bytes()))

    def test_rounds(self):
        rows=read(DATA,"perf")
        self.assertEqual(len(rows),350)
        groups={(x["group"],x["tool"]) for x in rows}
        self.assertEqual(len(groups),35)
        for key in groups:
            self.assertEqual(sorted(x["iteration"] for x in rows if (x["group"],x["tool"])==key),list(range(1,11)))
        self.assertEqual(performance(rows),json.loads((DATA/"timing.json").read_bytes()))

    def test_reports(self):
        for filename in ["summary.svg","categories.svg"]:
            self.assertTrue(ET.parse(DATA/filename).getroot().tag.endswith("svg"))
        for file in DATA.glob("*.jsonl"):
            for line in file.read_bytes().splitlines():
                self.assertNotIn(b"ghp_",line)
                self.assertTrue(set(json.loads(line)).isdisjoint({"Raw","RawV2","Secret","Match","author","email"}))

    def test_supplement(self):
        rows=read(DATA,"scale")
        self.assertEqual(len(rows),80)
        for tool in ["codeguard","gitleaks","trufflehog","detect-secrets"]:
            self.assertEqual({r["iteration"] for r in rows if r["tool"]==tool},set(range(-10,11))-{0})
        self.assertEqual(len(read(DATA,"stress")),27)
        self.assertEqual(len(read(DATA,"split")),8)
        self.assertEqual(len(read(DATA,"holdout")),8)
        self.assertEqual(len(read(DATA,"accuracy")),62)
        self.assertEqual(len(read(DATA,"expanded")),2)
