import unittest
from collections import Counter
from metrics import accuracy,performance,rates,score


class TestMetrics(unittest.TestCase):
    def test_rates(self):
        self.assertEqual(rates(Counter(tp=3,fp=1,tn=9,fn=2)),dict(tp=3,fp=1,tn=9,fn=2,
            precision=75,recall=60,f1=66.6667,fpr=10,fnr=40))
        self.assertIsNone(rates(Counter(tn=4))["recall"])

    def test_duplicates(self):
        cases={"a":["key",1,1,2],"b":["key",0,1,1],"c":["key",1,2,2]}
        results=list(score(cases,[["a",1],["a",1],["a",2],["c",1]]))
        self.assertEqual(Counter(r for _,u,r in results if u=="case"),Counter(tp=1,tn=1,fn=1,fp=1))
        self.assertEqual(Counter(r for _,u,r in results if u=="file"),Counter(tp=2,tn=1))
        with self.assertRaises(ValueError):
            list(score(cases,[["extra",1]]))

    def test_partial(self):
        shared=dict(tool="x",tuned=False,hits=[])
        records=[dict(shared,group="synthetic0",status="ok"),dict(shared,group="synthetic1",status="timeout")]
        self.assertEqual(accuracy(records,{"synthetic0":{"a":["x",1,1,1]}}),[])

    def test_outlier(self):
        rows=[dict(tool="x",tuned=False,group="test",status="ok",seconds=t,bytes=100,iteration=i)
              for i,t in enumerate([1,1,1,1,1,100])]
        summary=performance(rows)[0]
        self.assertEqual((summary["seconds_max"],summary["outliers"]),(100,[5]))

class TestAdapters(unittest.TestCase):
    def test_same_location(self):
        import run
        import json
        examples=[
            ("codeguard",{"complete":True,"findings":[{"file":1,"line":2}]}),
            ("gitleaks",[{"File":"./a.py","StartLine":2}]),
            ("trufflehog",{"SourceMetadata":{"Data":{"Filesystem":{"file":"/data/case/a.py","line":2}}}}),
            ("detect-secrets",{"results":{"a.py":[{"line_number":2}]}})]
        for tool,doc in examples:
            self.assertEqual(run.parse(tool,"case",json.dumps(doc).encode(),["a.py"])[0],[("a.py",2)])

    def test_network_verification(self):
        import run
        for tuned in [True,False]:
            self.assertIn("--no-verification",run.command("trufflehog","history",tuned))
            self.assertIn("--no-update",run.command("trufflehog","public",tuned))
            self.assertIn("--no-verify",run.command("detect-secrets","noise",tuned))
            with self.assertRaises(ValueError):
                run.command("detect-secrets","history",tuned)
