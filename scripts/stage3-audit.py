import base64, json, pathlib, random, string, subprocess, tempfile, time
binary = pathlib.Path("bin/codeguard").resolve()
rng = random.Random(8317)
def token(n):
    return ''.join(rng.choices(string.ascii_letters + string.digits, k=n))
cases = []
for i in range(30):
    v = "ghp_" + token(36)
    cases.extend([(f'token="{v}"', True, v), (base64.b64encode(v.encode()).decode(), True, v)])
    v = token(28)
    cases.append((f'password="{v}"', True, v))
    cases.append((f'checksum="{token(64)}"', False, ""))
    cases.append((f'example_config="{token(32)}"', False, ""))
    cases.append(('password=process.env.PASSWORD', False, ""))
tp=fp=tn=fn=0
for index, (line, expected, secret) in enumerate(cases):
    p=subprocess.run([str(binary),"scan","--explain","-"],input=line.encode()+b"\n",capture_output=True,timeout=10)
    assert p.returncode in (0,1), "unexpected exit"
    report=json.loads(p.stdout)
    actual=bool(report["findings"])
    if secret:
        assert secret.encode() not in p.stdout+p.stderr, "raw leak"
        assert base64.b64encode(secret.encode()) not in p.stdout+p.stderr, "encoded leak"
    if actual != expected:
        category = ["github_token", "base64_token", "password", "checksum", "example_config", "env_reference"][index % 6]
        print(json.dumps({"case": index, "category": category, "expected": expected, "actual": actual, "findings": [{k: v for k, v in f.items() if k in ("rule_id", "rule", "type", "confidence", "severity", "detector", "category")} for f in report["findings"]]}), flush=True)
    tp+=actual and expected
    fp+=actual and not expected
    tn+=not actual and not expected
    fn+=not actual and expected
print(json.dumps(dict(tp=tp,fp=fp,tn=tn,fn=fn,precision=tp/max(1,tp+fp),recall=tp/max(1,tp+fn))))
with tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp)
    (root/"src").mkdir()
    v="ghp_"+token(36)
    (root/".env").write_text("token="+v+"\n")
    (root/"src"/"main.py").write_text("token="+v+"\n")
    (root/".git").mkdir()
    (root/".git"/"hidden").write_text("token="+v)
    (root/".codeguardignore").write_text(".env\n")
    def scan(*args):
        p=subprocess.run([str(binary),"scan","--no-codeguardignore",*args,"."],cwd=root,capture_output=True,timeout=60)
        assert v.encode() not in p.stdout+p.stderr
        return p.returncode,json.loads(p.stdout)
    c,a=scan("--workers","1")
    d,b=scan("--workers","4")
    assert c==d==1 and a["complete"] and b["complete"]
    assert len(a["findings"])==2 and a["findings"]==b["findings"]
    c,a=scan("--max-findings","1")
    assert c==2 and not a["complete"] and len(a["findings"])==1
    print("PASS: folder, ignore bypass, git exclusion, deterministic findings, result limit")
with tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp)
    payload="ordinary text without credentials\n"*30000
    for i in range(16):
        (root/f"sample-{i}.txt").write_text(payload)
    start=time.monotonic()
    p=subprocess.run([str(binary),"scan","."],cwd=root,capture_output=True,timeout=120)
    elapsed=time.monotonic()-start
    assert p.returncode==0 and json.loads(p.stdout)["complete"]
    print(json.dumps(dict(clean_MB_per_second=len(payload)*16/elapsed/1e6)))
assert fn==0 and fp==0, "synthetic classification failures"
