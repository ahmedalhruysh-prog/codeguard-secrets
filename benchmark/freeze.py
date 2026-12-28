"""توليد محلي حتمي. لا تحتاج هذه الخطوة إلى أي محرك كشف."""
import base64
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import string
import subprocess

root = Path("/data")
rng = random.Random(900513)
chars = string.ascii_letters + string.digits
labels = {}
manifest = {}


def token(n=32, alphabet=chars):
    return "".join(rng.choices(alphabet, k=n))


def b64(s):
    return base64.b64encode(s.encode()).decode()


def put(group, category, positive, data, ext="txt", line=1, end=None):
    rows = labels.setdefault(group, {})
    name = f"x{len(rows):05d}.{ext}"
    p = root/group/name
    p.parent.mkdir(exist_ok=True)
    p.write_bytes(data.encode())
    rows[name] = [category, int(positive), line, end or line]


def pairs():
    upper = string.ascii_uppercase+"0123456789"
    return {
        "aws": "AKIA"+token(16, upper),
        "github": "ghp_"+token(36),
        "gitlab": "glpat-"+token(20),
        "stripe": "sk_live_"+token(24),
        "google": "AIza"+token(35),
        "slack": "xoxb-"+token(12,string.digits)+"-"+token(12,string.digits)+"-"+token(24),
        "npm": "npm_"+token(36),
        "docker": "dckr_pat_"+token(27),
        "huggingface": "hf_"+token(34),
        "sendgrid": "SG."+token(22)+"."+token(43),
        "openai": "sk-"+token(20)+"T3BlbkFJ"+token(20),
        "anthropic": "sk-ant-api03-"+token(93)+"AA",
        "password": 'password = "'+token(14)+'"',
        "bearer": "Authorization: Bearer "+token(44),
        "basic": "Authorization: Basic "+b64("example:"+token(15)),
        "postgres": "postgres://user:"+token(15)+"@sample.invalid/db",
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0."+token(43),
        "private_header": "-----BEGIN RSA PRIVATE KEY-----",
        "vault": "hvs."+token(24),
        "twilio": "SK"+token(32,"abcdef0123456789"),
        "digitalocean": "dop_v1_"+token(64,"abcdef0123456789"),
        "mailgun": "key-"+token(32,"abcdef0123456789"),
        "shopify": "shpat_"+token(32,"abcdef0123456789"),
        "square": "sq0csp-"+token(43),
        "discord": "https://discord.com/api/webhooks/"+token(18,string.digits)+"/"+token(68),
    }


def noise(i):
    t = token(40)
    h = hashlib.sha256(t.encode()).hexdigest()
    return [
        ("uuid", "-".join([h[:8],h[8:12],h[12:16],h[16:20],h[20:32]])),
        ("checksum", "checksum="+h), ("build", "build_id="+t),
        ("hash", "sha256: "+h), ("object", "object_id="+t),
        ("reference", "password = process.env.DB_PASSWORD"),
        ("nonce", 'public_nonce="'+t+'"'), ("docs", "Example: export API_KEY=<your-key>"),
        ("tests", "assert response.status_code == 200"), ("config", "client_id="+t),
    ][i % 10]


for batch in range(4):
    examples = []
    for i in range(100):
        for k, (category, secret) in enumerate(pairs().items()):
            neg = noise(i+k)[1] if i % 2 else "public label "+category+" "+token(9)
            examples.extend([(category, True, secret), (category, False, neg)])
    rng.shuffle(examples)
    for cat, truth, value in examples:
        put("synthetic"+str(batch), cat, truth, value+"\n")

for i in range(1000):
    cat, value = noise(i)
    put("noise",cat,False,value+"\n",["md","json","py","env","yaml"][i//10%5])

for i in range(50):
    v = "ghp_"+token(36)
    for cat, value, ext in [
        ("nested",b64(b64(v)),"txt"), ("hex",v.encode().hex(),"txt"),
        ("split",'"'+v[:15]+'" +\n"'+v[15:]+'"',"js"),
        ("short",'password="'+token(4)+'"',"env"),
        ("session","Cookie: session_id=1111","txt"),
        ("json",json.dumps({"token":v}),"json"), ("yaml","token: "+v,"yaml"),
        ("xml","<password>"+token(14)+"</password>","xml"),
        ("env","GITHUB_TOKEN="+v,"env"), ("boundary"," "*32766+v,"txt"),
        ("overlap","token="+v,"ini"), ("arabic","# مثال "+v,"py"),
        ("go",'const secret = "'+token(22)+'"',"go"), ("java",'String password = "'+token(12)+'";',"java"),
        ("shell","export TOKEN="+v,"sh"), ("escape",v.replace("g","%67",1),"txt")]:
        put("challenge",cat,True,value+"\n",ext,end=1+value.count("\n"))
        put("challenge",cat,False,"# sample: see documentation\n",ext)

# عينة محجوزة منفصلة ببذرة وتراكيب مختلفة.
rng = random.Random(790319)
for i in range(150):
    for cat,value in [("gitlab","GITLAB_API_TOKEN=glpat-"+token(24)),
                      ("uri","redis://demo:"+token(20)+"@cache.invalid:6379"),
                      ("secret","client_secret: '"+token(22)+"'"),
                      ("encoded",b64("npm_"+token(36)))]:
        put("holdout",cat,True,"# trial\n"+value+"\n","yaml",2)
        put("holdout",cat,False,"# trial\n"+["job_id="+token(36),"pwd=local.name","version="+token(38)][i%3]+"\n","yaml",2)

# أسطر من عينات اختبار عامة لها وسم سابق. نهمل المواضع المتضاربة بدلاً من تخمينها.
public = Path("/public")
for filename, numbers in {"config.env":[1],"config.ini":[2,10],"config.md":[10],
                          "config.yaml":[3,13],"config2.yaml":[2],"each_secret.py":[4,5,6,9],
                          "file_with_secrets.py":[3]}.items():
    for n in numbers:
        put("public",filename,True,(public/filename).read_text().splitlines()[n-1]+"\n",filename.split(".")[-1])
for line in (public/"file_with_no_secrets.py").read_text().splitlines():
    if line.strip():
        put("public","negative",False,line+"\n","py")

for kind in ("clean","mixed"):
    for exp in [16,20,23]:
        folder = root/(kind+str(exp))
        folder.mkdir()
        for i in range(8):
            line = b"ordinary words\n".ljust(63,b" ")+b"\n"
            block = line*127 + (("ghp_"+token(36)).ljust(63)+"\n").encode() if kind=="mixed" else line*128
            (folder/f"{i}.txt").write_bytes(block*(2**(exp-16)))
for name in ("dense","malformed","links","huge","many","limit"):
    (root/name).mkdir()
(root/"dense/a.txt").write_text("".join("ghp_"+token(36)+"\n" for _ in range(5000)))
(root/"limit/a.txt").write_text("".join("ghp_"+token(36)+"\n" for _ in range(11000)))
(root/"malformed/a.txt").write_bytes((b"\xff\xfe%ZZ\\uD800\x00"*128+b"\n")*2048)
(root/"links/base.txt").write_text("ghp_"+token(36)+"\n")
os.link(root/"links/base.txt",root/"links/hard.txt")
os.symlink("base.txt",root/"links/sym.txt")
with (root/"huge/a.txt").open("wb") as f:
    for _ in range(1024):
        f.write((b"ordinary text".ljust(63)+b"\n")*16384)
for i in range(200000):
    (root/"many"/str(i)).touch()


def git(repo,*args,data=None):
    return subprocess.run(["git",*args],cwd=repo,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True).stdout


for group,count in [("history",60),("long",2000)]:
    repo=root/group
    repo.mkdir()
    git(repo,"init","-q","-b","main")
    commands=bytearray()
    for i in range(count):
        branch="main" if i<count*2//3 else "side"
        commands.extend(f"commit refs/heads/{branch}\nmark :{i+1}\ncommitter Test <unit@example.invalid> {1700000000+i} +0000\ndata 4\ntest\n".encode())
        if i==count*2//3:
            commands.extend(b"from :1\n")
        if group=="history" or i%200==0:
            name=f"x{i:05}.txt"
            positive=i%2==0
            value=("ghp_"+token(36) if positive else "ordinary text")+"\n"
            labels.setdefault(group,{})[name]=[branch, int(positive),1,1]
            commands.extend(f"M 100644 inline {name}\ndata {len(value)}\n{value}\n".encode())
        if group=="history" and i%6==5:
            commands.extend(f"D x{i-3:05}.txt\nM 100644 inline x{i-1:05}.txt\ndata 6\nclean\n\n".encode())
        commands.extend(b"\n")
    git(repo,"fast-import","--quiet",data=commands)
    git(repo,"repack","-adf")
    manifest[group]=hashlib.sha256(git(repo,"rev-list","--all","--objects")).hexdigest()

for folder in sorted(root.iterdir()):
    if folder.name in manifest:
        continue
    h=hashlib.sha256()
    for p in sorted(folder.iterdir()):
        digest=hashlib.sha256(os.readlink(p).encode()).digest() if p.is_symlink() else None
        if digest is None:
            with p.open("rb") as f:
                digest=hashlib.file_digest(f,"sha256").digest()
        h.update(p.name.encode()+b"\0"+digest)
    manifest[folder.name]=h.hexdigest()
wire=json.dumps(labels,sort_keys=True).encode()
(root/"labels.json").write_bytes(wire)
manifest["labels"]=hashlib.sha256(wire).hexdigest()
print(json.dumps(manifest,sort_keys=True,indent=2))
