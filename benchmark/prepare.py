"""تحضير مستقل عن زمن القياس. استخدم دليلاً جديداً لا يحتوي ملفات أخرى."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import urllib.request

here = Path(__file__).resolve().parent
os.chdir(here)
lab = Path(os.environ["LAB"]).resolve()
lab.mkdir(mode=0o700, parents=True, exist_ok=True)
lock = json.loads(Path("lock.json").read_bytes())
image = lab/"image"
public = lab/"public"
for path in [image, image/"wheels", public, lab/"data"]:
    path.mkdir()
    path.chmod(0o755)


def verify(path, digest):
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError("تغيّرت بصمة أحد الملفات")


def fetch(url, path, digest):
    request=subprocess.run(["curl","-fsSL","--retry","2",url,"-o",path])
    if request.returncode:
        if not url.startswith("https://raw.githubusercontent.com/Yelp/"):
            request.check_returncode()
        # مسار بديل للملف نفسه من واجهة GitHub إذا تعذر خادم المحتوى.
        remote=url.split("/test_data/")[1]
        with path.open("wb") as output:
            subprocess.run(["gh","api","-H","Accept: application/vnd.github.raw+json",
                "repos/Yelp/detect-secrets/contents/test_data/"+remote+"?ref="+lock["yelp"]],
                stdout=output,check=True)
    path.chmod(0o644)
    verify(path,digest)


for tool in ["gitleaks","trufflehog"]:
    url, digest = lock[tool]["assets"]["linux"]
    archive = lab/(tool+".tgz")
    fetch(url,archive,digest)
    with tarfile.open(archive) as z:
        (image/tool).write_bytes(z.extractfile(tool).read())
for name,digest in lock["wheels"].items():
    package,version = name.split("-")[:2]
    with urllib.request.urlopen(f"https://pypi.org/pypi/{package}/{version}/json",timeout=45) as response:
        urls = json.load(response)["urls"]
    fetch(next(i["url"] for i in urls if i["filename"]==name),image/"wheels"/name,digest)
for name,digest in lock["public"].items():
    remote = ("files/" if name.startswith("file_with") else "")+name
    fetch("https://raw.githubusercontent.com/Yelp/detect-secrets/"+lock["yelp"]+"/test_data/"+remote,
          public/name,digest)

source=lab/"source"
source.mkdir()
subprocess.run(["git","archive",lock["source"],"-o",lab/"source.tar"],cwd=here.parent,check=True)
with tarfile.open(lab/"source.tar") as z:
    z.extractall(source,filter="data")
subprocess.run(["go","build","-trimpath","-buildvcs=false","-o",image/"codeguard","./cmd/codeguard"],
               cwd=source,check=True,env=dict(os.environ,CGO_ENABLED="0",GOOS="linux",GOARCH="amd64"))
for tool,digest in lock["binary"].items():
    verify(image/tool,digest)
    (image/tool).chmod(0o755)
subprocess.run(["docker","build","--network","none","-f","Dockerfile","-t","cg-eval:9",image],check=True)
manifest = subprocess.check_output(["docker","run","--rm","--network","none","--read-only",
    "-v",f"{here}:/bench:ro","-v",f"{public}:/public:ro","-v",f"{lab}/data:/data",
    "--entrypoint","python","cg-eval:9","/bench/freeze.py"])
if json.loads(manifest)!=json.loads(Path("manifest.json").read_bytes()):
    raise ValueError("بيانات غير مكافئة")
