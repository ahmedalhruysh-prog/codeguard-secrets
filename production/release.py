"""يبني من ملفات الالتزام حصراً ويتحقق من بصمة قائمة موثوقة من قناة مستقلة."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
GO = "go1.26.12"
TARGETS = {"linux": "codeguard-linux-amd64", "windows": "codeguard-windows-amd64.exe"}
FILES = [*TARGETS.values(), "SOURCE"]
MANIFEST = "SHA256SUMS"


def require(test):
    if not test:
        raise ValueError()


def digest(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 64 << 20)
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def manifest(folder):
    return "".join(f"{digest(folder/name)}  {name}\n" for name in FILES).encode("ascii")


def verify(folder, trusted):
    require(not folder.is_symlink() and folder.is_dir())
    require(set(p.name for p in folder.iterdir()) == {*FILES, MANIFEST})
    listing = folder / MANIFEST
    require(digest(listing) == trusted and listing.stat().st_size < 1024)
    require(listing.read_bytes() == manifest(folder))


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=ROOT,
                                   stderr=subprocess.DEVNULL)


def build(folder):
    require(sys.platform == "linux" and not folder.exists())
    commit = git("rev-parse", "HEAD").decode().strip()
    require(re.fullmatch("[0-9a-f]{40,64}", commit))
    env = dict(os.environ, GOTOOLCHAIN="local", GOENV="off", GOWORK="off", GOFLAGS="",
               CGO_ENABLED="0", GOARCH="amd64", GOAMD64="v1", GOEXPERIMENT="",
               GOPROXY="off", GOSUMDB="off", GOTELEMETRY="off", GOOS="linux")
    require(subprocess.check_output(["go", "env", "GOVERSION"], env=env).decode().strip() == GO)
    entries = git("ls-tree", "-rz", commit, "--", "go.mod", "cmd", "internal", "scan",
                  "discovery", "detectors", "gitscan", "findings", "config", "policy", "reporting")
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        work = Path(tmp)
        for iteration in range(2):
            src = work / f"src{iteration}"
            out = work / f"out{iteration}"
            out.mkdir()
            for item in entries.split(b"\0"):
                if not item:
                    continue
                header, name = item.decode().split("\t", 1)
                if name != "go.mod" and (not name.endswith(".go") or name.endswith("_test.go")):
                    continue
                mode, kind, oid = header.split()
                require(mode == "100644" and kind == "blob" and not Path(name).is_absolute()
                        and ".." not in Path(name).parts)
                target = src / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(git("cat-file", "blob", oid))
            require((src/"go.mod").read_text().split() == [
                "module", "github.com/ahmedalhruysh-prog/codeguard-secrets", "go", "1.26.0"])
            # إعادة بناء الحزم في الجولة الثانية لاختبار الاستقلال عن المخزن المؤقت.
            for platform, filename in TARGETS.items():
                subprocess.run(["go", "build", *(["-a"] if iteration else []), "-trimpath",
                                "-buildvcs=false", "-mod=readonly", "-ldflags=-buildid=",
                                "-o", str(out/filename), "./cmd/codeguard"], cwd=src,
                               env=dict(env, GOOS=platform), check=True, timeout=600)
            binary = out / TARGETS["linux"]
            version = subprocess.check_output([binary, "version"], timeout=10).decode().strip()
            require(re.fullmatch(r"codeguard [0-9]+\.[0-9]+\.[0-9]+", version))
            (out/"SOURCE").write_text(f"{commit}\n{GO}\n{version}\n", encoding="ascii")
            (out/MANIFEST).write_bytes(manifest(out))
        first = work / "out0"
        trusted = digest(first / MANIFEST)
        verify(first, trusted)
        verify(work / "out1", trusted)
        # لا نستبدل دليلاً قديماً ولا نتبع رابطاً يعيّنه المستدعي.
        folder.mkdir(mode=0o700)
        for name in [*FILES, MANIFEST]:
            with (folder/name).open("xb") as dest, (first/name).open("rb") as source:
                shutil.copyfileobj(source, dest)
        (folder/TARGETS["linux"]).chmod(0o755)
        verify(folder, trusted)
        print(trusted)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "build":
            build(Path(sys.argv[2]).absolute())
        elif len(sys.argv) == 4 and sys.argv[1] == "verify":
            verify(Path(sys.argv[2]), sys.argv[3])
            print("تطابقت ملفات التوزيع مع البصمة الموثوقة.")
        else:
            raise ValueError()
    except (ValueError, OSError, subprocess.SubprocessError):
        sys.exit("فشل بناء الإصدار أو التحقق من سلامته.")
