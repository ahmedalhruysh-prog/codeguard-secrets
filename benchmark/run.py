"""تشغيل محلي بلا شبكة. لا تمرر مخرجات الفاحصين خارج الحاوية."""
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path("/data")
TOOLS = ["codeguard", "gitleaks", "trufflehog", "detect-secrets"]
GIT = ("history", "long")
CANARY = re.compile(rb'ghp_[a-zA-Z0-9]{36}')
TREES = {}


def command(tool, group, tuned=False):
    history = group in GIT
    if group == "startup":
        return [tool, "version" if tool in TOOLS[:2] else "--version"]
    if tool == "codeguard":
        return [tool, "git" if history else "scan", *(["--all"] if history else []),
                *(["--workers","2"] if tuned else []),
                *(["--max-file-size","2GB","--max-total-size","2GB"] if tuned and group=="huge" else []), *(["--max-files","100000"] if tuned and group=="many" else []),
                *(["--max-commits","3000"] if group=="long" else []), "."]
    if tool == "gitleaks":
        return [tool, "git" if history else "dir", "--no-banner", "--exit-code=10",
                "--report-format=json","--report-path=-", *(["--log-opts=--all"] if history else []),
                *(["--max-decode-depth=8","--redact=100"] if tuned else []), "."]
    if tool == "trufflehog":
        return [tool, "git" if history else "filesystem", "--no-update","--no-verification",
                "--json","--fail-on-scan-errors", *(["--concurrency=2","--max-decode-depth=8",
                "--results=verified,unknown,unverified,filtered_unverified"] if tuned else []),
                *(["--trust-local-git-config",(ROOT/group).as_uri()] if history else ["."])]
    if history:
        raise ValueError("غير مدعوم")
    return [tool,"scan","--all-files","--no-verify",*(["--base64-limit","4","--hex-limit","2.5"] if tuned else []),"."]


def tree(group, commit):
    if commit not in TREES:
        if not re.fullmatch("[0-9a-f]{40}",commit):
            raise ValueError()
        TREES[commit]=subprocess.check_output(["git","ls-tree","-r","--name-only",commit],
            cwd=ROOT/group, stderr=subprocess.DEVNULL).decode().splitlines()
    return TREES[commit]


def parse(tool, group, data, names):
    rows=[]
    meta={}
    if tool=="codeguard":
        doc=json.loads(data)
        meta={k:doc[k] for k in ("complete","scanned","excluded","commits","readBytes") if k in doc}
        for hit in doc["findings"]:
            path=tree(group,hit["commit"])[hit["fileId"]-1] if group in GIT else names[hit["file"]-1]
            rows.append((path,hit["line"]))
    if tool=="gitleaks":
        for hit in json.loads(data) or []:
            rows.append((Path(hit["File"]).name,hit["StartLine"]))
    if tool=="trufflehog":
        for line in data.splitlines():
            hit=json.loads(line)
            src=next(iter(hit["SourceMetadata"]["Data"].values()))
            rows.append((Path(src["file"]).name,src.get("line",0)))
    if tool=="detect-secrets":
        for path,items in json.loads(data)["results"].items():
            rows.extend((Path(path).name,i["line_number"]) for i in items)
    return rows,meta


def rss():
    # مساحة أسماء خاصة بحاوية لا تعمل فيها إلا أداة واحدة والمراقب.
    total=0
    for path in Path("/proc").glob("[0-9]*/statm"):
        if int(path.parent.name)!=os.getpid():
            try:
                total+=int(path.read_bytes().split()[1])
            except (OSError,IndexError):
                pass
    return total*os.sysconf("SC_PAGE_SIZE")//1024


def execute(tool,group,tuned=False,iteration=0,timeout=90):
    wd=ROOT/group if group!="startup" else ROOT
    names=sorted(x.name for x in wd.iterdir()) if group not in GIT and group!="startup" else []
    size=sum((wd/x).stat().st_size for x in names if not (wd/x).is_symlink())
    rec=dict(tool=tool,group=group,tuned=tuned,iteration=iteration,bytes=size)
    status="ok"
    with tempfile.TemporaryFile() as out,tempfile.TemporaryFile() as diag:
        start=time.monotonic()
        proc=subprocess.Popen(command(tool,group,tuned),cwd=wd,stdout=out,stderr=diag,
                              stdin=subprocess.DEVNULL,start_new_session=True)
        peak=0
        while True:
            pid,result,u=os.wait4(proc.pid,os.WNOHANG)
            if pid:
                proc.returncode=os.waitstatus_to_exitcode(result)
                break
            peak=max(peak,rss())
            if time.monotonic()-start>timeout:
                status="timeout"
            if peak>1536*1024:
                status="memory"
            if os.fstat(out.fileno()).st_size+os.fstat(diag.fileno()).st_size>96*1024**2:
                status="output"
            if status!="ok":
                try:
                    os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:
                    pass
            time.sleep(.005)
        seconds=time.monotonic()-start
        # تستقبل عملية الحاوية الأولى أبناء العملية المقتولة بعد المهلة.
        child_cpu=0
        if status!="ok":
            deadline=time.monotonic()+2
            while True:
                try:
                    orphan,_,extra=os.wait4(-1,os.WNOHANG)
                except ChildProcessError:
                    break
                if orphan:
                    child_cpu+=extra.ru_utime+extra.ru_stime
                elif time.monotonic()>=deadline:
                    raise RuntimeError("بقيت عملية تابعة بعد الإلغاء")
                else:
                    time.sleep(.01)
        out.seek(0)
        diag.seek(0)
        data,err=out.read(),diag.read()
    rec.update(seconds=round(seconds,6),cpu=round(u.ru_utime+u.ru_stime+child_cpu,6),peakKiB=peak or None,waitKiB=u.ru_maxrss,
               exit=proc.returncode,wire=len(data),stderr=len(err),rawOut=bool(CANARY.search(data)),rawErr=bool(CANARY.search(err)))
    if status=="ok" and proc.returncode not in ([0,1] if tool=="codeguard" else [0,10] if tool=="gitleaks" else [0]):
        status="partial" if proc.returncode==2 and tool=="codeguard" else "error"
    if group!="startup" and status in ("ok","partial"):
        try:
            rows,meta=parse(tool,group,data,names)
            rec.update(meta,raw=len(rows),distinct=len(set(rows)))
            if meta.get("complete")==False or re.search(rb'"level":"error"|\bERR\b',err):
                status="partial"
            if group in LABELS:
                matched=set()
                for name,n in rows:
                    if name not in LABELS[group]:
                        raise ValueError()
                    matched.add((name,int(n)))
                rec["hits"]=sorted(matched)
        except (KeyError,IndexError,TypeError,ValueError,subprocess.SubprocessError):
            status="adapter"
    rec["status"]=status
    print(json.dumps(rec,separators=(",",":")),flush=True)


def main(mode):
    global LABELS
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:2])
    wire=(ROOT/"labels.json").read_bytes()
    if hashlib.sha256(wire).hexdigest()!=json.loads(Path("/bench/manifest.json").read_text())["labels"]:
        raise ValueError("تغيّرت التصنيفات")
    LABELS=json.loads(wire)
    if mode=="expanded":
        execute("codeguard","huge",True,timeout=45)
        execute("codeguard","many",True,timeout=45)
    if mode=="perf":
        for group in ["startup","clean16","mixed16","clean20","mixed20","clean23","mixed23","dense","history"]:
            tools=TOOLS[:3] if group in GIT else TOOLS
            for i in range(10):
                j=i%len(tools)
                for tool in tools[j:]+tools[:j]:
                    execute(tool,group,iteration=i+1,timeout=35)
    if mode in ["accuracy","holdout","check"]:
        groups={"accuracy":["synthetic"+str(i) for i in range(4)]+["public","noise","challenge","history"],
                "holdout":["holdout"],"check":["public","history"]}[mode]
        for group in groups:
            for tuned in [False,True]:
                for tool in TOOLS[:3] if group in GIT else TOOLS:
                    execute(tool,group,tuned)
    if mode=="stress":
        for group in ["malformed","links","limit","long","many","huge"]:
            for tool in TOOLS[:3] if group in GIT else TOOLS:
                execute(tool,group,timeout=45)
        for tool in TOOLS:
            execute(tool,"many",iteration=-1,timeout=.05)


if __name__=="__main__":
    main(sys.argv[1])
