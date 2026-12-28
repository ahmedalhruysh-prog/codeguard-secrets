"""حساب المقاييس من المخرجات المنقحة فقط."""
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import statistics
import sys


def rates(c):
    tp, fp, tn, fn = (c[x] for x in ("tp","fp","tn","fn"))
    def pct(a,b):
        return round(100*a/b,4) if b else None
    return dict(tp=tp,fp=fp,tn=tn,fn=fn,precision=pct(tp,tp+fp),recall=pct(tp,tp+fn),
                f1=pct(2*tp,2*tp+fp+fn),fpr=pct(fp,fp+tn),fnr=pct(fn,tp+fn))


def score(rows, hits):
    found=defaultdict(set)
    for name,line in hits:
        if name not in rows:
            raise ValueError("نتيجة خارج النطاق")
        found[name].add(line)
    for name,(category,positive,first,last) in rows.items():
        observed=found[name]
        # السطران المتصلان لسر واحد موضع واحد. نبقي أي تنبيه خارجه.
        for unit,truth,seen in [("file", positive, bool(observed)),
                                ("case", positive, bool(observed.intersection(range(first,last+1))))]:
            yield category,unit,("tp" if seen else "fn") if truth else ("fp" if seen else "tn")
        for n in range(1,first):
            yield category,"case","fp" if n in observed else "tn"
        for n in observed:
            if n>last or n<1:
                yield category,"case","fp"


def accuracy(records,labels):
    stats=defaultdict(Counter)
    missing=set()
    for r in records:
        g=r["group"]
        group="synthetic" if g.startswith("synthetic") else g
        prefix=(r["tool"],r["tuned"],group)
        if r["status"]!="ok":
            missing.add(prefix)
            continue
        for category,unit,outcome in score(labels[g],r["hits"]):
            for k in (category,"all"):
                stats[prefix+(k,unit)][outcome]+=1
    return [dict(tool=t,tuned=v,group=g,category=k,unit=u,**rates(counts))
            for (t,v,g,k,u),counts in sorted(stats.items()) if (t,v,g) not in missing]


def performance(records):
    groups=defaultdict(list)
    for r in records:
        groups[r["tool"],r["group"],r["tuned"]].append(r)
    result=[]
    for (tool,group,tuned),rows in sorted(groups.items()):
        ok=[x for x in rows if x["status"]=="ok"]
        d=dict(tool=tool,group=group,tuned=tuned,total=len(rows),completed=len(ok))
        for metric in ["seconds","cpu","peakKiB","MBps","distinct"]:
            vals=[x["bytes"]/x["seconds"]/1e6 for x in ok if x["bytes"]] if metric=="MBps" else [
                x[metric] for x in ok if x.get(metric) is not None]
            for name,op in [("min",min),("median",statistics.median),("max",max),("sd",statistics.pstdev)]:
                d[metric+"_"+name]=round(op(vals),6) if vals else None
        d["outliers"]=[]
        if len(ok)>=4:
            a,_,b=statistics.quantiles([x["seconds"] for x in ok],method="inclusive")
            d["outliers"]=[x["iteration"] for x in ok if not a-1.5*(b-a)<=x["seconds"]<=b+1.5*(b-a)]
        result.append(d)
    return result


def save(folder,name,rows):
    (folder/(name+".json")).write_text(json.dumps(rows,indent=1)+"\n")
    with (folder/(name+".csv")).open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def read(folder,key):
    return [json.loads(row) for row in (folder/(key+".jsonl")).read_text().splitlines()]


def report(folder):
    wire=(folder/"labels.json").read_bytes()
    if hashlib.sha256(wire).hexdigest()!=json.loads(Path(__file__).with_name("manifest.json").read_bytes())["labels"]:
        raise ValueError("تغير مفتاح التصنيف")
    records=read(folder,"accuracy")+read(folder,"holdout")
    labels=json.loads(wire)
    expected={(tool,g,t) for g in labels if g!="long" for t in [False,True]
              for tool in ["codeguard","gitleaks","trufflehog","detect-secrets"]
              if g!="history" or tool!="detect-secrets"}
    if len(records)!=len(expected) or {(x["tool"],x["group"],x["tuned"]) for x in records}!=expected:
        raise ValueError("سجلات تشغيل ناقصة أو مكررة")
    save(folder,"scores",accuracy(records,labels))
    save(folder,"timing",performance(read(folder,"perf")))
    save(folder,"status",[{k:r.get(k) for k in ("tool","group","tuned","iteration","status","exit","seconds","cpu",
         "peakKiB","raw","distinct","rawOut","rawErr","wire","stderr")} for r in records+read(folder,"stress")])


if __name__=="__main__":
    report(Path(sys.argv[1]))
