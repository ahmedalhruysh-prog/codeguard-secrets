"""إحصاء أسباب الخطأ من السياق المولد دون إظهار نص السطر أو اسم الملف."""
import json
from collections import Counter
from pathlib import Path
import sys
from metrics import read,save,accuracy,performance,rates

folder=Path(sys.argv[1])
lab=Path(sys.argv[2])
labels=json.loads((lab/"data/labels.json").read_bytes())
features=Counter()
for row in read(folder,"accuracy"):
    group=row["group"]
    if not group.startswith("synthetic") or row["status"]!="ok":
        continue
    files={name for name,_ in row["hits"]}
    for name,(category,truth,*_) in labels[group].items():
        if truth:
            continue
        text=(lab/"data"/group/name).read_text()
        context=next((x for x in ("object_id","public_nonce","build_id","client_id","checksum","sha256",
                      "password","Example","assert","public label bearer","public label") if text.startswith(x)), "uuid")
        features[row["tool"],row["tuned"],context,name in files]+=1
table=[]
for tool,tuned,context in sorted({k[:3] for k in features}):
    table.append(dict(tool=tool,tuned=tuned,context=context,fp=features[tool,tuned,context,True],
                      tn=features[tool,tuned,context,False]))
save(folder,"negative",table)

if (folder/"split.jsonl").exists():
    for name in ("other","boundary"):
        labels[name]={k:v for k,v in labels["challenge"].items() if (v[0]=="boundary")==(name=="boundary")}
    save(folder,"split",accuracy(read(folder,"split"),labels))
if (folder/"scale.jsonl").exists():
    rows=read(folder,"scale")
    for row in rows:
        row["group"]="cpu1" if row["iteration"]<0 else "cpu2"
    save(folder,"scale",performance(rows))
