"""رسوم ثابتة من الجداول المنشورة بلا طلبات شبكة."""
import json
import sys
from pathlib import Path

folder=Path(sys.argv[1])
scores,timing,status=[json.loads((folder/(n+".json")).read_text()) for n in ("scores","timing","status")]
tools=["codeguard","gitleaks","trufflehog","detect-secrets"]
colors=["#165968","#7542a5","#b34822","#2959a9"]
names=["CodeGuard","Gitleaks","TruffleHog","detect-secrets"]
parts=['<svg xmlns="http://www.w3.org/2000/svg" width="1020" height="1170" viewBox="0 0 1020 1170">',
       '<rect width="100%" height="100%" fill="#f8fafc"/>',
       '<g font-family="DejaVu Sans, sans-serif" fill="#142635" font-size="16">']


def panel(i,title,values,limit=None):
    x=20+(i%2)*500
    y=20+(i//2)*285
    maximum=limit or max(1,max(values))
    parts.append(f'<rect x="{x}" y="{y}" width="480" height="268" rx="12" fill="white"/>')
    parts.append(f'<text x="{x+240}" y="{y+36}" font-size="18" text-anchor="middle" direction="rtl">{title}</text>')
    for j,v in enumerate(values):
        b=y+73+49*j
        parts.append(f'<text x="{x+14}" y="{b}">{names[j]}</text>')
        parts.append(f'<rect x="{x+148}" y="{b-14}" height="17" width="240" fill="#e8edf0"/>')
        parts.append(f'<rect x="{x+148}" y="{b-14}" height="17" width="{240*v/maximum:.3f}" fill="{colors[j]}"/>')
        parts.append(f'<text x="{x+465}" y="{b}" text-anchor="end">{v:.2f}</text>')


for i,(key,title) in enumerate([("precision","الدقة الإيجابية ٪"),("recall","الاستدعاء ٪"),
                                 ("f1","المتوسط التوافقي ٪"),("fpr","نسبة الإنذارات الزائفة ٪")]):
    panel(i,title,[next(x[key] for x in scores if x["group"]=="synthetic" and x["unit"]=="case"
                   and x["category"]=="all" and x["tool"]==t and not x["tuned"]) for t in tools],100)
for i,(key,title,scale,group) in enumerate([("MBps_median","سرعة المختلط ٨ ميبيبايت بالميغابايت في الثانية",1,"mixed23"),
                                          ("peakKiB_median","ذروة ذاكرة المختلط ٨ ميبيبايت بالميبيبايت",1/1024,"mixed23"),
                                          ("seconds_median","زمن أمر الإصدار بالمللي ثانية",1000,"startup")]):
    panel(4+i,title,[next(x[key] for x in timing if x["group"]==group and x["tool"]==t)*scale for t in tools])
panel(7,"عدد حالات انقطاع اختبارات الضغط المشتركة من ستة",
      [sum(x["tool"]==t and x["status"]!="ok" and x["group"] in ("malformed","links","many","huge","limit")
           for x in status) for t in tools],6)
parts.append("</g></svg>")
(folder/"summary.svg").write_text("\n".join(parts)+"\n")

# أطياف مستقلة دون دمج التقنيات المختلفة في ترتيب واحد.
parts=['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="1160" viewBox="0 0 960 1160">',
       '<rect width="960" height="1160" fill="white"/>',
       '<g font-family="DejaVu Sans, sans-serif" fill="#142635" font-size="15">',
       '<text x="480" y="40" font-size="22" text-anchor="middle" direction="rtl">الاستدعاء لكل فئة من ٤٠٠ حالة موجبة في الإعداد الافتراضي</text>']
table={(r["category"],r["tool"]):r["recall"] for r in scores
       if r["unit"]=="case" and r["group"]=="synthetic" and not r["tuned"] and r["category"]!="all"}
for j,title in enumerate(names):
    parts.append(f'<text x="{297+178*j}" y="87" text-anchor="middle">{title}</text>')
for i,category in enumerate(sorted({category for category,_ in table})):
    y=101+i*40
    parts.append(f'<text x="32" y="{y+23}">{category}</text>')
    for j,tool in enumerate(tools):
        value=table[category,tool]
        color="white" if value>55 else "#132930"
        parts.extend([f'<rect x="{211+178*j}" y="{y}" width="172" height="36" rx="4" fill="#104c5a" opacity="{0.04+0.96*value/100}"/>',
                      f'<text x="{297+178*j}" y="{y+23}" text-anchor="middle" fill="{color}">{value:g}%</text>'])
parts.append('<text x="480" y="1132" text-anchor="middle" direction="rtl">الصفر يعني عدم اكتشاف صيغة العينة، وقد تكون خارج نطاق الأداة.</text></g></svg>')
(folder/"categories.svg").write_text("\n".join(parts)+"\n")
