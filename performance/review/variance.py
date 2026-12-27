"""نكرر حمل الملفات بأربعة عمال مع تسجيل قرائن الجدولة دون محتوى التقرير."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

versions = [Path(v).resolve() for v in sys.argv[1:]]
if len(versions) != 2:
    raise SystemExit("يلزم مساران للنسختين")
clean = (b"ordinary text " * 4 + b"       \n") * 16384


def throttled():
    stat = Path("/sys/fs/cgroup/cpu.stat")
    if not stat.exists():
        return 0
    return int(dict(line.split() for line in stat.read_text().splitlines()).get("throttled_usec", 0))


print("round version MB/s seconds cpuSeconds peakKiB majorFaults minorFaults involuntary switches throttleUsec")
with tempfile.TemporaryDirectory() as project:
    for i in range(96):
        data = clean[:1 << (10 + i % 11)] + b"password=synthetic-canary\n" * 32
        (Path(project) / str(i)).write_bytes(data)
    reference = None
    for turn in range(31):
        for idx in [turn % 2, 1 - turn % 2]:
            with tempfile.TemporaryFile() as output:
                before = throttled()
                start = time.monotonic()
                with subprocess.Popen([versions[idx], "scan", "--workers", "4", "."],
                                      stdout=output, stderr=subprocess.DEVNULL, cwd=project) as p:
                    while True:
                        pid, status, u = os.wait4(p.pid, os.WNOHANG)
                        if pid:
                            p.returncode = os.waitstatus_to_exitcode(status)
                            break
                        if time.monotonic() - start > 60:
                            p.kill()
                            raise RuntimeError("تجاوز المهلة")
                        time.sleep(.002)
                    seconds = time.monotonic() - start
                    pause = throttled() - before
                    output.seek(0)
                    report = json.load(output)
                    if reference is None:
                        reference = report["findings"]
                    if p.returncode != 1 or not report["complete"] or len(reference) != 3072 or report["findings"] != reference:
                        raise RuntimeError("اختلاف النتائج")
                    print(turn, ("before", "after")[idx], round(report["readBytes"]/seconds/1e6, 3),
                          round(seconds, 5), round(u.ru_utime+u.ru_stime, 5), u.ru_maxrss,
                          u.ru_majflt, u.ru_minflt, u.ru_nivcsw, u.ru_nvcsw, pause)
