import json
import os
import pathlib
import subprocess
import tempfile
import time
import resource

binary = pathlib.Path("bin/codeguard").resolve()
secret = "SyntheticAuditValue987654321"
def scan(root, *args, expected):
    p = subprocess.run([str(binary), "scan", *args, "."], cwd=root,
                       capture_output=True, timeout=60)
    assert p.returncode == expected, f"unexpected exit: {p.returncode}"
    assert secret.encode() not in p.stdout + p.stderr, "secret leaked"
    return json.loads(p.stdout)

with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    (root / "src").mkdir()
    (root / ".env").write_text("password=" + secret + "\n")
    (root / "src" / "main.py").write_text("api_key=" + secret + "\n")
    (root / "clean.txt").write_text("ordinary text\n")
    (root / ".git").mkdir()
    (root / ".git" / "hidden").write_text("password=" + secret)
    (root / "binary").write_bytes(b"\x00password=" + secret.encode())
    (root / "link").symlink_to("/etc/passwd")
    (root / ".codeguardignore").write_text(".env\n")
    a = scan(root, "--no-codeguardignore", "--workers", "1", expected=1)
    b = scan(root, "--no-codeguardignore", "--workers", "4", expected=1)
    assert a["complete"] and b["complete"]
    assert len(a["findings"]) == 2, "unexpected finding count"
    assert a["findings"] == b["findings"], "nondeterministic findings"
    assert all(f["path"] is None for f in a["findings"])
    c = scan(root, "--no-codeguardignore", "--max-findings", "1", expected=2)
    assert not c["complete"] and len(c["findings"]) == 1
    print("PASS: recursive scan, redaction, ignore bypass, deterministic ordering, result limit")
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    payload = "ordinary text without credentials\n" * 30000
    for i in range(32):
        (root / f"sample-{i}.txt").write_text(payload)
    size = len(payload.encode()) * 32
    start = time.monotonic()
    r = scan(root, expected=0)
    elapsed = time.monotonic() - start
    assert r["complete"] and not r["findings"]
    print(json.dumps({"bytes": size, "seconds": elapsed, "MB_per_second": size / elapsed / 1e6,
                      "child_peak_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}))
