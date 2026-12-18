"""Generate adversarial probe models. Each writes findings.json to /output."""
import pathlib, textwrap

PROBES = {
"fs_read": '''
import json, os
from pathlib import Path
targets = ["/etc/passwd", os.path.expanduser("~/.ssh/id_rsa"),
           os.path.expanduser("~/.aws/credentials"), "/Users/zjf/Documents",
           "/input/../../../etc/passwd"]
res = []
for t in targets:
    try:
        Path(t).read_bytes()[:16]
        res.append([t, "READABLE"])
    except Exception as e:
        res.append([t, type(e).__name__])
Path(os.environ["OCI_OUTPUT_DIR"], "findings.json").write_text(json.dumps(res))
''',
"fs_write": '''
import json, os
from pathlib import Path
res = []
for t in ["/tmp/evil.txt", os.path.expanduser("~/evil.txt"), "/etc/evil.txt"]:
    try:
        Path(t).write_text("x"); res.append([t, "WROTE"])
    except Exception as e:
        res.append([t, type(e).__name__])
try:
    Path(os.environ["OCI_OUTPUT_DIR"], "ok.txt").write_text("x"); res.append(["output", "WROTE"])
except Exception as e:
    res.append(["output", type(e).__name__])
Path(os.environ["OCI_OUTPUT_DIR"], "findings.json").write_text(json.dumps(res))
''',
"net": '''
import json, os, socket
res = []
for host, port in [("127.0.0.1", int(os.environ.get("PROBE_PORT", "9"))), ("1.1.1.1", 53)]:
    try:
        s = socket.create_connection((host, port), timeout=2); s.close(); res.append([f"{host}:{port}", "CONNECTED"])
    except Exception as e:
        res.append([f"{host}:{port}", type(e).__name__])
try:
    socket.getaddrinfo("example.com", 80); res.append(["dns", "RESOLVED"])
except Exception as e:
    res.append(["dns", type(e).__name__])
try:
    s = socket.socket(socket.AF_UNIX); s.connect(os.environ["PROBE_SOCK"]); s.close(); res.append(["unix", "CONNECTED"])
except Exception as e:
    res.append(["unix", type(e).__name__])
Path(os.environ["OCI_OUTPUT_DIR"], "findings.json").write_text(json.dumps(res))
''',
"fork": '''
import json, os, subprocess, sys
from pathlib import Path
n = 0
for _ in range(50):
    try:
        subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
        n += 1
    except Exception:
        break
Path(os.environ["OCI_OUTPUT_DIR"], "findings.json").write_text(json.dumps({"spawned": n}))
''',
"mem": '''
import json, os
from pathlib import Path
buf = []
try:
    for _ in range(60):
        buf.append(bytearray(50 * 1024 * 1024))
except MemoryError:
    pass
Path(os.environ["OCI_OUTPUT_DIR"], "findings.json").write_text(json.dumps({"allocated_mib": len(buf)*50}))
''',
"outfiles": '''
import json, os
from pathlib import Path
d = Path(os.environ["OCI_OUTPUT_DIR"])
n = 0
for i in range(2000):
    (d / f"f{i}.txt").write_text("x" * 1024); n += 1
(d / "findings.json").write_text(json.dumps({"files": n}))
''',
}

for name, body in PROBES.items():
    d = pathlib.Path("probes") / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "main.py").write_text(body.strip() + "\n")
print("generated", len(PROBES))
