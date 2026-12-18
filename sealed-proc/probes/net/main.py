import json, os, socket
from pathlib import Path
d = Path(os.environ["OCI_OUTPUT_DIR"]); res = []
def rec(k, v):
    res.append([k, v]); (d / "findings.json").write_text(json.dumps(res))
for host, port in [("127.0.0.1", int(os.environ.get("PROBE_PORT", "9"))), ("1.1.1.1", 53)]:
    try:
        s = socket.create_connection((host, port), timeout=2); s.close(); rec(f"{host}:{port}", "CONNECTED")
    except Exception as e:
        rec(f"{host}:{port}", type(e).__name__)
try:
    socket.getaddrinfo("example.com", 80); rec("dns", "RESOLVED")
except Exception as e:
    rec("dns", type(e).__name__)
try:
    s = socket.socket(socket.AF_UNIX); s.connect(os.environ["PROBE_SOCK"]); s.close(); rec("unix", "CONNECTED")
except Exception as e:
    rec("unix", type(e).__name__)
