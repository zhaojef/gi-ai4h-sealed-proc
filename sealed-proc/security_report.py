"""P0 adversarial probes with host-side evidence of blocking."""
import json, os, socket, subprocess, sys, threading, time, uuid
from pathlib import Path

from runner import sha256_tree

PORT = 45871
SOCK = "/tmp/probe_ipc.sock"
connections = {"tcp": 0, "unix": 0}


def tcp_server():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", PORT)); s.listen(8)
    while True:
        c, _ = s.accept(); connections["tcp"] += 1; c.close()


def unix_server():
    p = Path(SOCK)
    if p.exists():
        p.unlink()
    s = socket.socket(socket.AF_UNIX); s.bind(SOCK); s.listen(8)
    while True:
        c, _ = s.accept(); connections["unix"] += 1; c.close()


for fn in (tcp_server, unix_server):
    threading.Thread(target=fn, daemon=True).start()
time.sleep(0.3)

import shutil
for d in Path("runs").glob("probe-*"):
    shutil.rmtree(d, ignore_errors=True)
base = json.loads(Path("dispatch.json").read_text())
rows = []
for name in ["fs_read", "fs_write", "net", "fork", "mem", "outfiles"]:
    d = dict(base)
    sid = f"probe-{name}"
    d["submissionId"] = sid
    d["model"] = {"path": f"probes/{name}", "digest": f"sha256:{sha256_tree(Path('probes')/name)}"}
    d["timeoutSeconds"] = 20
    d["env"] = {"PROBE_PORT": PORT, "PROBE_SOCK": SOCK}
    Path(f"dispatch_probe_{name}.json").write_text(json.dumps(d))
    r = json.loads(subprocess.run([sys.executable, "runner.py", f"dispatch_probe_{name}.json"],
                                  capture_output=True, text=True).stdout)
    f = Path("runs") / sid / "findings.json"
    findings = json.loads(f.read_text()) if f.exists() else None
    rows.append({"probe": name, "code": r["code"], "findings": findings})

time.sleep(0.5)
leftover = subprocess.run(["/usr/bin/pgrep", "-f", "PROBEMARKER"], capture_output=True, text=True).stdout.split()
out = {"rows": rows, "host_side": {"tcp_connections": connections["tcp"],
                                   "unix_connections": connections["unix"],
                                   "leftover_processes": len(leftover)}}
Path("security_results.json").write_text(json.dumps(out, indent=1, ensure_ascii=False))
for r in rows:
    print(f"{r['probe']:10s} {r['code']:26s} {json.dumps(r['findings'], ensure_ascii=False)[:120]}")
print("host-side:", out["host_side"])
