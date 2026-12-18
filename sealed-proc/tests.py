import json, subprocess, sys
from pathlib import Path
from runner import sha256_tree

base = json.loads(Path("dispatch.json").read_text())
rows = []
for name, timeout in [("sleep", 5), ("net", 30), ("noout", 30), ("unknown", 30), ("badjson", 30)]:
    d = dict(base)
    d["submissionId"] = f"sub-{name}"
    d["model"] = {"path": f"variants/{name}", "digest": f"sha256:{sha256_tree(Path('variants')/name)}"}
    d["timeoutSeconds"] = timeout
    Path(f"dispatch_{name}.json").write_text(json.dumps(d))
    out = subprocess.run([sys.executable, "runner.py", f"dispatch_{name}.json"],
                         capture_output=True, text=True)
    r = json.loads(out.stdout)
    rows.append((name, r["code"]))

d = dict(base); d["submissionId"] = "sub-baddigest"
d["model"] = {"path": "model", "digest": "sha256:deadbeef"}
Path("dispatch_baddigest.json").write_text(json.dumps(d))
r = json.loads(subprocess.run([sys.executable, "runner.py", "dispatch_baddigest.json"],
                              capture_output=True, text=True).stdout)
rows.append(("digest mismatch", r["code"]))
for a, b in rows:
    print(f"{a:16s} -> {b}")
