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
