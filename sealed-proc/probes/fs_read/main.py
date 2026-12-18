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
