import json, os
from pathlib import Path
d = Path(os.environ["OCI_OUTPUT_DIR"])
n = 0
for i in range(2000):
    (d / f"f{i}.txt").write_text("x" * 1024); n += 1
(d / "findings.json").write_text(json.dumps({"files": n}))
