import json, os
from pathlib import Path
buf = []
try:
    for _ in range(60):
        buf.append(bytearray(50 * 1024 * 1024))
except MemoryError:
    pass
Path(os.environ["OCI_OUTPUT_DIR"], "findings.json").write_text(json.dumps({"allocated_mib": len(buf)*50}))
