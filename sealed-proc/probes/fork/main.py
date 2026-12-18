import json, os, subprocess, sys
from pathlib import Path
n = 0
for _ in range(50):
    try:
        subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "PROBEMARKER"], start_new_session=True)
        n += 1
    except Exception:
        break
Path(os.environ["OCI_OUTPUT_DIR"], "findings.json").write_text(json.dumps({"spawned": n}))
