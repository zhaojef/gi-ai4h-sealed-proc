import json, os
from pathlib import Path
Path(os.environ["OCI_OUTPUT_DIR"]).joinpath("predictions.json").write_text(
    json.dumps({"predictions": {"NOT_A_REAL_ITEM": 3}}))
