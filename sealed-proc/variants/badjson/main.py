import os
from pathlib import Path
Path(os.environ["OCI_OUTPUT_DIR"]).joinpath("predictions.json").write_text("{not json")
