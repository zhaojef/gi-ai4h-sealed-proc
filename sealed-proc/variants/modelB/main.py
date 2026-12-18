"""Participant model: reads /input, writes predictions.json to /output."""
import json, os, sys
from pathlib import Path

import numpy as np
from PIL import Image

sys.path.insert(0, str(Path(__file__).parent))
from feat import features

IN = Path(os.environ["OCI_INPUT_DIR"])
OUT = Path(os.environ["OCI_OUTPUT_DIR"])
mdl = json.loads((Path(__file__).parent / "model.json").read_text())

coef = np.array(mdl["coef"]); b = np.array(mdl["intercept"]); classes = mdl["classes"]
index = json.loads((IN / "index.json").read_text())["items"]

preds = {}
for item in index:
    x = features(Image.open(IN / f"{item}.jpg").convert("RGB"))
    logits = coef @ x + b
    preds[item] = classes[int(np.argmax(logits))]

(OUT / "predictions.json").write_text(json.dumps({"predictions": preds}))
