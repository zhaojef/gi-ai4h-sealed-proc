"""Fit the participant model on IDRiD Training Set; freeze weights to JSON."""
import csv, glob, json
from pathlib import Path

import numpy as np
from PIL import Image
from sklearn.linear_model import LogisticRegression

from feat import features

ROOT = Path("/tmp/idrid")


def collect(split: str):
    imgs, ys, names = [], [], []
    lab = {}
    for f in glob.glob(str(ROOT / "**" / "*.csv"), recursive=True):
        if "Disease Grading" in f and "Labels" in f and split.split()[0].lower() in Path(f).name.lower():
            for row in csv.DictReader(open(f, encoding="utf-8-sig")):
                k = list(row)
                lab[str(row.get("Image name") or row.get(k[0])).strip()] = int(float(
                    row.get("Retinopathy grade") or row.get(k[1])))
    for f in sorted(glob.glob(str(ROOT / "**" / "*.jpg"), recursive=True)):
        if "Original Images" not in f:
            continue
        name = Path(f).stem
        if name in lab and split.split()[0].lower() in f.lower():
            imgs.append(Image.open(f).convert("RGB").resize((512, 512), Image.BICUBIC))
            ys.append(lab[name]); names.append(name)
    return imgs, np.array(ys), names


tr_i, tr_y, _ = collect("Training Set")
te_i, te_y, te_n = collect("Testing Set")
print(f"train={len(tr_i)} test={len(te_i)}")

Xtr = np.stack([features(i) for i in tr_i])
clf = LogisticRegression(max_iter=5000, C=1.0).fit(Xtr, tr_y)

model = {
    "name": "idrid-dr-lr",
    "version": "1.0.0",
    "features": "feat.features/33",
    "classes": [int(c) for c in clf.classes_],
    "coef": clf.coef_.tolist(),
    "intercept": clf.intercept_.tolist(),
}
Path("model/model.json").write_text(json.dumps(model))
print("weights saved; train acc", (clf.predict(Xtr) == tr_y).mean())
