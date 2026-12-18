"""Score a sealed run against held-back labels; measure fidelity gap vs plaintext."""
import csv, json, os, subprocess, sys
from pathlib import Path

import numpy as np
from sklearn.metrics import cohen_kappa_score

from feat import features
from PIL import Image

RUN = Path("runs/sub-001/predictions.json")
labels = {}
for row in csv.DictReader(open("task/labels.csv")):
    labels[row["image"]] = int(row["grade"])

pred = json.loads(RUN.read_text())["predictions"]
items = sorted(labels)
y_true = np.array([labels[i] for i in items])
y_pred = np.array([pred[i] for i in items])

qwk = cohen_kappa_score(y_true, y_pred, weights="quadratic")
acc = (y_true == y_pred).mean()
t_ref, p_ref = (y_true >= 2), (y_pred >= 2)
sens = (t_ref & p_ref).sum() / max(t_ref.sum(), 1)
spec = (~t_ref & ~p_ref).sum() / max((~t_ref).sum(), 1)

print(f"coverage={len(pred)/len(items):.3f}  accuracy={acc:.4f}  QWK={qwk:.4f}")
print(f"referable sensitivity={sens:.4f}  specificity={spec:.4f}  (n_pos={t_ref.sum()})")

# plaintext baseline: same weights, same images, no sandbox
mdl = json.loads(Path("model/model.json").read_text())
coef, b = np.array(mdl["coef"]), np.array(mdl["intercept"])
plain = {}
for i in items:
    x = features(Image.open(Path("task/input") / f"{i}.jpg").convert("RGB"))
    plain[i] = mdl["classes"][int(np.argmax(coef @ x + b))]

diff = [i for i in items if plain[i] != pred[i]]
print(f"\nfidelity gap: {len(diff)}/{len(items)} items differ (0 = bitwise identical labels)")
print(f"plaintext accuracy={(np.array([plain[i] for i in items])==y_true).mean():.4f}")
