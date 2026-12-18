"""Split the 103-item test set into a public dev set and a hidden audit set.

The hidden labels live only under audit/hidden_labels.csv, never inside any
directory that is mounted as /input.
"""
import csv, json, random, shutil
from pathlib import Path

SRC = Path("task/input")
LAB = Path("task/labels.csv")
OUT = Path("audit")

rows = list(csv.DictReader(LAB.open()))
by_grade = {}
for r in rows:
    by_grade.setdefault(int(r["grade"]), []).append(r["image"])

rng = random.Random(20261108)
dev, hidden = [], []
for g, items in sorted(by_grade.items()):
    rng.shuffle(items)
    cut = max(1, int(round(len(items) * 0.6)))
    dev += items[:cut]
    hidden += items[cut:]

for name, items in (("dev", dev), ("hidden", hidden)):
    d = OUT / name / "input"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    for i in items:
        shutil.copy(SRC / f"{i}.jpg", d / f"{i}.jpg")
    (d / "index.json").write_text(json.dumps({"items": items}, indent=1))

grades = {r["image"]: int(r["grade"]) for r in rows}
(OUT / "dev_labels.csv").write_text("image,grade\n" + "".join(f"{i},{grades[i]}\n" for i in dev))
(OUT / "hidden_labels.csv").write_text("image,grade\n" + "".join(f"{i},{grades[i]}\n" for i in hidden))
print(f"dev={len(dev)} hidden={len(hidden)}")
# the audit set must never be readable from inside an input tree
assert not (OUT / "hidden" / "input" / "labels.csv").exists()
