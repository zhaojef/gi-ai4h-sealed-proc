"""Submission controller: binds every result to an execution closure and makes
'replay' a decidable claim rather than a re-run."""
import csv, json, sys, time
from pathlib import Path

import numpy as np
from sklearn.metrics import cohen_kappa_score

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import runner  # noqa: E402
from closure import build  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LEDGER = ROOT / "audit/ledger.jsonl"
SPLITS = {"dev": (ROOT / "audit/dev/input", ROOT / "audit/dev_labels.csv"),
          "hidden": (ROOT / "audit/hidden/input", ROOT / "audit/hidden_labels.csv")}


def task_digest(input_dir: Path, labels: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    h.update((input_dir / "index.json").read_bytes())
    h.update(labels.read_bytes())
    return "sha256:" + h.hexdigest()


def metrics(pred: dict, labels: Path) -> dict:
    lab = {r["image"]: int(r["grade"]) for r in csv.DictReader(labels.open())}
    items = sorted(lab)
    y = np.array([lab[i] for i in items]); p = np.array([pred[i] for i in items])
    t, q = y >= 2, p >= 2
    return {"n": len(items), "accuracy": round(float((y == p).mean()), 4),
            "qwk": round(float(cohen_kappa_score(y, p, weights="quadratic")), 4),
            "sensitivity": round(float((t & q).sum() / max(t.sum(), 1)), 4),
            "specificity": round(float((~t & ~q).sum() / max((~t).sum(), 1)), 4)}


def submit(model_dir: str, split: str, profile_override: str | None = None) -> dict:
    inp, lab = SPLITS[split]
    mpath = Path(model_dir) if Path(model_dir).is_absolute() else ROOT / model_dir
    sid = f"{split}-{int(time.time()*1000)}"
    d = {"submissionId": sid, "taskId": f"idrid-{split}",
         "route": {"id": "sealed-proc", "version": "1.0.0"},
         "model": {"path": str(mpath), "digest": "sha256:" + runner.sha256_tree(mpath)},
         "timeoutSeconds": 120, "callbackUrl": "http://127.0.0.1/cb",
         "deadline": "2026-12-18T23:59:59Z"}
    res = runner.run(d, Path(d["model"]["path"]), inp, ROOT / "runs")
    rec = {"submission": sid, "split": split, "model": d["model"]["digest"],
           "task": task_digest(inp, lab), "result": res}
    if res.get("status") == "succeeded":
        pred = json.loads((ROOT / "runs" / sid / "predictions.json").read_text())["predictions"]
        rec["metrics"] = metrics(pred, lab)
        rec["predictions_digest"] = "sha256:" + __import__("hashlib").sha256(
            json.dumps(pred, sort_keys=True).encode()).hexdigest()
    LEDGER.parent.mkdir(exist_ok=True)
    with LEDGER.open("a") as fh:
        fh.write(json.dumps(rec) + "\n")
    return rec


def replay(rec: dict, extra_rule: str | None = None) -> dict:
    """A replay is valid only if the execution closure is identical."""
    d = {"submissionId": rec["submission"] + "-replay", "taskId": f"idrid-{rec['split']}",
         "route": {"id": "sealed-proc", "version": "1.0.0"},
         "model": {"path": str(ROOT / "model"), "digest": rec["model"]},
         "timeoutSeconds": 120, "callbackUrl": "http://127.0.0.1/cb",
         "deadline": "2026-12-18T23:59:59Z"}
    inp, _ = SPLITS[rec["split"]]
    import shutil
    shutil.rmtree(ROOT / "runs" / d["submissionId"], ignore_errors=True)
    override = None
    if extra_rule:
        out_dir = ROOT / "runs" / d["submissionId"]
        override = runner.profile(out_dir.resolve(), Path(d["model"]["path"]).resolve(), inp.resolve()) + extra_rule
    res = runner.run(d, Path(d["model"]["path"]), inp, ROOT / "runs", profile_override=override)
    if res.get("status") != "succeeded":
        return {"verdict": "FAILED", "code": res.get("code")}
    before = rec["result"].get("closure", {}).get("digest")
    after = res.get("closure", {}).get("digest")
    if before != after:
        return {"verdict": "NOT_COMPARABLE", "closure_before": before, "closure_after": after}
    import hashlib
    pred = json.loads((ROOT / "runs" / (rec["submission"] + "-replay") / "predictions.json").read_text())["predictions"]
    digest = "sha256:" + hashlib.sha256(json.dumps(pred, sort_keys=True).encode()).hexdigest()
    return {"verdict": "LIKE_FOR_LIKE" if digest == rec.get("predictions_digest") else "DIVERGED",
            "closure": after, "predictions_digest": digest}
