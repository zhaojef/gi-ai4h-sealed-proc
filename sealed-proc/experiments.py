"""Acceptance tests A-D + negative control for the execution closure."""
import json, shutil, sys, time
from pathlib import Path

from closure import build
import runner

PROFILE = runner.profile(Path("runs/x").resolve(), Path("model").resolve(), Path("task/input").resolve())


def layers(c):
    return {k: v["digest"][:12] for k, v in c["layers"].items()}


def diff(a, b):
    return [k for k in a if a[k] != b[k]]


base = build(Path("model"), Path("task/input"), Path("."), PROFILE)
L0 = layers(base)

# A: weights only
shutil.rmtree("variants/modelA", ignore_errors=True)
shutil.copytree("model", "variants/modelA")
m = json.loads(Path("variants/modelA/model.json").read_text())
m["coef"][0][0] += 0.001
Path("variants/modelA/model.json").write_text(json.dumps(m))
LA = layers(build(Path("variants/modelA"), Path("task/input"), Path("."), PROFILE))

# B: preprocessing only
shutil.rmtree("variants/modelB", ignore_errors=True)
shutil.copytree("model", "variants/modelB")
f = Path("variants/modelB/feat.py")
f.write_text(f.read_text().replace("(64, 64)", "(63, 63)"))
LB = layers(build(Path("variants/modelB"), Path("task/input"), Path("."), PROFILE))

# C: runtime only — shadow a module via PYTHONPATH
shutil.rmtree("variants/rt", ignore_errors=True)
Path("variants/rt").mkdir(parents=True)
Path("variants/rt/sitecustomize.py").write_text("SHADOW = 1\n")
LC = layers(build(Path("model"), Path("task/input"), Path("."), PROFILE,
                  env_extra={"PYTHONPATH": str(Path("variants/rt").resolve())}))

# D: environment only — profile text changes
LD = layers(build(Path("model"), Path("task/input"), Path("."), PROFILE + "\n; tweak\n"))

# N: negative control — unrelated file touched, a little time passes
Path("runs/noise.log").write_text(str(time.time()))
time.sleep(0.2)
LN = layers(build(Path("model"), Path("task/input"), Path("."), PROFILE))

rows = [("A weights", diff(L0, LA)), ("B preprocessing", diff(L0, LB)),
        ("C runtime", diff(L0, LC)), ("D environment", diff(L0, LD)),
        ("N control", diff(L0, LN))]
print(f"{'experiment':18s} layers that changed")
for name, d in rows:
    print(f"{name:18s} {d if d else '— none —'}")
print("\nbase:", L0)
