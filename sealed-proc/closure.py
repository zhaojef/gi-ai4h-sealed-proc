"""Execution Closure Manifest: five layers, three dependency classes.

Layers are hashed independently so that a behavioural difference can be attributed
to model / preprocessing / runtime / evaluator / environment rather than to "the
run" as a whole.
"""
from __future__ import annotations

import hashlib, json, os, platform, subprocess, sys
from pathlib import Path

SCHEMA = "oci-execution-closure/0.1"


def h_file(p: Path) -> str:
    return "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()


def h_tree(root: Path, exclude=()) -> str:
    h = hashlib.sha256()
    for f in sorted(root.rglob("*")):
        if not f.is_file() or "__pycache__" in f.parts:
            continue
        rel = str(f.relative_to(root))
        if any(rel == e or rel.startswith(e + "/") for e in exclude):
            continue
        h.update(rel.encode()); h.update(f.read_bytes())
    return "sha256:" + h.hexdigest()


def measure_runtime(python: str, imports=("numpy", "PIL.Image"), env_extra=None) -> dict:
    """Measure what the model actually loads, in a child process that imports it."""
    code = (
        "import json, sys\n"
        f"import {', '.join(imports)}\n"
        "print(json.dumps({n: getattr(m, '__file__', None) for n, m in sys.modules.items()"
        " if getattr(m, '__file__', None)}))"
    )
    env = dict(os.environ, DYLD_PRINT_LIBRARIES="1")
    env.update(env_extra or {})
    p = subprocess.run([python, "-c", code], env=env, capture_output=True, text=True)
    mods = json.loads(p.stdout.strip().splitlines()[-1])
    hashed = {n: h_file(Path(f)) for n, f in mods.items() if Path(f).exists() and "lib/python3.10/" not in f}
    pairs = set()
    for line in p.stderr.splitlines():
        if "dyld[" in line and "> " in line:
            uuid = line.split("<")[1].split(">")[0] if "<" in line and ">" in line else ""
            path = line.split("> ", 1)[1].strip() if "> " in line else ""
            if path:
                pairs.add(f"{path}@{uuid}")
    return {"modules_hashed": hashed, "dylibs": sorted(pairs)}


def build(model_dir: Path, task_dir: Path, runner_dir: Path, profile_text: str, env_extra=None) -> dict:
    model_dir, task_dir, runner_dir = model_dir.resolve(), task_dir.resolve(), runner_dir.resolve()
    py = sys.executable

    model_layer = h_tree(model_dir, exclude=("feat.py",))
    preproc_layer = h_file(model_dir / "feat.py")
    rt = measure_runtime(py, env_extra=env_extra)
    runtime_layer = "sha256:" + hashlib.sha256(json.dumps(
        {"python": platform.python_version(), "exe": h_file(Path(py)),
         "modules": rt["modules_hashed"],
         "dylibs": rt["dylibs"]}, sort_keys=True).encode()).hexdigest()

    evaluator = {"runner": h_file(runner_dir / "runner.py"),
                 "evaluate": h_file(runner_dir / "evaluate.py") if (runner_dir / "evaluate.py").exists() else None,
                 "task_index": h_file(task_dir / "index.json")}
    evaluator_layer = "sha256:" + hashlib.sha256(json.dumps(evaluator, sort_keys=True).encode()).hexdigest()

    env_layer = "sha256:" + hashlib.sha256(json.dumps({
        "os": platform.mac_ver()[0], "machine": platform.machine(),
        "profile": "sha256:" + hashlib.sha256(profile_text.encode()).hexdigest(),
        "arch": os.uname().machine,
    }, sort_keys=True).encode()).hexdigest()

    return {
        "schema": SCHEMA,
        "layers": {
            "model": {"digest": model_layer, "class": "measured",
                      "items": {"weights+code": model_layer, "excluded": ["feat.py"]}},
            "preprocessing": {"digest": preproc_layer, "class": "measured",
                              "items": {"feat.py": preproc_layer}},
            "runtime": {"digest": runtime_layer, "class": "measured",
                        "items": {"python": platform.python_version(),
                                  "executable": h_file(Path(py)),
                                  "modules_measured": len(rt["modules_hashed"]),
                                  "dylibs_observed": len(rt["dylibs"])}},
            "evaluator": {"digest": evaluator_layer, "class": "measured", "items": evaluator},
            "environment": {"digest": env_layer, "class": "trusted-platform",
                            "items": {"os": platform.mac_ver()[0], "arch": platform.machine(),
                                      "profile": "sha256:" + hashlib.sha256(profile_text.encode()).hexdigest()}},
        },
        "dependency_classes": {
            "measured": ["model", "preprocessing", "runtime", "evaluator"],
            "trusted_platform": ["environment"],
            "unresolved": ["mach services available to the interpreter",
                           "kernel and hardware identity",
                           "memory ceiling (polled, not enforced)"],
        },
    }


if __name__ == "__main__":
    import runner
    prof = runner.profile(Path("runs/x").resolve(), Path("model").resolve(), Path("task/input").resolve())
    print(json.dumps(build(Path("model"), Path("task/input"), Path("."), prof), indent=1)[:1200])
