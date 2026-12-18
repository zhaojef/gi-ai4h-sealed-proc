"""Measure the fidelity gap on the 30-item reference slice.

Runs the same model in plaintext and through the sealed runner, then diffs the
two prediction vectors item by item. Because the model is deterministic and the
sandbox does not alter arithmetic, the two must be byte-identical — this script
turns that assertion into a reproducible measurement.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

PLAIN_OUT = Path("/tmp/plain30")
PLAIN_OUT.mkdir(parents=True, exist_ok=True)

# 1. plaintext: the model runs directly, no sandbox
subprocess.run(
    [sys.executable, "model/main.py"],
    env={**os.environ, "OCI_INPUT_DIR": "task30/input", "OCI_OUTPUT_DIR": str(PLAIN_OUT)},
    check=True,
)
# 2. sealed: the model runs through the sandboxed runner
subprocess.run([sys.executable, "runner.py", "dispatch_ref30.json"], check=True)

plain = json.loads((PLAIN_OUT / "predictions.json").read_text())["predictions"]
sealed = json.loads(Path("runs/sub-ref30/predictions.json").read_text())["predictions"]
assert set(plain) == set(sealed), "item sets differ between plaintext and sealed runs"

diff = [i for i in sorted(plain) if plain[i] != sealed[i]]
print(f"fidelity gap: {len(diff)}/{len(plain)} items differ (0 = bitwise identical)")
for i in diff:
    print(f"  {i}: plaintext={plain[i]} sealed={sealed[i]}")
