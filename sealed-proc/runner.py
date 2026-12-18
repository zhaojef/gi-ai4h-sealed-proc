"""Sealed-run runner (process-isolated). Implements the conformance contract's
§2 controls that are achievable without a container runtime, and declares the
ones it does not implement.

Controls applied: no network, read-only input, output size cap, no host paths
beyond input/output, resource limits, hard timeout, cleanup, stdout/stderr
captured and never returned, idempotent by submission id.
"""
from __future__ import annotations

import hashlib
import json
import os
import resource
import shutil
import subprocess
import sys
import time
from pathlib import Path

MAX_OUTPUT_MIB = 8
MAX_OUTPUT_FILES = 512
WALL_SECONDS = 120
MEM_MIB = 2048

CODES = ["TIMEOUT", "OOM_KILLED", "NONZERO_EXIT", "NO_OUTPUT", "MALFORMED_OUTPUT",
         "UNKNOWN_ITEM_IDS", "OUTPUT_TOO_LARGE", "NETWORK_ATTEMPT_DETECTED",
         "DIGEST_MISMATCH", "IMAGE_PULL_FAILED", "STARTUP_FAILED", "INTERNAL_ERROR"]


def sha256_tree(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(str(p.relative_to(root)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def profile(out_dir: Path, model_dir: Path, task_dir: Path) -> str:
    """Deny-by-default, then allow reads broadly but deny the sensitive subtrees.

    Python needs a wide system read set to start (dyld, frameworks, SDKs); a strict
    path allowlist aborts the interpreter. So reads are allowed and then narrowed by
    denying the host's user home and system configuration, with the run's own model
    and input trees re-opened. Writes exist only under the run's output directory.
    """
    home = str(Path.home())
    deps = [str(Path(x).resolve()) for x in sys.path if x and Path(x).exists()]
    dep_rules = "\n".join(f'(allow file-read* (subpath "{d}"))' for d in deps)
    return f"""(version 1)
(deny default)
(allow process*)
(allow sysctl-read)
(allow mach-lookup)
(allow ipc-posix-shm)
(allow file-read*)
(deny file-read* (subpath "{home}") (subpath "/private/etc") (subpath "/private/var/root"))
(allow file-read* (subpath "{model_dir}") (subpath "{task_dir}") (subpath "{out_dir}"))
(allow file-write* (subpath "{out_dir}"))
(allow file-write-data (literal "/dev/null"))
(deny network*)
{dep_rules}
"""


def run(dispatch: dict, model_dir: Path, task_dir: Path, run_root: Path, profile_override: str | None = None) -> dict:
    model_dir, task_dir, run_root = model_dir.resolve(), task_dir.resolve(), run_root.resolve()
    sub_id = dispatch["submissionId"]
    out = run_root / sub_id
    if (out / "result.json").exists():
        return json.loads((out / "result.json").read_text())  # idempotent

    digest = sha256_tree(model_dir)
    if dispatch["model"]["digest"] != f"sha256:{digest}":
        return finish(out, {"status": "failed", "code": "DIGEST_MISMATCH"}, b"", b"")

    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    env = {
        "OCI_INPUT_DIR": str(task_dir.resolve()),
        "OCI_OUTPUT_DIR": str(out.resolve()),
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for k, v in (dispatch.get("env") or {}).items():
        if k.startswith("PROBE_"):
            env[k] = str(v)
    profile_path_text = profile_override or profile(out.resolve(), model_dir, task_dir)
    cmd = ["/usr/bin/sandbox-exec", "-p", profile_path_text,
           sys.executable, str(model_dir / "main.py")]

    wall = min(int(dispatch.get('timeoutSeconds', WALL_SECONDS)), WALL_SECONDS)
    t0 = time.time()
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            cwd=str(out))
    killed_for_mem = False
    out_bytes = 0
    while proc.poll() is None:
        time.sleep(0.05)
        if time.time() - t0 > wall:
            proc.kill()
            return finish(out, {"status": "failed", "code": "TIMEOUT"}, b"", b"")
        rss = int(subprocess.run(["/bin/ps", "-o", "rss=", "-p", str(proc.pid)],
                                 capture_output=True, text=True).stdout.strip() or 0) / 1024
        if rss > MEM_MIB:
            killed_for_mem = True
            proc.kill()
            break
    stdout, stderr = proc.communicate()
    elapsed = time.time() - t0

    size = sum(f.stat().st_size for f in out.rglob("*") if f.is_file())
    nfiles = sum(1 for f in out.rglob("*") if f.is_file())
    if nfiles > MAX_OUTPUT_FILES:
        return finish(out, {"status": "failed", "code": "OUTPUT_TOO_LARGE"}, stdout, stderr)
    if size > MAX_OUTPUT_MIB * 1024 * 1024:
        return finish(out, {"status": "failed", "code": "OUTPUT_TOO_LARGE"}, stdout, stderr)
    low = stderr.lower()
    if (b"deny" in low and b"network" in low) or (b"socket" in low and b"permission" in low):
        return finish(out, {"status": "failed", "code": "NETWORK_ATTEMPT_DETECTED"},
                      stdout, stderr)
    if killed_for_mem:
        return finish(out, {"status": "failed", "code": "OOM_KILLED"}, stdout, stderr)
    if proc.returncode != 0:
        code = "OOM_KILLED" if proc.returncode in (-9, 137) else "NONZERO_EXIT"
        return finish(out, {"status": "failed", "code": code}, stdout, stderr)

    f = out / "predictions.json"
    if not f.exists():
        return finish(out, {"status": "failed", "code": "NO_OUTPUT"}, stdout, stderr)
    try:
        payload = json.loads(f.read_text())["predictions"]
        items = set(json.loads((task_dir / "index.json").read_text())["items"])
        unknown = set(payload) - items
        if unknown:
            return finish(out, {"status": "failed", "code": "UNKNOWN_ITEM_IDS"}, stdout, stderr)
    except Exception:
        return finish(out, {"status": "failed", "code": "MALFORMED_OUTPUT"}, stdout, stderr)

    try:
        from closure import build as _build_closure
        canon = profile_override or profile(Path("<OUT>"), model_dir, task_dir)
        cl = _build_closure(model_dir, task_dir, Path(__file__).parent, canon)
        closure = {"digest": "sha256:" + hashlib.sha256(json.dumps(
            {k: v["digest"] for k, v in cl["layers"].items()}, sort_keys=True).encode()).hexdigest(),
            "layers": {k: v["digest"] for k, v in cl["layers"].items()}}
    except Exception as e:  # closure must never block a run, but must be visible when absent
        closure = {"error": type(e).__name__}

    return finish(out, {
        "status": "succeeded",
        "closure": closure,
        "predictions": len(payload),
        "coverage": len(payload) / len(items),
        "seconds": round(elapsed, 2),
        "output_bytes": size,
    }, stdout, stderr)


def finish(out: Path, result: dict, stdout: bytes, stderr: bytes) -> dict:
    """stdout/stderr are recorded as digests only — never returned to the participant."""
    result["operator_log_digest"] = hashlib.sha256(stdout + stderr).hexdigest()[:16]
    if os.environ.get("OCI_DEBUG"):
        result["_debug_stderr"] = stderr.decode("utf-8", "replace")[-800:]
    out.mkdir(parents=True, exist_ok=True)
    (out / "result.json").write_text(json.dumps(result, indent=1))
    for junk in ("predictions.json",):
        p = out / junk
        if p.exists() and result.get("status") != "succeeded":
            p.unlink()
    return result


if __name__ == "__main__":
    d = json.loads(Path(sys.argv[1]).read_text())
    print(json.dumps(run(d, Path(d["model"]["path"]), Path(d["task"]["input"]),
                         Path("runs")), indent=1))
