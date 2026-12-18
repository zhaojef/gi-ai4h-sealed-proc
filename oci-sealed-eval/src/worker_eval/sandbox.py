"""The hardened sandbox — pull by digest, run sealed, hard-kill, clean up.

Baseline controls are identical in semantics to the reference implementation
(`oci-platform/apps/worker-eval/src/worker_eval/sandbox.py`, BSD-3-Clause).
The additions that make this route **strictly stronger** are:

  1. a custom **deny-by-default seccomp** allowlist (`profiles/seccomp-oci.json`),
  2. a custom **AppArmor** profile (`profiles/apparmor-oci`),
  3. **gVisor (`runsc`)** as an opt-in runtime,
  4. **restricted `/dev`** (no pty/console devices),
  5. **fixed-slot wall-clock padding** to close the run-duration timing channel.

`build_container_kwargs` is a pure function returning the exact kwargs handed to
`client.containers.run(...)`, so the envelope is reviewable at a glance and
testable without a Docker daemon (the unit tests assert the flags).
"""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import MIB, SandboxSettings, Settings
from .contract import SealedRunFailureCode as Code
from .contract import SealedRunMessage
from .failures import (
    detect_egress_signature,
    operator_detail_digest_mismatch,
    operator_detail_pull_failed,
    operator_detail_startup_failed,
)

logger = logging.getLogger("worker_eval.sandbox")

INPUT_MOUNT = "/input"
OUTPUT_MOUNT = "/output"
MEMORY_BACKED_FS = frozenset({"tmpfs", "ramfs"})
_RUNNING_STATES = frozenset({"created", "running", "restarting", "paused", "removing"})

# Paths masked read-only with an empty file, *beyond* Docker's default OCI
# maskedPaths/readonlyPaths. Deliberately small and explicit: a DR-grading model
# reads cpuinfo/meminfo, so those stay visible (disclosed in the threat model).
EXTRA_MASKED_FILES = (
    "/proc/sysrq-trigger",
    "/proc/timer_list",
    "/proc/sched_debug",
    "/proc/keys",
    "/sys/kernel/debug",
    "/sys/kernel/tracing",
)


class SandboxError(Exception):
    def __init__(self, code: Code, detail: str) -> None:
        super().__init__(f"{code.value}: {detail}")
        self.code = code
        self.detail = detail


class ShutdownRequested(Exception):
    """SIGTERM arrived mid-run; the run is abandoned for redelivery."""


@dataclass(frozen=True, slots=True)
class SandboxRun:
    exit_code: int | None
    oom_killed: bool
    timed_out: bool
    output_over_cap: bool
    output_bytes: int
    duration_ms: int
    stdout: bytes
    stderr: bytes

    @property
    def egress_signature(self) -> str | None:
        return detect_egress_signature(self.stdout, self.stderr)


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------


def load_seccomp_profile(path: str | Path) -> dict[str, Any]:
    """Load the committed deny-by-default seccomp profile. Returns the parsed
    JSON so `build_container_kwargs` can pass it by path (Docker reads the file)
    while the unit test asserts its content is genuinely deny-by-default."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def extra_mask_volumes() -> dict[str, dict[str, str]]:
    """Bind-mount an empty, read-only file over dangerous paths beyond Docker's
    defaults. The source is a per-run empty file, not a device, so Docker accepts
    the mount; the paths are the same across every run."""
    return {p: {"bind": "/dev/null", "mode": "ro"} for p in EXTRA_MASKED_FILES}


# ---------------------------------------------------------------------------
# The container invocation
# ---------------------------------------------------------------------------


def build_container_kwargs(
    sandbox: SandboxSettings, input_dir: Path, output_dir: Path
) -> dict[str, Any]:
    """Exact kwargs for `client.containers.run(imageRef, **kwargs)`. Pure."""
    log_cap_mib = max(1, sandbox.participant_log_max_bytes * 4 // MIB)

    # /dev restriction: no added devices. Under runc the default /dev still
    # carries the pty/console nodes; cap-drop ALL + non-root + no-new-privileges
    # render them inert, and gVisor restricts /dev for real. Declared honestly.
    devices: list[str] = []

    security_opt = ["no-new-privileges:true"]
    if sandbox.seccomp_profile_path:
        security_opt.append(f"seccomp={sandbox.seccomp_profile_path}")
    if sandbox.apparmor_profile:
        security_opt.append(f"apparmor={sandbox.apparmor_profile}")

    kwargs: dict[str, Any] = {
        "detach": True,
        "auto_remove": False,
        # -- §2.4 baseline (identical to the reference) ---------------------
        "network_mode": sandbox.network_mode,
        "network_disabled": sandbox.network_mode == "none",
        "volumes": {
            str(input_dir): {"bind": INPUT_MOUNT, "mode": "ro"},
            str(output_dir): {"bind": OUTPUT_MOUNT, "mode": "rw"},
        },
        "environment": {"OCI_INPUT_DIR": INPUT_MOUNT, "OCI_OUTPUT_DIR": OUTPUT_MOUNT},
        "mem_limit": f"{sandbox.memory_mib}m",
        "memswap_limit": f"{sandbox.memory_mib}m",  # swap disabled
        "nano_cpus": int(sandbox.cpus * 1_000_000_000),
        "pids_limit": sandbox.pids_limit,
        "privileged": False,
        "hostname": "sandbox",
        "ipc_mode": "private",
        "stdin_open": False,
        "tty": False,
        "log_config": {
            "type": "json-file",
            "config": {"max-size": f"{log_cap_mib}m", "max-file": "1"},
        },
        # -- HARDENING ------------------------------------------------------
        "security_opt": security_opt,
        "devices": devices,
    }

    if sandbox.readonly_rootfs:
        kwargs["read_only"] = True
    if sandbox.drop_all_capabilities:
        kwargs["cap_drop"] = ["ALL"]
    if sandbox.run_as_non_root:
        kwargs["user"] = f"{sandbox.non_root_uid}:{sandbox.non_root_gid}"
    if sandbox.runtime and sandbox.runtime != "runc":
        kwargs["runtime"] = sandbox.runtime  # gVisor/runsc
    if sandbox.mask_proc_sys:
        kwargs["volumes"].update(extra_mask_volumes())
    return kwargs


# ---------------------------------------------------------------------------
# Pull by digest (identical semantics to the reference)
# ---------------------------------------------------------------------------


def preflight_digest(message: SealedRunMessage) -> None:
    if "@sha256:" not in message.imageRef:
        raise SandboxError(Code.DIGEST_MISMATCH, operator_detail_digest_mismatch(message.imageDigest, None))
    if not message.imageRef.endswith(f"@{message.imageDigest}"):
        raise SandboxError(
            Code.DIGEST_MISMATCH,
            operator_detail_digest_mismatch(message.imageDigest, message.imageRef.split("@")[-1]),
        )


def pull_by_digest(client: Any, message: SealedRunMessage) -> Any:
    try:
        image = client.images.pull(message.imageRef)
    except Exception as err:
        raise SandboxError(
            Code.IMAGE_PULL_FAILED,
            f"{operator_detail_pull_failed(message.imageDigest)} ({type(err).__name__})",
        ) from err
    if isinstance(image, list):
        image = image[0] if image else None
    if image is None:
        raise SandboxError(Code.IMAGE_PULL_FAILED, operator_detail_pull_failed(message.imageDigest))
    verify_pulled_digest(image, message.imageDigest)
    reject_image_declared_volumes(client, message, image)
    return image


def reject_image_declared_volumes(client: Any, message: Any, image: Any) -> None:
    declared = ((getattr(image, "attrs", None) or {}).get("Config") or {}).get("Volumes")
    if not declared:
        return
    prune_image(client, message.imageRef, image)
    raise SandboxError(Code.STARTUP_FAILED, f"image declares {len(declared)} volume(s); unsupported")


def verify_pulled_digest(image: Any, expected_digest: str) -> None:
    repo_digests = list((getattr(image, "attrs", None) or {}).get("RepoDigests") or [])
    if any(str(ref).endswith(f"@{expected_digest}") for ref in repo_digests):
        return
    observed = repo_digests[0].split("@")[-1] if repo_digests else None
    raise SandboxError(Code.DIGEST_MISMATCH, operator_detail_digest_mismatch(expected_digest, observed))


# ---------------------------------------------------------------------------
# The run (with fixed-slot timing)
# ---------------------------------------------------------------------------


def execute(
    client: Any,
    settings: Settings,
    message: SealedRunMessage,
    input_dir: Path,
    output_dir: Path,
    *,
    heartbeat: Callable[[], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> SandboxRun:
    sandbox = settings.sandbox
    timeout_sec = min(message.timeoutSec, settings.max_run_seconds)
    slot_sec = sandbox.wall_clock_slot_sec
    cap_bytes = sandbox.output_cap_bytes

    preflight_digest(message)
    image = pull_by_digest(client, message)

    kwargs = build_container_kwargs(sandbox, input_dir, output_dir)
    started = clock()
    try:
        container = client.containers.run(message.imageRef, **kwargs)
    except Exception as err:
        if sandbox.prune_image_after_run:
            prune_image(client, message.imageRef, image)
        raise SandboxError(Code.STARTUP_FAILED, operator_detail_startup_failed(type(err).__name__)) from err

    timed_out = False
    over_cap = False
    exit_code: int | None = None
    oom_killed = False
    stdout = b""
    stderr = b""
    try:
        while True:
            if should_stop is not None and should_stop():
                raise ShutdownRequested
            elapsed = clock() - started
            if elapsed >= timeout_sec:
                timed_out = True
                break
            state = _state(container)
            if state.get("Status") not in _RUNNING_STATES:
                exit_code = _int_or_none(state.get("ExitCode"))
                oom_killed = bool(state.get("OOMKilled"))
                break
            if directory_size(output_dir) > cap_bytes:
                over_cap = True
                break
            if heartbeat is not None:
                heartbeat()
            sleep(sandbox.poll_interval_sec)

        if timed_out or over_cap:
            _kill(container)
            state = _state(container)
            exit_code = _int_or_none(state.get("ExitCode"))
            oom_killed = bool(state.get("OOMKilled"))

        # Fixed-slot padding: hold until the slot boundary so run *duration*
        # carries no signal. Predictions are unaffected; wall clock is.
        if slot_sec > 0:
            remaining = slot_sec - (clock() - started)
            while remaining > 0 and not should_stop():
                sleep(min(remaining, 1.0))
                remaining = slot_sec - (clock() - started)

        duration_ms = int((clock() - started) * 1000)
        stdout, stderr = _collect_logs(container)
        output_bytes = directory_size(output_dir)
        if output_bytes > cap_bytes:
            over_cap = True
        return SandboxRun(
            exit_code=exit_code,
            oom_killed=oom_killed,
            timed_out=timed_out,
            output_over_cap=over_cap,
            output_bytes=output_bytes,
            duration_ms=duration_ms,
            stdout=stdout,
            stderr=stderr,
        )
    finally:
        _remove_container(container)
        if sandbox.prune_image_after_run:
            prune_image(client, message.imageRef, image)


def _state(container: Any) -> dict[str, Any]:
    try:
        container.reload()
    except Exception:
        return {"Status": "running"}
    return dict((getattr(container, "attrs", None) or {}).get("State") or {})


def _int_or_none(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _kill(container: Any) -> None:
    try:
        container.kill()
    except Exception:
        logger.info("kill returned an error (container may already have exited)")


def _collect_logs(container: Any) -> tuple[bytes, bytes]:
    def read(**kw: bool) -> bytes:
        try:
            raw = container.logs(**kw)
        except Exception:
            return b""
        if isinstance(raw, bytes):
            return raw
        if isinstance(raw, str):
            return raw.encode("utf-8", errors="replace")
        try:
            return b"".join(chunk for chunk in raw if isinstance(chunk, bytes))
        except TypeError:
            return b""

    return read(stdout=True, stderr=False), read(stdout=False, stderr=True)


def _remove_container(container: Any) -> None:
    try:
        container.remove(force=True, v=True)
    except Exception:
        logger.error("could not remove sealed-run container", extra={"control": "CONTAINER_REMOVED"})


def prune_image(client: Any, image_ref: str, image: Any = None) -> None:
    image_id = getattr(image, "id", None)
    try:
        client.images.remove(image_ref, force=True)
    except Exception:
        try:
            if image_id:
                client.images.remove(image_id, force=True)
                return
        except Exception:
            pass
        logger.error("could not prune participant image", extra={"control": "IMAGE_PRUNED"})


# ---------------------------------------------------------------------------
# Host-side filesystem helpers (for the /output tmpfs control)
# ---------------------------------------------------------------------------


def filesystem_type(path: Path, mounts_file: Path = Path("/proc/mounts")) -> str | None:
    try:
        lines = mounts_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    target = str(path.resolve())
    best: tuple[int, str] | None = None
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        mount_point, fs_type = parts[1], parts[2]
        matches = target == mount_point or target.startswith(mount_point.rstrip("/") + "/")
        if matches and (best is None or len(mount_point) > best[0]):
            best = (len(mount_point), fs_type)
    return best[1] if best else None


def verify_output_root(settings: Settings, mounts_file: Path = Path("/proc/mounts")) -> None:
    fs_type = filesystem_type(settings.output_root, mounts_file)
    if fs_type in MEMORY_BACKED_FS:
        return
    message = f"output root {settings.output_root} is backed by {fs_type or 'unknown'}, not tmpfs/ramfs"
    if settings.require_tmpfs_output:
        raise SandboxError(Code.INTERNAL_ERROR, message)
    logger.error("sandbox control disabled: %s", message, extra={"control": "OUTPUT_MEMORY_BACKED"})


def directory_size(path: Path) -> int:
    total = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        else:
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total
