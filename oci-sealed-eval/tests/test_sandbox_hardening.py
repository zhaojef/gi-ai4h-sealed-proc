"""Unit tests for the hardening envelope — no Docker daemon required.

These assert the exact kwargs handed to `containers.run(...)` and the content of
the committed profiles, mirroring the reference implementation's
`test_sandbox_flags.py` pattern: the envelope is reviewable at a glance and the
flags are asserted, so a weakening of the envelope fails a test rather than a
security review discovering it later.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from worker_eval.config import SandboxSettings  # noqa: E402
from worker_eval.sandbox import build_container_kwargs, extra_mask_volumes  # noqa: E402

PROFILES = Path(__file__).parent.parent / "src" / "worker_eval" / "profiles"


def make_sandbox(**overrides) -> SandboxSettings:
    base = dict(
        network_mode="none",
        memory_mib=8192,
        cpus=4.0,
        pids_limit=256,
        output_cap_mib=8,
        readonly_rootfs=True,
        drop_all_capabilities=True,
        no_new_privileges=True,
        run_as_non_root=True,
        require_digest=True,
        prune_image_after_run=True,
        non_root_uid=65534,
        non_root_gid=65534,
        poll_interval_sec=1.0,
        participant_log_max_bytes=64 * 1024,
        seccomp_profile_path=str(PROFILES / "seccomp-oci.json"),
        apparmor_profile="oci-sealed",
        runtime="runc",
        mask_proc_sys=True,
        restricted_dev=True,
        wall_clock_slot_sec=0.0,
    )
    base.update(overrides)
    return SandboxSettings(**base)


def test_baseline_envelope_matches_reference():
    kwargs = build_container_kwargs(make_sandbox(), Path("/in"), Path("/out"))
    assert kwargs["network_mode"] == "none"
    assert kwargs["network_disabled"] is True
    assert kwargs["read_only"] is True
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["user"] == "65534:65534"
    assert kwargs["mem_limit"] == "8192m"
    assert kwargs["memswap_limit"] == "8192m"  # swap disabled
    assert kwargs["pids_limit"] == 256
    assert kwargs["privileged"] is False
    assert kwargs["devices"] == []


def test_exactly_two_mounts_plus_proc_masking():
    kwargs = build_container_kwargs(make_sandbox(), Path("/in"), Path("/out"))
    vol = kwargs["volumes"]
    # the two contract mounts
    assert vol[str(Path("/in").resolve())]["bind"] == "/input"
    assert vol[str(Path("/out").resolve())]["bind"] == "/output"
    # the extra masked paths (beyond Docker defaults)
    masked = [p for p in vol if p.startswith("/proc/") or p.startswith("/sys/")]
    assert masked, "expected /proc+/sys masking mounts"
    for m in masked:
        assert vol[m]["bind"] == "/dev/null"
        assert vol[m]["mode"] == "ro"


def test_security_opt_carries_all_three():
    kwargs = build_container_kwargs(make_sandbox(), Path("/in"), Path("/out"))
    opts = kwargs["security_opt"]
    assert "no-new-privileges:true" in opts
    assert any(o.startswith("seccomp=") for o in opts)
    assert any(o.startswith("apparmor=") for o in opts)


def test_gvisor_runtime_is_passed_through():
    kwargs = build_container_kwargs(make_sandbox(runtime="runsc"), Path("/in"), Path("/out"))
    assert kwargs["runtime"] == "runsc"


def test_seccomp_profile_is_deny_by_default():
    profile = json.loads((PROFILES / "seccomp-oci.json").read_text())
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    allow = [s for group in profile["syscalls"] for s in group["names"]]
    assert len(allow) > 0 and len(allow) < 200, "allowlist should be explicit and small"
    # a container-escape-relevant syscall is NOT in the allowlist
    assert "mount" not in allow
    assert "pivot_root" not in allow
    assert "ptrace" not in allow
    assert "kexec_load" not in allow


def test_apparmor_profile_denies_network_and_ptrace():
    text = (PROFILES / "apparmor-oci").read_text()
    assert "deny network" in text
    assert "deny ptrace" in text
    assert "deny mount" in text


def test_weakened_controls_are_loud():
    s = make_sandbox(seccomp_profile_path=None, apparmor_profile=None)
    weak = s.weakened_controls()
    assert any("SECCOMP" in w for w in weak)
    assert any("APPARMOR" in w for w in weak)
