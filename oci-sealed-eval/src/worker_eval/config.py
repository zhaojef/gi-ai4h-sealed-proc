"""Runtime configuration for the hardened sealed-execution route.

Read from the environment; nothing is hardcoded. Every field maps to a control
in the conformance specification §2.4, and the *hardened* controls this route
adds beyond the reference implementation are marked ``HARDENING``.

The reference implementation (`oci-platform/apps/worker-eval`) is the baseline;
this module adds the controls that make the route strictly stronger:

  * custom deny-by-default seccomp profile (vs Docker default),
  * custom AppArmor profile (vs Docker default),
  * masked read-only /proc and /sys (vs Docker default masking),
  * restricted /dev (vs Docker default device set),
  * gVisor (runsc) as an opt-in runtime (vs runc only),
  * fixed-slot wall-clock padding (closes the run-duration timing channel).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

MIB = 1024 * 1024


class ConfigError(Exception):
    """One or more required environment variables are missing or unparseable."""


@dataclass(frozen=True, slots=True)
class SandboxSettings:
    """The §2.4 envelope plus the HARDENING controls."""

    # -- reference baseline (identical semantics to worker-eval/config.py) --
    network_mode: str
    memory_mib: int
    cpus: float
    pids_limit: int
    output_cap_mib: int
    readonly_rootfs: bool
    drop_all_capabilities: bool
    no_new_privileges: bool
    run_as_non_root: bool
    require_digest: bool
    prune_image_after_run: bool
    non_root_uid: int
    non_root_gid: int
    poll_interval_sec: float
    participant_log_max_bytes: int

    # -- HARDENING: beyond the reference --
    seccomp_profile_path: str | None      # custom deny-by-default profile
    apparmor_profile: str | None          # custom AppArmor profile name
    runtime: str                          # "runc" (default) or "runsc" (gVisor)
    mask_proc_sys: bool                   # mask /proc and /sys read-only
    restricted_dev: bool                  # /dev limited to null/zero/random/urandom/full
    wall_clock_slot_sec: float            # 0 = off; else pad run to a fixed slot

    @property
    def output_cap_bytes(self) -> int:
        return self.output_cap_mib * MIB

    def weakened_controls(self) -> list[str]:
        """Controls the configured envelope does NOT enforce (loud, never silent)."""
        weak: list[str] = []
        if self.network_mode != "none":
            weak.append(f"OCI_SANDBOX_NETWORK_MODE={self.network_mode} (expected none)")
        if not self.readonly_rootfs:
            weak.append("OCI_SANDBOX_READONLY_ROOTFS=false")
        if not self.drop_all_capabilities:
            weak.append("OCI_SANDBOX_DROP_ALL_CAPABILITIES=false")
        if not self.no_new_privileges:
            weak.append("OCI_SANDBOX_NO_NEW_PRIVILEGES=false")
        if not self.run_as_non_root:
            weak.append("OCI_SANDBOX_RUN_AS_NON_ROOT=false")
        if not self.require_digest:
            weak.append("OCI_SANDBOX_REQUIRE_DIGEST=false")
        if not self.prune_image_after_run:
            weak.append("OCI_SANDBOX_PRUNE_IMAGE_AFTER_RUN=false")
        if self.seccomp_profile_path is None:
            weak.append("OCI_SANDBOX_SECCOMP_PROFILE is unset (Docker default seccomp applies)")
        if self.apparmor_profile is None:
            weak.append("OCI_SANDBOX_APPARMOR_PROFILE is unset (Docker default AppArmor applies)")
        if not self.mask_proc_sys:
            weak.append("OCI_SANDBOX_MASK_PROC_SYS=false")
        if not self.restricted_dev:
            weak.append("OCI_SANDBOX_RESTRICTED_DEV=false")
        return weak


@dataclass(frozen=True, slots=True)
class Settings:
    env_name: str
    input_root: Path
    output_root: Path
    require_tmpfs_output: bool
    max_run_seconds: int
    sandbox: SandboxSettings

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Settings":
        errors: list[str] = []

        def req(name: str) -> str:
            value = env.get(name, "").strip()
            if not value:
                errors.append(f"{name} is required")
            return value

        def req_int(name: str, minimum: int = 1) -> int:
            raw = req(name)
            if not raw:
                return minimum
            try:
                parsed = int(raw)
            except ValueError:
                errors.append(f"{name}={raw!r} is not an integer")
                return minimum
            if parsed < minimum:
                errors.append(f"{name}={parsed} is below the minimum of {minimum}")
                return minimum
            return parsed

        def req_float(name: str) -> float:
            raw = req(name)
            if not raw:
                return 0.0
            try:
                parsed = float(raw)
            except ValueError:
                errors.append(f"{name}={raw!r} is not a number")
                return 0.0
            return parsed

        def req_bool(name: str) -> bool:
            raw = req(name).lower()
            if raw in {"true", "1", "yes"}:
                return True
            if raw in {"false", "0", "no"}:
                return False
            if raw:
                errors.append(f"{name}={raw!r} is not a boolean")
            return False

        def opt_int(name: str, default: int) -> int:
            raw = env.get(name, "").strip()
            if not raw:
                return default
            try:
                return int(raw)
            except ValueError:
                errors.append(f"{name}={raw!r} is not an integer")
                return default

        def opt_float(name: str, default: float) -> float:
            raw = env.get(name, "").strip()
            if not raw:
                return default
            try:
                return float(raw)
            except ValueError:
                errors.append(f"{name}={raw!r} is not a number")
                return default

        def opt_bool(name: str, default: bool) -> bool:
            raw = env.get(name, "").strip().lower()
            if not raw:
                return default
            if raw in {"true", "1", "yes"}:
                return True
            if raw in {"false", "0", "no"}:
                return False
            errors.append(f"{name}={raw!r} is not a boolean")
            return default

        sandbox = SandboxSettings(
            network_mode=req("OCI_SANDBOX_NETWORK_MODE"),
            memory_mib=req_int("OCI_SANDBOX_MEMORY_MIB", minimum=64),
            cpus=req_float("OCI_SANDBOX_CPUS"),
            pids_limit=req_int("OCI_SANDBOX_PIDS_LIMIT"),
            output_cap_mib=req_int("OCI_SANDBOX_OUTPUT_TMPFS_MIB"),
            readonly_rootfs=req_bool("OCI_SANDBOX_READONLY_ROOTFS"),
            drop_all_capabilities=req_bool("OCI_SANDBOX_DROP_ALL_CAPABILITIES"),
            no_new_privileges=req_bool("OCI_SANDBOX_NO_NEW_PRIVILEGES"),
            run_as_non_root=req_bool("OCI_SANDBOX_RUN_AS_NON_ROOT"),
            require_digest=req_bool("OCI_SANDBOX_REQUIRE_DIGEST"),
            prune_image_after_run=req_bool("OCI_SANDBOX_PRUNE_IMAGE_AFTER_RUN"),
            non_root_uid=opt_int("OCI_SANDBOX_NON_ROOT_UID", 65534),
            non_root_gid=opt_int("OCI_SANDBOX_NON_ROOT_GID", 65534),
            poll_interval_sec=opt_float("OCI_SANDBOX_POLL_INTERVAL_SEC", 1.0),
            participant_log_max_bytes=opt_int("OCI_PARTICIPANT_LOG_MAX_BYTES", 64 * 1024),
            # -- HARDENING --
            seccomp_profile_path=env.get("OCI_SANDBOX_SECCOMP_PROFILE", "").strip() or None,
            apparmor_profile=env.get("OCI_SANDBOX_APPARMOR_PROFILE", "").strip() or None,
            runtime=env.get("OCI_SANDBOX_RUNTIME", "runc").strip() or "runc",
            mask_proc_sys=opt_bool("OCI_SANDBOX_MASK_PROC_SYS", True),
            restricted_dev=opt_bool("OCI_SANDBOX_RESTRICTED_DEV", True),
            wall_clock_slot_sec=opt_float("OCI_SANDBOX_WALL_CLOCK_SLOT_SEC", 0.0),
        )

        settings = cls(
            env_name=req("OCI_ENV"),
            input_root=Path(env.get("OCI_EVAL_INPUT_ROOT", "/srv/oci-eval/inputs").strip()),
            output_root=Path(env.get("OCI_EVAL_OUTPUT_ROOT", "/srv/oci-eval/runs").strip()),
            require_tmpfs_output=opt_bool("OCI_SANDBOX_REQUIRE_TMPFS_OUTPUT", True),
            max_run_seconds=req_int("OCI_EVAL_MAX_RUN_SECONDS"),
            sandbox=sandbox,
        )

        if errors:
            raise ConfigError("; ".join(errors))
        return settings
