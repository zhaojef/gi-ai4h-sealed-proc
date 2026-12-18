"""Hardened sealed-execution route (`sealed-exec-hardened`).

This package is the container runtime path referenced by
`trackA/DECLARATIONS.md` §3.4: the same model-to-data sealed-execution contract
as the process-level `sealed-proc` demonstration, but running as a Linux OCI
container with a cgroup-enforced envelope and four hardening controls beyond the
reference implementation (deny-by-default seccomp, custom AppArmor, gVisor
runtime option, fixed-slot timing).

It is the deployment-grade form of the boundary that `sealed-proc` demonstrates
in portable process-level form.
"""

__all__ = ["config", "contract", "failures", "inputs", "predictions", "sandbox"]
