# `oci-sealed-eval` — hardened container route (Track A)

Container runtime path of the `sealed-proc` route (`trackA/DECLARATIONS.md` §3.4).
Same model-to-data sealed-execution contract as the reference implementation, with
four hardening controls beyond it. **Deployment-grade; needs a Linux host with
Docker (and, optionally, gVisor).**

## What is hardened (vs the reference implementation)

| Control | Reference | This route |
|---|---|---|
| Syscall filter | Docker default seccomp (~44 denied) | **deny-by-default allowlist** (`profiles/seccomp-oci.json`, ~180 allowed, `defaultAction=ERRNO`) |
| LSM | Docker default AppArmor | **custom** `profiles/apparmor-oci` (deny network/ptrace/mount) |
| Runtime | `runc` only | `runc` **or gVisor `runsc`** (`OCI_SANDBOX_RUNTIME=runsc`) |
| `/dev` | Docker default | no added devices; restricted under gVisor |
| `/proc` + `/sys` | Docker default masking | extra masked files (`sandbox.EXTRA_MASKED_FILES`) |
| Wall-clock timing channel | open | **fixed-slot padding** (`OCI_SANDBOX_WALL_CLOCK_SLOT_SEC`) |

The cgroup-enforced memory/CPU/PID caps and the digest-pinned, no-network,
read-only-root, non-root, no-capabilities envelope are identical in semantics to
the reference (`sandbox.py` baseline). The one gap that process-level
`sealed-proc` could not close — a hard memory cap — is closed here by
`mem_limit`/`memswap_limit` (cgroup).

## Layout

```
src/worker_eval/
  config.py      envelope from environment (hardened flags)
  sandbox.py     build_container_kwargs + execute (fixed-slot) + pull-by-digest
  contract.py    wire contract (BSD-3, from the reference)
  inputs.py      index.json parsing (BSD-3)
  predictions.py output validation (BSD-3)
  failures.py    failure taxonomy + egress signatures (BSD-3)
  profiles/
    seccomp-oci.json   deny-by-default seccomp
    apparmor-oci       custom AppArmor profile
tests/
  test_sandbox_hardening.py   asserts the exact kwargs + profile content (no Docker)
```

## Test

```bash
uv run pytest -q          # unit tests run anywhere (no daemon needed)
```

Integration tests against a real daemon are documented but live with the
reference task's `trackA/` suite; they build adversarial images and are skipped
loudly when no daemon is present — a control with no test must look untested,
never quietly pass.
