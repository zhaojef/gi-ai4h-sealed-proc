# sealed-proc — GI-AI4H Benchmarking Challenge · Phase 1 · Track A

A **sealed-execution** evaluation route: run a submitted model against a host's
data under a deny-by-default OS sandbox, return aggregate results only, and bind
every result to a reproducible execution closure plus a hidden-audit-set replay
verdict.

- Route id: `sealed-proc` · version `1.0.0`
- Challenge: GI-AI4H Benchmarking Challenge (ITU / WHO / WIPO), Phase 1 / Track A

## What is in this repository

| Path | What it is |
|---|---|
| [`DECLARATIONS.md`](DECLARATIONS.md) | The three declarations (threat model / disclosure profile / operational envelope) |
| [`SPEC-RECONCILIATION.md`](SPEC-RECONCILIATION.md) | Spec + reference-implementation reconciliation, and the disclosure-budget accounting |
| [`sealed-proc/`](sealed-proc) | The runnable sealed-execution route (runner, adversarial suite, execution closure, hidden-audit replay) |
| [`oci-sealed-eval/`](oci-sealed-eval) | The container runtime path (cgroup-enforced envelope + custom seccomp/AppArmor/gVisor) |

## Reproduce (process-level demonstration, macOS/Linux, Python ≥ 3.10)

```bash
cd sealed-proc
python3 runner.py dispatch_ref30.json     # sealed run over the 30-item reference slice
python3 fidelity_ref30.py                 # fidelity gap: plaintext vs sealed (0/30)
python3 security_report.py                # 15 adversarial probes, host-side evidence
python3 experiments.py                    # execution-closure isolation (A/B/C/D/N)
python3 audit/demo.py                     # hidden-audit-set split + replay verdicts
```

Requirements: `numpy`, `scikit-learn`, `Pillow`. The reference-task images
(IDRiD, CC BY 4.0) are public and are not vendored here; obtain them from the
IDRiD distribution and place them in `sealed-proc/task30/input/`.

## Container runtime path

```bash
cd oci-sealed-eval
uv run pytest -q                          # asserts the hardened envelope (no daemon needed)
```

## Honest boundaries

The demonstrated form is **process-level** (macOS `sandbox-exec`), not
container-level, and does not claim kernel-level isolation. A container path
with a cgroup-enforced envelope is specified in `oci-sealed-eval/`. The memory
cap is not enforced at process level (a process-level ceiling cannot be enforced
on this platform); the container path enforces it via cgroups. See
`DECLARATIONS.md` §3.3–3.4 and `sealed-proc/SECURITY.md`.

## License / attribution

The `sealed-proc` runner and model are original. `oci-sealed-eval` adapts the
GI-AI4H `oci-platform` reference implementation (`apps/worker-eval`,
BSD-3-Clause, © 2026 Global Initiative on AI for Health) — see
[`oci-sealed-eval/NOTICE`](oci-sealed-eval/NOTICE). The IDRiD dataset is CC BY
4.0 (Porwal et al., *Data* 3(3):25, 2018, doi:10.3390/data3030025).
