# `sealed-proc` — Track A sealed-execution route

GI-AI4H Benchmarking Challenge · Phase 1 · Track A (Sealed execution)
Route id `sealed-proc` · version `1.0.0`

A sealed-execution evaluation route: execute a submitted model against a host's data under a
deny-by-default OS sandbox, return aggregate results only, and bind every result to a reproducible
execution closure plus a hidden-audit-set replay verdict.

**This directory is the runnable implementation.** The three declarations are in
[DECLARATIONS.md](DECLARATIONS.md); the evidence that reconciles them with the current specification
and reference implementation is in [SPEC-RECONCILIATION.md](SPEC-RECONCILIATION.md).

---

## What is where

| Path | What it is |
|---|---|
| `runner.py` | The sealed runner: dispatch → digest check → sandboxed run → validate → result (idempotent) |
| `DECLARATIONS.md` | The three declarations (threat model / disclosure profile / operational envelope) — the submission document |
| `SPEC-RECONCILIATION.md` | Evidence base: spec + reference-implementation line-by-line reconciliation, and the disclosure-budget accounting |
| `SECURITY.md` | Adversarial test report (15 attacks, host-side evidence) |
| `CLOSURE.md` | Execution-closure manifest: 5 layers, 3 dependency classes, acceptance tests |
| `REPLAY.md` | Hidden audit set (61/42) + replay verdicts (LIKE_FOR_LIKE / DIVERGED / NOT_COMPARABLE) |
| `model/` | The participant model (deterministic 33-feature logistic regression) |
| `task30/` | The 30-item reference slice (`idrid-dr-grading`) with `index.json` |
| `task/` | The 103-item IDRiD grading test split (extended run) |
| `probes/` | Adversarial probes (fs_read, fs_write, net, fork, mem, outfiles) |
| `variants/` | Failure-path variants (net, badjson, noout, unknown, sleep, rt, modelA/B) |
| `audit/` | Hidden-set controller, split, ledger, demo |
| `closure.py`, `evaluate.py`, `experiments.py`, `security_report.py`, `train.py`, `feat.py`, `tests.py` | Supporting code (closure build, scoring, isolation experiments, adversarial suite, training, features, unit tests) |

## Reproduce

Requires Python 3.10+ with `numpy`, `scikit-learn`, `Pillow`.

```bash
# reference slice — sealed run over the 30 items, then score + fidelity gap
python3 runner.py dispatch_ref30.json        # -> runs/sub-ref30/result.json (succeeded, closure, coverage 1.0)
python3 evaluate.py                          # scores the 103-item run + bitwise fidelity gap vs plaintext

# adversarial suite — 15 attacks, host-side counters
python3 security_report.py                   # -> security_results.json

# closure isolation — A/B/C/D/N experiments
python3 experiments.py

# hidden audit set + replay
python3 audit/demo.py
```

## Known boundaries (stated, not hidden)

1. **Process-level, not container-level.** The demonstrated form runs the model as a child process
   under macOS `sandbox-exec`; it does not claim container- or kernel-level isolation. A container
   runtime path with a cgroup-enforced envelope is specified in `DECLARATIONS.md` §3.4.
2. **Memory cap is not enforced at process level** — a process-level ceiling cannot be enforced on
   this platform (a probe allocated 3 GiB against a 2 GiB target). The route therefore does **not**
   declare a memory cap; see `SECURITY.md` §2 and `DECLARATIONS.md` §3.3.1.
3. **`NETWORK_ATTEMPT_DETECTED` is inferred** from the child's socket error plus a host-side
   connection counter, not from a kernel audit log.

## License / attribution

The runner and model are original to this repository. The reference implementation studied is the
GI-AI4H `oci-platform` (`apps/worker-eval`), BSD-3-Clause, © 2026 Global Initiative on AI for
Health; it is used for reconciliation, not copied. The IDRiD dataset is CC BY 4.0
(Porwal et al., *Data* 3(3):25, 2018, doi:10.3390/data3030025).
