# Execution Closure Manifest — specification and acceptance tests

Schema `oci-execution-closure/0.1`. Implementation: [closure.py](closure.py). Tests:
[experiments.py](experiments.py). Every run now carries its closure digest in `result.json`.

---

## 1. Why this exists

The model digest answers *which weights*. It does not answer *what executed them*: the
preprocessing code, the interpreter, the modules actually imported, the dynamic libraries
actually mapped, the runner that parsed the output, the sandbox profile in force.

Two runs with identical model digests can differ because any of those changed. Without a
closure, a behavioural difference cannot be attributed — which is the same failure mode the
audit product exists to fix, one level down.

---

## 2. Five layers

| Layer | Covers | Hashed how |
|---|---|---|
| `model` | weights, model config, model entry point (**excluding** `feat.py`) | tree hash over the model directory |
| `preprocessing` | image decode, resize, normalisation, colour handling (`feat.py`) | file hash |
| `runtime` | Python version, interpreter executable, every imported module file, every mapped dylib | file hashes + dylib UUIDs |
| `evaluator` | `runner.py`, `evaluate.py`, task `index.json` | file hashes |
| `environment` | OS build, architecture, the SBPL profile text | version + profile hash |

Rationale for splitting `model` and `preprocessing`: the preprocessing script lives inside the
model directory, and a change to it is *not* a change of weights. Hashing them together would
destroy exactly the distinction the audit needs.

### How the runtime layer is measured, not assumed

A child process is started with `DYLD_PRINT_LIBRARIES=1`, importing the same modules the model
imports. From it we take:

- the interpreter version and executable hash;
- **every imported module file** whose path exists (96 files in this environment), hashed;
- **every dynamic library actually mapped** (629 in this environment), identified by
  `path@UUID` as reported by dyld.

Recording what was *loaded* — rather than scanning a directory — is the point. A library being
present on disk says nothing about whether the process used it.

---

## 3. Three dependency classes

| Class | Members | Meaning |
|---|---|---|
| **Measured** | model, preprocessing, runtime, evaluator | identity computed at run time, changes are attributable |
| **Trusted platform** | OS build, CPU architecture | recorded, not verified by us; assumed honest |
| **Unresolved** | Mach services reachable by the interpreter; kernel and hardware identity; the memory ceiling (polled, not enforced) | **explicitly listed, not silently folded into the measured class** |

The third class is the one that must not be defaulted into the first. `SECURITY.md` §4 lists the
same items from the attack side.

---

## 4. Acceptance tests

Each experiment changes exactly one thing and rebuilds the closure.

| Experiment | Change | Layers whose digest changed | Verdict |
|---|---|---|---|
| A | one weight coefficient +0.001 | `model` | ✅ isolated |
| B | preprocessing resize 64→63 px | `preprocessing` | ✅ isolated |
| C | an extra module shadowed via `PYTHONPATH` | `runtime` | ✅ isolated |
| D | one line appended to the SBPL profile | `environment` | ✅ isolated |
| N (control) | an unrelated log file written; 0.2 s elapsed | **none** | ✅ stable |

Reproduce: `python3 experiments.py`.

A determinism check was required to get here: the first version hashed dyld's `<UUID>` field
including the process id, so every run produced a different runtime digest. Fixed by parsing
the bracketed UUID only. The control experiment is what caught it — which is the argument for
having a control at all.

---

## 5. Reading a mismatch

| Layers that differ | Attribution |
|---|---|
| `model` only | different weights or model code |
| `preprocessing` only | same weights, different input handling |
| `runtime` only | same artifacts, different interpreter/dependency set |
| `evaluator` only | same model, different scoring or runner |
| `environment` only | same artifacts, different sandbox or OS |
| any combination | the run is **not** a like-for-like replay; a behavioural difference cannot be attributed to the model |

**Result binding:** `result.json` carries `closure.digest` and the five layer digests. A result
whose closure differs from the one recorded at baseline is marked as not comparable, not as a
change in the model.

---

## 6. Known limits

1. **The trusted-platform layer is recorded, not attested.** OS build and architecture are read
   from `platform`; a host that lies about them is not detected.
2. **dylib UUIDs are stable on this machine across runs**, but an OS update changes them
   wholesale. That is correct behaviour (the platform *did* change) but will make old closures
   incomparable — a re-baseline is required after platform updates.
3. **The interpreter executable is hashed, but the loader is not.** `dyld` itself is outside the
   closure.
4. **Mach services** reachable by the interpreter are not enumerated per-service.
5. **The memory ceiling** is polled, not enforced (see `SECURITY.md` §2); it is listed under
   unresolved rather than measured.
