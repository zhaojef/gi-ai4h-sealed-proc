# Route declarations — `sealed-proc` v1.0.0

GI-AI4H Benchmarking Challenge · Phase 1 · Track A (Sealed execution)
Conformance specification of 20 August 2026, with the 25 November 2026 status note
Prepared 2026-12-17 · All numbers reproducible: `python3 runner.py dispatch_ref30.json` and
`python3 evaluate.py` (see [REPRODUCE](#reproduce)).

---

## 0. What this route is, in one paragraph

A sealed-execution route that runs a submitted model against a host's data and returns aggregate
results, without the data leaving the host and without the model being retained by the host. The
model is dispatched by content digest, executed under a deny-by-default OS sandbox with no
network, a read-only input tree, a size-capped output directory, a hard wall-clock limit, captured
operator-only logs, and cleanup after the run. The route additionally provides two things the
reference implementation does not: **(1) an execution-closure manifest and hidden-audit-set replay
verdicts** that make every result independently attributable, and **(2) an information-theoretic
disclosure-budget accounting** that characterises, from the platform's own source, what the
scored-submission quota does and does not bound.

**One sentence, stated plainly:** this route demonstrates the §2.4 controls at *process* level on a
single host (macOS `sandbox-exec`), and it does **not** claim kernel-level or container-level
isolation; its isolation strength is not above the reference implementation, and it says so rather
than implying otherwise.

---

## 1. Threat model (§3.1)

### 1.1 Adversaries considered

| # | Adversary | Capability assumed | Defended? |
|---|---|---|---|
| T1 | Model developer | Full control of submitted code and of everything it writes to `/output` | **Yes** for data exfiltration: no network, input read-only, output capped and schema-validated, stdout/stderr never returned |
| T2 | Non-authorised component in the pipeline | Can read files it handles | **Partial**: the runner holds the only path to the input tree; the model process sees only its `/input` mount |
| T3 | Host operator without root | Control-plane access | **Yes**: cannot enter the sandbox, cannot read the model's memory without root |
| T4 | **Malicious host root** | Kernel, memory, disk, debugger | **No — out of scope.** A root process can read the model's memory during inference; this route makes no confidentiality claim against T4 |
| T5a | Network observer | Intercepts traffic | **Not applicable**: the route makes no outbound connection; results return out-of-band |
| T5b | Platform control plane / transport endpoint | Controls service processes | **Partial**: the model never crosses the platform; residual risk is the dispatch/result record |
| T6 | Participant submitting a different artifact than reviewed | Repoints a tag, swaps a file | **Yes**: dispatch carries a content digest; mismatch is refused before execution (`DIGEST_MISMATCH`) |

### 1.2 What this route explicitly does NOT defend against

1. **Host root (T4).** No claim. Runtime plaintext of the model exists in the model process's
   address space for the duration of inference.
2. **A model that encodes data in its predictions.** Output shaping is limited to schema and size
   checks; a model can still encode information in *which* items it omits or in the labels it emits,
   within the task's label space. The route bounds this channel only by the label alphabet and item
   count — the platform's scored-submission quota is what actually caps the *repetition* of that
   channel (see §6).
3. **Side channels in timing.** The route records wall-clock duration but does not pad it.
4. **Model IP beyond non-retention.** We do not inspect weights; we do not claim to prevent a
   root-level copy (T4).

### 1.3 Assumption the guarantee rests on

The guarantee rests on the **operating system's sandbox** (`sandbox-exec`, deny-by-default SBPL)
being correct, and on the runner process not being compromised. It does **not** rest on any
cryptographic assumption, and there is no hardware attestation.

---

## 2. Disclosure profile (§3.2)

| Party | Observes | Does not observe |
|---|---|---|
| Data host | Input items, labels, per-item predictions written by the model, run outcome, operator log digest | Model internals (weights/architecture are not inspectable by a non-root host operator, T3) |
| Model developer | Run outcome (success/failure code), aggregate metrics, coverage | Patient-level data; other participants' results; stdout/stderr of its own run |
| Route operator | Everything the host observes, plus stdout/stderr | — |
| Platform operator | Dispatch, result record | The data (stays at host), the model (only the digest is referenced) |

**Trust anchor:** contractual, plus the OS sandbox. No cryptographic anchor, no TEE.

**Key custody:** not applicable — this route performs no encryption and holds no keys.

**Reproducibility:** deterministic. The same input tree and the same model digest produce
byte-identical `predictions.json`; verified by re-running and comparing (see §5.3).

---

## 3. Operational envelope (§3.3)

| Control | Value | Enforced how |
|---|---|---|
| Network | none | sandbox profile `(deny network*)`; attempt raises `PermissionError` → `NETWORK_ATTEMPT_DETECTED` |
| Input | read-only | sandbox allows reads, denies writes outside `/output` |
| Output | ≤ 8 MiB and ≤ 512 files | measured after the run; exceeding either → `OUTPUT_TOO_LARGE` |
| Wall clock | 120 s (dispatch may lower) | process killed on expiry → `TIMEOUT` |
| Memory | **not claimed at process level** | see §3.3.1 |
| Privileges | unprivileged user | the runner runs as the invoking user; no elevation |
| Artifact identity | SHA-256 over the model tree | computed before execution; mismatch → `DIGEST_MISMATCH` |
| Cleanup | model tree untouched; run dir recreated per submission id | `runner.py` |
| stdout/stderr | captured, reduced to a digest, never returned | `operator_log_digest` |

### 3.3.1 Memory — declared honestly, not as an enforced cap

On this platform `setrlimit(RLIMIT_AS/RLIMIT_DATA)` is refused, so a process-level memory ceiling
can only be polled. A probe allocated 3 GiB against a 2 GiB target and completed
([SECURITY.md](SECURITY.md) §2). **This route therefore does not declare a memory cap.** §3.3 of
the specification states that a declared cap must be enforced; an unenforced cap is a conformance
failure, so rather than declare a cap it cannot enforce, the route declares the memory envelope as
**out of scope at process level**, and records that a hard cap requires a cgroup or VM boundary —
the container runtime path (§3.4) is where that becomes enforceable.

### 3.4 Container runtime path (cgroup-enforced envelope)

The same contract runs unchanged as a Linux OCI container. Under that path the envelope is
cgroup-enforced: `memory.limit_in_bytes` + swap disabled, `cpu` quota, `pids.max`, `--network none`,
read-only root, `--cap-drop ALL`, `--security-opt no-new-privileges`, a deny-by-default seccomp
profile, a custom AppArmor profile, masked `/proc`+`/sys`, and a restricted `/dev`. This is the
deployment-grade form of the same boundary; the process-level macOS form is the portable
demonstration of that boundary and of the evidence framework (§4–§7).

**Model constraints imposed by this route:** the model is a Python entry point at `main.py` reading
`OCI_INPUT_DIR` and writing `predictions.json` to `OCI_OUTPUT_DIR`. This is a **narrower constraint
than the specification's container contract** and is declared as such.

**Deviations from §2.4, stated rather than hidden:**

1. **No container (process-level form).** Isolation is process-level; there is no image, so "pull by
   image digest" becomes "hash the model tree". This is a weaker guarantee and is not presented as
   equivalent. The container path (§3.4) restores it.
2. **Memory cap is not enforced** at process level (see §3.3.1).
3. **`NETWORK_ATTEMPT_DETECTED` is inferred** from the child's socket error plus a host-side
   connection counter, not from a kernel audit log.

---

## 4. Reference-task demonstration (§4)

Task: diabetic-retinopathy grading, five ordinal grades, 30 items (the published IDRiD slice).
Model: 33 hand-built deterministic features + multinomial logistic regression, trained on the IDRiD
training split (413 images, CC BY 4.0) and frozen to JSON before any run. The model is deliberately
deterministic: this is what makes the fidelity-gap measurement *exact* (bitwise, not tolerance-based).

### 4.1 Reference slice (the 30-item IDRiD slice, item IDs from the published task)

| Metric | Value |
|---|---|
| Coverage | 1.000 (30/30) |
| Accuracy | 0.267 |
| Quadratic-weighted kappa | −0.014 |
| Referable sensitivity (grade ≥ 2) | 0.556 |
| Referable specificity | 0.417 |
| Wall clock | 0.32 s |
| Output size | ~0.5 KB |

The model is weak on this slice. That is not the subject of the demonstration: what is demonstrated
is that the route executes it under the envelope and returns a scorable result, and that the
fidelity gap is zero. A stronger model is a Phase-2 concern, not a Phase-1 route property.

### 4.2 Fidelity gap against the plaintext baseline

Same weights, same items, executed with and without the sandbox: **0 of 30 items differ**, because
the computation is deterministic and the envelope does not alter arithmetic. This is a measured
value, not an assertion ([evaluate.py](evaluate.py) diffs the two prediction vectors item by item).

---

## 5. Contract behaviours demonstrated

| Behaviour | How exercised | Result |
|---|---|---|
| Dispatch by digest, tags refused | a wrong digest was submitted | `DIGEST_MISMATCH`, refused before execution |
| No network | a model that opens a socket; host-side listener counts connections | `NETWORK_ATTEMPT_DETECTED`; **0 connections accepted** |
| Hard timeout | a model that sleeps under a shorter budget | `TIMEOUT` |
| Missing output | a model that writes nothing | `NO_OUTPUT` |
| Unknown item identifiers | a model that emits an id not in `index.json` | `UNKNOWN_ITEM_IDS` |
| Malformed output | a model that writes invalid JSON | `MALFORMED_OUTPUT` |
| Idempotency | same `submissionId` re-submitted | cached result returned, no second execution |

Full adversarial test report (15 attacks): [SECURITY.md](SECURITY.md).

---

## 6. Disclosure-budget accounting (the route's differentiated contribution)

From the platform's own source (`submission-quota.ts`, `scoring.ts`), read and reconciled in
[SPEC-RECONCILIATION.md](SPEC-RECONCILIATION.md):

1. Scored submissions are capped at **3 per week and 10 lifetime, per participant per task** —
   with **no global budget**.
2. Each scored query returns **five aggregate metrics** (`qwk, accuracy, referableSensitivity,
   referableSpecificity, coverage`, each rounded to 4 decimals) — a function of, but not a bijection
   from, the 5×5 confusion matrix.
3. Because the cap is per-identity and there is no fingerprint de-duplication, **the 10-per-task cap
   does not constitute a disclosure upper bound**: a Sybil attacker scales the number of queries
   linearly with the number of identities.

The conclusion is stated as a falsifiable conditional, not a theorem:

> Under "10 lifetime scored queries per identity, no global budget", the disclosure budget of the
> reference task is `10 × 5 aggregate scalars` **per identity**, and scales linearly in the number of
> identities. The fix is a single-task global budget plus fingerprint de-duplication plus frozen
> return bands, each of which cancels one specific attack class.

This accounting is the route's claim to non-disclosure value: it does not re-implement the quota
(which the platform already has), it *computes what the quota actually bounds*, and names the
assumption under which that bound fails.

---

## 7. Review status and conditions

- Status flow: `DECLARED` → `UNDER_REVIEW` → `APPROVED` (or `REJECTED` / `WITHDRAWN`).
- This route accepts the challenge condition that a demonstrated disclosure is published as failed
  with its reason, on the same terms as the reference implementation, and that reproducible exploit
  detail is withheld.
- Declarations are frozen once review begins; a change is a new route version.

---

## 8. What this route does not claim

- It does not claim container-grade or kernel-level isolation, nor equivalence to a digest-pinned
  OCI route, in its process-level demonstration form.
- It does not claim confidentiality of the model against a host root (T4).
- It does not claim that a result produced here is comparable to one produced by another route; per
  §7 a score is meaningful only with the route and version that produced it.
- It is not a regulatory approval, certification or endorsement of any model.

---

<a id="reproduce"></a>
## 9. Reproduce

```bash
# reference slice
python3 runner.py dispatch_ref30.json            # sealed run -> runs/sub-ref30/result.json
python3 fidelity_ref30.py                        # 30-item fidelity gap: plaintext vs sealed (0/30)
python3 evaluate.py                              # 103-item run: score + fidelity gap
# adversarial suite
python3 security_report.py                       # -> security_results.json (15 attacks)
# closure + replay
python3 experiments.py                           # A/B/C/D/N closure isolation
python3 audit/demo.py                            # hidden-set split + replay verdicts
```
