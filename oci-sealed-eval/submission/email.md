# 提交邮件草稿（给 Marc Lecoultre, WG-Data）

**收件人**：marc.lecoultre@itu.int
**主题**：GI-AI4H Benchmarking Challenge — Phase 1 / Track A solution submission: `sealed-proc`
**发件人**：[你的名字 + 机构] · [你的邮箱]
**发送时间**：**立刻**（Phase 1 截止 2026-12-18 23:59 UTC；建议先发声明草稿换取非正式审阅，见 FAQ）

---

Dear Marc,

We are submitting a Phase 1 / Track A sealed-execution solution for the GI-AI4H Benchmarking
Challenge, under the route id **`sealed-proc`** (route version **1.0.0**).

**The three declarations** (threat model, disclosure profile, operational envelope) are attached and
also reproduced below. They are written against the conformance specification of 20 August 2026 and
its 25 November 2026 status note.

**Runnable implementation**: <https://github.com/你的账号/oci-sealed-proc>  (the repository contains
the runner, the reference-task demonstration, the adversarial test suite, the execution-closure
manifest, and the hidden-audit-set replay controller — all reproducible per the README).

**What the route does, in one paragraph.** It executes a submitted model against a host's data under
a deny-by-default OS sandbox (no network, read-only input, size-capped output, hard timeout,
operator-only logs, cleanup after the run) and returns aggregate results only. The model is
dispatched by content digest; tags are refused.

**Two things we would flag for review, which are also where the route differs from the reference
implementation:**

1. *Execution closure + hidden audit set + replay verdicts.* Every result is bound to five layer
   digests (model, preprocessing, runtime, evaluator, environment), and a hidden held-out audit set
   distinguishes "like-for-like reproduction", "diverged", and "not comparable" — so a behavioural
   difference is attributed to its cause rather than assumed.
2. *Disclosure-budget accounting.* From the platform's own `submission-quota.ts` and `scoring.ts`,
   the scored quota is 3/week and 10/lifetime **per participant per task, with no global budget**;
   each query returns five aggregate scalars. We conclude (as a falsifiable conditional, not a
   theorem) that the 10-per-task cap does not by itself bound disclosure of the hidden labels, because
   it scales linearly under identity Sybil. The fix — a single-task global budget, fingerprint
   de-duplication, and frozen return bands — is stated, each cancelling one attack class.

**Demonstration on the reference task** (`idrid-dr-grading`, 30 items): coverage 1.000, accuracy
0.267, QWK −0.014, referable sensitivity 0.556, referable specificity 0.417, and a **measured
fidelity gap of 0** (deterministic model, byte-identical predictions with and without the sandbox).
The model is deliberately simple and deterministic; it is the substrate of the demonstration, not
the subject, and a stronger model is a Phase-2 matter.

**Honesty on boundaries.** The demonstrated form is process-level (macOS `sandbox-exec`), not
container-level, and does not claim kernel-level isolation; a container runtime path with a
cgroup-enforced envelope is specified in the declarations. We would rather state this boundary than
have it discovered in review.

We would welcome the informal draft read described in the FAQ before the window closes, and are
happy to provide anything further the review needs.

Best regards,
[你的名字] · [机构] · [联系方式]

---

## 附：三份声明（正文已在上方 DECLARATIONS.md，此处为邮件正文版本——可直接粘贴）

### 1. Threat model
Defends against: (T1) a model developer exfiltrating data — no network, read-only input,
schema/size-validated output, operator-only logs; (T2/T3) unauthorised pipeline components and
non-root host operators — the runner holds the only path to the input tree; (T6) artifact
substitution — content digest enforced before execution. **Explicitly not defended against** (and
named): a malicious host root reading the model's runtime memory (T4); a model encoding data into
its predictions (bounded only by the label alphabet and the platform's scored-submission quota);
timing side channels. Trust anchor: the OS sandbox being correct and the runner being
uncompromised — no cryptographic assumption, no hardware attestation.

### 2. Disclosure profile
Data host observes items, labels, per-item predictions and run outcome; model developer observes
only run outcome + aggregate metrics + coverage; route operator observes the above plus
stdout/stderr (which are reduced to a digest and never returned to the participant); platform
operator observes dispatch + result record only. Key custody: none (no encryption, no keys).
Reproducibility: deterministic — same model digest + same input → byte-identical predictions.

### 3. Operational envelope
Network none; input read-only; output ≤ 8 MiB and ≤ 512 files; wall clock 120 s; unprivileged
user; artifact identity SHA-256 over the model tree; cleanup after run; stdout/stderr captured and
never returned. Memory cap is **not declared at process level** (a process-level ceiling cannot be
enforced on this platform; the container path enforces it via cgroups). Model constraint: a Python
entry point reading `OCI_INPUT_DIR` and writing `predictions.json` to `OCI_OUTPUT_DIR`.
Fidelity gap: **0**, measured.

---

## 发送前检查清单

- [ ] 把 `trackA/` 推到 GitHub（或任何可达 URL），填上真实 repo 链接
- [ ] 填发件人（你的名字/机构/邮箱）
- [ ] 确认没有把患者级数据或标签上传到公开 repo（标签在 `labels.csv`，属公开 IDRiD，但为稳妥可放进 `.gitignore` 或私有说明）
- [ ] 若想先换审阅意见，今天就发（FAQ 明说"越早发越好，非正式读不计入评审"）
