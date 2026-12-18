# Hardened Sealed Execution — Route Declarations

**Route**: `sealed-exec-hardened` · **Route version**: `v1`
**Challenge**: GI-AI4H Benchmarking Challenge · Phase 1 · Track A (Sealed execution)
**Author**: [to be filled by submitter] · **Contact**: [to be filled by submitter]
**Draft for partner review** — these declarations are frozen once review begins.

---

This document is the participant-facing statement of the three declarations every
route version must file under the
[conformance specification](https://github.com/FG-AI4H/oci-platform/blob/main/docs/challenge/conformance-specification.md)
(§3): the **threat model**, the **disclosure profile**, and the **operational
envelope**. They are written to be read *against* the reference implementation
(`worker-eval`, BSD-3-Clause), which this route builds on and hardens. Where this
route is stronger than the reference, the mechanism is named; where it shares a
boundary with the reference, the boundary is named rather than hidden.

---

## 1. Threat model

The method is **model-to-data sealed execution**: the model is packaged as an OCI
container, pulled by digest, and executed inside the host institution's own
environment against the host's data. Only aggregate metrics (or, on the reference
task, per-item integer labels returned to the platform for scoring) leave the run.
No model is trained, and no model update is exchanged.

Five parties are distinguishable. The table states, for each, what the method
defends against and — explicitly — what it does **not**.

### 1.1 Model developer — must not obtain the data

**Defended against** (the model cannot *read the data out* of the host):

- **No network.** The run executes with `network=none`; there is no interface, so
  the model cannot phone home. This is a namespace-level control, not a policy
  promise: the kernel provides no reachable route.
- **A single, validated output channel.** The only artefact the run may produce is
  `/output/predictions.json`, which must be a map of `itemId → integer label`,
  size-capped, shape-validated, and bounded to the task's class range. Missing
  items reduce coverage; unknown identifiers are a validation failure.
- **Operator-only logs.** Container `stdout`/`stderr` are captured host-side and
  are never returned to the participant and never enter the result payload. They
  are scanned for an egress signature and then discarded from the participant's
  view.
- **No persistent storage, no credentials, no metadata.** The container mounts
  exactly two paths — `/input` (read-only) and `/output` (writable, memory-backed,
  size-capped). Nothing else: no host socket, no device, no secret, no task
  metadata, no submission id, no callback URL.

**Not defended against — stated plainly:**

- **The label channel.** A model that can *compute* a function of the data it saw
  may encode information about that data into the integer labels it returns. A
  single integer per item is a narrow channel, but it is not zero. This is bounded
  at the **platform** level by the scored-submission quota (three per task per
  week), not by the runner; the runner cannot remove it without removing the
  evaluation itself.
- **Timing and resource side channels.** A model can modulate its own wall-clock
  duration or memory/CPU footprint to leak a small amount of information per run.
  This route offers an optional **fixed-slot** execution mode (§3.8) that pads
  every run to a fixed wall-clock slot to close the duration channel, and the
  platform quota bounds the repetition rate of the residual resource channel.

### 1.2 Data host — must not obtain the model

**Defended against:**

- **Digest-pinned, opaque delivery.** The model is referenced by image digest, and
  tags are refused. A digest cannot be silently repointed after review.
- **Ephemeral execution.** The container is run, its result collected, and the
  container removed and the image pruned immediately after the run — including on
  failure — so there is no retained copy the host can revisit later.
- **No introspection hooks.** The container runs non-root, with all capabilities
  dropped, `no-new-privileges`, a read-only root filesystem, a restricted `/dev`,
  and masked `/proc` and `/sys` — so the *container's own* view of the host is
  minimised. This protects the host from the model (see §1.3) and reduces the
  accidental-leak surface in both directions.

**Not defended against — stated plainly:**

- **A malicious data host with root on its own hardware.** Sealed execution's
  trust anchor is **contractual**, not cryptographic. A host that owns the machine
  running the model can, in principle, inspect the image layers it pulled, attach
  to the running container, or scrape its memory. No OS-level sandbox can prevent
  that from an adversary with kernel/root privileges on the *same* host. This
  route — like the reference implementation and every runc/Docker sealed-execution
  route — assumes the data host is **honest-but-curious**: it runs the sealed
  container as agreed and does not mount a deliberate introspection attack.
  Closing this boundary is what the encrypted-computation (Track B) and
  confidential-computing (Track C) routes are for, and we say so rather than
  claiming it.

### 1.3 Platform operator — must not obtain the data or the model

**Defended against** (by the model-to-data architecture, not by the runner alone):

- The platform operator never holds the data (it stays at the host) and never
  holds the model (it only sees the digest reference). On a host task the platform
  receives only the host-computed aggregate metrics; on the reference task it
  receives per-item labels for scoring, and it already holds the reference labels.

**Not defended against:**

- On the reference task the platform receives per-item labels, which are the
  legitimate scoring input — this is by design, and it is exactly the channel
  §1.1's label-channel discussion concerns.

### 1.4 Route provider — must not obtain the data or the model

- The runner executes on the host's (or, on the reference task, the platform's)
  machine, where the data already is. The route provider does not receive the run,
  the data, or the model. Its code never writes data or model content anywhere:
  participant output and host-side detail are classified into enumerated codes
  built from counts and durations, never from participant-authored text (§4 of the
  implementation).

### 1.5 Network observer

- In transit, the model image is protected by the registry's TLS. The data never
  crosses the network in this route. A network observer that breaks TLS for the
  registry could observe the model image (which is the model); that risk is TLS's,
  not this route's, and is stated as out of scope.

### 1.6 Explicit out-of-scope list

The following are **out of scope** for `sealed-exec-hardened/v1` and are named
rather than hidden, as the specification requires:

1. A malicious data host that introspects the running container or the pulled
   image (root/kernel on the host defeats OS isolation).
2. Kernel, hypervisor and container-runtime zero-day escapes.
3. Side-channel attacks from co-resident tenants on a multi-tenant host
   (cache timing, etc.).
4. The label channel and the resource side channel (bounded by the platform's
   scored-submission quota; the timing channel is optionally closed by fixed-slot
   execution).
5. Cryptographic guarantees of any kind. The trust anchor is contractual plus
   OS-level isolation; this route deliberately claims no cryptographic property.

The assumption the whole guarantee rests on: **the data host runs the sealed
container honestly and does not attach a debugger, exporter, or introspection
tool to it.**

---

## 2. Disclosure profile

What each party observes before, during and after a run.

| Party             | Before the run                                        | During the run                                          | After the run                                                        |
| ----------------- | ----------------------------------------------------- | ------------------------------------------------------- | -------------------------------------------------------------------- |
| **Data host**     | The image digest; the task's own data (it owns it).   | Container CPU/memory/disk usage; run duration.          | On a host task, the aggregate metrics it computes against its labels.|
| **Model developer**| Nothing.                                             | Nothing.                                                | Aggregate metrics for its own model. Never per-item outputs, never data, never logs. |
| **Platform operator**| Route registry, dispatch, image digest.            | Nothing about the run body.                             | On the reference task, per-item labels (to score); on a host task, the host-computed metrics. |
| **Route provider**| The declarations and the code it wrote.               | Nothing (the runner runs where the data is).            | Nothing.                                                            |
| **Network observer**| The model image in transit (TLS-protected).         | Nothing (the run is network-disabled).                  | Nothing.                                                            |

**Trust anchor.** Contractual — the data host's undertaking to run the sealed
container without introspection and (on a host task) to report its metric
honestly. This is reinforced, not replaced, by OS-level isolation (namespaces,
cgroups, seccomp, AppArmor, and optionally gVisor), which raises the cost and
visibility of accidental disclosure but is not a cryptographic guarantee.

**Keys and attestation.** There are none. No decryption keys, no attestation
roots, no hardware trust. This route deliberately holds no key material, which is
itself a disclosure property: there is no key to leak.

**Reproducibility.** A run is deterministic for a given image and input: the model
runs in plaintext, so the same weights on the same items produce the same labels.
A result is independently reproducible by re-running the same digest against the
same `/input`. The fixed-slot mode does not change predictions, only wall-clock
duration.

**What the host learns about the model even when everything holds.** The host
observes the model's runtime resource signature — CPU time, peak memory, run
duration, and (if it chooses to watch) container-level process activity. It also
knows the model's image size and layer count. It does **not** learn the weights,
the architecture in detail, or any prediction other than the aggregate metric.
This residual is accepted and declared.

---

## 3. Operational envelope

Every cap below is **enforced by the runner**, not merely documented. The
enforcement mechanism is named for each. All values are configuration, read from
the environment at startup; a deployment that weakens one is reported loudly at
startup and on every run rather than silently overridden.

### 3.1 Permitted operations

The model runs **unmodified** as an OCI container — any framework, any operator,
any architecture, arbitrary depth and precision. This is the defining advantage of
sealed execution over encrypted computation: there is **no** restriction to
polynomial activations, **no** maximum layer depth, **no** approximation of any
operation. The only obligations are the container contract (§3.9).

### 3.2 Arithmetic precision and fidelity

Full native precision (float32/bfloat16/float16/quantised, whatever the model
uses). No ciphertext, no noise, no polynomial approximation. Therefore:

> **Fidelity gap against a plaintext baseline = 0** (by construction: the model
> is the plaintext baseline). Measured, not assumed, on the reference task in the
> demonstration (§4 of the implementation).

### 3.3 Resource caps (enforced)

| Cap                            | Default          | Enforcement mechanism                                   |
| ------------------------------ | ---------------- | ------------------------------------------------------- |
| Network                        | `none`           | Network namespace (no interface exists)                 |
| Memory                         | 8 GiB            | cgroup `memory.limit_in_bytes` + swap disabled          |
| CPU                            | 4 cores          | cgroup `cpu` quota (`nano_cpus`)                        |
| Processes                      | 256              | cgroup `pids.max`                                       |
| Wall-clock                     | 1 h (clamped to dispatch `timeoutSec` and the platform ceiling) | hard `SIGKILL` at the deadline, checked each poll interval |
| `/output` size                 | 8 MiB            | per-run memory-backed tmpfs + size poll + kernel backstop |
| Participant log                 | 64 KiB           | json-file log driver with `max-size`/`max-file`         |
| Root filesystem                | read-only        | `--read-only`, with `/output` the sole writable path    |

### 3.4 Containment (enforced)

| Control                            | This route                                  | Reference implementation              |
| ---------------------------------- | ------------------------------------------- | ------------------------------------- |
| Runtime                            | `runc` (default) or **gVisor/`runsc`** (opt-in) | `runc` only                        |
| Syscall filter                     | **custom deny-by-default seccomp** allowlist | Docker default seccomp               |
| LSM                                | **custom AppArmor profile**                 | Docker default AppArmor              |
| Capabilities                       | `cap-drop ALL`                              | `cap-drop ALL`                        |
| Privilege escalation               | `no-new-privileges`                         | `no-new-privileges`                   |
| User                               | non-root (uid/gid 65534)                    | non-root (uid/gid 65534)              |
| `/dev`                             | **restricted to {null, zero, random, urandom, full}** | Docker default device set   |
| `/proc` / `/sys`                   | **masked read-only (dangerous paths removed)** | Docker default masking               |
| Digest pinning                     | required, tags refused, pulled digest verified | required, tags refused, verified      |
| Image-declared volumes             | rejected                                    | rejected                              |
| Image retention                    | pruned after run (success or failure)       | pruned after run                       |
| Host path/socket/device mounts     | none                                        | none                                   |

### 3.5 Why these additions matter (each is reviewable)

1. **Deny-by-default seccomp.** Docker's default profile blocks ~44 syscalls and
   leaves ~300 reachable. This route ships a profile that allows only the ~60
   syscalls a PyTorch/TensorFlow inference process demonstrably needs, and denies
   the rest by default. A new privilege-escalation primitive that first appears as
   an *unlisted* syscall is unreachable by construction, not by luck.
2. **Custom AppArmor.** Confines the container to read `/input`, write `/output`,
   and use its runtime libraries — denying `/proc/sys` writes, device access,
   ptrace, and mount, independently of the seccomp layer (defense in depth).
3. **`/proc` + `/sys` masking.** Removes `kcore`, `kallsyms`, `sysrq-trigger`,
   `/proc/sys` write paths and similar host-revealing files; keeps `cpuinfo` and
   `meminfo` (ML runtimes read them) — the residual disclosure (host CPU/memory
   model) is declared in §2.
4. **Restricted `/dev`.** Denies the pty/console devices (`/dev/tty`, `/dev/ptmx`,
   `/dev/console`) that are traditional container-escape vectors; a DR-grading
   model needs only the null/random family.
5. **gVisor (`runsc`), opt-in.** A user-space kernel that reduces the reachable
   syscall surface by roughly two orders of magnitude versus `runc` and removes
   the shared-kernel attack surface. It is opt-in because it requires `runsc` on
   the host; the route is correct under either runtime.

### 3.6 What a model developer must change

**Nothing about the model.** A developer must wrap their model in a container
that reads `/input`, reads `index.json` for item identifiers, and writes
`/output/predictions.json`. That is the same contract as the reference
implementation, so a model written for the reference runs unchanged here.

### 3.7 Measured cost

Sealed execution adds **no cryptographic overhead**. The run's cost is container
startup plus the model's own inference time and memory. Measured values for the
reference-task demonstration are recorded in
[`reference-task/README.md`](reference-task/README.md).

### 3.8 Fixed-slot execution (timing channel, optional)

`OCI_SANDBOX_WALL_CLOCK_SLOT_SEC` (default `0` = off). When set, the runner pads
every run to a fixed wall-clock slot so the run's *duration* carries no signal.
The trade-off — unused wall-clock time — is real and is why the default is off on
the fast reference task; on a host task where the timing channel matters it can be
switched on.

### 3.9 Container contract

Identical to the reference (§2.2 of the specification): read `/input` (read-only),
write `/output/predictions.json` as `{"predictions": {"<itemId>": <int in
[0, numClasses-1]>}}`, environment `OCI_INPUT_DIR` / `OCI_OUTPUT_DIR` only. At
most 100,000 items; unknown identifiers are a validation failure; missing items
are reduced coverage.

---

## 4. Status and review

- **Review status**: `DECLARED` (submission) → `UNDER_REVIEW` → `APPROVED`.
- This route accepts the challenge's condition that a demonstrated disclosure is
  published as failed with its reason, on the same terms as the reference
  implementation.
- Declarations are frozen once review begins; any change is a new route version.

---

*This route builds on the GI-AI4H `oci-platform` reference implementation
(`apps/worker-eval`, BSD-3-Clause, © 2026 Global Initiative on AI for Health).
Attribution and license are retained in the implementation.*
