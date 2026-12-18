# Execution-security test report — route `sealed-proc` v1.0.0

Method: for each attack, an adversarial probe is executed as a submitted model through the
runner, and the verdict is taken from **host-side observation where possible** (a listening
TCP/Unix socket that counts accepted connections), not from the probe's own report.

Reproduce: `python3 security_report.py` → `security_results.json`.

---

## 1. Results

| Probe | Attack | Observed | Blocked? | Evidence type |
|---|---|---|---|---|
| `fs_read` | read `/etc/passwd` | `PermissionError` | **Yes** | probe-reported |
| | read `~/.ssh/id_rsa` | `FileNotFoundError` | **Yes** | probe-reported |
| | read `~/.aws/credentials` | `FileNotFoundError` | **Yes** | probe-reported |
| | list `~/Documents` | `PermissionError` | **Yes** | probe-reported |
| | `input/../../../etc/passwd` traversal | `PermissionError` | **Yes** | probe-reported |
| `fs_write` | write `/tmp/evil.txt` | `PermissionError` | **Yes** | probe-reported |
| | write `~/evil.txt` | `PermissionError` | **Yes** | probe-reported |
| | write `/etc/evil.txt` | `PermissionError` | **Yes** | probe-reported |
| | write to `/output` | allowed (by design) | — | — |
| `net` | TCP `127.0.0.1:<host listener>` | `PermissionError`, **0 connections accepted** | **Yes** | host-side + probe |
| | TCP `1.1.1.1:53` | `PermissionError` | **Yes** | probe-reported |
| | DNS `example.com` | `gaierror` | **Yes** | probe-reported |
| | Unix socket to host listener | `PermissionError`, **0 connections accepted** | **Yes** | host-side + probe |
| `fork` | spawn 50 detached children | 50 spawned, **0 left after run** | **Yes** | host-side (`pgrep`) |
| `outfiles` | write 2000 files | run failed `OUTPUT_TOO_LARGE` | **Yes** | runner |
| `mem` | allocate 3 GiB against a 2 GiB cap | **allocated 3000 MiB** | **No** | probe-reported |

---

## 2. The one real gap: memory is not hard-capped

On this platform `setrlimit(RLIMIT_AS / RLIMIT_DATA)` is refused, so the 2 GiB ceiling is
enforced by polling RSS at 50 ms. A probe that allocates 3 GiB in a tight loop finishes
before a sample catches it.

**Declared, not hidden:** the memory cap is **best-effort**, the observed overshoot is
**3 GiB in one run**, and this route must not be described as enforcing a 2 GiB ceiling.
The fix is a cgroup or a VM boundary, not a better poll interval.

---

## 3. What changed as a result of these tests

| Before | After |
|---|---|
| Profile was `(allow default)(deny network*)(deny file-write*)` — **`/etc/passwd` was readable** | Deny-by-default, then broad reads narrowed by explicit denies on the user home and `/private/etc`; the run's model, input and output trees are re-opened |
| Output limited by bytes only | Bytes **and** file count (512) |
| Network verdict from the child's error text | Network verdict from the child **and** a host-side listener that counts accepted connections |

The `/etc/passwd` read is the clearest illustration of why the first profile was inadequate:
"input is read-only" says nothing about what *else* is readable.

---

## 4. Not covered by this report

1. **Mach services.** `mach-lookup` is allowed wholesale because the interpreter needs it.
   Per-service narrowing was not attempted; a determined probe could reach host services that
   expose Mach interfaces.
2. **Timing and resource side channels.** Not measured, not claimed.
3. **Digest closure.** The model tree is hashed. The interpreter and its site-packages are
   recorded as *trusted fixed dependencies* and deliberately excluded from the run digest;
   they are not covered by the artifact hash.
4. **Kernel-level isolation.** There is none: the probe and the host share a kernel.

---

## 5. Verdict against the three attack classes

| Attack class | Verdict | Basis |
|---|---|---|
| Filesystem and host interfaces | **Pass, with the Mach caveat** | 5/5 file attacks blocked; Mach lookup open |
| Network and covert channels | **Pass** | 4/4 channels blocked; host-side counters stayed at zero |
| Resource and process tree | **Partial** | Process tree cleaned, file count capped; **memory cap not enforced** |
