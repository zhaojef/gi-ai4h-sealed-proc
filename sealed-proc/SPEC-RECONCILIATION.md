# 规范对账与披露预算核算 — `sealed-proc` 的差异化证据

本文件是 `DECLARATIONS.md` 的证据底座。它做两件事：(1) 把当前生效的
conformance specification、FAQ 与参考实现**逐条**对上，标出我们继承了哪些、新增了哪些、
以及哪些官方已经内置（避免重复建设）；(2) 给出参考平台的**披露预算信息论核算**——这是本
方案相对"再造一个沙箱"的差异化贡献，结论用源码可复核。

## 0. 证据来源（全部可在本机仓库内复核）

| 来源 | 位置 | 状态 |
|---|---|---|
| Conformance specification (2026-08-20) | `oci-platform/docs/challenge/conformance-specification.md` | 已读 |
| Participant FAQ | `oci-platform/docs/challenge/faq.md` | 已读 |
| 参考实现（密封执行 runner） | `oci-platform/apps/worker-eval/src/worker_eval/{sandbox,config,contract,inputs,predictions,failures,runner}.py` | 已读 |
| 计分配额 | `oci-platform/apps/api/src/modules/evaluation/submission-quota.ts` | 已读 |
| GRADING 评分 | `oci-platform/apps/api/src/modules/evaluation/{scoring,scoring-registry}.ts` | 已读 |
| 审计链 | `oci-platform/packages/audit/src/{hash,canonicalize,record,emitter,verify}.ts` | 已读 |

## 1. 参考实现已内置的控制（我们不再重复声明"首创"）

| 控制 | 参考实现位置 | 我们 |
|---|---|---|
| 按 digest 派发、拒 tag、校验 RepoDigests | `sandbox.py:preflight_digest/pull_by_digest/verify_pulled_digest` | 继承同等语义（进程级改为"模型树 SHA-256"） |
| 无网络 | `sandbox.py:network_mode="none"` | 继承（SBPL `deny network*`） |
| 只读根 + `/output` 唯一可写 | `sandbox.py:read_only` + volumes | 继承（SBPL 写白名单仅 `/output`） |
| 非 root + cap-drop ALL + no-new-privileges | `sandbox.py:user/cap_drop/security_opt` | 继承（非特权用户运行） |
| 内存/CPU/PID 上限 | `sandbox.py:mem_limit/memswap_limit/nano_cpus/pids_limit` | **进程级无法硬限内存**（见 §3 差距），容器路径才等价 |
| `/output` 限容 | `sandbox.py:directory_size` + tmpfs | 继承（8 MiB + 512 文件） |
| stdout/stderr 只给运营方 | `sandbox.py:_collect_logs` + `failures.py` | 继承（只留摘要，绝不回传） |
| 镜像清理 | `sandbox.py:prune_image/_remove_container` | 继承（模型树不修改，运行目录按 submission 重建） |
| egress 检测 | `failures.py:EGRESS_SIGNATURES` | 继承（宿主侧连接计数 + 子进程错误签名） |
| 提交配额 | `submission-quota.ts` | **见 §2，本方案的核心增量在此** |
| 审计链 | `packages/audit/` | 参考实现已内置；我们的增量是**执行闭包**（五层，含 runtime/依赖）与**重放判定** |

**结论**：在"沙箱隔离强度"上，进程级 `sandbox-exec` 不高于官方容器实现，我们不主张
"比官方更安全"。**本方案的差异化不在隔离强度，而在把官方已部署的控制"算清楚"**——即下一节。

## 2. 披露预算核算（差异化核心）

### 2.1 计分配额的**真实**维度（源码，非猜测）

`submission-quota.ts` 默认：`perWeek = 3`，`perTask = 10`，**范围 = 每身份每任务**
（"Two limits per participant per task"）。**没有全局上限**。

关键推论：

1. **无全局预算** → Sybil 攻击把终身查询数线性放大到 `N × 10`（`N` = 身份数）。因此
   "每身份 10 次"**不构成**对隐藏标签的披露上界，除非平台另行做身份绑定/指纹去重。
2. **PREDICTIONS + FAILED 免计费**（`SCORED_QUOTA_EXEMPT`）：格式被拒的提交不消耗配额，
   因为它在触碰标签前就被拒。这个免费路径**不产生**额外泄露（可复现：拒绝只依赖公开配置）。

### 2.2 每次计分查询返回什么（源码）

`scoring.ts:scoreSubmission` 对 GRADING 返回 **5 个实数**（各 4 位小数）：
`qwk, accuracy, referableSensitivity, referableSpecificity, coverage`。
它们都是 5×5 混淆矩阵的**函数**，但不是一一对应（5 个标量 < 25 个胞元）。

### 2.3 量化：10 次查询能还原多少

对 30 项隐藏标签，先验熵用 IDRiD 参考集 referable 患病率 `p≈0.6`（真实分布 18/30 referable）
估计为 `H ≈ 30 · H(0.6) ≈ 30 · 0.971 = 29.1 bit`。

每次查询返回 5 个 4 位小数标量。4 位小数在区分相邻整数标签时，每个指标的**分辨能力**有限：
混淆矩阵 25 个胞元被压缩成 5 个标量，且 `qwk` 是二次加权的（对相邻错分级"宽容"），
因此单次查询对 30 个逐项标签的**信息量远小于逐项反馈**。但这里我们不给出"每查询 2 bit"式的
乐观上界——因为 5 个连续实数（4 位小数）的信道**比二值分档更宽**，必须用查询次数来封顶，
而不是用单次返回值的信息量来封顶。

**可证伪的结论（写成条件句，不写定理）**：

> 在「每身份终身 10 次、无全局预算」的前提下，30 项隐藏标签的披露上界**不成立**——
> 一个 Sybil 攻击者用 `k` 个身份可得 `10k` 次查询，每查询 5 个聚合标量；
> 当 `k` 足够大时，混淆矩阵胞元可被逐步逼近。**因此该平台的披露预算
> = 每身份 10 次 × 5 标量，且乘性于身份数**，除非补上全局预算或指纹去重。

**修复建议**（各抵消防御的一类攻击）：

| 修复 | 抵消 |
|---|---|
| 单任务全局预算 `B_g` | Sybil（多身份并行查询） |
| 指纹去重（隐藏探针集上的预测向量） | 同一模型换身份重复提交 |
| 返回档位冻结（阈值评分前公开且固定） | 自适应档位把阈值本身变成信道 |
| 亚组统计 k-匿名抑制 | 亚组/错误信息侧信道 |

### 2.4 为什么这是评审缺的

官方代码已经实现了配额（`submission-quota.ts`）与审计（`packages/audit`），但**没有**把
"配额 → 披露上界"这一层算出来，也没有公开指出"每身份配额在 Sybil 下退化为无上界"。
本方案的贡献是把这个核算落地、标定其假设边界、并给出可执行的修复——这恰好是
conformance §6「adversarial testing」与 §7「correctness / non-disclosure / cost」里
**non-disclosure** 维度上、评审无法用"官方已有"来驳回的一块。

## 3. 我们的实现差距（如实登记，不隐藏）

| 差距 | 影响 | 处置 |
|---|---|---|
| 进程级（`sandbox-exec`），非容器 | 隔离强度低于官方容器 | 声明为"便携演示"，容器路径见 DECLARATIONS §3.4 |
| 内存上限**轮询、实测击穿 3 GiB** | 违反 §3.3「声明上限必须被强制执行」 | 进程级不宣称内存上限；容器路径用 cgroup 硬限 |
| 边界契约（dispatch/result）与 §2.1/§2.3 的 imageRef/imageDigest 形态不同 | 平台集成需适配 | 声明为本地演示 harness；集成走官方 SQS + outbox 契约 |

**规则**（沿用 P0 事实表）：A 类写"官方要求"，C 类写"我们承诺+证据+残余风险"，绝不混写。
