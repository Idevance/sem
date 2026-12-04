# SEM V1.0 — PR 收敛与合并准备报告

- 日期：2026-12-04
- 编制：实施方（客户端自动核查 + 整理）
- 性质：**合并准备报告。不是安全审查通过，不是 V1.0 发布批准，不执行任何合并。**
- 最终结论：**READY_FOR_MERGE_REVIEW**（见 §E）

## A. PR 总表

CI 列格式：`工作流 | 结论 | HEAD`。所有"队列内"PR 的最新 HEAD 均有对应绿色 CI（§6 门槛满足）；#9 的最新 HEAD 无 CI（不在队列，见其行内说明）。

| PR | 标题 | 最终建议 | Base | Head SHA | CI | Finding 状态 | 是否可合并 |
|---|---|---|---|---|---|---|---|
| #9 | docs: define single execution per computer policy | **DEFERRED_TO_V2**（保留 Open + Draft） | main | `e6783a8` | 该分支历史 run 绿，但**当前 HEAD 无 CI run**（不在队列，不要求） | 执行域产品不变量，协议映射 pending | 否（冲突 + 范围外，见 A.1） |
| #10 | Computer identity & Runner enrollment V1 | **READY_FOR_MERGE** | main | `dfbcc15` | CI ✓ + Contracts ✓ | 自身范围无未关闭 Finding（P1-01/P1-04 已修，其余跟踪在 #13） | **是**（队列第 1 个） |
| #11 | Runner identity HTTP protocol V1 | **READY_FOR_MERGE** | main | `bc099c4` | CI ✓ + Contracts ✓ | 与实现对齐（27 错误码机械互查）；HTTPS 延期已如实注记（§3.1.1） | **是**（队列第 2 个，独立） |
| #12 | Cross-language crypto vectors | **READY_FOR_MERGE** | #10 | `a43b260` | CI ✓ + Contracts ✓ | 向量被 Rust 一致性测试 + Node 校验器**双向消费**（非仅 JSON）；C# 端消费仍为外部工作（如实记录，不阻塞本 PR） | **是**（依赖 #10 先合） |
| #13 | Formal review | **READY_FOR_MERGE** | #11 | `bb7ba98` | Contracts ✓（docs 分支无 rust CI，设计如此） | 保留全部未解决 Finding（P1-03 OPEN、P1-05 部分关闭、P2 项、`DEFERRED_BY_VERSION_SCOPE` 标注）；无删除/隐藏 | **是**（依赖 #11 先合） |
| #14 | Idempotent result timestamps | **READY_FOR_MERGE** | #10 | `1aa5534` | CI ✓（Contracts 不触发：diff 无协议文件，符合路径过滤） | P1-01 已修并测试（含并发重试收敛） | **是**（依赖 #10 先合） |
| #15 | Recovery evidence gate | **READY_FOR_MERGE** | #14 | `e2d04ac` | CI ✓ + Contracts ✓ | **P1-03 保持 OPEN（by design）**——900s 窗口只是活跃度观察；执行槽位永不释放；operator 证据标记 unverified | **是**（依赖 #14 先合） |
| #16 | HTTPS trusted ingress | **READY_FOR_MERGE**（含强制说明） | #15 | `64008bf` | CI ✓ + Contracts ✓ | **完整 HTTPS/TLS ingress = V2.0 延期**（AGENTS.md 规则 2 / PR #19）；本 PR 的 V1.0 内容 = IR-05 authority canonicalization + trusted-ingress 令牌门禁 + `AUTHORITY_*` 协议面，全部已实现并测试 | **是**（依赖 #15 先合；不得将其描述为传输安全已完成） |
| #17 | Service identity key file permissions | **READY_FOR_MERGE** | #16 | `ce9868c` | CI ✓ + Contracts ✓ | P1-05 部分关闭：show/generate/MUST_EXIST + runbook 已实现；**轮换仍为设计**（未端到端实现） | **是**（依赖 #16 先合） |
| #18 | Identity audit append-only | **READY_FOR_MERGE** | #17 | `d5b8412` | CI ✓ + Contracts ✓ | append-only + 0005 运行时角色边界已实现并测试；**B7/B12（分别验证）、TEMP、SECURITY DEFINER、完整漂移防护 = `DEFERRED_BY_VERSION_SCOPE`（V2.0）**，已记录于设计文档 §10.4 与 PR 评论，不声称漂移验证完整 | **是**（依赖 #17 先合） |
| #19 | Transport security deferred | **READY_FOR_MERGE** | main | `adb7a8f` | CI ✓（Contracts 不触发：AGENTS.md 不在路径过滤） | 与当前决定一致；已补注 PR #20（SC-01）为独立未批准设计工作 | **是**（独立） |
| #20 | Runner Secure Channel V1 (SC-01) | **KEEP_OPEN**（本队列外） | main | `eadbafe` | CI ✓ + Contracts ✓（仅记录，不作门槛） | 独立设计提案，**未批准实施** | 否（按 §3 决策：不合并不关闭；V1.0 基础 PR 合入 main 后再 rebase 并单独做 SC-01 审查） |

### A.1 PR #9 的核查结论

- **冲突**：`plan.md` 一处——PR #9 的 Roadmap 增补 vs main 新增的「SEM 2.0 Roadmap」段（main `c555642`/`964a136`）。内容重叠、语义冲突（PR #9 尚未把 WSS/执行对齐到 main 的 2.0 Roadmap 口径）。
- **范围判断**：PR #9 的载荷是 **执行域**（Computer 级单执行不变量、执行消息模型、binding epoch、交付契约，`docs/protocol/COMPUTER-LEVEL-SINGLE-EXECUTION-POLICY.md` 自述 "protocol implementation mapping pending"）。V1.0 **没有执行派发**（`execution` 表的 `runner_id`/`binding_epoch` 在 V1.0 不填充；README/协议均已声明 WSS/调度派发延期 2.0）。因此该 PR **不属于 V1.0 必须约束**。
- **对已有实现的影响**：无。V1.0 的身份面（一机一活跃 Runner、注册码单次消费）已在 #10 实现；单执行不变量的实现面（调度/派发/槽位）在 V1.0 不存在，不会因延期而产生语义分歧。
- **处置**：`DEFERRED_TO_V2` + 保留 Open + Draft（含用户确认的产品不变量与审计记录，有价值，不关闭）。V2.0 处理执行模型时以该 PR 为基础修订 plan.md 冲突。
- 顺带说明：该 PR 对 `runner-enrollment-and-cryptographic-identity-draft.md` 的措辞对齐（registration token → ComputerId + 一次性码）有文档价值，但该文件本身是"Revised proposal / user review required"的旧设计草案；实现以 `computer-identity-enrollment-v1-implementation-design.md` 为准。这部分内容随 #9 保留，不单独摘取（避免跨 PR 重复带入）。

## B. 依赖图与推荐合并顺序

```
main ──┬── #10 (feat/computer-identity-enrollment-v1, dfbcc15)
       │        ├── #12 (feat/runner-identity-cross-language-vectors, a43b260)   [base #10]
       │        └── #14 (fix/…-idempotent-result-timestamps, 1aa5534)            [base #10]
       │                 └── #15 (fix/…-recovery-evidence-gate, e2d04ac)         [base #14]
       │                          └── #16 (fix/…-trusted-ingress-gate, 64008bf)   [base #15]
       │                                   └── #17 (fix/…-key-file-permissions, ce9868c) [base #16]
       │                                            └── #18 (fix/…-audit-append-only, d5b8412) [base #17]
       ├── #11 (docs/…-http-protocol-v1, bc099c4)
       │        └── #13 (docs/…-formal-review, bb7ba98)                          [base #11]
       ├── #19 (docs/…-transport-security-deferred-post-v2, adb7a8f)
       ├── #9  (docs/…-single-task-policy, e6783a8)      [DEFERRED_TO_V2，不进队列]
       └── #20 (docs/…-secure-channel-v1-design, eadbafe)[队列外，V1.0 合并后 rebase]
```

**推荐合并顺序**（拓扑序，每步合并后下一个 PR 的 diff 即为其自身内容）：

1. **#10**（根实现）
2. **#11**（协议文档，独立）
3. **#19**（AGENTS.md，独立）
4. **#12**（依赖 #10）
5. **#14**（依赖 #10）
6. **#15**（依赖 #14）
7. **#16**（依赖 #15）
8. **#17**（依赖 #16）
9. **#18**（依赖 #17）
10. **#13**（依赖 #11；建议在 #11 之后、且其 HEAD 含本轮 DEFERRED 标注 `bb7ba98`）

**base 重排评估结论**（§5 要求，基于真实 diff，非按编号机械排序）：

| 关系 | 评估 | 结论 |
|---|---|---|
| #17 从 #16 解耦？ | #16 **不是**"不再需要"：它承载 V1.0 必需的 IR-05 authority canonicalization（`AUTHORITY_MISMATCH`/`AUTHORITY_NOT_CONFIGURED` 是协议错误面的一部分）+ trusted-ingress 令牌门禁。若把 #17 的 base 改到 #15，#17 的 diff 将重复包含 #16 的变更，违反"不得重复带入"。且分支历史为 merge-forward 结构，重排需 force push（禁止） | **不解耦**；#17 base 保持 #16，#16 进入队列并在合并说明中强制声明其传输部分为"声明 + 令牌门禁，非已验证传输安全" |
| 其余 base | 与 §5 建议的依赖图逐项比对，全部一致（#12/#14→#10、#15→#14、#18→#17、#13→#11、#11/#19/#9/#20→main） | **无需调整** |
| 每队列 PR 可独立进 main | 按 §B 顺序合并即可；如操作员希望逐个 retarget base 到 main，应在**其 base 合并之后**再 retarget（避免 diff 膨胀），清单见 §D | 是（按序） |

## C. V1.0 未解决风险

> 判定原则：V1.0 的最低安全要求 = 「身份与注册的可信引导、认证面防混淆、密钥文件保护、审计 append-only 基础保护、恢复不做超出证据的声明」。以下逐项给出风险、状态、接受判断、是否阻塞与 V2.0 计划。**未将 IR-02/IR-03 归入 V2.0——它们的 V1.0 处置是"如实声明的残余风险 + 部分实现"，属 V1.0 接受项；完整闭环分属不同后续（执行状态机 / Runner 仓库），不是"延期到 V2.0 做"的一揽子项。**

| 风险 | 当前实现状态 | V1.0 是否接受 | 是否阻止 V1.0 发布 | V2.0 / 后续计划 |
|---|---|---|---|---|
| **IR-02**（RIV1-P1-03，OPEN P1）：丢钥恢复不能证明旧进程退出/主机隔离；操作员证据引用未经独立验证 | #15：900s 静默窗口如实定义为活跃度观察；审计区分 `sem_observed`（SEM 验证）与 `operator_evidence`（unverified）；恢复**永不**释放执行槽（tripwire 测试）；并发/回滚测试 | **接受**：V1.0 无执行派发，无槽位可被错误释放；风险面限于"旧主机进程若存活可继续以已吊销钥认证"——旧钥已即时吊销（测试覆盖） | **不阻止**（前提：文档与 CLI 输出保持现有如实措辞，不得改称隔离证明） | SEM 执行状态机（2.0 派发/WSS 范围）引入独立隔离证据与账目对账后闭环 |
| **IR-03**（RIV1-P1-05，部分关闭）：信任锚轮换未端到端实现；服务端无多钥并存/撤销列表 | #17：show/generate/MUST_EXIST + 信任锚 runbook（首次部署/重部署/丢钥路径已实现并测试）；**轮换 = 双信任锚设计**，依赖 Runner 端信任集（Runner 仓库范围） | **接受**（限首次部署与重部署场景）；**生产密钥轮换在客户端信任集落地前不可执行**——此约束必须写入部署文档（runbook 已写） | **不阻止 V1.0 首次发布**；阻止的是"生产轮换操作"直至 Runner 端实现 | Runner 仓库实现信任集 → 按 runbook §C 双信任锚流程端到端演练 |
| **B7/B12/TEMP/SECURITY DEFINER/权限漂移防护**（`DEFERRED_BY_VERSION_SCOPE`，V2.0） | #18：迁移 0005 收敛 + 库内验证 + R2.1 的账本只读/PUBLIC 写权限收敛（已测试）；**分别验证与持续漂移检测未完整实现**（如实记录，PR #18 评论 + 设计文档 §10.4） | **接受**（owner 版本范围决策）；缓解 = 幂等重跑 0005 / `runtime-role verify` 做时点复查 + 部署侧凭证管理 | **不阻止**（owner 决策；缓解手段已文档化） | V2.0：逐 grantee 分别验证模型、TEMP/DEFINER 治理、常态化漂移检测与告警 |
| **HTTPS/TLS ingress 完整方案**（延期） | 无实现（AGENTS.md 规则 2 禁止进程内 TLS/前置 ingress 实现与演练）；`https` 模式仅为声明 + 令牌门禁（#16），部署验证未做且不得声称 | **接受**（owner 决策）；V1.0 以 `disabled`（默认 fail-closed）/`internal-http`（仅受控内网）运行，注册码不得经明文公网 | **不阻止**（owner 决策） | V2.0：完整传输安全方案；PR #20 的 TCP Secure Channel 是**另一条独立设计线**，未经 SC-01 审查不代表已批准 |
| **Challenge Rate Limiting**（P2-01） | 未实现（无代码/迁移/配额）；过期 challenge 无限保留（不可用但累积） | **接受**（owner 决策延期）；容量问题非正确性问题 | **不阻止** | V2.0：限流 + `expires_at` 索引清扫（带宽限期） |
| **表属主可 DISABLE 触发器**（PostgreSQL 固有限制） | 已测试并文档化；ENABLE ALWAYS 挡 replica 模式 | **接受**（凭证分离控制：Migration Owner ≠ 运行时角色） | **不阻止** | 运维约束持续有效；无需代码变更 |
| **C# 端密码向量消费** | PR #12 的向量被 Rust 测试 + Node 校验器消费；C# harness 仍是外部工作 | **接受**（协议冻结前完成；不影响 V1.0 服务端实现） | **不阻止 V1.0 服务端发布**；在跨平台客户端交付前应完成 | Runner/Agent 客户端交付计划中闭环 |
| **plan.md 与 PR #9 的 Roadmap 冲突** | main 已有 2.0 Roadmap 口径；#9 未对齐 | **接受**（#9 已延期） | **不阻止** | V2.0 处理执行模型时一并修订 |

## D. 合并执行清单（本次不执行合并）

> 通用前置（每个 PR 都适用）：① 确认合并对象为下表 HEAD（不得用历史 CI 顶替）；② 合并方式一律用 GitHub UI 的 merge commit（分支为 merge-forward 历史，禁止 squash/rebase——会改变已审查的提交并破坏堆叠语义）；③ 不删除任何 base 分支直至全部后代 PR 合并完成；④ 合并后如需 retarget 后代 base 到 main，仅在该 PR 的 base 分支合并完成之后操作。

| 顺序 | PR | 推荐合并方式 | 依赖满足条件 | 最新 CI 证据 | 合并前检查 | 需先调 base？ |
|---|---|---|---|---|---|---|
| 1 | #10 | merge commit | 无（根） | CI run（`dfbcc15`）✓；Contracts ✓ | 合并说明写明"Fixes 面向 P1-01/P1-04；其余 Finding 状态见 #13"；确认无未完成迁移（0001–0003） | 否 |
| 2 | #11 | merge commit | 无（独立文档） | CI + Contracts ✓（`bc099c4`） | 抽查 §3.1.1/§5.2/§8 与实现一致（已由 `validate_sem_runner_authority.py` 机械核对 27 码）；确认无"HTTPS 已完成"表述（已注记延期） | 否 |
| 3 | #19 | merge commit | 无（独立） | CI ✓（`adb7a8f`） | 确认 AGENTS.md 规则 2 + PR #20 注记在位 | 否 |
| 4 | #12 | merge commit | #10 已合并 | CI + Contracts ✓（`a43b260`） | 确认向量消费面（Rust 测试 + Node 校验器）随 PR 进入；C# 消费作为后续项记录 | 否（可选：合并后 retarget 到 main） |
| 5 | #14 | merge commit | #10 已合并 | CI ✓（`1aa5534`） | 确认时间戳修复测试随 PR 进入 | 否（可选 retarget） |
| 6 | #15 | merge commit | #14 已合并 | CI + Contracts ✓（`e2d04ac`） | 合并说明**必须**重申：P1-03 保持 OPEN，900s 窗口非隔离证明，执行槽永不释放 | 否（可选 retarget） |
| 7 | #16 | merge commit | #15 已合并 | CI + Contracts ✓（`64008bf`） | 合并说明**必须**声明：完整 HTTPS/TLS ingress 为 V2.0 延期（AGENTS.md 规则 2）；本 PR 交付的是 authority 边界 + 令牌门禁；不得描述为传输安全已验证 | 否（可选 retarget） |
| 8 | #17 | merge commit | #16 已合并 | CI + Contracts ✓（`ce9868c`） | 合并说明声明：轮换为设计（P1-05 部分关闭）；Windows ACL 为部署前置条件（非运行时强制） | 否（可选 retarget） |
| 9 | #18 | merge commit | #17 已合并 | CI + Contracts ✓（`d5b8412`） | 确认迁移链 0001–0005 顺序完整且 0005 幂等；合并说明声明 B7/B12/TEMP/DEFINER/漂移防护 = `DEFERRED_BY_VERSION_SCOPE`（V2.0），不声称漂移验证完整 | 否（可选 retarget） |
| 10 | #13 | merge commit | #11 已合并 | Contracts ✓（`bb7ba98`） | 确认未解决 Finding（P1-03 OPEN、P1-05 部分、P2 项、DEFERRED 标注）全部在案 | 否 |
| — | #9 | — | —（DEFERRED_TO_V2，不在队列） | 当前 HEAD 无 CI（不适用） | V2.0 处理执行模型时：先 rebase/对齐 main 的 2.0 Roadmap 口径，解决 plan.md 冲突 | 否 |
| — | #20 | — | —（队列外） | CI + Contracts ✓（`eadbafe`，仅记录） | V1.0 基础 PR 全部合入 main 后：rebase 其分支到最新 main，再单独进行 SC-01 安全设计审查；在此之前保持原状 | 否（现在不动） |

## E. 最终结论

**READY_FOR_MERGE_REVIEW** —— 合并清单（#10 → #11 → #19 → #12 → #14 → #15 → #16 → #17 → #18 → #13）完整：每个队列 PR 的最新 HEAD 均有对应绿色 CI（§A 表）、base 关系与真实 diff 逐一核对无需重排（§B）、V1.0 未解决风险逐项记录并给出接受判断（§C）、执行清单含逐 PR 合并前检查（§D）。具备**人工授权合并**条件。

边界重申：这是合并准备，**不是安全审查通过，也不是 V1.0 发布批准**。未解决 Finding（P1-03 OPEN、P1-05 部分、`DEFERRED_BY_VERSION_SCOPE` 各项、HTTPS 延期）全部保留原状，任何"延期"事项未被标记为 Fixed/Resolved/Approved。PR #9 与 #20 不在队列：#9 保留 Open + Draft 待 V2.0；#20 保持原状，待 V1.0 基础 PR 合入 main 后 rebase 并单独进行 SC-01 审查。
