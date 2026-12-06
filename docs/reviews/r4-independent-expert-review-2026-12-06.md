# R4 Independent Expert Review — SEM / Runner Recovery & Digest Responsibility

- Reviewer: independent expert review（R4-X，全新环境，read-only + 本报告一个新增文件）
- Date: 2026-12-06
- Subject: 独立验证 R4 审计报告的判断；审查 SEM/Runner 职责边界；挑战 Runner Recovery / Digest 是否过度设计；评估「重新注册」能否替代「身份轮换+恢复协议」；裁决是否具备进入实现阶段的条件
- Final verdict: **CHANGES_REQUIRED**
- Status: 本报告只新增本文一个文件；未修改任何既有文件、未改动 PR #33 的任何基线、未创建其他提交。审查全程未 push。

---

## 0. Fixed baseline proof（固定基线证明）

### 0.1 Environment

- 全新 clone：`gh repo clone luqizheng/smark-sem` → `C:\projects\smark-sem-r4x-review`（真实网络 clone，`--no-local`），不复用任何旧本地工作副本。
- 旧本地分支 `design/runner-recovery-canonicalization-2026-12-06` @ `2943964`（pre-rebase 提交，R4 §0 已披露其与远程基线的关系）**未用于本次审查**，全程未与之混淆。

### 0.2 Verified SHAs

| Item | Expected | Verified actual | Method |
|---|---|---|---|
| origin `main` | — | `4c4bce7038d1d67b49fdea13e74bf94ce85810a9` | `git ls-remote`（与设计提案 §Baseline 声明的 `main` 基线一致，无漂移） |
| R4 报告分支 `origin/docs/review-r4-recovery-digest-audit-2026-12-06` | `f472f6f4e0ff0f80c355180f106eef24b8e845b5` | **matches** | `git ls-remote` + checkout 后 `git rev-parse HEAD` |
| 报告 commit 的 parent | `893e714eb6c03b5a8242c340a611847a51fab828` | **matches** | `git rev-parse HEAD^` |
| PR #33 当前远程 HEAD | `893e714eb6c03b5a8242c340a611847a51fab828` | **matches（基线未变化）** | `git ls-remote refs/pull/33/head` + `gh pr view 33` |
| PR #33 元数据 | OPEN / Draft / head `design/runner-recovery-canonicalization-2026-12-06` / base `design/runner-identity-lifecycle-2026-12-06` @ `6fbae889970f007ca270853cf655cadc9ccf58df` | matches，6 commits | `gh pr view 33 --json …` |
| PR #33 diff 范围 | docs-only | 3 files，+599/−20：`SEM-DOCUMENTATION-COMPLETION-REGISTER.md`、设计提案（+113/−20）、Canon spec（新增 504 行） | `git diff 6fbae88..893e714 --stat` |

### 0.3 Same-tree proof（两份被审计设计文档与报告同树）

- `git diff 893e714..f472f6f --stat` = 恰好 1 个新增文件（本 R4 报告，186 行），无任何其他改动。
- `git ls-tree f472f6f` 确认两份被审计文档在报告树中存在且与 `893e714` 内容一致：
  - `docs/architecture/runner-identity-renewal-and-recovery-v1-design-proposal.md`（下称【设计提案】，515 行）
  - `docs/protocol/runner-identity-recovery-canonicalization-v1.md`（下称【Canon spec】，504 行）

### 0.4 Constraint disclosure（审查约束，如实披露）

- 本环境的 fine-grained PAT 对 `smark-linux-runner` / `smark-window-runner` 无 contents 读权限：`git ls-remote` 两仓库均返回 HTTP 403（本次审查实测）。因此 **Runner 两仓库的分支/代码事实无法在本环境独立重验**，其侧证据沿用两份设计文档 §3.3/§3.4 的自述事实表 + R4 §0 披露的本地只读检查（两文档与 R4 记录的分支 SHA 一致：Linux `feat/linux-sem-identity-r2` @ `7d90146…`、Windows `feat/windows-sem-identity-r2` @ `adc5174…`）。本报告所有与 Runner 仓库内部相关的结论均明确标注该约束；核心发现不依赖 Runner 仓库内部证据（职责分配写在 SEM 仓库的规范文本里，可独立验证）。
- 本审查未对任何数据库执行 SQL；R2 的 PG16.16 实测结论仅作为记录引用，未重跑。

---

## 1. Scope & method（审查范围与方法）

1. 全文通读三份一级材料：R4 报告（186 行）、【设计提案】（515 行）、【Canon spec】（504 行）。
2. 逐项重验 R4 引用：两份文档的每个被引行号（`99/207/306/327/351-353/456/458/459/485`；spec `237-243/504`）逐一 `sed` 核对；SEM 代码引用（`identity.rs:115-135/167-173/279+/325+/582+/857/952/959/979-999/1028-1062`、`cli.rs:314-345/386`）逐一读取核对。
3. 独立补充勘察（R4 未覆盖、本次新证据）：`migrations/0001_sem_inbox.sql`（执行表结构）、`migrations/0002_computer_identity.sql`（schema 约束/审计动作枚举）、`revoke_enrollment`/`redeem`/`verify_authentication` 实现、`payload_fingerprint` 幂等指纹模式、协议错误码表、执行 fencing 契约文档章节结构。
4. 方法纪律：不继承 R4/R3 结论作为前提；每条判断给出本文独立取得的证据；故障场景按本仓库代码与文档推演，不采信 R4 的矩阵。

---

## 2. Deliverable A — R4 报告逐项独立验证结果

总评：**R4 报告的 5 项 Findings 全部经独立证据链确认（CONFIRMED），无发现错误推断或虚构证据；其严重程度评级合理；其遗漏项见 §7 IR-02/IR-03（R4 止步于"谁算 digest"的职责层，未挑战"恢复机制本身是否必要"——这正是本次复审受权追问的下一层）。**

### 2.1 R4-01（P1：Runner 侧 Digest 无完整数据路径，按规范不可实现）— **CONFIRMED**

独立重验的证据链（全部在 `893e714` 树内）：

1. 【Canon spec】`:239-243` §12.1 表格逐字要求两个 Runner "computes the digest for its protected recovery journal and local verification"。
2. 十字段中 7–10 号（`operator` / `reason` / `process_isolation_evidence_ref` / `ledger_reconciliation_ref`）的诞生点是 SEM CLI 操作员键入：`apps/sem-server/src/cli.rs:338-341`（`flags.required("operator")` 等 4 个必填 flag），对应【设计提案】`:207`：Runner journal 只持久化 6 个字段（op_id、私钥、computer_id、expected_runner_id、expected_source_key_version、fingerprint）。
3. 定义在案的 Runner 侧回执获取途径（read-back 输出集，【设计提案】`:298-302`）只含：operation ID、expected/actual RunnerId、expected/actual source key version、target version、fingerprint、digest、canonicalization version、timestamp——**不含字段 7–10**。定义在案的 adoption 规则（`:306`、`:351-353`、测试矩阵 `:456`/`:458`）全部是 `MATCHED_ACTIVE` + 字段比对，**无一处消费 digest**。
4. 结论独立成立：Runner 在 journal 创建时刻（字段 7–10 尚不存在）与验证时刻（无任何定义通道）都无法取得完整 digest 输入；§12.1 的 Runner 角色在时间性与数据路径上双重不可实现。任何 Runner 实现都必须发明规范明文禁止的私有通道（spec §1.3 "no dialects"）。

### 2.2 R4-02（P2：PR 内部规范矛盾）— **CONFIRMED**

【设计提案】`:459`（Cross-platform 测试行）要求三平台对同一输入产出 "identical canonical bytes and digest" 且 fixture 分歧是 hard CI failure；同文档 `:351-353`/`:456`/`:458` 的 adoption 规则与测试行却不使用 digest。两份文档在同一 PR 内互斥：无论实现哪一侧，另一侧即为错。§12.2/§12.3 的 Runner 向量钉住/同步 PR 机制随之失去被保护对象。

### 2.3 R4-03（P2：安全性质过度声明风险）— **CONFIRMED**

对两份文档全文检索（`grep -i "authentic"`）：所有命中均为 authentication/认证语境，**无一处声明「digest 相等不提供回执真实性/授权/重放保护」**。SHA-256 无钥：能篡改操作员转达结果的一方总可重算自洽 digest。两文档确无该安全性质边界声明，R4-03 成立。其补充（若未来出现 Runner 自动化通道，唯一能提供真实回执真实性的是 SEM service-key 签名而非 digest）与协议现状一致（challenge 已用 service-key 签名，`RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md` §challenge）。

### 2.4 R4-04（P3：无消费者的成本）— **CONFIRMED（Runner 侧受 403 约束，SEM 侧证据完整）**

spec §12.2–§12.4（三仓库只读钉住副本、同步 PR、hard-fail CI）逐字核实在案；【设计提案】`:99` Windows Desktop Agent 未接线、§3.1 两 Runner 分支与 main 分叉均在案。SE 侧无 `recovery_operation_id`/`canonicalization`/`recovery-status` 任何代码（本次 grep 复核为空）。结论成立：为无 Runner 侧调用方的函数建立永久跨平台维护义务。

### 2.5 R4-05（P3：现状 `recover-key` 缺操作 ID/指纹/digest，重跑即二次 key-version 迁移）— **CONFIRMED**

代码实测：`RecoverKeyCommand`（`identity.rs:115-128`）仅 6 字段（computer_id、new_public_key、operator、reason、两个 evidence ref），无 op ID / expected_runner_id / expected_source_key_version；`RecoverOutcome`（`:130-135`）无 fingerprint；审计 detail（`:1028-1062`，本次逐行读取）含 reason/from/to/recovery_scope/sem_observed/operator_evidence，**无 recovery_operation_id、无 fingerprint**；`recover_key` 全程无幂等回查——同一命令重跑必然执行第二次 key 迁移。与设计 F-01 问题描述一致。

### 2.6 R4 的基线表与「Sound elements」清单

- 基线表中 PR 事实（head/base/6 commits/分支名）已由本次 `gh pr view` 独立复验一致；两 Runner 分支 SHA 受 403 约束无法重验（R4 从本地 checkout 验证，两文档 §3.1 与之自洽）。
- R4 §5「sound elements」（domain separation、版本注册表 fail-closed、replay-before-gates 排序、lock-recheck 竞态闭合、C.1 容器硬化、C.4 REPEATABLE READ 读回）——本次独立确认为【设计提案】内真实存在的机制设计，工程上成立；**但它们全部只为「方案 A 的离线密钥交接」服务**（见 §5），在 §5 的方案对比下其"保留"是条件性的。

---

## 3. Deliverable B — SEM / Runner 职责边界结论

### 3.1 现状边界本身是清晰的（符合 AGENTS 规则 3）

- SEM 身份层不写任何执行状态：`recover_key` 审计 detail 恒记 `"execution_slots_released": 0, "execution_state_changed": false`（`identity.rs:1028-1062`），事务只触及身份表；【设计提案】§2.1/§5.2 的边界声明与代码一致。
- Runner 职责（生成/保护密钥、执行协议、上报本地状态）与 §2.1 权威边界一致。
- **本项审查未发现「Runner 被要求理解 SEM 业务概念」「重复事实来源」或「决策权/执行权混淆」**：恢复的决策权（操作员 + SEM 门禁）、执行权（SEM 事务）、本地采纳权（Runner）三者在 §5.3–§5.5 分离清晰。

### 3.2 任务专项考证：「Runner 为什么需要承担向量生成或语义检索职责？」

这是本次复审必须正面回答的问题，结论分三点：

1. **语义检索职责：不存在。** 两份文档与 SEM 代码中没有任何「语义检索 / semantic retrieval / embedding / 向量检索」职责或措辞。该前提在本 PR 范围内不成立。若其所指是 AI-PM/知识服务式的向量检索能力，按 AGENTS 规则 3 它属于业务层，SEM/Runner 现在没有、今后也不应添加。
2. **「向量」的真实所指：一致性测试向量（test vectors），非属性向量。** PR #33 中所有 "vector" 均指 Canon spec §12/§14 的字节级一致性测试向量（fixture）。Runner 为此承担的职责是：携带字节相同的钉住副本、按 §12.3 同步流程维护 PR、CI hard-fail（§12.4）。这些是**协议治理义务，不是执行需求**——Runner 的执行职责（密钥、协议、监督外部 Agent）不需要它。
3. **真正的 Runner 侧 digest 计算职责（spec §12.1）应予移除。** 如 §2.1 所证它不可实现，且没有任何执行环节消费它； ten 字段中 Runner 已持有的 6 个直接逐字段比对（设计自身的 adoption 规则）比 hash 更强。**移除/下沉建议：spec §12.1 两行 Runner 角色删除，一致性主体收敛为 SEM 单一实现；§12.2–§12.4 Runner 钉住/同步/CI 机制一并删除或显式 deferred（激活条件：未来出现真实第二消费者）。**

### 3.3 Digest 的生成/存储/传输/消费归属（任务问题）

| 环节 | 应归属 | 依据 |
|---|---|---|
| 生成 | **SEM 独占**（若保留 digest） | 全部输入在 SEM CLI 时刻才齐备；Runner 侧无数据路径（§2.1） |
| 存储 | SEM 审计回执（append-only，`0004`） | 唯一权威事实源 |
| 传输 | V1 内**不需要跨进程传输** | 结果经操作员转达的"受控本地程序"从未被定义为契约（【设计提案】§4.3 自认 "not yet a standardized Runner workflow"；§5.3 自认 "does not prescribe a new wire API"）；read-back 输出集不含字段 7–10 |
| 消费 | SEM 幂等回查（replay/conflict）+ 审计 | 【设计提案】§5.4 |

结论：digest 是一个**单进程、单主机、单一实现**的内部机制，R4 将其定性为 "SEM-internal" 正确；本次复审进一步认定（§5/IR-03）：同一代码库已有更简单的既有模式可实现同一目的，spec 的 504 行跨平台规范形式对其唯一站得住的用途是失配的。

### 3.4 唯一真实的「重复事实来源」：离线交接造成的双端 split-brain

方案 A 中存在一对必须保持一致的状态：SEM 的 "committed-but-not-adopted"（回执已提交、Runner 采纳未知）与 Runner 的 `RecoveryCommittedAwaitingAdoption`（【设计提案】§6 本地状态机）。SEM 回执是权威，Runner journal 是其影子副本。这一重复**只因替换密钥在离线生成、经操作员转达而存在**。§5 将证明：改用重新注册后该状态对整体消失，而不是被更好地管理。

---

## 4. 现状事实基础（本次复审独立取得的新证据，方案对比的前提）

以下事实全部实测于 `893e714` 树，是 §5/§6 论证的支点：

| # | 事实 | 证据 |
|---|---|---|
| F1 | `redeem`（Runner 在线注册）已是幂等事务：request_id 幂等预检 + payload 指纹比对（同 ID 异 payload 冲突）+ 注册码行 `FOR UPDATE` 串行化 + 输家确定性收敛/报错 | `identity.rs:325-420`（redeem、redeem_fingerprint、幂等重查注释） |
| F2 | 注册码为单次秘密：SHA-256 verifier 存储、一次性消费、600s 默认 TTL、可撤销 | `0002:16-34`、`identity.rs:279-316`（revoke_enrollment）、协议文档 §issue（`RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md:147`） |
| F3 | 「一 Computer 一 active Runner」是**数据库级**部分唯一索引，并发兑换同一 Computer 的两个码由索引确定性裁决 | `0002:47` `uq_runner_active_per_computer ON runner(computer_id) WHERE status='active'` |
| F4 | 同代码库已有「payload 指纹」幂等模式：`serde_json::to_vec` + SHA-256，redeem 与 rotation 的幂等回执比较都在用，**无任何跨平台字节规范** | `identity.rs:167-173` `payload_fingerprint`（注释自认 "no canonical guard here"）；`:327` redeem 使用处 |
| F5 | 数据库可表达 Runner 吊销（`runner.status IN ('active','revoked')`）与 Computer 退役（`'active','retired'` + terminal CHECK），但**不存在任何写入它们的命令**；审计动作枚举也无 `runner.revoked`/`computer.retired` | `0002:9/13/39`；`cli.rs` 管理面全集 = `computer list / enrollment issue·revoke / runner recover-key / identity audit`（`cli.rs:386`）；`0002:107-117` 审计动作枚举 |
| F6 | recover-key 的 900s quiescence 门方向：窗口内有成功认证即拒绝恢复——活钥被盗且持续认证时，恢复**永久被拒**，且 rotation 需要持钥、retirement 不存在 → 现设计对「活钥被盗」无任何处置路径 | `identity.rs:979-986`；`cli.rs:386` 管理面全集 |
| F7 | recover_key 读 Computer 行为 plain read、锁 Runner 行——§5.7 TOCTOU 登记属实（对方案 A/B 的吊销命令设计同样适用） | `identity.rs:952/959` |
| F8 | 执行表已有 `runner_id`/`binding_epoch` 列但本批恒 NULL（无绑定）→ 当前「无双重执行」靠"不绑定"而非"fencing"；绑定后防护依赖执行 fencing 契约（独立交付） | `0001:15-30`（`-- 本批恒 NULL` 注释）；fencing 契约 §6.2/6.3/6.4 |
| F9 | 协议已定义身份失效的客户端行为码：`RUNNER_NOT_ACTIVE`/`COMPUTER_RETIRED`（409 "Do not retry with a new identity automatically"）、`STALE_KEY_VERSION`（412 "controlled reconciliation"）、`CODE_REVOKED` 等 | `RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md:505-517` 错误码表 |
| F10 | 机器连续性在任何方案下都只是**操作员断言**：digest 十字段无任何主机属性（hostname/MAC/序列号均不在场）；evidence refs 被明确标注为未验证留痕 | 【设计提案】§5.2（"unverified references"）、审计 JSON `"operator_evidence_independently_verified": false`（`identity.rs:1028-1062`） |

---

## 5. Deliverable C — 方案对比：A（现有恢复协议）vs B（重新注册）

### 5.1 先厘清被比较对象

- **方案 A** = PR #33 现设计：保留 `recover-key`（保身份）并叠加 F-01/F-03 全套——`recovery_operation_id`、expected_* 门、十字段 canonical digest + 版本注册表、幂等回执 + C.1 容器硬化唯一索引、REPEATABLE READ 读回（三态）、Runner 受保护 journal + 本地六状态机 + adoption 门、跨平台一致性向量治理（spec §12/§14）。
- **方案 B** = 任务书定义的重新注册：身份失效 → SEM 将旧 Runner 标记失效 → 重走既有注册流程 → 新身份新凭证 → 新信任关系 → 旧身份失去执行权 → 在途任务按显式策略处理。
- **方案 A′** = R4 Option B：A 去掉 Runner 侧 digest 与向量治理，digest 收敛 SEM 内部。（R4 的落点。）

依据任务书「最重要的判断标准」，本节以 B 为挑战方，A/A′ 为在位方，逐项对抗检验；**不以"流程更短"为理由，只以攻击路径与机制必要性为理由**。

### 5.2 方案 B 的机制构成（全部基于 §4 已验证的既有代码）

B 所需增量出人意料地小，因为其主体是**已实现、已测试**的代码：

1. **吊销命令（唯一必需的新原语）**：`runner revoke`——锁 active Runner 行（锁模式已在 4 处使用：`identity.rs:521/610/807/959`）→ `key_revoke` 当前 active key（模式已在 `:857/:999` 两处使用）→ 置 `status='revoked'`（schema 已支持，F5）→ 追加审计事件（需在 `0002:107-117` 枚举中增加 `runner.revoked`，属 additive migration；操作员/reason 必填，沿用 recover-key 的留痕纪律）。行锁协议沿用 §5.7 已登记的纪律。
2. **新身份**（两个变体）：
   - **B-new**：直接 `enrollment issue`（既有，新建 Computer）→ `redeem`（既有）。身份层代码零改动；代价是 ComputerId 更换、旧 Computer 悬挂为 active（其退役命令本就是 §5.7 已登记的 future work）。
   - **B-same**：为**既有 Computer** 签发新码（`issue_enrollment` 的小变体：复用 `enrollment_insert` + audit，省去 `computer_insert`；旧 Runner 吊销后 `uq_runner_active_per_computer` 自然放行新 Runner）。保留 ComputerId 连续性。
3. **无需任何转达通道**：B 的 Runner 经既有在线注册端点用一次性码直接完成（F1/F2），方案 A 最薄弱的「操作员转达受控本地程序（未定义契约）」整段消失。
4. **操作员纪律替代 900s 门**：吊销前确认主机状态 + CLI 打印 `last_authenticated_at` 警示（数据已在 runner 行上）。见 §5.6 的如实代价记录。

### 5.3 任务书强制六项安全分析（B 能否安全覆盖）

| 攻击/场景 | 方案 B 的机制 | 方案 A 的机制 | 裁定 |
|---|---|---|---|
| **重放攻击** | redeem 幂等：同 request_id 同 payload 回原回执、异 payload 冲突（F1）；码单次消费 + 行锁（F2）；旧注册的重放不可能复活旧身份——redeem 不接受旧 RunnerId，产出的是全新身份；被截获的旧码重放 → `CODE_ALREADY_CONSUMED`（协议 409，F9） | 同 op-id 重放回历史回执——但为此需整套新造并发装置（C.1 硬化部分唯一索引 + CHECK + lock-recheck 二次查找，【设计提案】§5.4） | **B 不弱于 A**；A 把既有模式（payload 指纹）重新发明为 504 行字节规范 |
| **旧凭证** | 吊销 → active key 被撤 → `verify_authentication` 失败（`:582+` 锁 active Runner 行并要求 active key）；客户端行为由协议既有码定义（F9） | recover-key 同样在事务内 `key_revoke`（`:999`） | **等价**。注意：两方案都只使"下一次认证"失败，都不阻止正在运行的进程——进程停止是 Supervisor/fencing 域（fencing 契约 §2.3/:80 明言 "Revoking MCP authority does not prove the process stopped"）。这不是 B 的弱点，是身份层的正确边界 |
| **并发注册两次** | 同 Computer 两码并发兑换：`uq_runner_active_per_computer` 数据库级裁决，输家确定失败（F3）；同码并发由码行 `FOR UPDATE` 串行化、输家重查幂等收敛（F1） | op-id 并发需 lock-recheck + 唯一索引兜底（§5.4 自述的竞态闭合） | **B 更强**：B 的防线是既有 DB 约束；A 需为新并发面新造同等装置 |
| **旧 Runner 仍在运行** | 吊销照常执行；旧 Runner 下次认证失败进入协议定义的 stop-and-reconcile（F9）；在途执行按执行层既有语义（等同断电/崩溃） | **900s 门直接拒绝恢复**（`since < 900s` 即 reject，F6）——替换场景（旧机还活着）在 A 下无路径可走；A 的门是防误操作护栏，不是能力 | **B 覆盖 A 不能覆盖的替换场景**；A 护栏的意图由操作员纪律 + CLI 警示重建（§5.6） |
| **任务归属** | 两方案完全相同：身份变更不触碰执行状态（F8；IDL-OD-05 default deny）；执行归属靠 `runner_id`/`binding_epoch`（当前恒 NULL）；业务命运归 AI-PM（AGENTS 规则 3） | 同左 | **无差异**（这正是边界正确的表现） |
| **审计连续性** | `identity_audit_event` append-only（`0004`）下旧身份事件永久可查；B-new 丢失 ComputerId 结构性关联（只能靠 reason 留痕关联），**B-same 保留** | 天然保留 ComputerId/RunnerId | **B-same = A**；**B-new 略弱**（可缓解：强制 reason 引用前身身份） |

**决定性事实（F10）**：方案 A 的核心卖点「身份连续性」在任何方案下都只是操作员断言——十字段里没有主机属性，evidence refs 明确不验证。A 把断言隐式编码为"复用 ComputerId"，B（B-same）把同一断言显式编码为"同一 Computer 上吊销旧 Runner + 新码"。两者的技术信任锚完全相同（SEM 主机操作员），A 并不比 B 多证明任何事。

### 5.4 攻击路径证据：A 结构性无法处置、B 天然覆盖的场景

**活钥被盗且攻击者持续认证**（任务书要求：如果重新注册不能解决某安全问题必须给出具体路径——这里是反向：在位方案不能解决）：

1. 攻击者持当前 active 私钥持续认证 ⇒ `last_authenticated_at` 持续刷新 ⇒ quiescence 门在任意 900s 窗口内恒不满足 ⇒ `recover_key` 永久拒绝（F6，`:979-986` 实测方向）。
2. planned rotation 需要旧钥签名——失窃方没有；合法方也没有。
3. Computer retirement 不存在（F5）；【设计提案】§5.2 明言 retired Computer 不可恢复。
4. ⇒ 方案 A 对此事件**没有任何处置路径**。方案 B 的吊销命令直接闭环（吊销 → 攻击者下次认证失败 → 真主机重注册）。这也是任何身份系统的最小事件响应能力；**即便 owner 最终保留 recover-key，吊销原语也必须先存在**（IR-04）。

### 5.5 结构性洞察：A 的全部复杂性都源于离线密钥交接

A 中最危险的状态是分布式提交裂脑：「SEM 已提交新钥（旧钥已撤），Runner 侧采纳未知」。F-01 的整套装置（op ID、幂等回执、REPEATABLE READ 三态读回、受保护 journal、adoption 门、本地六状态机）**只为管理这一个裂脑而存在**。裂脑的成因是替换密钥离线生成、经操作员之手交接。方案 B 让 Runner 经既有在线幂等事务（redeem）自己注册密钥——响应丢失的处理（精确重放）、重启恢复（pending 锚点）、并发裁决（行锁+DB 约束）**全是已实现且已测试的既有行为**（F1/F2/F3，协议 §4.1 明文 "Enrollment response loss must be recovered by exact replay"）。复杂性没有消失，它从「新协议设计」回落到「既有代码」。

### 5.6 如实记录：B 相对 A 真实付出的代价（避免单向论证）

| 代价 | 评估 |
|---|---|
| 失去 SEM 级强制的 900s 门（误吊销活 Runner 的护栏） | 降级为操作员纪律 + CLI 警示。这是真实的强制力降级，必须在设计文档中如实声明（IR-06），不得描述为等价 |
| 需要新原语：runner 吊销命令（+审计动作 migration） | 小而必要——**任何**方向都需要它（§5.4），故相对 A 的净增成本 ≈ 0 |
| B-same 需要给既有 Computer 签码的小变体 | `issue_enrollment` 省去 `computer_insert` 的变体，远小于 F-01 全套 |
| B-new 变体 ComputerId 漂移 | 可选 B-same 规避；且 Computer 退役本就是 §5.7 已登记 future work |
| 失去「操作员确认隔离/对账」证据留痕 | 转移到吊销命令的必填 operator/reason（沿用既有留痕纪律） |

### 5.7 对比结论

**V1 小机队场景下，方案 B（优先 B-same 变体）严格优于方案 A/A′**：更少的新造协议面（0 个新协议 vs 1 个 504 行 spec + 治理矩阵）、无未定义转达通道、无双端裂脑、覆盖活钥被盗事件、复用已测试的幂等注册代码。R4 的 Option B 方向正确但止步于职责归属层——它保留了裂脑、journal、adoption、读回与 digest 本身；本次复审认定这些的上层目的（保身份的恢复）在 V1 缺乏不可替代的价值（F10：连续性=操作员断言；§5.3 表：六项安全属性无一依赖 A）。**若 owner 出于运营连续性明确要求保留 recover-key**，则 R4 Option B 是可接受的最小形态，且其 digest 应改用库内既有 `payload_fingerprint` 模式（F4）而非独立字节规范（IR-03）。

---

## 6. Deliverable D — 故障场景验证矩阵

11 个场景 × 两方案。判定基于 §4 事实 + 【设计提案】§7 矩阵 + fencing 契约边界。标记：✅ 有定义的处置；⚠️ 有处置但依赖尚未实现/未定案的机制；❌ 无处置路径。

| # | 场景 | 方案 A（现设计） | 方案 B（吊销+重注册） |
|---|---|---|---|
| 1 | Runner 正常退出 | ✅ 无需身份动作：身份持久、重启即认证；执行清理归执行层 | ✅ 同左（两方案在此无差异——均不需恢复/重注册） |
| 2 | Runner 进程意外退出 | ✅ 同上；在途执行由执行层按失联处置 | ✅ 同左 |
| 3 | 主机断电 | ✅ 同上；本地凭据经 store/DPAPI 持久（§3.3/3.4），重启重连 | ✅ 同左 |
| 4 | 网络分区 | ✅ 分区不触发身份动作；重连后既有认证恢复 | ✅ 同左 |
| 5 | 凭证丢失/存储损坏（恢复的真实触发面） | ⚠️ A 可走 recover-key，但需 F-01 全套 + 未定义的转达通道（§2.1/§3.4） | ✅ 吊销 + 既有 redeem 在线事务（F1/F2），无裂脑状态 |
| 6 | 凭证泄漏（旧钥失效即可，含活钥被盗） | ❌ 活钥持续认证 ⇒ 900s 门永久拒绝恢复（F6）；rotation 需持钥；retirement 不存在 ⇒ **无处置路径** | ✅ 吊销命令闭环（§5.4）；旧 Runner 下次认证即失败（F9） |
| 7 | 重新注册（B 为正常路径） | ❌ 非 A 语义：redeem 对已有 active Runner 的 Computer 被索引拒绝（F3）；A 无此路径 | ✅ 本就是 B 的主路径；并发由 F3 裁决 |
| 8 | 旧 Runner 恢复联网（身份已被替代/吊销后） | ⚠️ A 未定义旧 Runner 感知被替换的客户端行为（仅 §5.3 自律条款）；依赖协议码（F9 有 RUNNER_NOT_ACTIVE/STALE_KEY_VERSION）但本地状态机 §6 无对应迁移 | ✅ 同样依赖 F9 协议码；与 A 同等（共享同一待完善点：客户端将服务端吊销映射到本地 fail-closed 的显式规则，见 IR-08） |
| 9 | SEM 重启 | ✅ 幂等锚点/回执全在 DB（方案 A 的 op-id 回执、B 的 redeem request_id 均持久化） | ✅ 同左 |
| 10 | Runner 执行任务时失联 | ⚠️ 两方案相同：执行层语义（fencing 契约 §6.3/6.4 定义 disconnect/uncertain state）；当前 binding 恒 NULL ⇒ 现实中无双重执行，但「绑定后的 fencing」尚未交付（F8）——不得在实现验收中跳过 | ⚠️ 同左（无差异） |
| 11 | 人工介入后继续或终止任务 | ✅ 身份层不碰执行（§5.2/审计 JSON F8）；业务命运归 AI-PM（AGENTS 规则 3）；两方案相同 | ✅ 同左 |

**失效模式核查（Orphan Runner / 双重执行 / 失效身份继续执行 / 状态永久不一致 / 无法追踪的任务 / 无法审计的身份变化）：**

- Orphan Runner（无主存活进程）：两方案的防线都在执行/监督域（fencing 契约 §6），不在身份域；身份域的义务是保证"失效身份的下一次认证必败"（两方案均满足——A 经 recover-key 撤钥、B 经吊销撤钥）。
- 双重执行：当前由"不绑定"结构性排除（F8）；绑定后的防护属 fencing 契约交付项，两方案等同依赖（⚠️，实现验收前置，IR-08）。
- 失效身份继续执行：进程级停止两方案都不由身份层提供（fencing §2.3/:80 明示边界）；身份层提供的是凭证失效 + 审计事实。
- 状态永久不一致：A 的风险点是多一个双端裂脑状态对（§3.4）+ 独立守卫装置；B 的状态对消失，幂等锚点单端化。
- 无法追踪的任务：执行行含 runner_id/correlation_id（`0001:15-30`），身份变更不抹除历史行——两方案相同。
- 无法审计的身份变化：A/B 均落 append-only 审计（`0004`）；B-new 变体的跨 Computer 关联需强制 reason 引用前身（设计要求，IR-04 附带）。

---

## 7. Findings（本次复审独立发现；与 R4 重叠处已标注）

**IR-01 · P1（spec/架构）— Runner 侧 Digest 职责不可实现且无消费者，必须移除。**
（独立确认 R4-01/R4-02，证据见 §2.1/§2.2）修正：spec §12.1 收敛一致性主体为 SEM；§12.2–§12.4 Runner 钉住/同步/CI 删除或显式 deferred；【设计提案】`:459` 测试行与 §5.5 向量段落同步改写；IDL-OD-07 重写。

**IR-02 · P1（架构方向）— 「保身份恢复协议」对 V1 不是必要机制：丢失身份路径应改为「吊销 + 重新注册」，方案 A 的全部 F-01 装置随之失去存在理由。**
证据链：§5.3 六项安全分析（无一依赖 A）+ §5.4 活钥被盗攻击路径（A 无解、B 闭环）+ §5.5 裂脑起源 + F10（连续性=操作员断言）。最小修正：IDL-OD-01 重新裁决（现设计建议"不引入重新注册"，本复审建议**反转该建议**——注意 §1 拒绝的是"新增第三协议/匿名端点"，而 B 复用的是既有第一协议 + 一个小吊销原语，不构成其拒绝理由所述的形态）；新增吊销命令设计（行锁协议沿 §5.7 纪律、审计动作 `runner.revoked`、B-same 的既有 Computer 签码变体）；【设计提案】§7 矩阵与 §10 测试矩阵按 B 重写。

**IR-03 · P2（规格必要性）— Canon spec 的 504 行跨平台规范形式与其唯一站得住的用途失配；库内已有同类幂等指纹模式。**
`payload_fingerprint`（`identity.rs:167-173`，serde_json+SHA-256）已在 redeem/rotation 上承担同构职责（回执相等性判定），无字节规范、无向量治理、无跨仓库 CI。若 owner 选择保留 recover-key（A′ 路线），digest 应改用该既有模式（SEM 内部实现细节），spec 应撤下或降级为非规范性附录；R4 的"保留为 SEM-internal 规范"是**可接受的底线**而非推荐形态。无论如何：跨平台协议资格、版本注册表、三仓库 CI 义务必须移除。

**IR-04 · P2（实现缺口）— 吊销原语缺失是阻断任何丢失身份路径的真正实现缺口，且是独立于 A/B 选择的公共前置。**
schema 可表达（F5）但无命令、无审计动作、无 CLI；§5.7 只登记了 Computer-retire 的 TOCTOU 要求，runner-revoke 的行锁协议尚未定义。必须在设计定案时一并给出（否则 §5.4 的活钥被盗路径在两个方案下都无实现）。

**IR-05 · P2（治理义务无对价）— 三仓库向量治理（spec §12.2–§12.4）在无第二消费者时是纯负债。**
（独立确认 R4-04）Windows Desktop Agent 未接线（【设计提案】`:99`）、两 Runner 分支未与 main 和解（§3.1）。现有 transcript-JCS fixture 体系不受影响、保持不变（与 R4 划界一致）。

**IR-06 · P3（如实声明义务）— 方案 B 将 900s 门从协议强制降级为流程纪律，设计文档必须明示这一降级及缓解（吊销前主机状态确认 + CLI 打印最近认证时间警示），不得暗示等价。**

**IR-07 · P3（文档状态失真）— 状态行与事实脱节：spec `:4`/`:504` 仍称 "unreviewed/READY FOR INDEPENDENT REVIEW"，而 R3（APPROVED_WITH_NON_BLOCKING_NOTES @ `893e714`）与 R4 均已完成；【设计提案】`:3` 状态行同。另 §5.2 "V1 lacks the required execution-to-runner binding" 与 `0001:24-25` 已存在 `runner_id`/`binding_epoch` 列（本批恒 NULL）的事实需更精确措辞（列已存在、生命周期未激活）。**

**IR-08 · P3（客户端规则待补 + 实现验收前置）— 两方案共享的两个待完善点：(a) 本地状态机（§6）缺少"服务端吊销/失效"→ `IdentityBlocked` 的显式迁移规则（协议码已定义（F9），缺本地映射）；(b) 「绑定后双重执行防护」依赖执行 fencing 契约的 §8 验收交付，身份设计不得在其就绪前声称覆盖该场景。**

无 P0：所有问题均为 Draft 设计文档层面，`recover-key` 现状的缺陷（F-01）已知且未被本 PR 恶化。

---

## 8. 设计简化建议（机制处置清单）

**必须保留：**
- planned rotation 全链路（含 R3-X-01 独立修复——与本复审互不阻塞）；
- enrollment/issue/redeem 及其幂等、单次码、行锁、DB 唯一索引（B 的主路径，也是全系统最经得起检验的部分）；
- 身份/执行硬边界（【设计提案】§2.1、§5.2、AGENTS 规则 3）与 append-only 审计（`0004`）；
- 既有 transcript-JCS fixture 体系（与本 digest 无关，不变）；
- §5.7 行锁纪律原则（推广适用于新吊销命令）。

**可以删除：**
- spec §12.1 两行 Runner conformance 角色；
- spec §12.2–§12.4 Runner 钉住副本/同步 PR/三仓库 hard-fail CI（或显式 deferred 并写明激活条件）；
- （采纳 B 时）F-01 全套：`recovery_operation_id` 门、十字段 canonical digest、C.1 守卫装置、recovery-status 读回、Runner 受保护 recovery journal、本地状态机的 `RecoveryPrepared`/`RecoveryCommittedAwaitingAdoption`/`RecoveryAdopted` 三态及 adoption 门；
- （采纳 B 时）Canon spec 本身，或降级为 SEM 内部非规范附录。

**需要重新设计：**
- 丢失身份路径 = `runner revoke`（新命令：行锁协议 + `runner.revoked` 审计动作 + 必填 operator/reason + B-same 的既有 Computer 签码小变体）+ 既有 redeem + 操作员纪律（IR-02/IR-04/IR-06）；
- IDL-OD-01/02/07 三项 owner 决策按新方向重写（IDL-OD-05 default-deny 保留）。

**可推迟到后续版本：**
- Computer retirement 命令（§5.7 已登记，含 TOCTOU 锁协议评审）；
- 向量套件编写（既有 §14.7 门禁不变；若 B 采纳则此项随 spec 一起撤销）；
- 任何 Runner 侧自动化回执通道（SEM 2.0 之后；且届时提供真实回执真实性的是 service-key 签名，不是 digest——R4-03 结论正确）；
- 主机属性机器连续性（无真实需求在场；若未来出现，属于新的设计提案，不是本恢复协议）；
- 绑定后执行 fencing 交付（fencing 契约 §8 验收，独立主线）。

---

## 9. 是否建议进入实现阶段

**不建议以当前 PR #33 内容进入实现。** 顺序建议：

1. Owner 先裁决方向性问题（一条）：丢失身份路径采纳 B（推荐 B-same）还是保留 A′（R4 Option B 底线）。
2. 按裁决修订 PR #33 的两份文档（或以更薄的修订取代）：删除 Runner digest 职责与跨平台治理（IR-01/IR-05 在两条路线下都必须做）；按路线保留或移除 F-01/spec。
3. 设计定案后进入实现：吊销命令（IR-04，公共前置）→ 失效路径接线 → 【设计提案】§10 测试矩阵的 B 版 → fencing 契约 §8 验收（IR-08 前置）。
4. R3-X-01（rotation 精确重放缺陷）独立修复，不被本裁决阻塞。

---

## 10. Final joint verdict（最终联合裁决）

# CHANGES_REQUIRED

裁决依据：R4 报告五项 Findings 全部成立（§2），其 Option B 方向正确但不足以回答本次复审受权追问的简化问题；PR #33 现文本含一项不可实现的规范义务（IR-01）与一项方向性过度设计（IR-02），并有真正的公共实现缺口未设计（IR-04）。三项裁决语义中，APPROVED 不成立（存在必须先改的设计文本），NO_GO 不成立（生命周期骨架——rotation/enrollment/审计边界——经受住了独立攻击检验，§5.3/§6 无一场景在两方案下不可处置）。

- **必须保留**：rotation、enrollment/redeem 及其全部既有幂等/并发装置、身份/执行边界、append-only 审计、transcript-JCS fixtures。
- **可以删除**：Runner digest 职责、三仓库向量治理、（B 路线下）F-01 全套装置与 Canon spec 跨平台形态。
- **需要重新设计**：丢失身份路径（吊销 + 重注册，含吊销原语的行锁协议与审计动作）、IDL-OD-01/02/07。
- **可推迟**：Computer retirement、向量套件、自动化回执通道、主机属性连续性、绑定后 fencing 交付。

**审查纪律声明**：本复审未修改任何文件（除本报告自身所在的新分支这一个新增文件）、未创建其他提交、未 push、未改动 PR #33 的代码与设计基线、未宣布原 PR 已获批准。PR #33 保持 OPEN、Draft、基线 `893e714` 不变。
