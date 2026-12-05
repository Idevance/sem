# SEM_SECURITY_REVIEW — Runner Data Channel V1 独立源码复审 R2（Phase B）

- **审查分支基线：** `feat/runner-data-channel-v1` @ `22a363a923d971adcde70854ae37a0d2041ed050`
  （已核对远端 origin，与任务书基线一致；GitHub Checks：rust SUCCESS、validate-contracts SUCCESS，head_sha 均为 22a363a。）
- **审查日期：** 2026-12-05
- **修复状态（Phase C/D）：** 全部 P1/P2 修复已落地（SEM-R2-01..08；迁移 0008、revoke-session CLI、DataDispatchPolicy）。修复 HEAD：`dc3d94b`（分支 `fix/rdc-r1-hardening`）；逐条 FIXED 标记见联合复审 `SMARK-MCP-PHASE2-CROSS-REPO-R2.md`。
- **审查方式：** 固定 SHA 只读源码审查 + 与协议草案
  `docs/protocol/RUNNER-SEM-DATA-CHANNEL-V1-DRAFT.md`（@ `d730164`）逐条对照。
  复核并吸收前序审查 [PR #25 R1](https://github.com/luqizheng/smark-sem/pull/25) 与
  [PR #26 跨仓库 G1](https://github.com/luqizheng/smark-sem/pull/26) 的全部发现
  （两条 review 分支均基于本基线，本轮逐条在源码中复核确认）。
- **范围：** 注册/认证/轮换/撤销（身份通道沿用已合并的 #10–#19，本轮只复核数据通道接点）、
  Data Session、Challenge/PoP 防重放、Delivery 生命周期、Observation、Heartbeat/Resource、
  数据隔离、迁移与约束、审计、OpenAPI/JSON Schema 一致性。
- **本文件位置说明：** 三个仓库的审查文档统一放在 smark-sem `docs/reviews/`，
  与既有 R1/G1 审查工件保持同一审计线索。

## 0. 结论

**CHANGES_REQUIRED — 与 R1 一致，且新增 1 项 P1（R1 未覆盖）。**

- P0：0
- P1：4（其中 1 项为本轮新增；3 项复核确认 R1 发现仍然存在）
- P2：4（复核确认 R1 的 3 项 + Owner 决策项中 2 项本轮补齐实现）
- 阻断判定：全部 P1 + SEM-DATA-01（任务书指定）为阻断；P2 中
  SEM-R2-05/06 一并修复（协议正确性直接相关），P3 记录后续。

## 1. 复核确认：R1 发现全部仍然存在（逐条源码证据）

### SEM-R2-01 — P1（阻断，本轮新增）：claim 事务从不填充 execution 绑定

**位置：** `crates/sem-infrastructure/src/identity/data_api.rs:646-746`（`claim_once`）。

协议草案 §8.1 规定："The claim transaction populates `execution.runner_id` and
`execution.binding_epoch`"。当前 claim SQL 只 UPDATE `execution_delivery`
（queued → delivered），**整个 `crates/sem-infrastructure/src/` 中不存在任何
`UPDATE execution SET runner_id/binding_epoch` 路径**（全源码检索仅
`execution_api.rs:412` 的 release 更新）。后果：

- Platform 侧 `GET /internal/sem/v1/executions/{id}` 快照的 `binding_epoch`/`runner_id`
  永远为 NULL（`execution_api.rs:261` 直读 execution 行）；
- Platform fencing 失效：dispatch 已建立绑定后，unbound release 仍会以
  `unbound_release_fenced` 受理（`execution_api.rs:365-371` 依赖的
  `binding_epoch IS NULL` 永真），409 `BINDING_ALREADY_ESTABLISHED` 分支不可达；
- 观测的绑定栅栏退化为 delivery 行内自洽，平台视图与投递台账脱节。

**复现：** seed queued delivery → poll claim 成功 → `SELECT binding_epoch, runner_id
FROM execution` → 仍为 NULL。

**修复：** 在 claim 同一事务中填充 execution 绑定（首绑即赢；V1 无 rebind，
已绑定的 execution 不得再派发新 queued 投递——谓词加 `binding_epoch IS NULL` 条件）。

### SEM-R2-02 — P1（阻断）：派发资格谓词不满足协议 §12（RDC-R1-01 复核确认）

**位置：** `data_api.rs:655-681`。claim SQL 只检查：delivery 属于本 runner、
state=queued、心跳行存在、`last_beat_at > now-45s`、`accepting_work`、`NOT draining`。

对照草案 §12（claim 时必须全部成立）：runner active、当前 key 未撤销、session 有效、
liveness、admission、**资源报告新鲜**、**无未解决的 uncertain**、**prompt ≤ 4 MiB**、
单机槽位。缺失项：

1. **runner active / key 未撤销 / session 有效** —— 只在 HTTP 入口
   `require_data_session`（`data_api.rs:100-201`）检查一次；长轮询最长 30 秒
   （`POLL_RECHECK_INTERVAL` 300ms 循环，`data_api.rs:621-641`），等待期间撤销/
   轮换/过期不阻止后续 claim（= RDC-R1-02，本项合并修复）；
2. 资源新鲜度 —— 完全未实现；
3. 未解决 uncertain —— 完全未实现；
4. prompt 尺寸 —— 完全未实现（平台入口有 4 MiB 上限 `execution_api.rs:33`，
   但 claim 时未复核 delivery 行内 prompt_body）；
5. supervisor_state —— `failed`/`unknown` 且 `accepting_work=true` 仍可领新任务
   （心跳表有该列 `migrations/0006:33`，claim 谓词未使用）。

槽位条件由部分唯一索引 `uq_delivery_active_per_computer`（`0006:83-85`）在
创建侧保证，可领取的 queued 行存在即槽位空闲——该条成立，无需重复检查。

**修复：** 完整谓词下沉到 claim 事务 + 每次 claim 迭代内重验
session/runner/key（三态结果：claim 成功 / 空转继续等 / 会话失效立即终止长轮询并返回
401/403/410）。资源 TTL、supervisor 门禁为 fail-closed 默认值，§14.2 未决项
以配置常量表达并在文档标注 pending owner。

### SEM-R2-03 — P1（阻断）：release 与 queued claim 无互斥栅栏（RDC-R1-03 复核确认）

**位置：** `execution_api.rs:396-401`（release 只对
`state IN ('delivered','receipt_accepted')` 打 `release_requested_at`）；
`data_api.rs:670-676`（claim 领取 `state='queued'`，不看 release 标记，也不看
execution 是否已 release_requested）。

**复现（时序竞态）：** 平台受理执行 → queued 投递存在（未 claim，execution
binding 仍 NULL）→ 平台发 unbound release → 受理成功
（`binding_epoch IS NULL` → `unbound_release_fenced`）→ Runner poll → claim
成功领到已被 release 的执行。release 的裁决被 dispatch 静默推翻，违反 §8.2。

**修复：** release 事务栅栏化——queued 投递直接置 `retracted`（平台已释放、
永不派发，同时释放 C3 计算机槽位）；delivered/receipt_accepted 维持
`release_requested_at` 原子打标；claim 谓词加 `release_requested_at IS NULL`。
两事务以投递行锁串行化：claim 先赢则 release 只能对已绑定执行走
bound/unbound-fenced 路径；release 先赢则 claim 无行可领。

### SEM-R2-04 — P2（阻断，任务书 SEM-DATA-01）：Session 签发跨两个事务（RDC-R1-04 复核确认）

**位置：** `data_api.rs:239-335`。事务 A（PoP + challenge 消费 + runner touch，
`:239-261`）提交后，事务 B（session 行 + 审计，`:267-321`）才执行。

故障窗口：A 已提交、B 失败 → challenge 已消费且无 session。同体重试 →
`ChallengeAlreadyUsed`（`:1114-1118`）；新 challenge + 同 request_id 重试 →
B 的 `ON CONFLICT (request_id) DO NOTHING`（`:272-273`）不会命中（行不存在），
实际可恢复——但 `:263-264` 注释宣称的恢复路径依赖这个不易推断的行为，且并发
双提交（同 request_id、不同 challenge）时后到请求收到 409 而非稳定幂等回执。

**修复：** 合并为单一事务（challenge 消费 + session 行 + 审计行同生共死）；
`ON CONFLICT` 时回滚本次消耗的 challenge，再按 request_id 重读：
payload_hash 相同 → 200 幂等回执；不同 → 409 `PAYLOAD_CONFLICT`（任务书要求
的「同 request_id 异 payload 明确拒绝」）。审计与 session 创建结果原子一致。

## 2. P2（随本轮一并修复）

### SEM-R2-05 — P2：Resource Report 无 Field 语义校验、无有界保留（RDC-R1-05 复核确认）

**位置：** `crates/sem-protocol/src/runner_data.rs:144-157`（四个字段均为裸
`serde_json::Value`）；`data_api.rs:552-597`（endpoint 注释宣称
"cpu/memory 必须是对象或缺失"，**实际无任何校验**——注释与代码不符）；
`migrations/0006:45-54`（只 INSERT，无 latest view / 有界清理）。

协议 §9 规定每个指标必须是 `{"value": X}` 或 `{"unavailable": "<reason>"}`，
§9/§13 规定 latest-per-runner + 有界保留（V1 默认 keep-last）。任意 JSON
（包括标量、`{"value": {...对象}}`、空对象）都会被原样入库。

**修复：** endpoint 增加确定性 Field 校验（400 `PAYLOAD_INVALID`）；
插入后按 keep-last-N（默认 N=1，env 可调）清理历史。

### SEM-R2-06 — P2：Observation CHECK 未封闭 started 的 exit 数值列（RDC-R1-06 复核确认）

**位置：** `migrations/0006:109-112`。`ck_observation_started` 只要求
`exit_kind IS NULL`；`ck_observation_no_exit_fields_without_exited`（`:127-129`）
以 `exit_kind` 为锚。因此直接 SQL 可写入 `started` + `exit_code=5`
（exit_kind=NULL，两条 CHECK 均通过）。HTTP 路径被 DTO+validator 拦住
（`data_api.rs:973-992`），但 DB CHECK 的职责是独立守住不变量。

**修复：** 新迁移 0008 重建该 CHECK（started 同时拒绝 exit_kind/exit_code/
exit_signal），附直接 SQL 负向测试。uncertain 已完整（`0006:121-125`）、
exited 已完整（`:113-120`），无需改动。

## 3. Owner 决策项（RDC-OD-01/02）本轮处置

### SEM-R2-07 — OD-01：liveness/资源 TTL 参数

R1 建议保留 45s suspect / 120s stale、资源 TTL 建议 120s。**本轮实现为可配置
常量 + env 覆盖（默认 45s/120s/120s），并在协议草案 §14.2 保持「pending owner
确认」标记，不视为已冻结。** V1 资格谓词只使用 healthy 带（fail-closed）；
stale 带与 suspect-with-capacity 规则保持未实现、等待 Owner 决策。

### SEM-R2-08 — OD-02：admin revoke-session CLI

本轮实现 `sem-server admin runner revoke-session --session-id <UUID> --reason
<TEXT> --operator <ID>`：幂等（重复执行报告 already-revoked）、撤销即拒
（中间件 `revoked_at` 检查已存在 `data_api.rs:159-165`）、追加式审计
（新增 action `data_session.revoked`，迁移 0008 同步扩展 CHECK）。
按 runner 批量撤销暂不提供（无真实需求，保持最小面）。

## 4. 其他记录（不阻断）

| ID | 级别 | 位置 | 说明 |
|---|---|---|---|
| SEM-R2-09 | P3 | `data_api.rs:441-452` | 签名解码按 4 种 base64 变体尝试；与身份通道同宽（`decode_signature_64`），一致性成立，但接受 std 变体超出草案示例的字面。沿用身份通道裁决，不改。 |
| SEM-R2-10 | P3 | `docs/protocol/…DRAFT.md` §14 | 草案 §14 与结尾段仍写「未实现前不得实现」（G1-P2-02）；本轮随修复更新实现状态区分，不标记 wire-frozen。 |
| SEM-R2-11 | P3 | 契约校验 | §14.5 的数据通道错误码 ↔ OpenAPI ↔ fixtures 机械交叉校验尚未扩展；现有 12 个集成测试 + validate-contracts 通过。列为本轮后债务。 |
| SEM-R2-12 | P3 | `data_api.rs:188-192` | 会话中间件每次请求 UPDATE last_seen_at；与 FOR SHARE 重验叠加后长轮询每 300ms 一次写放大。并发非目标，仅记录。 |

## 5. 已确认正确、无需改动的部分（承接 R1 §5 并复核）

- 六端点路由 + 传输门禁/authority Host 逐字节边界（复用身份通道 gate）。
- PoP 四步序（challenge purpose 校验 `:359-361`、nonce hash 比对 `:369-372`、
  key_version 绑定 `:384-389`、信封重建验签 `:390-398`）。
- 撤销即失效 fail-closed：`revoked_at` 检查（`:159-165`）、key_version 绑定
  （`:166-180`，轮换后旧会话立即不可用，`rotation_invalidates_old_sessions` 测试锚定）。
- 心跳/资源绝不被解释为进程退出事实（§4.1 结构性保证：全源码无任何路径由
  超时/过期写入 observation 或 execution 终态）。
- Observation 幂等裁决（observation_id + payload_hash，同 id 同 hash → duplicate，
  异 hash → 409 `:897-932`）、绑定栅栏 412（`:881-888`）、retracted/failed 拒收
  （`:889-896`）。
- Receipt 状态机（delivered → receipt_accepted 行锁，重复 → duplicate，
  跨 runner → 404 无存在预言 `:762-784`）。
- Release handout 原子置位（`release_delivered_at`，恰一次）。
- 跨 Runner 数据隔离（所有 delivery/observation 查询带 runner 归属检查；
  `release_isolation_across_runners`、`receipt_conflicts_and_ownership` 测试锚定）。
- 迁移 0006/0007 主体约束、运行时角色 GRANT；0008 仅补上述 CHECK 缺口与审计 action。
- 共享 session crypto vectors + OpenAPI + JSON Schema + contract validator 存在且 CI 通过。

## 6. 修复后验收（R3 复审入口）

1. §12 完整资格谓词正/反向集成测试（supervisor failed、资源缺失/过期、
   未解决 uncertain、prompt 超限、release 栅栏）。
2. 长轮询期间 session 过期 / key 轮换 / runner 撤销 → 立即错误返回而非继续 claim。
3. release 与 queued claim 先后及竞态两序测试。
4. 签发单事务 + 同 request_id 重放 200 / 异 payload 409。
5. 资源 Field 校验负向 + keep-last 保留。
6. 0008 CHECK 直接 SQL 负向。
7. claim 后 execution 行绑定已填充（平台快照可读）。
8. 全量 fmt/test/clippy（`--all-features`）+ 容器 PostgreSQL 集成 + GitHub Checks。

## 7. 明示不声明

本审查不构成渗透测试、生产就绪批准或传输安全验证；TLS 相关事项按
AGENTS.md 规则 2 延期至 SEM 2.0 之后。真实环境联调（G2/G3）另行记录。
