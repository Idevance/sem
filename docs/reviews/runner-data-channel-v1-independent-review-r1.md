# SEM Runner Data Channel V1 — 独立源码复审 R1

- **Review status:** CHANGES_REQUIRED
- **审查基线：** feat/runner-data-channel-v1 @ 22a363a923d971adcde70854ae37a0d2041ed050
- **目标交付：** https://github.com/luqizheng/smark-sem/pull/24
- **协议基线：** https://github.com/luqizheng/smark-sem/blob/docs/runner-data-channel-v1/docs/protocol/RUNNER-SEM-DATA-CHANNEL-V1-DRAFT.md
- **审查方式：** 固定 SHA 的只读源码与协议对照；未修改目标分支。CI 证据已核验，但本次没有在独立本地环境重新部署 PostgreSQL 并复跑全部测试，因此不把源码审查表述为独立运行时验证或安全认证。

## 1. 执行摘要

PR #24 覆盖六个 HTTP 端点、Session、Heartbeat、Resource Report、Poll/Claim、Acknowledgement、Observation 和 Release handout。Migration 0006/0007、共享 session crypto vector、OpenAPI、JSON Schema 与契约验证均已纳入。

固定 SHA 的 GitHub Checks：

| Check | 结果 | 证据 |
|---|---|---|
| rust（Format / Test / Clippy） | SUCCESS | https://github.com/luqizheng/smark-sem/actions/runs/47489316849 |
| validate-contracts | SUCCESS | https://github.com/luqizheng/smark-sem/actions/runs/47489321364 |

两项 Check 的 head_sha 均为本次固定基线 22a363a。

**结论：CI 与协议工件验证通过，但当前实现不建议进入协议冻结，也不建议启动 G1-c-4 两端接入。** 发现 3 项 P1、3 项 P2，以及 2 项尚待 Owner 决策的协议冻结事项。此结论针对本次 Data Channel V1 实现，不是否定整个 Runner Identity 体系。

## 2. 必须修复的问题

### RDC-R1-01 — P1：Poll 派发资格谓词未覆盖协议 §12 的强制条件

**位置：** crates/sem-infrastructure/src/identity/data_api.rs，claim_once。

当前 claim SQL 实际检查：delivery 属于当前 runner、状态为 queued、heartbeat 行存在且 last_beat_at 在 45 秒窗口内、accepting_work=true、draining=false。

但协议 §12 规定 claim 时还必须满足：Runner active、当前 key 未撤销、Session 在 claim 时仍有效、liveness 与 resource freshness 条件、单机槽位条件、active binding 不存在未解决的 uncertain、prompt 不超过 4 MiB。

当前 SQL 未检查 supervisor_state、资源报告新鲜度、active execution count/capacity、未解决 uncertain 以及 prompt size。特别是 supervisor_state=failed 或 unknown 但 accepting_work=true、heartbeat 新鲜时，仍可能领取新任务。

协议依据：§12 “All must hold at claim time”。实现依据：https://github.com/luqizheng/smark-sem/blob/22a363a923d971adcde70854ae37a0d2041ed050/crates/sem-infrastructure/src/identity/data_api.rs

**修复要求：**
1. 将完整资格谓词落实到 claim 事务中，而不是仅靠请求入口预检查。
2. 对未决的 suspect/resource TTL 策略，先取得 Owner 决策，再实现对应条件。
3. failed/unknown supervisor 状态不得在没有明确策略的情况下获得派发资格。
4. 增加负向集成测试：failed supervisor、资源过期、uncertain binding、容量不满足、prompt 超限时不得 claim。

### RDC-R1-02 — P1：长轮询期间 Session 过期或 Key Rotation 不会阻止后续 Claim

**位置：** require_data_session、poll_endpoint、claim_once。

当前 Session middleware 在 HTTP 请求进入时检查 expires_at、revoked_at、Runner active 状态和 current_key_version，然后把 VerifiedDataSession 放入 request extensions。

但 poll 最长等待 30 秒，循环中的 claim_once 只使用这个已验证的内存对象，没有再次检查 Session 是否已过期、是否已撤销、Runner 是否已被撤销、current_key_version 是否已变化。

因此 Runner 可以在 Session 还剩很短有效期时开始 long-poll；等待期间 Session 到期或发生 Key Rotation，随后仍可能在旧请求中成功领取任务。这与协议 §12 的 session valid at claim time 及密钥轮换立即失效要求不一致。

**修复要求：**
1. 在每次 claim 的事务内重新验证 Session、Runner active 状态、revoked_at、expires_at 和 current_key_version。
2. Session 失效后立即终止 long-poll，不再继续 claim。
3. 增加测试：long-poll 等待期间过期；long-poll 等待期间 Key Rotation；Runner 撤销期间 poll。

### RDC-R1-03 — P1：未绑定的 Release 可能无法阻止尚未领取的 queued Delivery

**位置：** crates/sem-infrastructure/src/execution_api.rs 的 release 接受逻辑；data_api.rs 的 claim_once。

Release 接受逻辑仅对 delivered/receipt_accepted 状态设置 release_requested_at，不处理 queued。与此同时，Poll 的 claim SQL 仍会领取符合条件的 queued delivery，没有检查 execution 是否已进入 release_requested 状态。

协议 §8.1 说明 queued delivery 可以先于 claim 存在，claim 才填充 execution binding；协议 §8.2 又要求 release 接受后 Runner 下一次 poll 收到 release 指令。

在 queued delivery 已存在、但 execution 尚未绑定的窗口内，如果 Platform 接受 unbound release，当前实现可能只更新 execution 与 release_log，而 queued delivery 不会被标记；后续 poll 仍可能把已经 release 的工作交给 Runner。

**修复要求：**
1. 明确 unbound release 与 queued delivery 并存时的裁决规则。
2. Release 接受与 queued claim 必须在数据库事务层互斥或使用状态栅栏，确保只有一个操作胜出。
3. Poll 不得领取已经被 release-fenced 的 queued execution。
4. 增加竞态测试：queued 状态下先 release、先 poll，以及两者并发。

## 3. 应修复的问题

### RDC-R1-04 — P2：Session 签发跨两个事务，失败重试会产生不可恢复的 request_id

**位置：** data_api.rs 的 session_endpoint。

当前流程先在事务 A 中验证 PoP、消费 challenge、更新 runner authentication 状态并提交；之后才在事务 B 中插入 runner_data_session 和审计事件。

如果事务 A 成功，而事务 B 因暂时性数据库错误失败：原 challenge 已被消费；同一请求体重试会遇到 ChallengeAlreadyUsed；使用新 challenge 重试但沿用原 request_id，会因为 request_id UNIQUE 且 payload_hash 不同而冲突。因此该 request_id 不能按注释所述通过“新挑战 + 同锚点”恢复。

并发的同请求重试也可能在初始幂等查询都未命中时争抢同一个 challenge，后到请求收到 ChallengeAlreadyUsed，而不是稳定返回原会话。

**修复要求：** 尽量将 challenge consume、session insert、audit insert 放在同一数据库事务；若不能合并，则设计明确可恢复的 request-id 状态机。增加事务失败注入和并发重放测试。

### RDC-R1-05 — P2：Resource Report 未执行 Field 语义校验，且没有体现有界保留策略

**位置：** runner_data.rs 的 ResourceReportPayload；data_api.rs 的 resource_report_endpoint；Migration 0006。

DTO 将 cpu、memory、disks、runner_load 定义为任意 JSON Value。Endpoint 仅转换为 JSONB 后写入，没有验证指标是否符合协议规定的 {value: ...}/{unavailable: ...} 语义，也没有检查字段结构与类型。

此外，协议 §9 规定 latest-per-runner 加 bounded recent history；当前实现只持续 INSERT，未看到 latest view 或有界清理策略。

**修复要求：**
1. 增加按字段定义的 Field 语义校验，拒绝标量、错误对象结构和非法 unavailable 值。
2. 明确 latest report 查询方式及历史保留上限/清理机制。
3. 增加非法字段结构和保留策略测试。

### RDC-R1-06 — P2：Migration 0006 的 Observation CHECK 未完全封闭非 exited 类型的 exit 数值列

**位置：** migrations/0006_runner_data_channel.sql 的 ck_observation_started 与 ck_observation_no_exit_fields_without_exited。

当前 CHECK 确保 started 的 exit_kind 为 NULL，并确保非 exited 类型没有 exit_kind；但没有确保 started 的 exit_code/exit_signal 同时为 NULL。直接 SQL 写入 started + process_identity + exit_code（exit_kind=NULL）可能绕过当前跨字段约束。

API DTO 与 validator 能阻止正常 HTTP 路径提交该形状，但数据库 CHECK 的目标是独立守住数据不变量，不能只依赖应用层。

**修复要求：** started 必须同时拒绝 exit_kind、exit_code、exit_signal；补充直接 SQL 负向迁移测试。复核 uncertain 的所有跨字段组合是否与协议完全一致。

## 4. Owner 决策项

### RDC-OD-01 — 对应协议 §14.2：Heartbeat / Resource freshness 参数

协议草案列出以下待 Owner 确认项：heartbeat suspect 默认 45 秒、heartbeat stale 默认 120 秒、resource freshness TTL。

当前实现把 45 秒硬编码为单一派发窗口，未表达 45/120 两阶段 liveness，也没有 resource freshness 条件。不能把代码中的 45 秒视为已经完成 Owner 确认。

**建议供 Owner 决策：** 保留 45 秒 suspect、120 秒 stale；resource freshness 暂建议 120 秒。若确认，应把这些参数集中配置并在文档、实现、测试中保持一致。以上为审查建议，不代表已代 Owner 决定。

### RDC-OD-02 — 对应协议 §14.3：Session 撤销 CLI

协议定义了 admin revoke-session 能力，但本次实现只提供 revoked_at 数据字段和鉴权检查，没有看到完整的 CLI 管理入口。

**建议供 Owner 决策：** 提供最小化命令：

sem-server admin runner revoke-session --session-id <UUID> --reason <TEXT> --operator <ID>

要求命令幂等、撤销后立即拒绝后续请求，并记录追加式审计。还需确认审计 action 是否新增 data_session.revoked，以及是否允许按 runner_id 批量撤销。该命令形状是建议，不是既定决策。

## 5. 已完成且本轮不再重复要求的项目

- Migration 0006/0007 已存在。
- 六个 HTTP 路由已存在。
- Session PoP 与 key_version 绑定已有实现。
- Poll 使用事务与 FOR UPDATE SKIP LOCKED，基本原子 claim 结构成立。
- Receipt 对 delivered → receipt_accepted 使用行锁，重复 accepted 返回 duplicate。
- Observation 使用 observation_id + payload_hash 幂等裁决，三态追加式存储已有基础。
- Release handout 使用 release_delivered_at 原子置位。
- session crypto vector、OpenAPI、JSON Schema 和 contract validator 已落地。
- 固定 HEAD 的 rust 与 validate-contracts 两项 CI 均成功。

这些是现有成果，不应在修复任务中推倒重做。

## 6. 修复后的复审验收

至少补充以下测试后，再提交 R2：
1. Poll 完整资格谓词的正反向集成测试。
2. Session 到期、Key Rotation、Runner revoke 与 long-poll 并发测试。
3. Release 与 queued claim 先后及并发测试。
4. Session 签发事务失败注入、同请求并发重试测试。
5. Resource Field 语义与历史保留测试。
6. Observation CHECK 直接 SQL 负向测试。

修复后重新执行 workspace fmt/test/clippy、容器 PostgreSQL 集成测试和两个 GitHub Actions Checks，并以新 HEAD 作为 R2 固定审查基线。

## 7. 最终裁决

**R1 = CHANGES_REQUIRED。**

- 不批准 PR #24。
- 不合并 PR #24。
- 不将协议标记为 wire-frozen。
- 暂不启动 G1-c-4 Windows/Linux 两端 Data Channel 接入。
- 修复上述 P1/P2 后进入 R2 独立复审。
- §14.2、§14.3 必须由 Owner 明确决策后才能关闭。
- §14.4 uncertain/reconciliation 可继续作为 V1 明确非目标，但在另行设计并验收前，不得实现自动重新派发或自动认定进程退出。

本报告只评价固定 SHA 的源码与协议一致性；不构成完整渗透测试、独立部署安全认证或生产就绪批准。