# SMARK-MCP-PHASE2-R3-SEM — smark-sem R3 独立复审

- **轮次：** R3（独立复审，不是修复）。本轮未修改 smark-sem 的任何文件。
- **审查基线：** `fix/rdc-r1-hardening` @ `a62e728b2a810165597a652b5e84898d04159b14`（审查期间远端 tip 未变；工作区干净）
- **PR：** [#28](https://github.com/luqizheng/smark-sem/pull/28)（Draft、OPEN，base `feat/runner-data-channel-v1` @ `22a363a`，MERGEABLE / CLEAN）
- **审查日期：** 2026-12-06
- **上级报告：** [R3 联合报告](SMARK-MCP-PHASE2-R3-INDEPENDENT-REVIEW.md)；证据见 [`r3-evidence/`](r3-evidence/README.md)

## 0. 结论

**CHANGES_REQUIRED。**

- 上一轮 4 项 P1（SEM-R2-01/02/03）与 4 项 P2（SEM-R2-04/05/06）**关闭属实**，由源码与跨进程探针独立确认；claim 栅栏可靠。
- 新增 **15 项**发现：P2 ×6（其中 3 项带阻断属性）、P3 ×5、INFO ×4。没有 P0，没有新的 P1。
- 阻断点集中在**投递生命周期的收尾**：投递没有终态（R3-SEM-01）、dispatch placement 未实现却被表述为闭环（R3-SEM-02）、claim 交接没有恢复路径（R3-SEM-03）。
- 跨仓库的 P1（R3-X-01，两端 Runner 的轮换丢失响应恢复）根因在客户端，但 SEM 的轮换幂等指纹设计（包含 challenge / nonce / 签名）是修复方案选择的一部分，需要 Owner 决定。

## 1. 基线与验证

| 项 | 结果 |
|---|---|
| `a62e728` 相对 Phase-E 验收报告的 HEAD `64dcfc0` | 只多 2 个纯文档提交，可执行代码与测试逐字节相同 |
| `22a363a..a62e728` 的 wire 影响 | `crates/sem-protocol`、`sdks/`、OpenAPI、共享 fixture **无任何文件变更** |
| `cargo test --workspace`（容器 PostgreSQL 16） | 184 通过 / 0 失败 / 0 忽略 |
| `cargo fmt --check` / `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 均通过 |
| 契约校验（OpenAPI / JSON Schema / 向量 / authority / JCS） | 6 组通过 |
| GitHub CI（基线 SHA） | runs 47538727335、47538723408、47538727340 全部 success |
| 共享 fixture | `runner-identity-crypto-v1.json` `01b54f84…`、`runner-identity-v1-fixtures.json` `4585a962…`、`runner-data-session-crypto-v1.json` `8b133955…` |

## 2. R3 复审入口逐项对照

对应 `SEM_SECURITY_REVIEW.md` §6 列出的 8 个入口。

| # | 入口 | R3 结论 | 证据 |
|---|---|---|---|
| 1 | §12 完整资格谓词正 / 反向集成测试 | **满足** | 【探针】`accepting_work=false`、supervisor failed、无新鲜资源报告 → 各 0 条投递；未解决 uncertain、prompt 超限、release 栅栏 → 【复跑】`runner_data_channel.rs` 18 项全绿 |
| 2 | 长轮询期间 session 过期 / key 轮换 / runner 撤销 → 立即错误返回 | **满足** | 【探针】撤销后 661 ms 内 `403 SESSION_REVOKED`；【复跑】四类失效测试全绿 |
| 3 | release 与 queued claim 先后及竞态两序 | **满足**（新发现锁序倒置） | 【复跑】两序全绿；【探针】bound release 受理、交接恰一次；并发死锁见 R3-SEM-07 |
| 4 | 签发单事务 + 同 `request_id` 重放 200 / 异 payload 409 | **满足** | 【源码】`data_api.rs:261-384`；【探针】重放 200 |
| 5 | 资源 Field 校验负向 + keep-last 保留 | **满足** | 【源码】`data_api.rs:713-780`；【复跑】负向 ×10 |
| 6 | 0008 CHECK 直接 SQL 负向 | **满足** | 【复跑】×2 |
| 7 | claim 后 execution 行绑定已填充（平台快照可读） | **满足** | 【探针】`binding_epoch = 7`、`runner_id` 可读、`bound_to_this_runner = true` |
| 8 | 全量 fmt / test / clippy + 容器 PostgreSQL + GitHub Checks | **满足** | 见 §1 |

入口清单本身没有遗漏，但它只覆盖到"claim 及之前"——本轮的阻断项全部位于清单之外的**生命周期收尾**。

## 3. 上轮发现关闭情况

| ID | 原级别 | R3 结论 | 关键依据 |
|---|---|---|---|
| SEM-R2-01 | P1 | **关闭** | `data_api.rs:978-987` + 探针 |
| SEM-R2-02 | P1 | **关闭** | `data_api.rs:941-974` + 探针 |
| SEM-R2-03 | P1 | **关闭** | `execution_api.rs:399-415` + 探针 |
| SEM-R2-04 | P2 | **关闭** | 单事务；重放 200 |
| SEM-R2-05 | P2 | **关闭** | 源码 + 复跑 |
| SEM-R2-06 | P2 | **关闭** | 迁移 0008 + 复跑 |
| SEM-R2-07 / 08 | Owner 决策 | 实现到位，决策待 Owner | 见 §7 |
| SEM-R2-09 | P3 | 维持原裁决 | — |
| SEM-R2-10 | P3 | **关闭** | 草案 §14 已有实现状态段 |
| SEM-R2-11 | P3 | **仍开放** | §14.5 未做；R3-SEM-10 (a) 是它的直接后果 |
| SEM-R2-12 | P3 | 维持记录 | 未变 |

## 4. claim 栅栏专项

| 检查点 | 结论 |
|---|---|
| claim 可靠填充 `execution.runner_id` / `binding_epoch` | 是。同事务、首绑即赢、影响行数不为 1 即回滚 |
| "claim 成功但未绑定"的窗口 | 未发现 |
| 只校验 runner、忽略 `binding_epoch` 的路径 | 未发现。绑定列全仓库唯一写入点是 `data_api.rs:979`；观测与平台 release 均校验 epoch |
| 旧 epoch 请求 | 412 `STALE_BINDING_EPOCH` |
| 绕过栅栏的更新 | 未发现。`recover-key` 不写 `execution` |
| 事务一致性 | 一致。并发 poll 恰得一条；死锁由 PostgreSQL 整体中止一方 |
| 异常退出 / 响应丢失后的不一致 | **存在缺口**：R3-SEM-01、03、04 |
| 会话撤销 / 轮换对长轮询的影响 | 立即终止 |

关键代码（claim 谓词与绑定，`data_api.rs:941-987`）：

```rust
"UPDATE execution_delivery SET state = 'delivered', delivered_at = now() \
 WHERE delivery_id = (SELECT d.delivery_id FROM execution_delivery d \
 JOIN runner_heartbeat_state h ON h.runner_id = d.runner_id \
 WHERE d.runner_id = $1 AND d.state = 'queued' \
 AND d.release_requested_at IS NULL \
 AND h.accepting_work AND NOT h.draining \
 ...
// 绑定：首绑即赢
"UPDATE execution SET runner_id = $1, binding_epoch = $2, \
 observed_at = now(), version = version + 1 \
 WHERE execution_id = $3 AND binding_epoch IS NULL"
```

## 5. 新增发现

严重级别定义与阻断判定理由见联合报告 §4；本节给出 SEM 侧的位置、调用链与证据。证据文件均在 `r3-evidence/outputs/data-channel/sem-probe.jsonl`（下称"记录 N"）。

### R3-SEM-01 — P2（阻断 #28 合并与 wire-freeze）投递永不离开活动态，C3 单槽被永久占用

- **位置：** `data_api.rs:994-1004`（release 交接只写 `release_delivered_at`）；`data_api.rs:1245-1273`（观测只插行）；`execution_api.rs:399-415`（release 只 retract queued 或打 `release_requested_at`）；`migrations/0006_runner_data_channel.sql:68-69`、`:83-85`。
- **调用链：** `queued → delivered → receipt_accepted` 之后没有任何出边；`failed` 无写入者。
- **复现：** 记录 1。`delivery_row_after_exit_observation.state = receipt_accepted`；`delivery_row_after_handout.state = receipt_accepted`；同机第二条投递 → `duplicate key value violates unique constraint "uq_delivery_active_per_computer"`。
- **影响：** 每台 Computer 一生只能收到一次投递。今天被 placement 未实现所掩盖（R3-SEM-02），placement 落地即成首发故障。
- **修复建议：** Owner 定义终态迁移并同步协议 §8.5 / §10、迁移 CHECK、partial index；补"退出后同机可再次投递"的集成测试。
- **阻断理由：** 合并前不定义终态，等于把一个必然要改的状态机冻结进主干。

迁移中的约束：

```sql
state TEXT NOT NULL CHECK (state IN
    ('queued', 'delivered', 'receipt_accepted', 'retracted', 'failed')),
...
CREATE UNIQUE INDEX uq_delivery_active_per_computer
    ON execution_delivery(computer_id)
    WHERE state IN ('queued', 'delivered', 'receipt_accepted');
```

### R3-SEM-02 — P2（阻断"闭环通过"的验收结论与联合 GO）dispatch placement 未实现

- **位置：** `execution_api.rs:164-236`（submit 只写 `inbox` 与 `execution`）；协议草案 §8.1（`:180`）；`crates/sem-protocol/src/runner_data.rs:36` 的 `COMPUTER_SLOT_OCCUPIED` 无发出点。
- **事实：** 仓库内 7 处 `INSERT INTO execution_delivery` 全部在测试里（`tests/execution_api.rs:311`；`tests/runner_data_channel.rs:322, 392, 1516, 1537, 1751`；`tests/runner_data_channel_live_socket.rs:321`）。live-socket 测试的注释 `:312-313` 写明"平台通道不直接创建投递（selection policy 为后续工作）"。
- **复现：** 记录 1。平台提交 `accepted` 之后，`delivery_rows_created_by_platform_submit = 0`，`poll_after_platform_submit_deliveries = 0`。
- **影响：** Phase-E 验收报告 §4.4 把"平台提交 → claim"写成同一闭环的连续步骤、§7 写"基本数据通道闭环通过"，措辞超出可验证事实。草案 §14.6 与测试注释是如实披露的。
- **修复建议：** 在验收报告与 PR #28 描述中明确限定；Owner 决定 placement 是否属于 #28 范围。

### R3-SEM-03 — P2（阻断 wire-freeze 与 G1-c-4）claim 交接 at-most-once，无恢复路径

- **位置：** `data_api.rs:941-945`（只取 `queued`）、`:978-987`、`:1049-1056`（commit 之后才返回）；协议 §8.2、§10。
- **调用链：** poll 事务提交 → 响应丢失 → Runner 不知道 `delivery_id` → 再次 poll 得 0 条。
- **复现：** 记录 3–5。投递 `delivered`、`receipted = false`、execution 已绑定（epoch 3）；平台快照 `Accepted`；平台对这条 Runner 从未拿到的执行发起 bound release 被受理。
- **修复建议：** Owner 在"幂等重新提供给同一 Runner"、"按 Runner 查询活动投递"、"纳入 §14.4 对账"之间选择。

### R3-SEM-04 — P2（不阻断合并）`recover_key` 不感知数据通道绑定

- **位置：** `crates/sem-application/src/identity.rs:1038-1047`、`:1052-1057`、`:1098-1108`；`identity/store.rs:758-766`。
- **复现：** 记录 6。恢复成功后 `still_bound = true`，`runner_execution_binding_available = false`，`accepted_executions_scope = database_wide_unscoped`；旧 Runner 的身份认证 401、数据会话 403。
- **说明：** 探针为模拟静默窗口，把审查临时库中该 Runner 的 `last_authenticated_at` 回拨了 1000 s（记录字段 `time_warp`）。

静默门与过时注释：

```rust
// 如实边界：静默满窗口 **不等于** 旧进程已退出或旧主机已被隔离——…
if let Some(last_authenticated_at) = runner.last_authenticated_at {
    let since = now - last_authenticated_at;
    if since.num_seconds() < RECOVERY_QUIESCE_SECONDS { return Err(...) }
}
// SEM 自身账本快照：… V1 没有 execution ↔ runner 绑定，该计数是全库范围、无法归属到本 runner，
```

### R3-SEM-05 — P2（不阻断 #28；Owner 决策）没有撤销 Runner 身份 / 退役 Computer 的管理面

- **位置：** `apps/sem-server/src/cli.rs:284-419`；`identity/store.rs:469`、`:483` 是生产代码对 `runner` 表仅有的两处 UPDATE；`RunnerStatus::Revoked` 只在 `store.rs:50`、`:380` 被解析与格式化。
- **依据文档：** 协议草案 `:145`、`:322`；架构文档 `runner-enrollment-and-cryptographic-identity-draft.md:95`。
- **影响：** 活跃的被滥用身份无法撤销；协议 §12 的"runner active"谓词没有可用的撤销输入。

### R3-SEM-06 — P2（不阻断 #28；Owner 决策）平台 inbox 幂等只以 `request_id` 为键

- **位置：** `execution_api.rs:181-191`、`:193-222`、`:225-227`。
- **复现：** 记录 1。同 `execution_id`、不同 body、新 `request_id` → `SEM_STORAGE_FAILED`（retryable），prompt 保持旧值。
- **源码事实：** 同 `request_id`、不同 body → 直接 `Duplicate`，不比对 payload；Runner 通道的对应端点都返回 `409 PAYLOAD_CONFLICT`。

### R3-SEM-07 — P3 锁序倒置可触发死锁

- **位置：** claim 先锁投递再更新 execution（`data_api.rs:941-987`）；release 先 `FOR UPDATE` 锁 execution 再更新投递（`execution_api.rs:325-332` → `:399-415`）。
- **复现：** `r3-evidence/outputs/deadlock/deadlock-probe.json`，SQLSTATE 40P01，release 侧为牺牲者。结果安全，错误被归为存储故障。

### R3-SEM-08 — P3 观测端点接受针对 queued 投递的 started / exited

- **位置：** `data_api.rs:1200-1207`。
- **复现：** 记录 7，两次均 201。

### R3-SEM-09 — P3 `data_session.revoked` 审计行的 `computer_id` 为空

- **位置：** `identity.rs:358-371`；`cli.rs:476-493`（`WHERE computer_id = $1`）。
- **复现：** 记录 2。`identity_audit_cli_shows_issuance = true`、`identity_audit_cli_shows_revocation = false`。

### R3-SEM-10 — P3 协议草案与实现的漂移（6 处）

| # | 草案 | 实现 |
|---|---|---|
| a | `:310` `SESSION_CHALLENGE_PURPOSE_MISMATCH` | `CHALLENGE_PURPOSE_MISMATCH`（`data_api.rs:1412`、OpenAPI `:195`） |
| b | `:137` §6.2 "deployment-tunable via env" | 会话 TTL 为常量 600（`data_api.rs:52`） |
| c | `:334` 轮换在事务内 UPDATE 会话行 | 不 UPDATE；`revoked_at` 保持为空，靠 `key_version` 比对拒绝（记录 2） |
| d | `:264` `active_execution_count` 不一致标记 | 未实现 |
| e | `:223` 回执 `200/201` | 只有 200 |
| f | 平台快照含 `delivery_id` | 恒为 `None`（`execution_api.rs:280`） |

### R3-SEM-11 — P3 观测数据只写不读

`execution_observation` 只有 INSERT；`get_execution`（`execution_api.rs:246-285`）不返回观测。

### R3-SEM-12 — INFO 未认证 challenge 签发无速率限制；过期会话无清扫

记录 8：300 次请求全部 200，1861 ms，行数 1 → 301。协议 §15.3 自述延期。

### R3-SEM-13 — INFO 平台对端密钥 id 硬编码

`crates/sem-infrastructure/src/state.rs:30`。

### R3-SEM-14 — INFO canonical JSON 依赖 `serde_json` 的 `BTreeMap` 键序

`crates/sem-protocol/src/canonical.rs:22-27`；`preserve_order` 未启用，当前成立。

### R3-SEM-15 — INFO 默认监听 `0.0.0.0:8080`，运行时角色策略默认 `any`

`apps/sem-server/src/main.rs`；两条通道共用一个监听器。

## 6. 与 R3-X-01 的关系

轮换丢失响应的缺陷在两个 Runner 的客户端里（详见联合报告 §4 与两份 Runner 报告），SEM 的行为符合自身设计。但 SEM 的指纹设计决定了修复方案的形态：

```rust
fn rotation_fingerprint(cmd: &RotateCommand) -> serde_json::Value {
    serde_json::json!({
        "kind": "key_rotation", "request_id": …, "computer_id": …,
        "challenge_id": cmd.challenge_id.to_string(),   // ← 每次重试都会变
        "nonce": cmd.nonce,                              // ← 每次重试都会变
        "new_public_key": …, "new_key_version": …, "authority": …,
        "signature": …,                                  // ← 每次重试都会变
    })
}
```

`identity.rs:820` 的注释写明意图是"响应丢失后同 request_id 重试回原结果"；只要客户端逐字节重放（方案 A），现有 SEM 不需要改动。方案 B 需要改指纹。选择属 Owner 决策（OD-R3-01）。

## 7. §14.2 / §14.3 专项

**§14.2（45 s / 120 s / 120 s）。** 实现为环境旋钮：`SEM_DISPATCH_LIVENESS_SECONDS`（默认 45）、`SEM_DISPATCH_RESOURCE_TTL_SECONDS`（默认 120）、`SEM_DISPATCH_PROMPT_MAX_BYTES`（默认 4 MiB）、`SEM_RESOURCE_REPORT_RETAIN`（1…10000）；非法值拒绝启动。第三个 120 s（suspect / stale 带）没有旋钮也没有实现。前三个旋钮没有上限。协议没有规定心跳周期。**Owner 尚未确认，本轮未改动任何取值。**

```rust
*field = text.trim().parse::<i64>().map_err(...)?;
if *field <= 0 { return Err(format!("env {name}={text:?} must be positive")); }
...
if !(1..=10_000).contains(&policy.resource_retain) { return Err(...) }
```

**§14.3（revoke-session CLI）。** `sem-server admin runner revoke-session --session-id <UUID> --operator <ID> --reason <TEXT>`（`cli.rs:383-410`），三个旗标必填，幂等，追加审计，之后每次使用 fail-closed，不动执行状态。这是本机管理 CLI：信任来源是能在 SEM 主机上以持有数据库凭据的角色运行二进制；`--operator` 为自报身份。【探针】撤销后心跳 403、长轮询 661 ms 内 403、重复执行幂等。缺口：没有会话列表命令；撤销事件在 `identity audit` 视图中不可见（R3-SEM-09）。**旗标形态待 Owner 确认。**

## 8. 真实环境证据（数据通道部分）

| 项 | 判定 |
|---|---|
| `runner_data_channel_live_socket.rs`（单进程双 socket） | 进程内集成测试，不是真实环境：投递由 SQL 植入（`:312-331`），撤销走 SQL UPDATE（`:428`）而非 CLI |
| R3 跨进程探针 | 在回环上对独立 `sem-server` 进程独立确认了服务端各步语义；投递同样由探针用 SQL 植入（原因见 R3-SEM-02） |
| Runner 侧真实设备数据通道证据 | **不存在**；两个 Runner 仓库都没有数据通道客户端（草案 §14.6、验收报告 §4.4 已披露） |
| 网络方向 | Windows → Linux 可用；Linux → Windows 被中间网络设备拦截，不是已确认的防火墙问题，不归因于 Runner |

## 9. Owner 待决（SEM）

| # | 事项 | 关联 |
|---|---|---|
| OD-R3-01 | 轮换幂等指纹与重试语义（方案 A / B） | R3-X-01 |
| OD-R3-02 | 投递终态迁移 | R3-SEM-01 |
| OD-R3-03 | dispatch placement 的范围与披露 | R3-SEM-02 |
| OD-R3-04 | 未回执投递的重新提供 / 对账 | R3-SEM-03 |
| OD-R3-05 | `recover-key` 与绑定的关系 | R3-SEM-04 |
| OD-R3-06 | Runner 身份撤销 / Computer 退役 | R3-SEM-05 |
| OD-R3-07 | 平台 inbox 幂等键 | R3-SEM-06 |
| OD-R3-08 | §14.2 参数、心跳周期、旋钮上限、suspect / stale 带 | §7 |
| OD-R3-09 | §14.3 CLI 旗标形态、按 Runner 批量撤销、会话列表 | §7 |
| OD-R3-10 | 会话 TTL 是否可调 | R3-SEM-10 b |
| OD-R3-12 | 协议 TLS 条款的对齐 | 联合报告 §5.4 |
| OD-R3-13 | 观测读取面 | R3-SEM-11 |

## 10. 结论与 R4 入口

**结论：CHANGES_REQUIRED。**

R4（修复后复验）入口：

1. 投递终态：执行退出并交接 release 之后，同机可以再次收到投递（集成测试 + SQL 约束同步）。
2. placement：要么 `submit → poll` 的真实集成测试，要么协议与 PR 描述明确写"未实现"。
3. 幽灵投递：响应丢失后同一 Runner 能重新拿到未回执的投递，或有明确的手工对账路径。
4. `recover-key`：对持有活动绑定的 Runner，审计如实报告绑定，流程要求先 release / 对账。
5. 锁序统一；观测前置状态；撤销审计带 `computer_id`。
6. 协议草案 6 处漂移修订；§14.5 契约校验器扩展到数据通道错误码。
7. 全量 fmt / test / clippy、契约校验、GitHub Checks 在修复 HEAD 上全绿。
