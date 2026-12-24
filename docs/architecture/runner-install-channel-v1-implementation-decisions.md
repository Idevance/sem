# Runner Install Channel V1 — 实现级定案登记（O-3 / O-8 / O-9）

- Status: **已实现**（分支 `feat/install-channel`；对应 [IVP-SEM-RUNNER-INSTALL-001](../../../dev-ai-om/protocol/IVP-SEM-RUNNER-INSTALL-001.md) Approved 0.2.0；任务 DEV-TASK-135）
- Date: 2026-12-24
- 性质：实现级定案（O-3/O-8/O-9 均为设计候选 133 §12 标注「实现期定案回填」项）；不修改协议已批准语义，仅登记实现所选方案、落点与验收断言。

## 1. O-3 — SEM 侧 `cpk_` 凭据静态加密方案（实现级定案）

| 项 | 定案 | 落点 |
|---|---|---|
| 算法 | **AES-256-GCM**，随机 96-bit nonce，密文 + tag 存 `credential_blob`（`BYTEA`）；记录 `key_id` 供轮换 | `crates/sem-infrastructure/src/identity/credential_vault.rs`（`CredentialVault`） |
| 密钥来源 | 部署 env **`SEM_INSTALL_CREDENTIAL_KEY`**（base64，32 字节）；**缺失或非法 → fail-closed**：`InstallChannelConfig::from_env()` 解析失败，SEM 启动拒绝/mint 端点 503——永不降级明文 | `crates/sem-infrastructure/src/identity/install_api.rs` `InstallChannelConfig` |
| 密文位置 | `runner_install_command.credential_blob`（0.1.0 install）/ `runner_setup_ticket.ticket_blob`（0.2.0 guidance 的 ticket 密文）——两者都只存密文；明文仅存在于 mint 当次内存与（install）offer 线路 / （guidance）兑换响应体 | `migrations/0013_runner_install_guidance_discovery.sql` |
| 轮换 | `key_id` 写入行（`credential_key_id`）；多密钥并存 + 按 `key_id` 选解，未上线时可整体重加密——**轮换流程待 O-3 轮换细则（Owner/IAM）落地后随 ops 增量演进**（本实现已存 `key_id` 预留） | — |
| TB-013 扫描 | 三处扫描断言（审计行 / 日志面 / Runner journal）断言 `credential.value` 与 `setup_ticket` 值零出现；审计只记 `{kind, key_id, fingerprint, value_length}` 与 ticket fingerprint | `crates/sem-infrastructure/tests/runner_install_channel.rs`、window/linux Runner 侧测试 |

**与设计候选 133 O-3 的关系**：O-3 原呈报材料含「Runner 经手凭据（OC-5，已批准）」与「Harness 自拉取（133 备选，138 复活为引导路径主路径）」二选一。本实现两条路径并存：
- `harness_install`：OC-5 已批准偏差——凭据经 offer payload 线路下发、Runner 瞬时经手写 Harness MCP 配置（不落盘持久化，OC-4 现行裁定「瞬时内存持有」）；
- `harness_guidance`：138 D138-4 定案——`cpk_` 经 **setup_ticket 兑换端点**由 Harness 自拉取，Runner 与提示词通道零经手（ticket 只出现在已验证的模板正文内）。
- SEM 侧两条路径的凭据/ticket 存储统一走 `CredentialVault`（AES-256-GCM）。

## 2. O-8 — 单槽拒绝语义细则（第二命令拒绝 vs 排队）

**定案：拒绝，不排队**（语义与实现双侧一致）：

- SEM 端铸造（install/guidance/discovery 三 kind 共享单槽）：该 Runner 已有非终态命令 → **409 `INSTALL_SLOT_OCCUPIED`**（`retryable=false`）；不自动替换、不排队等待。（0.2.0 起跨 kind 单槽：`runner_install_command` 每 Runner 唯一非终态行。）
- 命令通道侧：poll 返回 `commands` 长度 >1 视为协议违背 → Runner 端 `INSTALL_SLOT_OCCUPIED`（防御性不变式；SEM 侧本不会产出）。
- 运维/ops 面（待 OPS-001 0.4.0 批准后）：§2 发起端点 409 `Conflict` + detail 携带现存 `command_id` 供对账（草案已写明）。
- 失败重试链：新命令以 `retries_command_id` 引用被重试命令——是**显式新命令**而非队列。

实现落点：`install_api.rs`（mint 的 `SlotOccupied` 预检 → 409 INSTALL_SLOT_OCCUPIED）；Runner 侧 `SemInstallClient`/`client.rs` poll 长度断言。测试：`single_slot_is_shared_across_kinds`（sem 契约测试）。

## 3. O-9 — TLS 门现状披露

**定案：沿用既有独立门，本任务不新增 TLS 面、不改动传输形态**：

- Runner install 通道（`/internal/runner/v1/install/*`）与 harness 兑换端点（`/internal/harness/v1/setup-tickets/redeem`）沿用 DATA-001 §2 状态：**internal-http 明文**，TLS trusted ingress 归既有独立门（Owner）；SEM 侧不发证书、Runner 客户端不启用 TLS 特性（`reqwest` 无 TLS feature；`https://` origin 在 Runner 客户端配置处被拒绝，`client.rs`/`SemInstallClient` 均显式拒绝）。
- 风险披露不变：凭据/ticket 明文经过内部网络段的风险由既有 TLS 门处置；本设计未新增风险面——0.1.0 的 `credential.value` 经 offer 线路；0.2.0 的 `setup_ticket` 经 offer 正文（兑换响应体带一次性的 `cpk_` 明文）——两者都只在既有「internal-http 明文」风险内。
- 生产启用仍受 INSTALL-001 §13 迁移顺序 ⑥ 单独授权约束；生产前若 TLS 门未落地，按既有门的风险接受/处置执行。

## 4. 验收断言落点（汇总）

| 定案 | 断言/测试 |
|---|---|
| O-3 AES-256-GCM / fail-closed | sem：`guidance_full_chain_and_minting_audit_chain`、`setup_ticket_redeem_one_shot_and_redaction`；Runner：journal TB-013 扫描断言 |
| O-8 拒绝不排队（跨 kind 单槽） | sem：`single_slot_is_shared_across_kinds`；Runner：poll 单槽不变式测试 |
| O-9 沿用独立门 | linux Runner 客户端配置断言拒绝 `https://` origin（`client.rs`）；window Runner 客户端不构造传输层（注入既有 `HttpClient`）——两侧均无新增 TLS 依赖（Cargo.toml / csproj 无变化） |
