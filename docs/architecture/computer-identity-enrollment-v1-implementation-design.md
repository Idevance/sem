# Computer Identity & Enrollment V1 — 实施设计

- Status: **实现中 / 对应分支 `feat/computer-identity-enrollment-v1`**
- Date: 2026-12-04
- 授权来源：用户任务书「SEM Computer Identity、一次性注册与 Runner 密钥生命周期完整实现」（明确授权实现本任务限定范围内的身份注册功能）。
- 输入决策：
  - PR #9 `docs: define single execution per computer policy`（<https://github.com/luqizheng/smark-sem/pull/9>，docs-only：`docs/architecture/computer-identity-and-single-execution-design-draft.md` 等，用户确认的 V1 Option A 拓扑与注册码模型）；
  - [Runner Enrollment and Cryptographic Identity Draft](runner-enrollment-and-cryptographic-identity-draft.md)（SEM-D-01 修订稿）；
  - [D-04 Cryptographic Profile Decision](../protocol/D04-CRYPTOGRAPHIC-PROFILE-DECISION.md)（APPROVED BASELINE：Ed25519 / RFC 9421 / RFC 9530 / RFC 8785 JCS）；
  - [Execution Identity, Lifecycle, Fencing and Delivery Contract](../protocol/EXECUTION-IDENTITY-LIFECYCLE-FENCING-DELIVERY-CONTRACT-DRAFT.md)。
- 范围红线：不改 AI-PM；不实现 WSS / 长连接 / 派发（SEM 2.0 Roadmap）；不触碰现有 Platform↔SEM D-04 执行通道语义；不实现 Computer-level execution slot（PR #9 的 slot 部分不属于本任务授权范围，仅身份与密钥生命周期）。

## 1. 现状盘点（实现前事实）

已有能力（复用，不重复实现）：

| 能力 | 落点 |
|---|---|
| D-04 请求验签 / 响应签名中间件（RFC 9421 + 9530，Ed25519） | `sdks/rust/crates/cognivance-sem-sdk` `signing.rs`；`crates/sem-infrastructure/src/execution_api.rs` 挂 `/internal/sem/v1` |
| Platform↔SEM 执行通道（Inbox 幂等 / 快照 ETag / release fencing） | `execution_api.rs` + `migrations/0001_sem_inbox.sql` |
| 密钥装配（env 显式提供，fail-closed） | `state.rs`：`SEM_PLATFORM_PEER_KEY_B64` / `SEM_SIGNING_KEY_B64` / `SEM_SIGNING_KEY_ID` |
| 域原语 | `sem-domain`：`RunnerId` / `ConnectionId` / `DispatchOperationId` |
| CI | `cargo fmt --check` + `cargo test --workspace`（postgres:16 service）+ `clippy -D warnings`；docs 变更另有 `sem-contracts.yml` 校验器 |

缺口（本任务补齐）：SEM 服务身份密钥、Computer 实体、一次性注册码、Runner 注册、proof-of-possession、在线轮换、丢钥恢复、身份审计、Runner 通道 HTTP API、管理 CLI。

## 2. 密钥模型（三套密钥，互不复用）

| 密钥 | 属主 | 用途 | 生命周期 | 存储 |
|---|---|---|---|---|
| Platform 请求签名密钥 | AI-PM | D-04 请求验签（SEM 侧持公钥） | AI-PM 管理 | env `SEM_PLATFORM_PEER_KEY_B64`（现状不动） |
| SEM D-04 响应签名密钥 | SEM | Platform↔SEM 响应签名 | env 显式配置，轮换由部署层做 | env `SEM_SIGNING_KEY_B64` + `SEM_SIGNING_KEY_ID`（现状不动） |
| **SEM Service Identity Key**（新增） | SEM | Runner 通道：challenge 信封签名 + 认证成功后的身份 assertion 签名 | 首次启动自动生成，此后永久同一身份 | 文件（见 §3） |
| **Runner Identity Key**（新增） | Runner 本机 | 首次注册与后续 proof-of-possession | Runner 生成，SEM 只存公钥（版本化） | Runner 私钥永不离开主机（客户端职责，本文档只约束 SEM 侧） |

**不复用裁决**：Service Identity Key 与 `SEM_SIGNING_KEY_B64` 分开。依据 D-04 §1/§4（"The Platform and SEM service keys MUST NOT be reused as Runner identity keys"、各 principal 独立密钥 + 用途/环境隔离）；复用将使 Runner 信任域与 Platform HTTP 签名域共享一把私钥，域分离（domain separation）只剩签名前缀，轮换/撤销语义也不同（env 轮换 vs 永久身份）。本设计按独立密钥实现，并在测试中断言两者不混用（12.2-9）。

## 3. SEM Service Identity Key 初始化与持久化

- 首次启动：`SEM_SERVICE_KEY_PATH`（默认 `<cwd>/data/sem-service-key.json`）不存在 → 生成 Ed25519 keypair（CSPRNG），组装 JSON `{version:1, key_id, created_at, private_key_b64, public_key_b64}`。
- **何时允许生成**：默认行为（`SEM_SERVICE_KEY_MUST_EXIST=false`）只面向首次部署。重新部署与生产启动必须设置 `SEM_SERVICE_KEY_MUST_EXIST=true`：文件不存在即 fail-closed（`ServiceKeyError::Missing`），路径配错 / 卷未挂载 / 误删都不会静默换出一个新身份。开关只接受 `true` / `false`，其他取值启动失败。
- **公钥导出（IR-03）**：`sem-server admin identity service-key show [--service-key-path <path>] [--format text|json]` 只加载既有密钥并输出 `key_id` / 公钥（标准 base64）/ `public_key_sha256`（对 32 字节原始公钥求 SHA-256）。不输出私钥；文件不存在时失败而不是生成。不需要数据库。
- **轮换第一步（工具）**：`sem-server admin identity service-key generate --out <新路径>` 在全新路径生成一把新钥；目标已存在（含当前生效的身份文件）时拒绝且不改动既有文件。完整的双信任锚过渡流程是设计，见 [信任锚 Runbook](../integration/runner-identity-trust-bootstrap-runbook.md)。
- `key_id` 形如 `sem-identity-<public_key 前 8 字节 hex>`，随文件持久化。
- 写入协议（crash consistency + 并发首次启动）：
  1. 同目录写唯一临时文件（`create_new`），完整写入 + flush；
  2. `hard_link(temp → final)`：目标已存在则失败（并发第二个实例输家）→ 输家删除自己的临时文件后**读取既有文件**加载（保证两实例同身份）；
  3. 删除临时文件。
  - Unix：临时文件创建时通过 `OpenOptionsExt::mode(0o600)` 设置权限；加载既有文件时拒绝 symlink、非普通文件、非 0600 文件权限及 group/other 可写父目录；权限不安全时 fail-closed，不自动 chmod 或重写。
  - Windows ACL 显式验证尚未实现；Windows 部署必须由管理员配置并验证仅 SEM 服务身份和批准的管理员可访问密钥文件。不能把 Unix mode 检查视为 Windows ACL 控制。
  - Windows 部署可用 `scripts/verify-service-key-acl.ps1` 核对 DACL（禁用继承、仅受权主体）；它是部署前置条件的验证辅助，**不是运行时强制**。
  - 目录 fsync 无可移植 API，不承诺掉电级 durability（记录为已知限制）。
- 后续启动：读取并解析；格式错、配对校验失败（私钥推导公钥 ≠ 文件内公钥）、权限错误 → **fail-closed 启动失败**，绝不静默再生成。
- `Debug`/日志红线：私钥字节不进 `Debug`、tracing、错误信息（测试覆盖）。
- 多实例：V1 单实例约束——两个 SEM 实例共享同一 `SEM_SERVICE_KEY_PATH` 时同身份，但 V1 不声明 HA 支持。

## 4. ComputerId 与一次性注册码

### 4.1 ComputerId

- 由 SEM 签发：UUIDv4（CSPRNG）；创建后不可变；Runner 不能选择/修改；轮换不产生新 ComputerId；不使用 hostname/IP/MAC/硬件序列号（这些只能进 `display_name`/`metadata` 等非身份字段）。

### 4.2 注册码

- 格式：`<computer_id-uuid>.<random>`，`random` = 32 字节 CSPRNG 的 base64url（无 padding，43 字符，256 bit 熵）。
- 签发（受保护操作，见 §8 CLI）：建 `computer` 行 + `computer_enrollment_code` 行；**只存 `random_code_hash = SHA-256(random 32B 原始字节)`**；明文只在签发响应中出现一次。
- 有效期默认 600s，可配置，下限 60s / 上限 3600s。
- 撤销：`revoked_at` + 操作者；已消费/已撤销不可再动。
- 不进日志/trace/telemetry；CLI 输出带一次性展示警告。

### 4.3 兑换（redeem）事务

单一 PostgreSQL 事务内完成，步骤：

1. 解析 code → `computer_id` + `random`；`request.computer_id` 必须与解析值一致；
2. 按 `random_code_hash` 查 open 注册码行（hash 唯一索引直接定位；多次哈希查询不可用时失败）；
3. 校验未过期/未撤销/未消费、`computer.status='active'`；
4. 校验公钥（algorithm=ed25519，32 字节）与 metadata 尺寸；
5. `INSERT runner`（部分唯一索引 `uq_runner_active_per_computer` 兜底一机一有效 Runner）；
6. `INSERT runner_public_key (key_version=1, active)`；
7. `UPDATE computer_enrollment_code SET consumed_at, consumed_by_runner_id WHERE consumed_at IS NULL AND revoked_at IS NULL AND expires_at > now()`（影响行数=0 → 冲突/过期，回滚）；
8. `INSERT runner_enrollment_request(request_id PK, payload_hash)`（幂等锚点）；
9. `INSERT identity_audit_event(enrollment.redeemed / runner.enrolled)`。

幂等语义：

- 同 `request_id` + 同 canonical payload 重试 → 返回原结果（enrolled，同 runner_id）；
- 同 `request_id` + 不同 payload → `409 PAYLOAD_CONFLICT`；
- 20 并发不同公钥抢同一码 → 恰一个成功，其余确定性 `ENROLLMENT_ALREADY_CONSUMED`；失败者不产生任何行。
- 失败的兑换不落 `runner_enrollment_request`（无副作用，允许同 request_id 重试）。

## 5. Proof-of-Possession（HTTP challenge-response，transport-neutral）

沿用 D-04 算法族（Ed25519 + RFC 8785 JCS），但 WSS profile 不能直接套用于 HTTP 请求-响应，故定义独立、显式的 transport-neutral 消息格式（D-04 §3 授权的同类做法，domain separation 明确）：

```
signed_bytes = "SEM-RUNNER-HTTP-AUTH-V1\n" || JCS(transcript)

transcript = {
  "audience":    "sem-runner-channel-v1",       // 固定
  "authority":   <请求 Host 头>,                 // 绑定端点
  "purpose":     "authenticate" | "key_rotation",
  "computer_id": <uuid>,
  "runner_id":   <uuid>,
  "key_version": <u64 当前有效版本>,
  "challenge_id":<uuid>,
  "nonce":       <base64url 32B>,
  "issued_at":   <unix 秒>,
  "expires_at":  <unix 秒>,
  "rotation":    {                               // 仅 purpose=key_rotation 时存在
    "request_id":     <uuid>,
    "new_public_key": <base64 std 32B>,
    "new_key_version":<u64>
  }
}
```

- JCS 限定值域：ASCII 字符串 + ≤2^53 无符号整数（UUID/base64url 均为 ASCII），键排序 = UTF-16 码元序（ASCII 等价于字节序）；canonical 序列化器在 `sem-protocol` 实现，单测覆盖字符串转义/键序/整数案例，并声明「限定值域内 RFC 8785 一致」的证明边界。
- Domain separation：前缀 `SEM-RUNNER-HTTP-AUTH-V1` ≠ D-04 WSS `SEM-RUNNER-WSS-AUTH-V1` ≠ Platform HTTP；跨用途 transcript（authenticate vs key_rotation）字段不同，签名不可互换。
- Challenge：32B CSPRNG nonce，TTL 60s，一次一用；DB 存 `nonce_hash = SHA-256(nonce)`；`challenge_id` 返回给客户端。
- 验证：先按 challenge + 当前 active 公钥验签 → 再 `UPDATE runner_auth_challenge SET consumed_at WHERE consumed_at IS NULL RETURNING`（0 行 = 重放，fail-closed）；并发同 nonce 重放恰一个成功。
- 旧 key version 不能认证：签名只对 `runner_public_key.status='active'` 的当前版本验证；轮换提交后旧版本立即失效。
- 认证成功 ≠ 业务授权：V1 返回 SEM Service Identity Key 签名的短期（5 min）identity assertion（JCS + Ed25519），仅供后续 SEM/AI-PM 消费方校验身份；不派发、不解除任何执行约束。
- Challenge 签发本身不要求身份（Runner 尚未证明自己）；响应携带 SEM 对 challenge 信封的签名（用 Service Identity Key），供 Runner 侧防钓鱼校验。

## 6. 在线密钥轮换（Key Rotation）

- 前置：purpose=`key_rotation` 的 challenge。
- 请求（`POST /internal/runner/v1/keys/rotations`）：当前私钥对 rotation transcript 签名；transcript 绑定 computer_id、runner_id、当前 key_version、新公钥、新 key_version、request_id、nonce、purpose。
- 单事务：`SELECT runner FOR UPDATE` → 校验 active → 校验 `transcript.current_version == runner.current_key_version` → 校验 `transcript.new_key_version == current+1` → 用当前 active 公钥验签 → 原子消费 challenge → `INSERT runner_public_key(new_version, active)` → 旧版本 `revoked`（立即失效，无 overlap）→ 更新 `runner.current_key_version` → `INSERT runner_key_rotation(request_id PK, payload_hash, from/to version)` → 审计。
- 并发：两把不同新公钥同时从 K1 轮换 → 行锁串行化，输家 `STALE_KEY_VERSION`（412）；无分叉、无回退。
- 响应丢失：同 `request_id` + 同 payload 重试 → 幂等回原结果；不同 payload → `409`。
- 不需要注册码；ComputerId 不变。
- 数据库提交失败 → 整体回滚，无半提交。

## 7. 丢钥恢复（管理员授权）

> **身份恢复 ≠ 执行恢复。** 本节描述的是 *Identity Recovery*（替换 Runner 身份密钥）。
> 它不建立、不证明、也不替代 *Execution Recovery*（执行槽位的隔离与释放）——后者是
> 执行控制层的独立状态转换，在 V1 中没有实现（派发/绑定通道延期 SEM 2.0）。

- 无远程管理员认证体系（现状事实）→ 恢复只提供 SEM 主机本地 CLI，不新增匿名 HTTP 恢复端点。
- `sem-server admin runner recover-key --computer-id <uuid> --public-key-file <path> --operator <id> --reason <text> --process-isolation-evidence-ref <ref> --ledger-reconciliation-ref <ref>`：
  - 两个证据引用均为必填：旧主机/进程隔离证据，以及执行台账核对记录。缺失或空白时 fail-closed。
    **必填只是审批留痕的完整性检查**：SEM 不解析、不验证引用内容，非空字符串不代表隔离或对账已成立。
  - **活跃度静默门（fail-closed，无绕过开关）**：runner 最近一次**成功认证**必须早于 `RECOVERY_QUIESCE_SECONDS`（900 秒）静默窗口，否则拒绝恢复（`RecoveryRunnerRecentlyActive`）。窗口内有认证 = 旧密钥仍在被使用；丢钥场景下旧 runner 无法再认证，窗口自然过期。该条件来自 SEM 自身的认证账本，不依赖操作员字符串。
  - **900 秒静默窗口的如实边界——它是活跃度观测，不是进程隔离证明**：
    - 能证明：窗口内没有旧密钥成功通过认证（排除了"旧持钥者仍在正常发请求"这一种可观测情形）。
    - **不能**证明：旧 Runner 进程已退出；旧主机已被隔离；网络分区中的旧 Runner 已失去执行能力；正在运行的执行已停止；执行账本已完成可信对账。
    - 旧进程完全可以存活但静默（被防火墙丢弃、分区、或只是暂时没有请求）。因此静默窗口**不得**被引用为隔离证据，也不得被描述为"独立进程隔离"。
  - **证据归因分离**：审计事件的 `sem_observed`（SEM 自身事实）与 `operator_evidence`（操作员提供、SEM 未验证）分开记录，杜绝把操作员声明伪装成 SEM 验证结果：
    - `sem_observed`：`last_authenticated_at`、`quiesce_window_seconds`、`quiesce_observation`（`never_authenticated` / `no_successful_authentication_within_window`）、`process_isolation_established`（恒 `false`）、`accepted_executions_pending_release`、`accepted_executions_scope`（恒 `database_wide_unscoped`）、`runner_execution_binding_available`（恒 `false`）、`operator_evidence_independently_verified`（恒 `false`）。
    - `operator_evidence`：两个外部引用字符串 + `verification: "unverified_operator_reference"`。
    - `recovery_scope`：`kind: "identity_key_recovery_only"`、`execution_slots_released: 0`、`execution_state_changed: false`。
  - 引用和 operator/reason 一并写入身份审计，便于追溯；不能将普通文字引用等同于 SEM 已验证的进程退出证明。
  - 单事务：锁 computer + active runner；`new_version = current+1`；旧 active key → revoked；新公钥 → active；审计含 operator、reason、证据引用、时间戳、新旧 key_version。事务后段失败（如审计写入失败）整体回滚，不产生部分密钥更新。
  - ComputerId / RunnerId 不变；key_version 单调继续；**旧密钥立即失效**（恢复前签发的 challenge 提交 → `STALE_KEY_VERSION`；恢复后新 challenge 用旧钥签名 → `SIGNATURE_INVALID`）。
  - 并发：认证与恢复都锁 runner 行，线性化后恰有一个成功——认证先提交则静默门拒绝恢复；恢复先提交则旧钥认证得到 `STALE_KEY_VERSION` 且 challenge 未被消费。
- **不触碰 execution/inbox/release_log**：身份恢复不释放 active/uncertain reservation，不转移任何执行的绑定，不伪造 process-exit evidence（集成测试用数据库绊线触发器证明恢复路径对这些表零写入）。恢复通过 `IdentityTx::accepted_executions_pending_release` 只读快照 pending 槽位数写入审计，供事后比对操作员的对账证据；**该计数是全库范围**——V1 的 `execution.runner_id` / `binding_epoch` 尚未写入，无法归属到被恢复的 runner，因此不能据此判定该 runner 是否仍持有执行槽位。release 只能走 release 通道。证据引用只是强制运维审批记录；独立验证 host/process isolation 和 ledger reconciliation 的执行控制层仍是生产启用前置条件。
- **未关闭缺口（RIV1-P1-03，P1）**：SEM V1 没有独立的进程/主机隔离证据来源。关闭它需要：(1) Runner 侧上报经签名、防重放的进程退出/主机隔离证据（绑定 `runner_id` + `key_version` + `binding_epoch` + `boot_id`/`supervisor_instance_id`）；(2) SEM 执行状态机接收并裁决该证据，与账本对账一起驱动执行槽位的隔离/释放；(3) 身份恢复只在执行面完成独立裁决后才允许解锁执行。这三部分都依赖执行通道（WSS/派发），随 SEM 2.0 交付；在此之前，密钥恢复后旧执行必须保持隔离/不确定状态，不得因换钥而释放。
- 普通在线轮换无法绕过旧钥证明（signature verify 用当前 active 公钥）；未持钥者只能走本 CLI（有审计）。

## 8. 管理员 CLI（受保护签发面）

宿主 `apps/sem-server`（与 serve 同一二进制），本地操作员语义（同机执行 = 受信操作员；记录 operator 字符串 + 时间，不做远程认证）：

| 命令 | 行为 |
|---|---|
| `admin computer create-enrollment --display-name N --operator ID [--ttl-seconds S]` | 建 computer + 注册码；**明文注册码只输出一次**（stdout，带安全提示）；不入日志 |
| `admin enrollment revoke --enrollment-code-id U --operator ID [--reason S]` | 未消费码撤销 |
| `admin runner recover-key …` | §7 |
| `admin computer list` | 列 computer + 有效 runner + key_version |
| `admin identity audit --computer-id U` | 追加式审计时间线（恢复可追溯） |

参数解析手工实现（不引入 clap），错误 fail-closed。注册码永不进入 tracing（CLI 与服务端共用 redaction 纪律）。

## 9. HTTP API（Runner 通道 `/internal/runner/v1`）

| 端点 | 请求 → 响应 | 鉴权 |
|---|---|---|
| `POST /internal/runner/v1/enrollments/redeem` | code + 公钥 + request_id → runner_id/key_version | 注册码知识证明（code 本体） |
| `POST /internal/runner/v1/auth/challenges` | computer_id + purpose → challenge（含 SEM 签名信封） | 无（nonce 签发无害） |
| `POST /internal/runner/v1/auth/verifications` | challenge_id + 签名 → assertion | 持当前私钥 |
| `POST /internal/runner/v1/keys/rotations` | rotation 签名 → 新 key_version | 持当前私钥 |

- 请求/响应 DTO 在 `crates/sem-protocol`（`runner_identity` 模块），镜像现有 envelope 风格（`message_type`/`schema_version`/request_id），错误复用 `ProtocolErrorEnvelope` 形状（runner 通道自己的 code 枚举）。
- **传输机密性与可信入口门禁**（V1 事实：SEM 进程无 TLS 终结）：
  - env `SEM_RUNNER_CHANNEL_MODE` ∈ `disabled`（**默认**，通道整体关闭，redeem 等 → 503 fail-closed）/ `internal-http`（显式声明内网明文，启动时高声告警，审计事件记录 transport 模式）/ `https`（必须同时配置至少 32 字节的 `SEM_RUNNER_TRUSTED_INGRESS_TOKEN`）。
  - `https` 模式下，SEM 仅接受带 `X-SEM-Trusted-Ingress-Token` 且常量时间匹配的请求；TLS ingress 必须删除外部客户端传入的同名 header，再注入内部共享令牌。无令牌/错误令牌的直连后端请求分别 fail-closed（503/403）。
  - V1 **不实现进程内 TLS 终结**：可信 ingress 必须终结 TLS、验证 Runner 证书、剥离外部伪造 header 并注入令牌；SEM 后端还必须绑定私有接口/Unix socket 或受防火墙保护，不能暴露给不可信网络。共享令牌只认证 ingress→backend 跳，不代替 TLS，也不证明进程退出。
- **传输安全（HTTPS / TLS / 前置 TLS Ingress）的实现延期至 SEM 2.0 之后（owner 决定 2026-12-04，AGENTS.md 规则 2）。** 在此之前 `https` 模式只是「声明 + 令牌门禁」：不终结 TLS、未做部署验证，不得描述为已实现的传输安全；RIV1-P1-02 / IR-04 的部署验证状态为延期（未验证）。
  - `internal-http` 仅限受控内网开发/试运行。Runner 客户端必须验证 TLS 证书、禁止跳过校验和跨 origin 重定向。
- **Host / authority 边界（IR-05，RIV1-P2-02 整改）**：
  - 签名 transcript 的 `authority` **只**来自运维配置的 canonical authority（env `SEM_RUNNER_PUBLIC_AUTHORITY`，通道启用时必填；配置值本身必须是 canonical form，否则启动失败）。
  - 请求 `Host` 必须与它**逐字节相同**，否则 `400 AUTHORITY_MISMATCH`——对所有四个端点生效（含 redeem），在业务逻辑之前拒绝、零副作用。服务端不做任何大小写、端口、尾点或 IDNA 归一化；`X-Forwarded-Host` / `Forwarded` 等代理头永不读取。
  - canonical form（`crates/sem-protocol/src/authority.rs` 唯一定义，共享 fixture `authority` 段 + 独立 Python 实现双实现校验）：小写 A-label DNS 名（无尾点）/ 点分十进制 IPv4（无前导零）/ 方括号 RFC 5952 IPv6（不允许 zone id 与 IPv4-embedded 形式），可选 `:port`（1..65535，无前导零，80/443 必须省略）。
  - 通道启用但未配置 → `503 AUTHORITY_NOT_CONFIGURED`（fail-closed）。重复的 ingress 令牌头同样 fail-closed（403）——ingress 必须替换而非追加同名头。
  - 部署要求（待 SEM 2.0 实现传输安全时落实）：ingress 必须原样透传客户端 `Host`（如 nginx：`proxy_set_header Host $http_host;`，非默认端口场景不能用会丢端口的 `$host`）。传输安全实现本身已延期至 SEM 2.0 之后（AGENTS.md 规则 2）。
  - 为什么不做归一化：任何"宽松匹配 + 改写"都会让服务端签出与客户端实际发送字节不同的 authority，或在边界上产生实现差异；非 canonical 的 Host 一律拒绝，配置错误在启动期或第一个请求上立即暴露。
  - 测试：`crates/sem-infrastructure/tests/runner_identity_authority.rs`（13 个真 HTTP + 真 PostgreSQL 用例：大小写/端口/尾点/空白/非法 authority/别的 origin/重复与缺失 Host/forwarded 头不信任/四端点统一/未配置 fail-closed/跨部署 challenge·verify·rotation 一致性）与 `sem-protocol` 单测 + 共享 fixture。
- 该通道不经过 Platform 通道的 D-04 验签中间件（身份模型不同）；两通道路由隔离。

## 10. 数据库迁移 `0002_computer_identity.sql`

新增表（不改动 0001 的 inbox/execution/release_log）：

- `computer(computer_id PK, status CHECK active|retired, display_name, created_at, retired_at)`
- `computer_enrollment_code(enrollment_code_id PK, computer_id FK, random_code_hash BYTEA UNIQUE, created_at, expires_at, consumed_at, revoked_at, revoked_by, created_by, consumed_by_runner_id, CHECK consumed/revoked 互斥)`
- `runner(runner_id PK, computer_id FK, status CHECK active|revoked, current_key_version >=1, created_at, last_authenticated_at, metadata JSONB)`；`CREATE UNIQUE INDEX uq_runner_active_per_computer ON runner(computer_id) WHERE status='active'`
- `runner_public_key(runner_id, key_version, algorithm CHECK ='ed25519', public_key BYTEA CHECK 32B, status CHECK active|revoked, created_at, activated_at, revoked_at, PK(runner_id,key_version), CHECK (status='active') ⟷ revoked_at IS NULL)`；`UNIQUE INDEX uq_runner_one_active_key … WHERE status='active'`
- `runner_auth_challenge(challenge_id PK, runner_id FK, computer_id, purpose CHECK authenticate|key_rotation, nonce_hash BYTEA, issued_at, expires_at, consumed_at)`
- `runner_enrollment_request(request_id PK, enrollment_code_id FK, computer_id, runner_id, payload_hash BYTEA, outcome, created_at)`
- `runner_key_rotation(request_id PK, runner_id FK, from/to_key_version, new_public_key_hash, payload_hash, outcome, created_at)`
- `identity_audit_event(event_id PK, occurred_at, action CHECK …, computer_id, runner_id, enrollment_code_id, key_version, operator, detail JSONB)` — 追加式：无 UPDATE/DELETE 代码路径；迁移 0004 起数据库层强制（触发器拒绝 UPDATE/DELETE/TRUNCATE + 运行时角色边界）。

数据库层兜底的不变量：ComputerId 永久唯一（PK）、一码最多一次消费（consumed_at 单向 + 事务条件更新）、一机最多一个有效 runner（partial unique）、一 runner 最多一把有效 key（partial unique）、key_version 严格递增（应用层 + FK 校验；撤销后不可复活由 CHECK + 无复活代码路径保证）、已消费/已撤销注册码不可复活（CHECK/条件更新）、审计日志 append-only（迁移 0004：`BEFORE UPDATE OR DELETE` 行级触发器 + `BEFORE TRUNCATE` 语句级触发器对任何角色硬错误）。

### 10.1 审计 append-only 的权限边界（迁移 0004）

- **Migration Owner**：执行迁移、持有表属主权；凭证由部署侧保管，服务运行时不得使用。
- **运行时角色 `sem_app`**：服务 `DATABASE_URL` 生产配置必须使用该角色。授权矩阵：业务表（inbox/execution/release_log/computer/computer_enrollment_code/runner/runner_public_key/runner_auth_challenge/runner_enrollment_request/runner_key_rotation）常规 DML；`identity_audit_event` 仅 `SELECT, INSERT`。它不是任何表的属主，因此不能 `DISABLE/DROP` 保护触发器，也不能修改表结构。
- **验证**：`crates/sem-infrastructure/tests/identity_audit_append_only.rs` 以真库 + `SET ROLE sem_app` 实际验证拒绝矩阵（UPDATE/DELETE/TRUNCATE → 42501；ALTER/DROP 触发器 → 42501；INSERT 可用），并验证保护不误伤业务表。
- **如实声明的残余风险**：PostgreSQL 无法对表属主做完全防御——属主/超级用户仍可 `ALTER TABLE … DISABLE TRIGGER` 或以 `session_replication_role=replica` 绕过。该风险由部署侧把 Migration Owner 凭证与运行时凭证分离来控制；测试以 `owner_trigger_bypass_remains_possible_documented_limitation` 明确记录此边界。

### 10.2 运行时角色边界的收敛与验证（迁移 0005，IR-01）

0004 只做 GRANT，不验证既有状态：对**预先存在**的 sem_app（升级场景）或手工授权过的集群，危险属性、成员关系、属主关系、超额授权都会原样留存。迁移 `0005_runtime_role_boundary.sql` 把边界变成库内可验证的不变量：

- **收敛（幂等，仅触碰 sem_app / PUBLIC 在本库 SEM 自有对象上的授权）**：保护触发器强制 `ENABLE ALWAYS`（缺失则按 0004 定义重建）；审计表（含列级）收敛为 sem_app 恰好 `{SELECT, INSERT}`、PUBLIC 无授权；业务表（**动态枚举** public schema 的用户表，普通表与分区表，不含审计表与迁移账本——未来新增业务表无需扩展清单即被覆盖）sem_app 收敛为恰好 `{SELECT, INSERT, UPDATE, DELETE}`（全撤再授，剥除 grant option 与列级授权），PUBLIC 只撤销**写权限**（INSERT/UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER）与 grant option、保留既有只读；撤销 sem_app 在 public schema 的 CREATE；**迁移账本 `_sqlx_migrations` 对 sem_app 与 PUBLIC 全撤（表级 + 列级 + grant option）后仅授 sem_app SELECT**——运行时角色对账本严格只读。
- **验证函数 `sem_verify_runtime_role_boundary(role)`**（SECURITY INVOKER，可独立调用）：LOGIN、无 SUPERUSER/CREATEDB/CREATEROLE/REPLICATION/BYPASSRLS、无任何角色成员关系（INHERIT/SET 都堵死）、不拥有任何用户 schema 对象、无任何 schema 的 CREATE（含 PUBLIC 路径）、审计表有效授权（sem_app ∪ PUBLIC）恰好 S/I 且无 grant option/列级授权、业务表恰好 S/I/U/D 且 **PUBLIC 有效权限 ⊆ {SELECT}**（写路径不得经 PUBLIC 间接流入）且无 grant option / 列级授权、无 default ACL 指向 sem_app/PUBLIC、`session_replication_role` 未被固定（角色级 / 本库级 / PG15+ 参数 ACL）、保护触发器存在且 `tgenabled='A'`、**`_sqlx_migrations` 有效授权（sem_app ∪ PUBLIC）恰好 {SELECT} 且无 grant option / 列级授权**。每条违规都带 remediation 提示。关键语义：**有效权限 = sem_app 直接授权 ∪ PUBLIC 授权 ∪ 经成员关系的继承面**——PUBLIC 的授权对所有角色生效，是真实的间接授权面；只查 `has_table_privilege(role, ..., 'SELECT')` 既不覆盖 PUBLIC 也不拒绝多余写权限，因此验证逐项读 `aclexplode` 的实际 ACL。
- **fail-closed**（不自动修复）：集群级或影响其他角色的状态（危险属性、成员关系、属主对象、PUBLIC schema CREATE、default ACL、参数固定）一律让迁移整体回滚——**无部分收敛**；修复后重跑同一迁移即可。
- **启动路径**：`SEM_MIGRATE_ON_START=false`（迁移由部署侧以 Migration Owner 单独执行）时，启动用 `schema::verify_applied_migrations` 只读比对迁移账本（版本 + SHA-384 校验和，落后/领先/篡改/失败残留全部拒绝）；`SEM_RUNTIME_ROLE_POLICY=restricted` 时启动断言连接角色通过边界函数。两者互斥（restricted 与自动迁移不能同连接：迁移特权恰是边界禁止的）。默认 `any` 不校验（开发便利），生产必须 restricted。
- **运维入口**：`sem-server admin identity runtime-role verify [--role <name>]`（不需要数据库以外的任何材料；函数未安装时明确提示先跑迁移 0005）。
- **测试**：`crates/sem-infrastructure/tests/runtime_role_boundary.rs`（12 项，真实 PG）——预存 sem_app 脏授权收敛、危险属性 fail-closed + 回滚 + 修复重跑、成员关系/属主/PUBLIC CREATE/default ACL/三种 session_replication_role 固定逐项 fail-closed、被 DISABLE/DROP 的触发器由 0005 恢复 ALWAYS 且属主 replica 模式被挡、sem_app 真实登录跑通 redeem→challenge→verify 全流程、迁移账本校验逐项命中；`apps/sem-server/tests/runtime_role_cli.rs`（4 项进程级）。

### 10.3 最小权限模型与升级预检（R2.1 强化，2026-12-04）

**运行时角色 `sem_app` 的权限白名单（有效权限 = 直接授权 ∪ PUBLIC）：**

| 对象 | 允许的有效权限 | 明确禁止 |
|---|---|---|
| 业务表（public schema 用户表，动态枚举） | `SELECT, INSERT, UPDATE, DELETE` | `TRUNCATE, REFERENCES, TRIGGER`、grant option、列级授权、PUBLIC 的任何写权限 |
| `identity_audit_event` | `SELECT, INSERT` | 其余一切、grant option、列级授权、PUBLIC 的任何授权 |
| `_sqlx_migrations`（迁移账本） | `SELECT` | 其余一切、grant option、列级授权、PUBLIC 的任何授权 |
| schema `public` | `USAGE` | `CREATE`（sem_app 直接与 PUBLIC 路径都禁止） |
| 角色面 | — | 任何成员关系、SUPERUSER/CREATEDB/CREATEROLE/REPLICATION/BYPASSRLS、`session_replication_role` 固定（角色/本库/参数 ACL）、default ACL、任何用户 schema 对象的属主 |

**为什么账本必须只读**：`_sqlx_migrations` 是"库与二进制一致"的唯一账本（版本 + SHA-384 校验和）。能写它的会话可以抹掉失败记录（`success=false`）、替换校验和让篡改过的迁移文件通过 `verify_applied_migrations`、或删除版本行诱发重复应用。因此它是安全对象，与审计表同级对待。

**PUBLIC 为什么不能忽略**：PUBLIC 的授权对数据库内**所有**角色（含 sem_app）生效。只撤销 sem_app 的直接授权而留着的 PUBLIC 写权限，等于"直接授权已撤销、有效权限未撤销"。同时收敛采取最小触碰：PUBLIC 在业务表上的既有**只读**被保留（应用以 sem_app 连接，PUBLIC 只读不属于写面，同一库内的只读消费者不被误伤）；写权限、TRUNCATE/TRIGGER、grant option、列级授权一律清除。

**对象 owner 与角色成员关系**：任何用户 schema 对象（表/函数/schema/类型，含账本与审计表）的属主身份 fail-closed——属主可以 `DISABLE TRIGGER`、改结构、`REASSIGN`；角色成员关系（INHERIT/SET 两种继承途径）fail-closed。注意 PostgreSQL 的 `SET ROLE` 成员判定基于 **session user**：本仓库的验证测试以真实密码登录 sem_app（session user = sem_app）证明其无法 `SET ROLE` 到高权限角色，超级用户会话内的 SET ROLE 链不能证明这一点。

**迁移收敛 vs 必须人工处理**：

| 状态 | 处置 |
|---|---|
| sem_app/PUBLIC 在业务表、审计表、账本上的超额授权（表级/列级/grant option） | 迁移自动收敛 |
| 保护触发器被 DISABLE/DROP | 迁移自动恢复（0004 同定义 + ENABLE ALWAYS） |
| sem_app 在 public schema 的 CREATE | 迁移自动撤销 |
| 危险角色属性、角色成员关系、对象属主、PUBLIC schema CREATE、default ACL、`session_replication_role` 固定 | **人工处理**（迁移报错 + 逐项 remediation，整体回滚） |
| 收敛语句自身失败（如迁移连接不是表属主） | 迁移失败回滚，人工核对后重跑 |

**生产数据库升级前的权限预检方法**：

1. `sem-server admin identity runtime-role verify --role sem_app`（连接目标库；输出逐项检查面，函数未安装则提示先跑迁移 0005）。
2. 检查集群级状态（迁移会 fail-closed 的项）：
   `SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls FROM pg_roles WHERE rolname='sem_app';`
   `SELECT g.rolname FROM pg_auth_members m JOIN pg_roles g ON g.oid=m.roleid WHERE m.member='sem_app'::regrole;`
   `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relowner='sem_app'::regrole AND n.nspname NOT IN ('pg_catalog','information_schema');`
   `SELECT setdatabase, setrole, setconfig FROM pg_db_role_setting WHERE setconfig IS NOT NULL;`
   `SELECT defaclrole::regrole, defaclobjtype, defaclacl FROM pg_default_acl WHERE defaclacl @> ARRAY[]::aclitem[] AND array_to_string(defaclacl, ',') LIKE '%sem_app%';`
3. 备份确认：迁移在单事务内，失败整体回滚；但升级前仍应按部署流程做常规备份。
4. 混布拓扑不是受支持场景：不要在 SEM 的数据库/schema 里放无关应用的表（PUBLIC 收敛会按 SEM 边界处理它们）。

**测试覆盖矩阵（R2.1 后，`crates/sem-infrastructure/tests/runtime_role_boundary.rs` 16 项 + `apps/sem-server/tests/runtime_role_cli.rs` 4 项，全部真实 PostgreSQL 16）**：

| 场景 | 测试 | 验证层面 |
|---|---|---|
| A 干净库全链迁移 | `clean_database_runtime_boundary_after_full_chain` | 有效权限 ACL + 行为级账本读/写 |
| B 预存 sem_app 脏授权（表级写/列级/grant option/PUBLIC 超额） | `dirty_grants_converge_to_exact_boundary` | ACL + 行为级（含转授权无效的 ACL 事后验证） |
| C PUBLIC 历史授权（账本写/业务写/TRUNCATE/TRIGGER/列级） | `public_historical_grants_converge_to_readonly` | 最终有效权限 ACL + 无特权第三角色行为级 |
| D 真实 sem_app 登录 | `runtime_role_real_login_ledger_readonly_and_no_escalation` | 真实 42501 错误码 + SET ROLE 拒绝（session user 语义） |
| E 从 0004 正式基线升级 | `upgrade_from_0004_baseline_preserves_data_and_history` | 数据/审计/账本历史保全 + 权限完好 |
| 失败封闭与回滚 | `dangerous_attribute_fails_closed_and_rolls_back` 等 8 项 | 回滚无部分收敛、业务数据保全、修复后重跑收敛 |
| 迁移账本完整性 | `migration_ledger_verification_detects_tampering` | 校验和/版本/失败残留逐项命中 |

### 10.4 V2.0 延期项（DEFERRED_BY_VERSION_SCOPE，2026-12-04 owner 决定）

以下数据库权限治理事项按 V1.0 版本范围决策**延期至 V2.0**。它们是**未完成的独立 Finding**，不是已修复项：本迁移（0005）与 R2.1 的收敛/验证提供了基础保护与部分有效权限检查，但**不声称权限漂移验证已经完整**，也不得把下述事项标记为 Fixed / Resolved / Approved。

| 延期项 | 原始风险 | 当前状态 | V2.0 计划 |
|---|---|---|---|
| B7：`sem_app` 与 PUBLIC 直接权限**分别**验证 | 现有检查以"有效权限（直接 ∪ PUBLIC）"为主，部分场景单独看 PUBLIC；尚未对每类对象做逐 grantee 的分别断言与漂移监控 | 部分缓解（R2.1 的 PUBLIC 写权限撤销 + 有效权限检查，已测试） | 完整的逐 grantee 分别验证模型 + 权限漂移检测 |
| B12：Migration Ledger 的直接权限分别验证 | 同上，针对 `_sqlx_migrations` 的更细粒度（per-grantee、含列级与授权链）分别验证 | 部分缓解（账本全撤重授 + 有效权限恰 {SELECT}，已测试） | 同上 |
| TEMP 权限策略扩展检查 | PUBLIC 默认持有数据库 TEMP 权限，可建临时表；不在 0005 检查范围 | 未检查、未收敛（如实声明） | 评估 `REVOKE TEMP ON DATABASE ... FROM PUBLIC` 或等价策略并纳入验证 |
| SECURITY DEFINER 函数/过程执行权限治理 | SECURITY DEFINER 函数以属主权限执行，可成为提权面；0005 的两个函数均为 SECURITY INVOKER，且属主检查覆盖用户 schema 函数，但未做专门的 DEFINER 治理检查 | 未专门检查（现有函数均 INVOKER） | 增加对 `prosecdef` 函数的盘点/验证/治理 |
| 更完整的数据库权限漂移防护 | 迁移只在升级时收敛一次；运行期漂移（迁移后的人工 GRANT/ALTER DEFAULT PRIVILEGES 等）无持续检测 | 迁移时点保护（可重跑 0005 / `runtime-role verify` 做时点复查） | 常态化漂移检测（定期任务或启动时强校验）与告警 |

**原因（版本范围决策）**：V1.0 的安全基线是"审计 append-only + 运行时角色最小权限的基础保护"（已实现并测试）；上述事项属于纵深加固，实现/验证成本高且不阻塞 V1.0 的威胁模型（运行时角色在迁移后即时点满足白名单）。
**影响**：V1.0 存在运行期权限漂移无自动告警、TEMP/DEFINER 面未纳入检查的已知缺口；缓解手段是按需重跑 `sem-server admin identity runtime-role verify` 与迁移 0005（幂等）做时点复查，以及部署侧凭证管理。

**状态分级（不得混用）**：以上全部处于 **Implemented + Automated-tested（真实 PostgreSQL）+ CI-verified**；**Independently-reviewed = 未进行**（等待独立复审）；**Deployment-verified = 未进行**（未在任何真实部署环境演练）；**Production-approved = 未给出**。本节不构成安全评审结论。

| Crate | 新增 |
|---|---|
| `sem-domain` | `ComputerId`、`EnrollmentState` 生命周期、`KeyVersion` 单调规则、identity domain errors、canonical transcript 值类型（无 sqlx） |
| `sem-application` | use cases：issue/revoke enrollment、redeem、challenge/verify、rotate、recover；ports：`IdentityTx`（事务内存储操作）、`Clock`、`IdGenerator`、`RandomSource`、`CodeHasher`、`RunnerKeyVerifier`、`ServiceKeySigner`（无 sqlx/HTTP） |
| `sem-infrastructure` | `identity/` 模块：PostgreSQL `IdentityTx` 实现、crypto adapter（ed25519-dalek/sha2/base64/rand，均已在 lock）、service key 文件存储、`/internal/runner/v1` 路由 + 通道门禁中间件 |
| `sem-protocol` | `runner_identity` DTO + message_type 常量 + JCS canonical 序列化器 + 错误码 |
| `sem-server` | 启动装配（service key 初始化 fail-closed、runner 通道模式）、admin CLI 子命令 |

## 12. 测试矩阵 → 落点

| 任务书条目 | 测试 |
|---|---|
| 12.1 domain | `sem-domain` 单测：状态迁移、过期、单调、撤销不可逆 |
| 12.2 service key | `sem-infrastructure`（文件生成/复用/并发/fail-closed/Debug 不泄漏/与 D-04 不混用；权限用例 `#[cfg(unix)]`，CI ubuntu 执行） |
| 12.3 enrollment API | sqlx::test 真库集成：正/负全路径（错误码、过期、撤销、重复、错公钥、缺字段、computerId 不匹配、回滚） |
| 12.4 并发注册 | 真库 20 连接并发同码不同公钥：恰 1 成功 + 确定性冲突码 |
| 12.5 PoP | 正/错私钥、错 computer/runner/key_version、改 transcript、nonce 重放/并发消费/过期、跨用途签名拒用、撤销 key 拒认证 |
| 12.6 rotation | K1→K2 全链、旧钥立失效、并发竞争 stale、request_id 幂等/冲突、重启后 K2 有效、提交失败回滚 |
| 12.7 recovery | CLI 服务层：授权审计、ComputerId 不变、版本递增、execution 行不受影响、未授权/缺审计拒绝 |
| 12.8 regression | `cargo fmt --all -- --check`、`cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`sem-contracts` 校验器、既有 execution_api/SDK/D-04 测试不动且全绿 |

## 13. 明确未实现 / 未审查（防过度声明）

- 进程内 TLS 终结未实现（§9 门禁 + 部署要求替代）；Runner 客户端（另一仓库）未实现；
- WSS、执行派发、Computer-level slot、注册码限流：未实现（Roadmap/范围外）；
- 全部功能未通过独立安全审查——不能标记「生产安全已验证」；
- SEM-AUTHORITY 模型不变：Runner 身份是基础设施身份，不是业务授权。

## 14. 与 PR #9 的关系

- 采纳：V1 Option A 拓扑、computer/runner 身份分离、注册码 `ComputerId+RandomCode`、SEM 服务身份密钥首次初始化、旧钥证明轮换、管理员授权恢复。
- 不纳入（范围外）：`computer_execution_slot`/派发事务/uncertainty quarantine（PR #9 的执行面属另一任务）；PR #9 保持 Draft 不动。
- 新分支自最新 `origin/main`（964a136）创建；PR #9 中已被 main 更新文档取代的表述以 main 为准。

## 15. 复审记录（2026-12-04，实现者自查 + 攻击者视角重读）

发现并已修复：

1. **轮换/恢复的密钥切换顺序**（集成测试暴露）：partial unique
   `uq_runner_one_active_key` 是语句级约束，先插新 active 再撤旧必失败。
   已改为同一事务内先撤旧、再插新（回滚安全，中间态不可见）。
2. **redeem 并发确定性**（复审发现）：原先失败者可能因唯一索引时序得到
   `COMPUTER_ALREADY_HAS_RUNNER` 或 `CODE_ALREADY_CONSUMED` 两种码。
   已加 `enrollment_lock_by_code_hash`（FOR UPDATE）串行化同一注册码的
   并发兑换——输家确定性得到 `CODE_ALREADY_CONSUMED`；20 并发测试已
   收紧为逐个断言该错误码。
3. **verify/rotate 死锁窗口**（复审发现）：两者锁序相反（verify:
   challenge→runner；rotate: runner→challenge）。已统一 rotate 为
   challenge→runner；现在所有用例锁序一致（enrollment→runner、
   challenge→runner、runner→key），无环。
4. **认证与轮换/恢复线性化**（复审发现）：verify 原先只读 runner，
   与并发轮换无串行点。已改为 `runner_lock_active_by_computer`
   （FOR UPDATE）——签名验证所用的 key version 在事务内不可被切换。

复审通过项（逐条对照任务书 §Phase 8）：

- 私钥泄漏：Service Identity Key `Debug` 脱敏（测试断言不含 seed/base64）；
  错误与 tracing 不携带密钥材料；redeem 响应不回显注册码；CLI 注册码仅
  stdout 一次。
- 注册码重放：消费是条件 UPDATE（`consumed_at IS NULL AND revoked_at IS NULL
  AND expires_at > now()`），已消费/已撤销/过期分别确定性报错。
- 并发注册绕过：无（真库 20 并发恰一成功，唯一行 + 唯一消费 + 唯一幂等行）。
- 并发轮换分叉：无（runner 行锁 + `new == current+1` + from-version 校验）。
- 数据库半提交：无（每用例单事务；失败路径测试断言零副作用行）。
- 身份覆盖/ComputerId 修改路径：无（computer_id 无 UPDATE 路径；公钥只追加
  版本，撤销不可逆由 CHECK 与代码路径共同保证）。
- 旧 Key 继续认证：无（challenge 绑定签发时版本 + 只对 active key 验证 +
  runner 行锁防漂移；测试覆盖轮换后旧钥 401）。
- 丢钥后未授权接管：无（重新兑换需要新的未消费码——本设计 CLI 一码一机、
  不签发第二码；恢复仅限本地 CLI 且强制 operator+reason 审计）。
- 错误释放执行槽：无（身份用例不引用 execution/inbox/release_log；测试断言
  execution 行逐字段不变）。
- D-04 Platform API：未触碰（execution_api/SemState 原样；既有 5 项集成
  测试与 SDK crypto 向量测试全绿；两套密钥来源隔离有专项测试）。

边界确认：认证成功不产生任何业务/派发授权；assertion 仅为身份事实（300s TTL）。
