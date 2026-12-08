# Runner Secure Channel V1 Preview — 三仓库现状审查报告

- Status: **AUDIT COMPLETE — 本报告为 SC-01 V1.0 Preview 设计审查的第一阶段产出，只记录代码事实，不批准任何实现**
- Date: 2026-12-04
- 审查依据: `RUNNER-SECURE-CHANNEL-V1-PREVIEW` 任务书第三阶段（现状审查）；所有结论必须落在代码事实上，不得以设计文档推测替代
- 交付关系: 本报告是 `RUNNER-SECURE-CHANNEL-V1-PREVIEW-DESIGN-REVIEW.md`（仓库根）第 1 项交付（代码审查报告）的完整版

## 0. 审查方法与基线

| 仓库 | 审查基线 | 说明 |
|---|---|---|
| luqizheng/smark-sem | `origin/main` = `b1ee501`（PR #21 已合并；PR #10–#19 Runner Identity 栈全部在 main 内） | 另核对 PR #20 `docs/runner-secure-channel-v1-design` @ `9764b9c`（SC-01 架构/威胁模型/协议草案/验收标准四份 Draft 文档） |
| luqizheng/smark-window-runner | `feat/windows-csharp-wpf-spike-01` = `71a9327`（PR #1 Draft；PR #2 Draft 在其之上） | **工作区含未提交改动**（`Models.cs`/`Supervisor.cs`/`FileExecutionStateStore.cs`/`WindowsProcessContainment.cs` 修改 + 6 个未跟踪测试文件，属进行中的 P1 加固），本报告标注了 committed/uncommitted 归属 |
| luqizheng/smark-linux-runner | `feat/linux-exec-gate-helper-v1` = `0dcd02d`（PR #10 Draft；`origin/main` 仅一个 bootstrap 提交，全部代码尚未合入 main） | 61 commits ahead of main |
| luqizheng/ai-pm（上游消费者影响面） | `feat/pdo-03c-conversation-secret-gate` = `9a14529a` | 轻量审查，仅评估 SEM↔Runner 通道变更对上游的影响 |

方法：对三个仓库各派出一个只读代码审计（每条事实带 file:line），AI-PM 做消费者影响面审查；对 SEM 侧三条最承重的审计结论（单全局签名者、轮换无新钥 PoP、无撤销写入路径）由主审另行独立抽查复核确认。库生态事实（snow/Noise 库维护状态）查证于 crates.io / NuGet / GitHub（2026-12-04）。

**能力分级约定**：本文「已有」= 代码已实现且测试覆盖（但按 `docs/protocol/review/RUNNER-IDENTITY-SECURITY-REVIEW.md` §4 的口径，全部最多为 "CI verified"，**均未经独立安全评审、未生产批准**）；「缺失」= 代码中不存在；「仅文档」= 只存在于设计文档/草案。

---

## 1. 十个审查点总览

| # | 审查点 | 现状 | 详节 |
|---|---|---|---|
| 1 | Runner 身份认证机制 | **已有**（SEM 侧 HTTP challenge-response 完整闭环） | §2.1 |
| 2 | Enrollment 流程 | **已有**（一次性码 + PoP + 原子兑换） | §2.2 |
| 3 | Ed25519 密钥生成/存储/使用 | **SEM 侧已有；Runner 侧完全缺失**（两 Runner 仓库零加密代码） | §2.3/§3/§4 |
| 4 | SEM Service Identity | **已有**（单全局密钥；per-Runner SEM 身份不存在） | §2.3 |
| 5 | Runner↔SEM 通信入口 | **已有**（仅身份 HTTP 通道；业务通道门禁默认 disabled） | §2.5 |
| 6 | HTTP/WSS/TCP 传输路径 | **已有 HTTP；WSS/TCP 缺失**（无进程内 TLS、无 WSS、无原始 TCP 监听） | §2.5 |
| 7 | 任务派发/执行确认/结果回传 | **缺失**（Runner 派发在 SEM 侧完全未实现；Platform→SEM 已有 3 端点） | §2.6 |
| 8 | 断线重连/会话恢复 | **缺失**（身份通道无状态 per-request；无会话概念） | §2.8 |
| 9 | Runner 撤销/重新注册 | **半缺失**（`Revoked` 状态是死代码面，无任何写入路径；恢复已有 admin-only 流程） | §2.4 |
| 10 | ownership/fencing | **半缺失**（Platform release 面的 binding_epoch fence 已实现但输入恒 NULL；Runner 执行 ownership 仅 Runner 本地） | §2.7/§3/§4 |

---

## 2. SEM Server（smark-sem @ b1ee501）

### 2.1 Runner 身份认证（已有）

- 4 个端点，全部 POST，前缀 `/internal/runner/v1`（路由注册 `crates/sem-infrastructure/src/identity/runner_api.rs:120-140`）：
  - `POST /enrollments/redeem`、`POST /auth/challenges`、`POST /auth/verifications`、`POST /keys/rotations`。
- 认证机制：challenge-response proof-of-possession。SEM 用 Service Identity Key 对 `SEM-RUNNER-ASSERTION-V1\n || JCS(challenge transcript)` 签名（`crates/sem-application/src/identity.rs:559-575`）；Runner 对 `SEM-RUNNER-HTTP-AUTH-V1\n || JCS(transcript)` 签名提交 verify（transcript 绑定 audience=`sem-runner-channel-v1`、authority、purpose、computer/runner id、key_version、challenge_id、nonce、issued/expires，`crates/sem-protocol/src/runner_identity.rs:272-297`）。
- Replay 保护：nonce 32B CSPRNG、落库存 SHA-256 哈希、原子消费恰一（`identity.rs:546-557,643-646`；DB `migrations/0002_computer_identity.sql:71`；并发恰一测试 `crates/sem-infrastructure/tests/runner_identity_auth_rotation.rs:942`）；challenge TTL 60s（`runner_identity.rs:35`）；challenge 绑定签发时 key_version，防止验证期间密钥漂移（`identity.rs:620-625`）。
- Key version fencing：`KeyVersion` 严格单调、恰 +1 才接受（`crates/sem-domain/src/identity.rs:25-48`）；一机一 active runner、一 runner 一 active key 由 DB partial unique 兜底（`0002:46-47,63-64`）。
- verify 成功返回 SEM 签名 IdentityAssertion（TTL 300s，`identity.rs:662-689`）——协议明文规定它不是授权令牌（`RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md` §10.8），且**无任何代码消费该 assertion**。
- domain separation：`SEM-RUNNER-HTTP-AUTH-V1\n` / `SEM-RUNNER-ASSERTION-V1\n` / rotation 专用 purpose 三域互斥，有测试（`runner_identity.rs:29-30,439-458`）。

**缺失**：全仓库无速率限制/防滥用（grep `rate limit|throttle` 零命中）；challenge 签发无配额、每请求写一行 challenge、无过期清理任务。

### 2.2 Enrollment 流程（已有）

- 签发仅限 admin CLI `sem-server admin computer create-enrollment`（`apps/sem-server/src/cli.rs:285-310` → `identity.rs:213-277`）：一次性码 = `<uuid>.<base64url 32B>`，random 只存 SHA-256（DB `random_code_hash BYTEA UNIQUE`，`0002:19-20`），TTL clamp [60,3600] 默认 600s；明文只在 stdout 打印一次并警告（`cli.rs:299-308`）。撤销：`admin enrollment revoke`（`cli.rs:314-329` → `identity.rs:279-319`）。
- 兑换 `redeem`（`identity.rs:337-485`）：码哈希 `FOR UPDATE` 锁 → 可兑换裁决（revoked>consumed>expired，`domain/identity.rs:104-118`）→ computer 必须 Active → 同事务插 runner(version 1) + active 公钥 + 消费码 → 幂等行落库（同 payload 重放收敛、异 payload `PAYLOAD_CONFLICT`）。并发单赢家与幂等收敛有测试（`runner_identity_enrollment.rs:370,466`）。
- 公钥格式：固定 32B Ed25519、algorithm 字段固定 `ed25519`（`identity.rs:145-153`）；metadata ≤4KiB。

### 2.3 SEM Service Identity（已有，单全局；三条设计断言全部 CONFIRMED）

- 首启自动生成 Ed25519 keypair，JSON 文件持久化（seed+公钥+key_id），原子写（temp+`sync_all`+`hard_link`，输家加载同一文件），损坏/权限错误 fail-closed 绝不再生成（`crates/sem-infrastructure/src/identity/service_key.rs:54-63,199-287,101-172,229-273`）；Unix 0600+父目录校验（`:346-395`）；**Windows ACL 不做运行时强制**，只有部署前置 + 校验脚本 `scripts/verify-service-key-acl.ps1`（`RUNNER-IDENTITY-SECURITY-REVIEW.md` §4.3）。
- key_id = `sem-identity-<公钥前4字节hex>`；SHA-256 指纹供带外核对（`service_key.rs:202-208,309-315`）。信任锚管理面：`admin identity service-key show|generate`（`cli.rs:217-269`；generate 只写全新路径绝不覆盖）；`SEM_SERVICE_KEY_MUST_EXIST=true` 时缺文件 fail-closed（`main.rs:131-156`）。
- **断言 (a) 单全局签名者 — CONFIRMED**（主审独立复核）：serve 只装一个 `ServiceIdentityKey`（`main.rs:131-142`）→ 一个 `ServiceKeySignerAdapter` 注入共享 `IdentityPorts.signer`（`main.rs:184-191`）→ 同一 signer 签 challenge 信封与 identity assertion，两处 `key_id` 相同（`identity.rs:560-561,671-672,568-575,685-688`）。per-Runner SEM 身份密钥**不存在**，是 V1 Preview 的全新架构要求，不是配置开关。
- **断言 (b) 轮换无新钥 PoP — CONFIRMED**（主审独立复核）：`KeyRotationPayload` 只有一个 `signature` 字段（`runner_identity.rs:239-248`）；`rotate_key` 只用当前 active 公钥验签一次（`identity.rs:827-846`），对 `new_public_key` 只做 32B 格式校验（`:756`）。Runner 可以声明一个它并不持有的新公钥并使轮换成功提交，随后自身无法认证，只能走管理员恢复。
- **断言 (c) Enrollment 不建 per-Runner SEM 密钥 — CONFIRMED**：`redeem`（`identity.rs:337-485`）只存 Runner 提交的公钥，响应不含任何 SEM 侧密钥（`runner_identity.rs:146-155`）。
- 与 D-04 Platform↔SEM 密钥（`SEM_SIGNING_KEY_B64`/`SEM_PLATFORM_PEER_KEY_B64`，`main.rs:111-124`）结构性分离，互不复用（`service_key.rs:20-24,574-595`）。

### 2.4 轮换 / 撤销 / 恢复

- 轮换（已有）：purpose=`key_rotation` 的 challenge → 提交含旧钥签名 → 版本 fencing 恰 +1 → 旧钥单签名验证（无新钥 PoP，见上）→ 原子撤旧插新 + `current_key_version++` → 幂等行。并发轮换由 challenge 锁+runner 锁串行化（`identity.rs:750-924`；测试 `runner_identity_auth_rotation.rs:434,680`）。
- **撤销/禁用（缺失写入路径）**：`RunnerStatus::Revoked` 变体存在（`domain/identity.rs:57-62`）、DB CHECK 允许 `'revoked'`（`0002:39`）、所有认证/轮换查询只取 `status='active'`（`store.rs:404`）、错误码 `RUNNER_NOT_ACTIVE` 已定义（`runner_identity.rs:59`）——但**代码中没有任何路径把 runner 置为 revoked**：admin CLI 无 runner-revoke 命令（主审独立复核 `cli.rs`，仅有 enrollment-code 的 `RevokeEnrollmentCommand`，`cli.rs:17,320`），HTTP 无撤销端点（`runner_api.rs:120-140`）。`ComputerStatus::Retired` 同样只有检查（`identity.rs:517,768,955`）无写入。当前禁用一个 Runner 的唯一手段是手工改库。
- 恢复（已有，admin-only）：`admin runner recover-key`（`cli.rs:330-372` → `identity.rs:930-1066`）：reason + 两份证据引用强制非空但 SEM 明示不验证（审计如实记 `verification="unverified_operator_reference"`）；900 秒活跃度静默门 fail-closed 无绕过；恢复不触碰执行表（`runner_identity_recovery_gate.rs:486`）；不建立进程隔离（审计 `process_isolation_established: false`）。

### 2.5 传输路径与通道门禁（已有 HTTP；无 TLS/WSS/TCP）

- `SEM_RUNNER_CHANNEL_MODE` 三模式（`runner_api.rs:63-95`；装配 `main.rs:158-172`）：`disabled`（默认，通道 503 fail-closed）/ `internal-http`（明文，启动高声告警）/ `https`（**仅声明+令牌门禁**，未终结 TLS，`runner_api.rs:12-17` 模块文档如实声明）。
- https 令牌门：`x-sem-trusted-ingress-token` 头，恰一个值、常数时间比较、启动强制 ≥32B（`runner_api.rs:59,144-152,187-194`；`main.rs:246-249`）。
- Authority 边界（已实现并有测试）：启用时必配 `SEM_RUNNER_PUBLIC_AUTHORITY`（canonical `host[:port]`，启动期语法校验，`crates/sem-protocol/src/authority.rs:74-268`）；请求 Host 必须与之逐字节相同，缺失/重复 → 400 `AUTHORITY_MISMATCH`；forwarded 头从不读取（`runner_api.rs:206-233`；测试 `runner_identity_authority.rs:318-560`）。
- **确认：无进程内 TLS、无 WSS、无其他原始 TCP 监听**。唯一监听点是明文 `TcpListener` + axum（`crates/sem-infrastructure/src/http.rs:32-34`）；`RUNNER_WSS_SUBPROTOCOL` 只是常量（`crates/sem-protocol/src/lib.rs:33`）。Cargo 无 rustls/ring 服务端依赖（`tls-native-tls` 仅来自 sqlx 的 Postgres 客户端连接）。

### 2.6 业务消息通道（Runner 派发缺失；Platform↔SEM 已有）

- **SEM→Runner 任务派发/ack/进度/结果/心跳/控制命令：完全未实现**（4 个身份端点之外无任何相关端点/表/消息类型）。存在的只有未接线骨架：`PlatformApi::claim` trait（`crates/sem-application/src/ports.rs:21-24`，全仓库无实现）与占位类型 `RunnerId/ConnectionId/DispatchOperationId` 等（`crates/sem-domain/src/lib.rs:22-52`）。与 README「未实现：WSS 持久连接与 Runner 调度派发（SEM 2.0 评估）」一致。
- Platform→SEM（已有，D-04 双向签名）：`POST /internal/sem/v1/executions`（Inbox 幂等受理 202）、`GET .../executions/{id}`（ETag 304）、`POST .../executions/{id}/release`（binding-fenced，`crates/sem-infrastructure/src/execution_api.rs:40-56,180-426`）。鉴权 = RFC 9421 HTTP Message Signatures + RFC 9530 Content-Digest、Ed25519（实现在 `sdks/rust/crates/cognivance-sem-sdk/src/signing.rs`）；SEM 响应逐个签名盖章，4MiB 上限（`execution_api.rs:78-115`）。
- SEM→Platform callback：**未实现**（仅 fixture `tests/protocol/fixtures/platform-sem-callback-envelope-jcs-v1.json`）。

### 2.7 Ownership / Fencing（半缺失）

- 已有：release 端 binding_epoch fence 逻辑完整（unbound/bound 两种裁决、epoch 精确匹配否则 412 `stale_binding_epoch`、`FOR UPDATE` + 幂等 echo，`execution_api.rs:299-426`）；但 execution 表的 `binding_epoch`/`runner_id` **恒 NULL**（`migrations/0001_sem_inbox.sql:24-26` 注释自认）——写入方（dispatch 侧）不存在。
- 仅文档：`docs/protocol/EXECUTION-IDENTITY-LIFECYCLE-FENCING-DELIVERY-CONTRACT-DRAFT.md`（头部明示 "does not authorize implementation"）。
- Runner 本地：Windows supervisor 有单执行槽 + DeliveryId 去重 + 隔离（§3.2）；Linux 有 exec-gate/cgroup 拘束（§4.2）——均不涉及 SEM 侧执行 ownership。

### 2.8 断线重连 / 会话（缺失）

身份通道是无状态 per-request HTTP：无 session 表、无连接状态、无 resumption。唯一"会话态"工件是 300s TTL 的 IdentityAssertion（无人消费）。重连/恢复语义仅在 WSS 草案中设计（未实现）。

### 2.9 加密依赖与手写面

- 依赖：`ed25519-dalek 2.2.0`（features `rand_core`）、`sha2 0.10.9`、`rand 0.8.8`（OsRng）、`base64 0.22`。**无 ring/rustls；无 hkdf/hmac 直接依赖；无任何 AEAD**——Secure Channel 所需的 DH/KDF/AEAD 依赖全部是新增。
- 手写面（当前需独立复核的清单）：① 受限值域 RFC 8785 canonicalizer（`crates/sem-protocol/src/canonical.rs:24-66`，靠 serde_json BTreeMap 键序+值域守卫等价 JCS，fail-closed）；② 域分隔前缀与 transcript 构造（`runner_identity.rs:29-30,272-355`）；③ `CanonicalAuthority` 语法与字节匹配（`authority.rs:74-268`）；④ 常数时间 token 比较（`runner_api.rs:144-152`）；⑤ 幂等指纹用非 canonical JSON 序列化（`identity.rs:166-173`，注释自知，跨语言复刻有键序风险——若 Secure Channel 复用该模式应改用 JCS）。

### 2.10 测试与跨语言向量（已有）

- 身份集成测试 5 件套共 ~4300 行：enrollment（并发单赢家/重放/负路径）、auth+rotation（1000 行：重放/篡改/并发轮换/重启保持/恢复竞态/nonce 恰一）、authority（Host 逐字节/forwarded 不信任）、ingress gate（6 用例）、recovery gate（793 行：静默门/竞态/无半更新）、audit append-only（属主也硬错）。
- 跨语言向量：`tests/protocol/fixtures/runner-identity-crypto-v1.json` + `runner-identity-v1-fixtures.json` + PROVENANCE（Python `cryptography` 确定性生成、Rust ed25519-dalek 独立交叉验证、TEST-ONLY seed、要求 Linux/C# 双端消费同一 fixture）——这是可复用的跨语言测试基建。
- 缺失：`https` 模式端到端（真实 TLS ingress）集成测试；挑战洪泛/速率类测试（功能本身缺失）。

### 2.11 约束 wire 兼容的文档（设计输入）

- `docs/protocol/RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md`：常量表（路径/schema_version/密钥长度/TTL/域前缀/audience）、**27 个错误码**为穷举集（`runner_identity.rs:41-71`，由 `validate_sem_runner_authority.py` 对 OpenAPI/negative fixtures/文档四工件交叉校验防漂移）、§10 的 13 条安全不变量、§13 禁止用身份 API 扩展 ad hoc 执行端点、幂等规则。状态 "not approved for protocol freeze"。
- D-04（`docs/protocol/D04-CRYPTOGRAPHIC-PROFILE-DECISION.md`，APPROVED BASELINE）：Ed25519 为全部身份证明算法；Platform↔SEM = RFC 9421+9530 双向签名；Runner↔SEM（WSS 语境）transcript 常量 `SEM-RUNNER-WSS-AUTH-V1\n`；**§3 明文 "TLS 服务器认证独立强制：Runner 签名不得覆盖失败的 TLS trust/hostname 检查"**——SC-01 的无 TLS TCP 通道与 D-04 §3 现文冲突，wire freeze 前必须由独立决策记录修订 D-04（PR #20 §16.1 已如实指出）；密钥分离规则（按 principal/方向/用途独立，禁止复用）；§5 列出未冻结参数。
- 已实现的 HTTP 身份通道用 `SEM-RUNNER-HTTP-AUTH-V1`（≠ D-04 WSS 的 `SEM-RUNNER-WSS-AUTH-V1`），三个通道域互异（`docs/architecture/computer-identity-enrollment-v1-implementation-design.md:119`）。

### 2.12 SEM_* 安全相关环境变量全集（代码来源）

`SEM_BIND_ADDR`、`SEM_DATABASE_URL`、`SEM_MIGRATE_ON_START`、`SEM_RUNTIME_ROLE_POLICY`、`SEM_PLATFORM_PEER_KEY_B64`、`SEM_SIGNING_KEY_B64`、`SEM_SIGNING_KEY_ID`、`SEM_SERVICE_KEY_PATH`、`SEM_SERVICE_KEY_MUST_EXIST`、`SEM_RUNNER_CHANNEL_MODE`、`SEM_RUNNER_TRUSTED_INGRESS_TOKEN`、`SEM_RUNNER_PUBLIC_AUTHORITY`（位置与语义逐条见审计明细：`main.rs:22-368`、`cli.rs:119-153`）。

---

## 3. Windows Runner（smark-window-runner @ 71a9327 + 未提交加固）

### 3.1 仓库状态

- main 只有文档 + Rust 原型占位（`src/main.rs:4` 自述 "development placeholder"；`Cargo.toml:12` 空依赖段）；ADR-001 已裁决 C# 优先、Rust crate 仅保留原型（`docs/decisions/ADR-001-desktop-shell.md:7,106`）。
- 当前分支 = C# .NET 10 WPF spike（PR #1 Draft）；PR #2（execution engine：worktree/agent profiles/coordinator）在其之上，Draft。
- **工作区有未提交改动**：状态库损坏隔离加固 + 故障注入测试缝（`FileExecutionStateStore.cs` +485 行未提交等）——审计事实按 committed/uncommitted 分别标注。

### 3.2 已有（可复用核心）

- `WindowRunner.Core`（net10.0，零运行时 NuGet 依赖）：单执行槽 supervisor 状态机（`Supervisor.cs:369-594`：锁内原子 dedup+mode/slot/desktop gate、锁外启动、先持久化 unconfirmed 再返回 Admitted、不确定性一律 `Quarantined`、只有显式 `AcknowledgeAndClearQuarantine` 可解）；`ExecutionRequest` 含 `DeliveryId`，进程内 dedup 已实现（`Supervisor.cs:23,389-405`）；`Ports.cs` 是干净的依赖倒置缝（`IClock`/`IStructuredDiagnosticSink`/`SecretRedactor`/`IProcessContainmentHandle`/`IProcessLauncher`/`IExecutionStateStore`）。
- `WindowRunner.Windows`：Job Object 拘束（CREATE_SUSPENDED → 先入 Job → ResumeThread；树退出断言 = 根退出 + Job 成员正观测为空）；`FileExecutionStateStore`（JSON、1MiB 上限、schema 版本、原子 temp+rename、损坏证据归档不删除、fail-closed quarantine）；单实例互斥；HKCU 开机自启；JSONL 诊断日志（两层 SecretRedactor：字段键 deny-list + 值扫描 `cpk_`/私钥块/Bearer，emit 时再过一遍）。
- 测试：40+ 用例（并发 32 路恰一 Admitted、重复 DeliveryId 收敛、真实 Job Object 祖孙进程、损坏/ACL 拒绝/半写状态 → quarantine、日志密钥安全）。

### 3.3 缺失（负向搜索确认，非推测）

- **零网络代码**：grep `HttpClient|WebSocket|TcpClient|Socket|SslStream|...` 全仓库仅测试助手假阳性，无任何真实网络栈。
- **零加密代码**：grep `System.Security.Cryptography|BouncyCastle|NSec|Ed25519|X25519|DPAPI|RandomNumberGenerator|...` 零命中。**今天该仓库打不开一个 socket，也不能生成或存储任何密钥。**
- 无 ACL 加固：状态目录/日志目录用默认继承 ACL（`Directory.CreateDirectory:55`、`FileStream:198-206`），无显式收紧——未来密钥材料存储需要从零建立 ACL 习惯。
- 命令行参数不进日志目前是"靠省略"而非结构化强制（future caller 无防护）。

### 3.4 仅文档计划

- `docs/architecture/SEM-INTEGRATION.md`（integration mapping draft，§7 列 8 个 contract gate，line 103 明令禁止对猜测的契约写传输代码）：计划 **WSS + TLS 服务器验证**、一次性注册 token、本机密钥对、DPAPI 存储、challenge-response PoP——**该文档的 WSS 假设先于 SC-01 TCP 决策，若采纳 SC-01 需修订此文档的传输层表述**。
- `WR-WINDOWS-ARCH-01.md` §7：密钥对不出主机、DPAPI-or-equivalent、禁止证书验证绕过、**"Enterprise CA 与显式 pin 的自签证书可支持"**——per-Runner 公钥 pin 与此一致。
- 计划的插入点：ADR-001 已预留 `WindowRunner.Sem` 工程（ADR-001:99）与 DPAPI 适配器位置；`App.OnStartup` 是组合根。

---

## 4. Linux Runner（smark-linux-runner @ 0dcd02d）

### 4.1 仓库状态

`origin/main` 仅一个 bootstrap 提交；全部代码（+4519 行）在 feature 分支上未合入 main；10 个 PR 全部 Draft（除 1 个 CLOSED）。单 crate `smark-linux-process-core` + 一个短生命周期 helper 二进制 `smark-exec-gate`；**无 daemon、无 supervisor 主循环、无 IPC server**（驱动这些模块的 daemon 只存在于文档）。

### 4.2 已有（可复用核心）

- 进程核心（tokio，**无 `net` feature**）：结构化 `LaunchSpec`（无 shell）、`process_group(0)`、`/proc/<pid>/stat` starttime 身份验证、进程身份文件原子持久化、stdout/stderr 跨块边界密钥脱节脱敏 + 10MiB 上限、进程组 TERM→KILL（自述非拘束保证，`src/lib.rs:147-166,144-146`）。
- `smark-exec-gate`：可信 pre-exec 蹦床，CLI 契约恰 `--gate-fd N --spec-fd N`；`close_range(2)` fail-closed 描述符卫生（≥5.9，回退 `/proc/self/fd` 枚举，最后手段 RLIMIT 扫描拒绝 `RLIM_INFINITY` 无 `/proc`）；1MiB 版本化 JSON payload（`deny_unknown_fields`、程序与 cwd 强制绝对路径、NUL/空键拒绝）；gate FD 恰一个 release 字节 `0xA7` + EOF；`env_clear()` 后恰 payload 环境；错误一律 exit 125 不执行 provider。
- cgroup v2 原语（委托子树，无 systemd D-Bus）：attach 后验证成员、`populated=0`+`procs` 空**双视图**才算空、journal 0600 原子写+fsync、reconcile 不确定态不删除未知 cgroup。
- profile 注册表/存储：声明式配置 0600 原子写、fail-closed 选择（unknown/disabled/not-Ready 一律报错无回退）、probe 只查元数据不执行 provider 代码。
- 测试：16 个真实进程黑盒用例（gate fail-closed/65600-FD 回归/provider 只见 stdio 0,1,2/非 UTF-8 往返/环境契约）+ 单元测试；CI fmt+clippy+test。

### 4.3 缺失

- **零网络零加密**（Cargo 依赖集里没有任何 net/TLS/crypto crate，grep 确认零命中；唯一 socket 用法是测试里的匿名 `UnixStream::pair` FD 管道）。
- 无 daemon/监督循环可承载长连接（LNX-07 设计第 2/3/6 片段未实现：parent 侧 gate 抽象、cgroup attach 编排、真实内核集成测试）。
- 小问题：`process-identity.json` 用普通 `fs::write`（默认 0644，`lib.rs:291`），与 barrier 设计"耐久证据文件限制权限"（LNX-07-LAUNCH-BEFORE-EXEC-BARRIER-DESIGN.md:111）不一致。
- 已记录未修复的设计缺口 F-02：helper 执行前不做 cgroup 自检，"provider 先于 cgroup attach 运行"的防靠尚不存在的 parent 编排保证。

### 4.4 与 SEM 的关系（仅文档，且明受审查冻结约束）

- 代码注释明文排除 SEM 传输/注册/凭据生命周期（`src/lib.rs:3-4`、`src/launch_gate.rs:4`、`src/profile.rs:4`）；全仓库无 `Ed25519|secure channel|enrollment` 代码命中。
- plan.md:20,28-38：LNX-03（SEM 身份协议客户端）**"Paused during protocol review"——"No implementation is to be developed while protocol review is open"**；LNX-06（SEM dispatch）blocked。本次 SC-01 设计审查正是该解冻的前置。
- `AI-PM-RUNNER-REUSE-ASSESSMENT.md`：复用 ai-pm-runner 的进程核心，但控制面（MCP/cpk_ 自认领循环）必须换成 SEM 协议；`CLI-AGENT-EXECUTION.md` 定义 `computer_id/runner_id/connection_id/execution_id/binding_epoch/delivery_id` 词汇表（与 SEM 侧契约草案一致）。

---

## 5. AI-PM（上游消费者影响面，@ 9a14529a）

- 已有：通过 `cognivance-sem-sdk`/`cognivance-sem-protocol`（内网 kellnr）调用 SEM 三操作（submit 202 幂等受理 / get ETag / release 绑定围栏），Ed25519 双向签名（Platform 私钥签请求 + 验 SEM 响应），密钥来自 `SEM_PLATFORM_SIGNING_KEY_B64`/`SEM_PEER_KEY_B64` 环境变量，任一缺失 → fail-closed 跳过派发（`apps/ai-pm-worker/src/main.rs:155-193`）。
- SEM 执行通道**默认 off**（`AI_PM_RUN_DISPATCH` 门控）：当前真实任务生产路径是 AI-PM 自带 runner（`apps/ai-pm-runner`，连 Platform MCP + 本地 spawn Agent CLI，零 SEM 依赖）；两条链以 `executor_kind <> 'sem'` 互斥。
- AI-PM 从不网络直连 runner，只假设可达 SEM——**SEM↔Runner 新增 TCP 安全通道对 AI-PM 代码零改动**；唯一潜在跟进点是 SEM 上报的 `infrastructure_state` 字符串词表（`crates/pm-application/src/run_dispatch/sem_dispatch.rs:305-317` 的 `classify_sem_state`）。
- 缺失/仅计划：Platform outbox→SEM inbox、SEM→Platform callback 端点（Phase 1B 计划）；无任何对 `smark-*-runner` 二进制的引用。

---

## 6. 缺失能力汇总（对任务书要求的差距）

| 任务书要求 | 现状差距 |
|---|---|
| §4.1 per-Runner SEM 身份 | 完全不存在（单全局签名者）；per-Runner 密钥的生成/存储/轮换/恢复/审计全部新建 |
| §4.2 首次 Enrollment 交付签名配置包 | 现有 enrollment 只交付 computer/runner 绑定；无 per-Runner SEM 公钥绑定语句、无签名 bundle、无 pinned-key redeem 挑战响应（PR #20 §16.2/§17.1 已有设计提案，未实现） |
| §4.3 认证加密 TCP 长连接 | 无任何 TCP listener/客户端；两侧均无 DH/KDF/AEAD 依赖（Rust 侧需新增，C# 侧从零建栈） |
| §4.4 业务消息保护 | 受保护对象（派发/ack/进度/结果/心跳/控制）在 SEM↔Runner 之间**尚未存在**——通道是先行业务层的地基 |
| §4.5 密钥轮换（新钥 PoP） | 现有轮换缺新钥 PoP（已确认）；需新版本化契约补齐，不得静默改 HTTP V1 DTO |
| §4.6 撤销 | 无 disable 写入路径（死代码面）；无主动关闭会话能力（无会话）；无撤销审计事件类型 |
| §4.7 断线重连 | 无会话/重连语义；任务不重复执行的下游保障（DeliveryId dedup / execution_id 幂等）在 Runner 与 Platform↔SEM 面已有 |
| 速率限制/防滥用（§4.2 DoS 面） | 全缺失（无速率限制、无 challenge 配额、无清理任务） |
| Windows 密钥存储 | 两 Runner 仓库均无任何密钥存储；Windows 需 DPAPI-or-equivalent + 显式 ACL |
| Linux daemon | 无 daemon 进程承载身份/通道/派发 |

## 7. 可复用组件清单

| 组件 | 位置 | 复用方式 |
|---|---|---|
| Ed25519+JCS challenge-response/PoP 模式与 transcript 构造 | `sem-protocol/src/runner_identity.rs`、`sem-application/src/identity.rs` | Secure Channel 握手中的身份证明直接同构复用（新域前缀，不动 `SEM-RUNNER-HTTP-AUTH-V1` 域） |
| 受限值域 JCS canonicalizer | `sem-protocol/src/canonical.rs` | 新协议的 canonical 序列化复用同一实现与向量方法 |
| 跨语言向量基建（fixtures+PROVENANCE+双实现校验脚本） | `tests/protocol/fixtures/`、`scripts/validate_sem_runner_authority.py` | 通道正向/负向向量按同一方法学扩展 |
| 幂等/原子消费/版本 fencing 数据库模式 | `migrations/0002`（码哈希、partial unique、CHECK）、`identity.rs` 的 FOR UPDATE+恰一消费模式 | bundle/challenge/session generation 持久化沿用 |
| 追加式身份审计（DB 层 UPDATE/DELETE 硬错） | `migrations/0004`、`identity_audit_append_only.rs` | 通道安全事件审计沿用 |
| authority 门禁（canonical host 逐字节匹配） | `sem-protocol/src/authority.rs`、`runner_api.rs` gate | TCP 通道的 endpoint authority 绑定同语义复用 |
| Windows supervisor 状态机（单槽/dedup/quarantine/Ports 缝） | smark-window-runner `WindowRunner.Core` | 通道消息到 `ExecutionRequest` 的派发映射不改状态机 |
| Linux exec-gate/cgroup/profile 拘束栈 | smark-linux-runner 全部模块 | daemon 直接以库形态嵌入，launch 路径不动 |
| AI-PM SDK 通道与 D-04 双签 | `cognivance-sem-sdk` | 不受通道影响，保持不变 |

## 8. 必须修改/新建的组件

1. **SEM**：per-Runner SEM 身份密钥注册表（表+存储+审计）；签名 bundle 签发与 redeem 挑战响应（HTTP V1 redeem 保留不动，新增 TCP bootstrap 流程）；全局 signer 依赖替换为按关系解析的 signer resolver（fail-closed 无全局回退）；runner disable/撤销 admin 路径 + 审计；通道 listener/会话注册表/撤销传播；速率限制与 challenge 清理；轮换 v2 契约（双签名）。
2. **协议 crate**：通道 framing/握手/记录层消息与常量、新域前缀、错误码扩展（现有 27 码是身份通道穷举集，不得复用语义）。
3. **Linux Runner**：daemon 二进制（监督循环）、身份密钥存储（0600/权限收紧）、通道客户端、redeem 流程；`process-identity.json` 权限修正。
4. **Windows Runner**：`WindowRunner.Sem` 工程（ADR-001 预留）、`IRunnerIdentityStore`/`ISemTransport` 端口、DPAPI 密钥存储 + 显式 ACL、通道客户端；`SEM-INTEGRATION.md` 传输层表述修订（WSS→按 SC-01 结论）。
5. **治理记录**：D-04 修订决策记录（TLS 强制条款与通道关系）；AGENTS.md 规则 2 与 plan.md §4 的通道地位修订（owner 动作，见设计评审文档）。

## 9. 跨仓库依赖

- 通道 wire 契约与跨语言向量：smark-sem（权威）→ 两个 Runner 仓库消费同一 fixture 集（PROVENANCE 已要求双端消费）。
- 身份词汇（`computer_id/runner_id/key_version/connection_id/binding_epoch/delivery_id`）：SEM 契约 → Linux `CLI-AGENT-EXECUTION.md` → Windows `SEM-INTEGRATION.md`，三方一致。
- PR #20（SC-01 四份 Draft 文档）是本次设计评审的直接输入，其 §15 基线审计三条断言已全部被本审计独立复核确认。
- AI-PM：零代码改动；仅 `infrastructure_state` 词表跟进点。
- 库依赖：Rust 侧 `snow`（0.10.3，2026-12-01 发布，33.6M 下载，活跃）；C# 侧 Noise 库与 Ed25519 库选择是 **SC-02 必须先决的门槛项**（Noise.NET/Metalnem 自 2020-12 无更新、Nethermind.Libp2p.Protocols.Noise 活跃但绑 libp2p、NSec.Cryptography 26.4.0 活跃可作原语层）——详见设计评审文档协议比较。

## 10. 可能引入的兼容性问题

1. **HTTP V1 身份契约**：27 错误码/常量/13 不变量是穷举 wire 契约——通道不得复用其错误码语义或域前缀；`/internal/runner/v1` 四端点保持字节兼容（通道是**并行新增**传输，不改写现有端点）。
2. **D-04**：其 §3 "TLS 独立强制" 条款与无 TLS TCP 通道冲突，须 D-04 修订决策记录先行；`SEM-RUNNER-WSS-AUTH-V1` 域从未实现，通道采用新域前缀不构成破坏，但 D-04 文本需说明 disposition。
3. **`SEM_RUNNER_CHANNEL_MODE`**：现有 `disabled/internal-http/https` 三态语义与部署预期已文档化（README/AGENTS 规则 2）——通道引入第四态或新语义时必须保持旧三态行为与告警不变，避免静默迁移。
4. **Windows runner 未提交加固**与 PR #2 执行引擎分支在通道实施前需要先行落盘/合并，否则通道工作会建立在移动的地基上。
5. **Linux runner 全部代码未合 main** 且 PR 全 Draft——通道实施开始前需要先收敛其 PR 栈。
6. **迁移账本**：新表/迁移必须通过 0005 的 runtime role boundary 断言（业务表恰 SIUD、审计表恰 SI、账本只读），`sem_app` 权限收敛脚本对新增表自动生效（动态枚举），但审计表身份需在迁移中显式声明。
7. **幂等指纹跨语言复刻风险**：现有 `payload_fingerprint` 非 canonical（serde_json 键序依赖）——通道侧新契约一律用 JCS，不复刻该模式。

## 11. 文档声称 vs 代码事实红旗（引用纪律）

1. `RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md` §3.1 标题 "HTTPS is mandatory for real enrollment"——**HTTPS 是部署契约要求，实现缺口真实存在**（当前生产化部署即明文或仅令牌门禁）；引用该文档时必须同时引用其 status note。
2. `https` 模式 ≠ 已实现传输安全（AGENTS 规则 2 明文约束其表述）；同理 PR #16 的 ingress 声明不得描述为已验证传输安全。
3. `RunnerStatus::Revoked`/`RUNNER_NOT_ACTIVE`/`COMPUTER_RETIRED` 的存在不代表撤销能力存在（无写入路径）。
4. IdentityAssertion 的存在不代表会话机制存在（无消费方）。
5. release 面 binding_epoch fence 的存在不代表执行 ownership 存在（输入恒 NULL）。
6. Windows runner 的 `SEM-INTEGRATION.md` 描述 WSS 传输——与 SC-01 TCP 决策不一致，未经修订前不得作为通道实现的依据文档。
7. 全部"已有"能力至多 CI-verified；独立安全评审未做（`RUNNER-IDENTITY-SECURITY-REVIEW.md` §4.7）、生产未批（§5）——任何 V1.0 Preview 文档不得引用它们为"已验证安全"。
