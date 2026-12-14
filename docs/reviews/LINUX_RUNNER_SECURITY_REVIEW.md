# LINUX_RUNNER_SECURITY_REVIEW — smark-linux-runner 身份实现独立复审 R2（Phase B）

- **审查分支基线：** `feat/linux-sem-identity-v1` @ `b451c2917594c4ca392b00a31b418f0892215d9c`
  （已核对 origin 一致，工作区干净；Linux CI run 47463234212 SUCCESS。）
- **审查日期：** 2026-12-05
- **修复状态（Phase C/D）：** LNX-R2-01/02/05/06/08/09 修复已落地（https 双层 fail-closed + 去 TLS feature、origin 精确语法、崩溃窗口自愈、dir fsync、runner_id 预检）。修复 HEAD：`7d90146`（分支 `feat/linux-sem-identity-r2`）；逐条 FIXED 标记见联合复审 `SMARK-MCP-PHASE2-CROSS-REPO-R2.md`。
- **审查方式：** 固定 SHA 只读源码审查（独立审查代理执行 + 主审复核），
  对照 SEM 侧协议草案与共享 fixtures；复核并吸收 G1 跨仓库审查
  （smark-sem PR #26）的 G1-P1-02 / G1-P2-01。
- **范围：** `git diff b991613..HEAD`（本分支新增 `src/sem_identity/` 9 文件、
  `src/bin/smark-identity-ctl.rs`、2 个集成测试 + fixtures；改动 `src/lib.rs`、
  `Cargo.toml`、文档）。

## 0. 结论

**CHANGES_REQUIRED — 2 项 P1 阻断（均为跨仓库一致性既定事项），其余非阻断。**

- P0：0
- P1：2（阻断）
- P2：2（记录，建议 daemon 接入前完成）
- P3：5（记录；其中 4 项随本轮低成本修复，1 项为对 SEM 的协议注记）

身份核心（密码学、信任验证序、持久化、幂等锚点）实现质量高、测试充分；
阻断项集中在传输策略与 origin 语法两处配置面。

## 1. P1（阻断）

### LNX-R2-01 — P1：`https://` 未 fail-closed 拒绝，且构建启用 rustls TLS（G1-P2-01 仍成立）

**证据：**
- `src/sem_identity/client.rs:116-122` —— 唯一 scheme 检查只拦
  `http:// && !allow_insecure_transport`；全模块无任何 `https://` 拒绝路径。
- `src/sem_identity/config.rs:153-155` —— `validate()` 接受 `https` 为合法 scheme。
- `Cargo.toml:33` —— `reqwest` features 含 `rustls-tls-native-roots`；
  `Cargo.toml:25-27` 注释明确宣称 TLS 能力（「certificate validation has no bypass」）。

**影响：** 配置 `https://` origin 时通过校验、交给 reqwest 发起真实 TLS——
与「传输安全延期至 SEM 2.0 之后」（AGENTS.md 规则 2 语境）及既定 fail-closed
策略相悖；https 路径无测试、未经审查，且与 Windows（显式拒绝 https）行为分叉。

**修复：** (a) `SemIdentityClient::new` 与 `RunnerSemConfig::validate` 均拒绝
`https://`（明确错误：transport security deferred post-SEM-2.0）；
(b) 移除 `rustls-tls-native-roots` feature；(c) 改写 Cargo.toml 注释。

### LNX-R2-02 — P1：`sem_origin` 接受 path/query/fragment/尾斜杠，URL 拼接产生错误端点（G1-P1-02 / LNX-ID-01 仍成立）

**证据：**
- `src/sem_identity/config.rs:149-176` —— `origin_authority_component` 在
  authority 后遇到 `/`、`?`、`#` 即截断返回，余下部分**静默丢弃**而非拒绝；
  仅拒绝 `@`-userinfo 与默认端口 80/443。
- `src/sem_identity/client.rs:176` —— 请求 URL 为
  `format!("{}{}", self.origin(), path)` 字符串拼接：origin 带 `/base` 时
  端点变成 `/base/internal/runner/v1/...`；尾斜杠产生 `//internal/...`。
- `src/sem_identity/config.rs:276-280` —— 现有单测明确断言
  `http://sem.example.net:8443/`（尾斜杠）**校验通过**——与目标语义相反。

**影响：** 运维笔误在配置装载期被接受，请求期才以 404 暴露；同一 origin
在 Linux/Windows 两端接受集不同、构造出的路径不同（G1-P1-02）。

**修复：** authority 之后 rest 必须为空（即 `rest == authority` 逐字节相等，
涵盖尾斜杠）；翻转 `config.rs:276-280` 测试断言；补 path/query/fragment/
尾斜杠四个负向用例；与 Windows 共享同一 origin 正/负 fixture 集（Phase D）。

## 2. P2（记录，daemon 接入前应完成）

| ID | 位置 | 说明 | 建议 |
|---|---|---|---|
| LNX-R2-03 | `src/sem_identity/store.rs:79-138`、`client.rs` 全部状态迁移 | identity 目录无跨进程 advisory lock；enroll/rotate 为多文件 read-modify-write，两个并发 CLI 可互相删对方的 pending 文件（服务端幂等保证身份不损坏，但轮换输家会被服务端撤销）。当前仅操作员 CLI 暴露；daemon 共享目录后成为实际风险 | `identity_dir/.lock` 上 `flock`（client 生命周期内持有） |
| LNX-R2-04 | `client.rs`（817 行，零专属测试） | `verify_challenge`/`verify_identity_assertion`/三状态机无任何测试（shape/vector 测试只覆盖 DTO/字节）；验证序回归不会被捕获 | 本地 HTTP stub 集成测试（happy path + challenge 篡改 + resume + STALE_KEY_VERSION/PAYLOAD_CONFLICT 分支） |

## 3. P3（本轮处置：4 项随修复，1 项为 SEM 协议注记）

| ID | 位置 | 说明 | 处置 |
|---|---|---|---|
| LNX-R2-05 | `client.rs:218-220, 292-293` | enroll 成功后崩溃残留 `enroll-pending.json`（含注册码 + 私钥种子副本）且永不再清理 | 本轮修复：identity 存在时清理残留 pending |
| LNX-R2-06 | `client.rs:412-427, 476-477` | 轮换 promote 与 clear-pending 之间崩溃 → 重启后重复 propose 同版本，收敛依赖服务端语义 | 本轮修复：`pending.new_key_version <= identity.key_version` 时本地清理 pending 重开 |
| LNX-R2-07 | `wire.rs:153-161`、`client.rs:269-292` | redeem 响应无 SEM 签名断言（challenge/verify/rotation 均有）；内网明文模式下 on-path 可篡改 runner_id 绑定（信任锚/公钥来自本地配置，不可篡改） | **SEM 协议注记**（Phase D 记录：redeem 响应建议补 SEM 签名断言）；客户端侧本轮不改 |
| LNX-R2-08 | `store.rs:278-287` | `clear_private` 删除文件后未 fsync 目录（写入路径有，`store.rs:274`）；断电可能复活已删 pending | 本轮修复：删除后目录 fsync |
| LNX-R2-09 | `client.rs:619-628` | `verify_challenge` 签名前未预检 envelope 的 runner_id/key_version 与本地身份一致（事后由 verify 响应元组与 STALE_KEY_VERSION 兜底，无可利用面） | 本轮修复：签名前预检，提前给出明确错误 |

## 4. 已确认正确（审查确认清单）

- **重定向**：`redirect::Policy::none()`（`client.rs:133`），3xx 硬错误；
  认证材料全在 body，无跨源跟随泄漏面（LNX-ID-01 重定向项通过）。
- **密钥生成/持久化**：OS CSPRNG；目录 0700 且装载时 fail-closed 复核；
  文件 temp `create_new` 0600 + fsync + rename + 目录 fsync；损坏/权限松弛
  一律硬错误，绝不静默重生成。
- **Enrollment**：request_id + payload 先落盘后发送；重放要求同注册码；
  nonce 服务端 32B CSPRNG 并入签名 transcript；pinned key_id 先比对后验签；
  独立重建 canonical transcript 逐字节比对 + 时钟偏移上限后才签 PoP。
- **Rotation**：pending 先落盘后联网；信封 request_id == rotation.request_id ==
  pending.request_id；STALE_KEY_VERSION → fail-closed 绝不自动重注册。
- **重试纪律**：challenge 一次性，unknown/expired/used 恒取新 challenge；
  变更操作按 idempotency 锚重放；确定性拒绝不清锚、不自动重试。
- **传输卫生**：超时 connect 10s / total 30s；响应体 1 MiB 上限；头不携密钥。
- **明文告警**：insecure 模式每次调用高声 stderr 警告。

## 5. 集成状态（对应 WIN-ID-01 的 Linux 侧）

**未接入 daemon——本仓库当前不存在 daemon。** 仅有 library + 操作员 CLI
（`smark-identity-ctl`）+ 测试；`src/supervisor.rs`、`src/execution.rs` 等
无任何 `sem_identity` 引用（grep 核实）。与 Windows 的 WIN-ID-01 同构：
身份客户端接线到常驻进程是后续阶段工作（对接任务 sess 已由 owner 暂停，
待门禁收口后基于新基线进行）。

## 6. 测试覆盖

- `tests/sem_identity_crypto_vectors.rs`（278 行）：共享 SEM fixture 全量
  （种子→密钥、canonical 逐字节、auth/rotation 字节、双 purpose challenge
  信封、assertion、篡改拒绝、DTO 附加字段容忍）。
- `tests/sem_identity_shape.rs`：challenge canonical_transcript 重建、严格
  rotation 解析、未知字段拒绝。
- 内联单测：config 5 / store 4 / crypto 4 / wire 4 / canonical 5 / transcript 3 / error 1。
- 缺口：LNX-R2-04（client 流程零测试）；origin 负向用例在 R2-02 修复中补齐。

## 7. 修复后 R3 复审入口

1. https 拒绝（config + client 两层）+ Cargo feature 移除的证据。
2. origin 四类负向 + 翻转后的原断言测试。
3. LNX-R2-05/06/08/09 修复的单测。
4. 与 Windows 的 origin 正/负 fixture 一致性对照表（Phase D）。
5. `cargo fmt && cargo clippy -- -D warnings && cargo test` 全绿 + GitHub CI。
