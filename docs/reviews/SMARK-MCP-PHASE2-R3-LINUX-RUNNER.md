# SMARK-MCP-PHASE2-R3-LINUX-RUNNER — smark-linux-runner R3 独立复审

- **轮次：** R3（独立复审，不是修复）。本轮未修改 smark-linux-runner 的任何文件。
- **审查基线：** `feat/linux-sem-identity-r2` @ `7d90146a6a59dfe15725462db3d51c875b648891`（审查期间远端 tip 未变；工作区干净）
- **PR：** 无（分支已推送；GitHub CI run 47535796118 "Linux process core" success）
- **审查日期：** 2026-12-06
- **上级报告：** [R3 联合报告](SMARK-MCP-PHASE2-R3-INDEPENDENT-REVIEW.md)；证据见 [`r3-evidence/`](r3-evidence/README.md)

## 0. 结论

**CHANGES_REQUIRED。**

- 上一轮 2 项 P1（LNX-R2-01 https fail-closed 与 TLS 能力面、LNX-R2-02 origin 精确语法）**关闭属实**。
- 新增 **1 项阻断性 P1（R3-X-01，与 Windows 共有）**：密钥轮换在"SEM 已提交、响应丢失"时的恢复路径会删除新私钥的唯一副本。**已在本分支代码构建的 Runner 与基线源码构建的 Linux 原生 `sem-server` 上端到端复现。**
- LNX-R2-04（client 流程零专属测试）仍然开放，而且正是 R3-X-01 漏检的原因——建议升级为阻断。
- 另有 P3 ×2（错误文本日志伪造、authority 规则与 SEM / Windows 的 7 例差异）与 INFO ×2。

## 1. 基线与验证

| 项 | 结果 |
|---|---|
| 相对基线的提交 | `b451c29..7d90146`：1 个提交、5 个文件（+116 / −415） |
| `cargo test`（`rust:1-bookworm` 容器，Linux-only crate） | 134 通过 / 0 失败 / 1 忽略（真实 cgroup 用例） |
| `cargo fmt --check` / `cargo clippy --all-targets -- -D warnings` | 均通过 |
| 构造 `SemIdentityClient` 的测试 | **零**（LNX-R2-04） |
| `Cargo.toml:35` | `reqwest = { version = "0.12", default-features = false, features = ["json"] }`；`Cargo.lock` 中 rustls / native-tls / openssl 0 命中 |
| 共享 fixture | 与 SEM、Windows 逐字节一致（`01b54f84…`、`4585a962…`） |
| 宿主接线 | 仍无 daemon；`sem_identity` 只被 `lib.rs`、`smark-identity-ctl` 与自身引用 |

## 2. R3 复审入口逐项对照

对应 `LINUX_RUNNER_SECURITY_REVIEW.md` §7 列出的 5 个入口。

| # | 入口 | R3 结论 | 证据 |
|---|---|---|---|
| 1 | https 拒绝（config + client）+ Cargo feature 移除 | **满足** | 【源码】`config.rs:211`；`SemIdentityClient::new` 首行调用 `validate()`（`client.rs:115`），因此构造同样被拒。【探针】`https://` 命中延期错误；`HTTPS://`、`HtTp://` 作为非法 origin 被拒。`Cargo.toml` / `Cargo.lock` 核实无 TLS feature |
| 2 | origin 四类负向 + 翻转后的原断言测试 | **满足** | 【源码】`config.rs:167`（authority 之后出现 `/`、`?`、`#` 即拒绝）。【探针】87 例矩阵中全部 origin 语法类用例与 Windows 一致 |
| 3 | LNX-R2-05 / 06 / 08 / 09 修复的单测 | **满足** | 【源码】`client.rs:218-228`、`:420-432`、`:651-655`；`store.rs:278-294`【复跑】全绿 |
| 4 | 与 Windows 的 origin / authority 对照表 | **完成，发现差异** | origin 语法一致；authority 形态有 7 例差异（R3-LNX-02）；上一轮对照表有两格不准确 |
| 5 | fmt / clippy / test 全绿 + GitHub CI | **满足** | 见 §1 |

## 3. 上轮发现关闭情况

| ID | 原级别 | R3 结论 | 关键依据 |
|---|---|---|---|
| LNX-R2-01 | P1 | **关闭** | `config.rs:211`；无 TLS feature；探针 |
| LNX-R2-02 | P1 | **关闭** | `config.rs:167`；探针 |
| LNX-R2-03 | P2 | **仍开放** | `store.rs` 无跨进程锁 |
| LNX-R2-04 | P2 | **仍开放**（建议升级为阻断） | 零 client 流程测试 |
| LNX-R2-05 | P3 | **关闭** | `client.rs:218-228` |
| LNX-R2-06 | P3 | **关闭** | `client.rs:420-432` |
| LNX-R2-07 | P3 | 维持（Owner 决策） | redeem 响应签名断言，协议变更 |
| LNX-R2-08 | P3 | **关闭** | `store.rs:278-294` |
| LNX-R2-09 | P3 | **关闭** | `client.rs:651-655` |

## 4. 新增发现

### R3-X-01 — P1（**阻断**）轮换"结果未知"的恢复路径删除新私钥

**位置**

| 文件:行 | 内容 |
|---|---|
| `src/sem_identity/store.rs:70-77` | `RotationPending` 不保存请求 payload |
| `src/sem_identity/client.rs:433-448` | 创建 pending：只有 `request_id`、新版本、新公钥、新私钥种子 |
| `src/sem_identity/client.rs:453-462` | 循环内每次尝试取新 challenge、重新签名 |
| `src/sem_identity/client.rs:521-524` | `PAYLOAD_CONFLICT` → `clear_rotation_pending()` |

```rust
for _ in 0..max_attempts.max(1) {
    let envelope = self.request_verified_challenge(&identity, ChallengePurpose::KeyRotation).await?;
    let proof = auth_signed_bytes(&envelope, self.authority(), Some(&rotation))?;
    let signature = crypto::sign(&current_key, &proof);          // 新 challenge → 新签名
    ...
"PAYLOAD_CONFLICT" => {
    self.store.clear_rotation_pending()?;                        // 新私钥的唯一副本在此被删
    return Err(failure.into());
}
```

**复现**（容器内：Runner 探针 → `127.0.0.1:18194` 丢响应代理 → `127.0.0.1:18193` 基线 Linux 原生 `sem-server`）

| 步骤 | 结果 | 证据 |
|---|---|---|
| 注册 | kv1 | `identity.json` |
| 认证 | 成功 | assertion `e8d5efef…` |
| 轮换（首个响应被丢弃） | 代理日志：首个请求 SEM 返回 **201**（已提交）；重试 **409 PAYLOAD_CONFLICT**；本地仍 kv1；`files_after` 只剩 `identity.json` | `proxy-l-drop.jsonl`、`lnx-rotation-lost-response.json` |
| 轮换后再认证 | `server rejected (401 SIGNATURE_INVALID): proof-of-possession signature invalid` | 同上 |
| 重跑轮换 | `RotationConflict`：SEM 返回 `412 STALE_KEY_VERSION`，提示走管理员恢复 | 同上 |
| SEM 落库 | runner `9c8712fe…`：kv1 `revoked`、kv2 `active`、`current_key_version = 2`；`idempotent_rotation` 记录 `aa42bf7b… 1 → 2 rotated` | `linux-db-state.txt` |
| 对照（无丢弃） | v1 → v2，再认证成功（assertion `0eb9c148…`） | `proxy-l-pass.jsonl`、`lnx-rotation-control.json` |

**与协议的冲突。** 协议 §6.4（`RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md:448`）要求"retry the exact same rotation request with the same request_id and identical payload"，§9（`:542`）要求持久化"rotation request ID/payload"，§12（`:609`）把它列为验收项。SEM 的轮换指纹（`sem-application/src/identity.rs:757-769`）包含 `challenge_id`、`nonce`、`signature`，因此换 challenge 重签的请求一定被判为 `PAYLOAD_CONFLICT`。

**与上一轮结论的关系。** `LINUX_RUNNER_SECURITY_REVIEW.md` §4 把"重试纪律：challenge 一次性，unknown/expired/used 恒取新 challenge；变更操作按 idempotency 锚重放"列为**已确认正确**。该纪律对认证成立，对轮换不成立。

**影响。** 任何一次轮换响应丢失（网络抖动、代理超时、进程在响应到达前被终止）都让该主机身份永久失效，只能走 `admin runner recover-key`。轮换是计划内的周期操作。

**修复建议（方案属 Owner 决策）。** 方案 A：pending 中持久化完整请求 payload，结果未知时逐字节重放；只有拿到确定性的 `CHALLENGE_EXPIRED`（说明该请求不可能已提交）才换 `request_id` 重发，并保留同一把 pending 新钥。方案 B：SEM 指纹只取语义字段。无论哪种：`PAYLOAD_CONFLICT` 不得清除 pending 私钥。同时补"真实 `sem-server` + 提交后响应丢失"的集成测试（一并解决 LNX-R2-04）。

**阻断：是。**

### R3-LNX-01 — P3（不阻断）服务端 `error.code` 与 `error.detail` 原样进入错误文本

- **位置：** `src/sem_identity/error.rs:42-45`（`Display`）、`:66-73`（`from_envelope` 原样携带）、`:4-5`（注释假定"服务端保证 detail 是安全文本"）；`src/bin/smark-identity-ctl.rs:219-222`（`eprintln!("error: {error}")`）。
- **复现：** `r3-evidence/outputs/error-forgery/lnx-error-forgery.json`。本地服务返回含 CR / LF / ESC 的 `code` 与 `detail`：`has_crlf = true`、`has_escape = true`。
- **影响：** 明文内网模式下，在途攻击者可让 CLI 的 stderr 出现伪造的日志行。与 WIN-R2-03 同类；上一轮只在 Windows 侧记录并修复了 `detail`。
- **修复建议：** 与 Windows 的 `SanitizeDetail` 对齐，并对 `code` 一并净化。

```rust
#[error("server rejected ({status} {code}): {detail}")]
Protocol { status: u16, code: String, retryable: bool, detail: String },
```

### R3-LNX-02 — P3（不阻断）authority 形态规则与 SEM / Windows 的差异

87 例同一输入的三端结果（`r3-evidence/outputs/authority-matrix/`）：三端一致 59 例；origin 语法类 Linux 与 Windows 逐例一致；**Linux 与 SEM / Windows 不一致的 7 例**：

| 输入 | SEM | Windows | Linux | 原因 |
|---|---|---|---|---|
| `[FD00::1]:8443`（大写） | 拒 | 拒 | **收** | `config.rs:80-97` 只做 `Ipv6Addr` 解析 |
| `[fd00:0:0:0:0:0:0:1]:8443`（展开） | 拒 | 拒 | **收** | 同上 |
| `[::ffff:192.168.2.145]:8443`（点分） | 拒 | 拒 | **收** | 同上 |
| `[::ffff:c0a8:291]:8443`（十六进制） | 拒 | 拒 | **收** | 同上 |
| `[::192.168.2.145]:8443`（compatible） | 拒 | 拒 | **收** | 同上 |
| authority 总长 254（主机 249 + `:8080`） | 收 | 收 | **拒** | `config.rs:71` 对整个 authority 用 `> 253` |
| authority 总长 255（主机 250 + `:8080`） | 收 | 收 | **拒** | 同上 |

另有一例诊断不同但均安全收敛：`http://0x7f.0.0.1:8443`——SEM 接受，Windows 构造器拒绝（`System.Uri` 规范化后触发 Host 逐字节门），Linux 两层都接受（构造器 `client.rs:114-144` 没有规范化检查），错误要到请求时才由 SEM 的 Host 检查给出。

- **影响：** 没有安全绕过（全部在 SEM 的 Host 逐字节检查处 fail-closed）；问题是配置错误暴露的时机与跨平台可预期性。上一轮 `SMARK-MCP-PHASE2-CROSS-REPO-R2.md` §3 的"authority 上限：Linux 255（主机 253）"与"IPv4-mapped IPv6：Linux 全拒"两格与实测不符。
- **说明：** 证据文件中两个边界用例的 id（`host_250_port_auth255`、`host_251_port_auth256`）是审查者最初的粗略标签，实际长度以 `inputs.json` 为准（主机 249 / authority 254，主机 250 / authority 255）。
- **修复建议：** 采用 SEM `CanonicalAuthority::parse` 的同一套规则；把 87 例矩阵纳入共享 fixture。

### R3-LNX-03 — INFO identity 目录只校验权限位，不校验属主

`src/sem_identity/store.rs:102`、`:131`、`:229` 检查 `mode & 0o077 == 0`，不检查属主。daemon 接线时与 LNX-R2-03 一并考虑。

### R3-LNX-04 — INFO `ChallengePurpose` 没有 `data_session`

`src/sem_identity/wire.rs:101-104` 只有 `Authenticate | KeyRotation`。接入 G1-c-4 时需扩展并消费 `runner-data-session-crypto-v1.json`。

## 5. 与 Windows / SEM 的对照

| 维度 | Linux | Windows | 结论 |
|---|---|---|---|
| 注册 / 认证 / 正常轮换 | 通过真实 SEM 验证 | 通过真实 SEM 验证 | 一致 |
| **轮换响应丢失** | 删 pending 私钥 → 身份失效 | 同 | **两端彼此一致，但与协议相反** |
| SEM 重启后新进程认证 | 成功（assertion `006c6dd3…`，存储 kv2） | 成功 | 一致 |
| origin 语法 | — | — | 逐例一致 |
| authority 形态 | — | — | 7 例差异 |
| 错误文本净化 | 无 | 仅 `detail` | 均不完整 |
| 构造器规范化检查 | 无 | 有 | 差异 |
| 私钥保护 | 文件 0700 / 0600 | DPAPI CurrentUser | 平台差异，均 fail-closed |
| client 流程测试 | 零 | 121 项 | 差异显著 |

## 6. 真实环境证据（Linux 真机部分）

- Phase-E 报告 §4.2 的 #7–#12（真机注册、认证、轮换、重启恢复）依赖真机上的审计表与二进制，二者都未导出。
- R3 从 Windows 侧经真实网络访问 `10.1.1.20:18080`：health 200；对 computer `d3b29964…` 签发 challenge，返回 runner `cb040194…`、**key_version = 2**；canonical transcript 与独立重建逐字节一致；SEM 签名对真机服务公钥（key id `sem-identity-97aa1328`）验证**有效**（`r3-evidence/outputs/remote-real-machine/`）。
- **判定：部分佐证。** 终态与"注册 → 轮换到 v2"一致；单次事件无法独立确认。真机二进制的哈希无法核验。
- 报告第 6 项自述"Linux 真机侧旧钥拒绝的直接演示"未做，由 Windows 真实证据 + Linux 单测锚定——如实披露；R3 探针在独立环境复现了"轮换后旧钥认证 401"。
- **网络方向：Windows → Linux 已验证可用。Linux → Windows 被中间网络设备拦截，不是已确认的防火墙问题。不得将网络环境限制误判为 Runner 实现缺陷。**
- 本轮的 Linux 侧故障注入在容器内对基线 Linux 原生 `sem-server` 完成，不是真机；真机上从未做过轮换故障注入。

## 7. Owner 待决（Linux）

| # | 事项 | 关联 |
|---|---|---|
| OD-R3-01 | 轮换幂等与重试语义（方案 A / B） | R3-X-01 |
| OD-R3-11 | redeem 响应签名断言 | LNX-R2-07 |
| OD-R3-14 | LNX-R2-04 是否升级为阻断（审查者建议：是） | LNX-R2-04 |
| — | LNX-R2-03 跨进程锁是否作为 daemon 接线的前置条件 | LNX-R2-03 |

## 8. 结论与 R4 入口

**结论：CHANGES_REQUIRED。**

R4 入口：

1. 轮换响应丢失场景对真实 `sem-server` 的集成测试：首个响应丢失后，Runner 最终持有 kv2 并能认证。
2. client 流程集成测试覆盖 verify_challenge、注册 / 轮换状态机、STALE_KEY_VERSION / PAYLOAD_CONFLICT 分支（关闭 LNX-R2-04）。
3. 错误文本净化（`code` 与 `detail`）的负向测试。
4. authority 规则与 SEM 对齐，87 例矩阵进入共享 fixture。
5. `cargo fmt` / `clippy -D warnings` / `cargo test` 全绿 + GitHub CI 在修复 HEAD 上收敛。
