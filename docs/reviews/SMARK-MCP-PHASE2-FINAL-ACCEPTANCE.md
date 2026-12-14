# SMARK-MCP Phase 2 — 最终验收报告（SMARK-MCP-PHASE2-FINAL-ACCEPTANCE）

- **日期：** 2026-12-05
- **任务：** 三仓库联合门禁收口与独立安全审查（SEM / Linux Runner / Windows Runner 的身份协议与数据通道集成）
- **审查基线（任务书固定）：** smark-sem `feat/runner-data-channel-v1` @ `22a363a`（main @ `b1ee501`）、smark-linux-runner `feat/linux-sem-identity-v1` @ `b451c29`、smark-window-runner `feat/windows-sem-identity-v1` @ `cc25a81`。开工前已重新核对远端，与任务书一致；另有前序审查工件 PR #25（R1）与 PR #26（G1）均基于同一基线，本轮逐条复核后纳入。
- **产出基线（修复后）：**
  | 仓库 | 分支 | HEAD | GitHub CI |
  |---|---|---|---|
  | smark-sem | `fix/rdc-r1-hardening` | `64dcfc0` | SUCCESS（rust + head_sha 一致） |
  | smark-linux-runner | `feat/linux-sem-identity-r2` | `7d90146` | SUCCESS（Linux process core） |
  | smark-window-runner | `feat/windows-sem-identity-r2` | `adc5174` | 提交时 in_progress（此前 da5e49b SUCCESS；本地全量 351 绿） |

审查工件：[SEM_SECURITY_REVIEW.md](SEM_SECURITY_REVIEW.md)、[LINUX_RUNNER_SECURITY_REVIEW.md](LINUX_RUNNER_SECURITY_REVIEW.md)、[WINDOWS_RUNNER_SECURITY_REVIEW.md](WINDOWS_RUNNER_SECURITY_REVIEW.md)、[SMARK-MCP-PHASE2-CROSS-REPO-R2.md](SMARK-MCP-PHASE2-CROSS-REPO-R2.md)。

## 1. 已实现功能（本轮验收范围内）

### smark-sem（数据通道服务端，修复 HEAD 64dcfc0）
- Runner 数据通道六端点：sessions（PoP 签发）/ heartbeats / resource-reports / executions.poll（长轮询+原子 claim）/ receipts / observations（started/exited/uncertain 追加式）；release 经既有平台通道受理并栅栏投递。
- 本轮修复（R2-01..08，全部阻断项清零）：
  1. claim 事务同事务填充 `execution.runner_id/binding_epoch`（§8.1 首绑即赢，平台 fencing 修复）；
  2. §12 完整派发资格谓词下沉 claim 事务；长轮询逐拍重验 session/runner/key（FOR SHARE 与撤销/轮换串行化），失效立即终止并返回同码错误；supervisor failed/unknown fail-closed；资源新鲜度、未解决 uncertain、prompt ≤ 4 MiB 全部落实；参数 env 可调（45s/120s/120s，§14.2 未决默认值）；
  3. release 栅栏：queued 投递被受理 release 直接终结为 retracted，已派发投递原子打标恰一次交接；
  4. 签发单事务（challenge 消费 + session 行 + 审计行同生共死；同 request_id 异 payload 明确 409）；
  5. 资源报告 Field 语义校验（原始 JSON 存库，keep-last-N 保留，默认 N=1）；
  6. 迁移 0008：started 形态 CHECK 封闭 exit 数值列 + `data_session.revoked` 审计 action；
  7. `admin runner revoke-session` CLI（幂等、审计、撤销即拒）；
  8. 协议草案 §12/§9/§14 状态如实同步（不标 wire-frozen）。

### smark-linux-runner（7d90146）
- 身份库（enroll/authenticate/rotate/status + smark-identity-ctl 操作员 CLI）保持原实现质量；本轮修复：`https://` 在 `RunnerSemConfig::validate` 层 fail-closed 拒绝并**移除 reqwest rustls TLS feature**（无 TLS 能力面）；`sem_origin` 精确 `scheme://authority` 语法（尾斜杠/path/query/fragment 全拒，测试翻转）；崩溃窗口自愈（残留 enroll-pending 清理、stale rotation pending 清除重开）；`clear_private` 目录 fsync；challenge 信封 runner_id 签名前预检（key_version 留给 STALE_KEY_VERSION 语义）。

### smark-window-runner（adc5174）
- 身份库（NSec/libsodium + DPAPI CurrentUser + 熵绑定 + 逐字节防篡改帧）保持原实现质量；本轮修复：origin 语法精确化（尾斜杠拒，与 Linux 同集）；`Validate()` 层 https fail-closed（与 Linux 同位）；服务端 error.detail 净化（去控制字符/CRLF、限长 200，防明文通道日志伪造）；轮换/注册双崩溃窗口自愈；authority 语法 parity（255/253 拆分、显式拒 `\`、拒 IPv4-mapped IPv6）；DPAPI Protect 异常包装；Phase-E live 测试（env 门控 + 跨设备预签发码分支）。

## 2. 自动化验证结果（真实 PostgreSQL + 真实编译器纪律）

| 仓库 | 命令 | 结果 |
|---|---|---|
| smark-sem | `cargo fmt --all -- --check`；`cargo clippy --workspace --all-targets --all-features -- -D warnings`（比 CI 严）；`DATABASE_URL=… cargo test --workspace`（sqlx::test 真库）；六个契约校验脚本（OpenAPI/JSON Schema/vectors/authority 27 码交叉/文档/JCS） | 全绿。数据通道 18 项集成测试（原 12 + 新 6）、平台通道 7 项（新 2 跨通道）、live-socket 1 项 |
| smark-linux-runner | rust:1-slim 容器内 `cargo fmt` + `cargo clippy --all-targets -- -D warnings` + `cargo test`（crate Linux-only，Windows 宿主无法本地编译） | 全绿（77 lib + 各套件，1 ignored 为真机 cgroup 用例） |
| smark-window-runner | `dotnet test`（Sem 119 / Core 89 / Windows 143 = 351） | 全绿 |

新增测试覆盖任务书要求：claim 完整资格谓词正/反向 ×5、长轮询失效 ×4（过期/撤销/runner 撤销/轮换）、签发幂等矩阵、资源 Field 校验负向 ×10 + 保留、0008 CHECK 直接 SQL 负向 ×2、release-queued 栅栏两序、claim 绑定填充（含跨通道 socket 路径复核）、origin 负向 ×4（Linux）+ grammar/https（Windows）、崩溃窗口自愈 ×2、detail 净化。

## 3. Mock 验证结果（如实区分）

- 窗口身份客户端既有 119 项测试中绝大多数经 `FakeSemHandler`（进程内伪 SEM）验证协议正确性——这些**不是**真实联调证据；真实联调见 §4。
- 数据通道 18 项集成测试经 tower oneshot（真实路由+真实 PG、进程内传输）——同上归类。
- 共享 fixture（`runner-identity-crypto-v1.json` SHA `01b54f84…`、`runner-identity-v1-fixtures.json` SHA `4585a962…`）三仓库逐字节一致，双向禁自造期望值。

## 4. 真实设备验证结果（Phase E；SEM 为真实独立进程 + PostgreSQL 16 容器 + internal-http 明文模式）

### 4.1 SEM 部署于 Windows 开发机（127.0.0.1:18080；Windows Runner 同机跨进程）
证据：真实 `sem-server.exe serve` 进程 + `sem_live` 数据库 + 审计链（`admin identity audit --computer-id 5a710b74-…`）：

| # | 项目 | 时间(UTC) | 结果 |
|---|---|---|---|
| 1 | Windows Runner 首次注册（redeem，internal-http） | 15:32:16.99 | `enrollment.redeemed` + `runner.enrolled` kv1 |
| 2 | 身份认证（真实 PoP 跨进程 HTTP） | 15:32:17.04 | `runner.authenticated` kv1，客户端验签 pinned key 通过 |
| 3 | 密钥轮换 | 15:32:17.07 | `runner.key_rotated` 1→2 |
| 4 | 撤销（旧钥）拒绝 | 15:32:17 后 | 旧钥客户端认证被拒（`IdentityErrorKind.Protocol`） |
| 5 | SEM 进程重启后恢复 | 15:32:47.92 | `runner.authenticated` kv2（新进程 + 持久化身份） |
| 6 | Runner 侧进程重启恢复 | 同上 | 新测试进程从磁盘身份文件恢复并认证成功 |

### 4.2 SEM 部署于 Linux 真机 10.1.1.20（真实 Debian 13 / kernel 6.12 / Docker 28.3.3；kudi 账号）

部署事实：sem-server 为**本轮修复 HEAD 交叉构建的 Linux 原生二进制**（本机 rust:1-bookworm 容器构建、scp 上传、真机直接运行，非 registry 旧镜像 0.2.1）；PostgreSQL 16 容器（内网 registry 镜像）；`SEM_RUNNER_CHANNEL_MODE=internal-http`、authority=10.1.1.20:18080；fail-closed 权限门禁两次按设计拦截（密钥父目录 775、identity_dir 755 → chmod 700 后通过——顺带真机验证了 #17/#18 的行为）。

| # | 项目 | 时间(UTC) | 结果 |
|---|---|---|---|
| 7 | Linux Runner 首次注册（真机原生 `smark-identity-ctl enroll --code-stdin`） | 15:48:28.01 | `runner.enrolled` kv1，computer `d3b29964-…`，明文告警按设计输出 |
| 8 | Linux Runner 身份认证（真实 PoP + pinned key 验签） | 15:48:33.84 | assertion `cc76f916-…` |
| 9 | Linux Runner 密钥轮换 | 15:48:33.85 | `key_rotated` 1→2，旧钥即时失效提示 |
| 10 | 新钥认证 | 15:48:33.86 | assertion `14ebd253-…` |
| 11 | SEM 重启后恢复 | 15:48:53.10 | `runner.authenticated` kv2 |
| 12 | Runner 多进程身份恢复 | 全程 | ctl 每条命令独立进程读同一身份目录 |

### 4.3 跨设备（Windows Runner @ 192.168.2.103 → 真机 SEM @ 10.1.1.20，真实跨网段）

网络事实（实测，修正旧记录）：**Windows→Linux 方向全通**；**Linux→Windows 方向被中间网络设备拦截**（traceroute 死于 192.168.3.1 之后，ICMP/TCP 全超时，与 Windows 防火墙无关——已验证防火墙规则生效）。因此跨设备流量方向为 Windows→Linux。

| # | 项目 | 时间(UTC) | 结果 |
|---|---|---|---|
| 13 | Windows Runner 跨设备注册（经真实网络到 10.1.1.20:18080） | 15:49:34.14 | `runner.enrolled` kv1，computer `a00fb755-…` |
| 14 | 跨设备认证 | 15:49:34.18 | `runner.authenticated` kv1 |
| 15 | 跨设备轮换 | 15:49:34.21 | `key_rotated` 1→2 |
| 16 | 跨设备旧钥拒绝 | 测试内断言 | `IdentityErrorKind.Protocol` |
| 17 | 跨设备 SEM 重启 + 新进程恢复 | 15:49:57.19 | `runner.authenticated` kv2 |

### 4.4 数据通道真实环境（如实分级）

- **单主机双 socket 级**：`runner_data_channel_live_socket.rs`（SEM 仓库，HEAD 64dcfc0）——platform（RFC 9421 真签名 SemClient）与 runner 通道独立 TCP 监听、独立 HTTP 客户端驱动：redeem → PoP 验签 → data session 签发 → 心跳 → 资源 → 平台提交 → claim（socket 路径复核绑定填充）→ 回执 → started 观测 → bound release 受理 → 恰一次交接 → 撤销会话即拒。
- **Runner 侧数据通道客户端不存在**（两仓库均未实现 daemon/数据通道客户端——既定阶段边界），故「Runner 真机 heartbeat/poll…」无真实设备证据，归属被暂停的对接任务。
- 数据通道会话撤销（`admin runner revoke-session`）以真 socket 测试 + 中间件 fail-closed 语义覆盖；管理 CLI 的真机人工执行未单独演示（同一二进制、同一路径）。

## 5. 尚未完成事项（如实清单）

1. **Runner 数据通道客户端 + daemon 接线**（Linux daemon 不存在、Windows Desktop Agent 未接线 = WIN-R2-01）：属 SMARK-RUNNER-SEM-INTEGRATION-AND-COMPLETION-01 任务（owner 已暂停），须以本轮新基线（三仓库修复 HEAD）为起点，并消费 `runner-data-session-crypto-v1.json`（SHA `8b133955…`）。
2. **§14.2/§14.3 owner 未决项**：45s/120s/120s 默认值与 revoke-session CLI 旗标形（已实现为建议形态，待 owner 确认后可冻结）。
3. **§14.4 reconciliation 契约**（uncertain/不可达 runner 的解除路径）：V1 明确非目标，未实现（正确）。
4. **§14.5 契约校验器向数据通道错误码扩展**：未做，记录为 SEM 债务。
5. **redeem 响应无 SEM 签名断言**（LNX-R2-07 协议注记）：协议改进请求，须 owner 批准。
6. **Linux 真机侧旧钥拒绝的直接演示**：身份文件在轮换时已 promote，旧钥文件不存在于真机；旧钥拒绝语义由 Windows 真实证据（#4/#16）+ Linux 单测锚定。
7. **R3 独立复审**：本轮审查与修复由同一会话完成，任务书要求「不允许实施者自我宣布独立安全审查通过」——三个修复分支**未合并**，等待 owner 指定的独立复审（R3 入口清单已写入各 SECURITY_REVIEW 文档 §6/§7）。

## 6. 已知技术债（非阻断）

| ID | 内容 | 级别 | 归属 |
|---|---|---|---|
| LNX-R2-03 | identity 目录无跨进程 flock | P2 | Linux daemon 前置 |
| LNX-R2-04 | client 流程（verify_challenge/状态机）零专属测试 | P2 | Linux 后续 |
| WIN-R2-01 | 身份客户端未接宿主进程 | P1（阻断 G3 真机集成，不阻断身份库） | 对接任务 |
| WIN-R2-08 | 种子托管 string 的 GC 残影（.NET 固有限制） | P3 | 记录 |
| SEM-R2-11 | 数据通道错误码契约交叉校验缺失 | P3 | SEM 债务 |
| SEM-R2-12 | 长轮询重验的写放大（300ms 拍间 UPDATE） | P3 | 并发非目标 |
| 既有竞态 | `JournalFailure_DoesNotAffectExecutionFacts`（基线 a7f6697 可复现，不在身份分支 diff 内） | 记录 | 不归因、不扩大 |

## 7. 合并与下一阶段裁定

- **P0 = 0；阻断性 P1 = 0**（三仓库 R2 审查的全部阻断发现已修复并验证；Windows CI 对 adc5174 提交时 in_progress，此前 HEAD 均 SUCCESS，以 Checks 最终结果为准）。
- **三端共享身份协议一致**（fixture 字节级一致 + origin/传输策略同集 + 生命周期语义对齐，见 CROSS-REPO-R2）；本轮**零 wire 变更**。
- **注册/认证/轮换均有真实环境验证**（含跨设备）；**基本数据通道闭环通过**（服务端 + 真 socket 证据）；**撤销正确阻止访问**；**双侧重启恢复正确**。
- **允许合并：否（自动）——允许进入 R3**：三个修复分支仅供评审；任何合并前须完成 owner 指定的独立复审（R3），并等 Windows CI 对最终 HEAD 收敛。
- **PR 状态**：smark-sem 已开 [PR #28](https://github.com/luqizheng/smark-sem/pull/28)（Draft，base=#24 分支，栈式）；smark-linux-runner（`feat/linux-sem-identity-r2` → `feat/linux-sem-identity-v1`）与 smark-window-runner（`feat/windows-sem-identity-r2` → `feat/windows-sem-identity-v1`）两个仓库的 PR 创建被会话 token 拒绝（fine-grained PAT 缺这两仓库的 Pull requests 写权限；推送与 CI 均正常）——分支已推送、PR 描述文本见本报告与 CROSS-REPO-R2，由 owner 手工开 PR 或扩权后补开。
- **允许进入下一阶段：是**——对接任务（Runner 侧 G1-c-4 + daemon/Agent 接线）可基于本报告 §1 的修复基线启动；其范围内的实时联调（heartbeat/poll 真机链路）在该阶段以真实 Runner 客户端补齐。
