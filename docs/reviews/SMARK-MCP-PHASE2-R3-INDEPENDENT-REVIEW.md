# SMARK-MCP Phase 2 — R3 跨仓库独立安全审查

- **轮次：** R3（独立复审）。本轮是审查，不是修复任务：**未修改任何业务源码，未改 wire contract，未自动修复任何问题，未推送源码提交，未合并或关闭任何 PR，未改动 §14.2 / §14.3 的 Owner 决策内容。**
- **审查日期：** 2026-12-06（证据采集 2026-12-05 17:48–18:24 UTC）
- **审查者：** 独立审查 Agent，未参与 R2 修复、Phase D 复审与 Phase E 验收的任何提交。
- **证据包：** [`r3-evidence/`](r3-evidence/README.md) —— 探针源码、原始输出、CI 快照（不含任何密钥或种子）。
- **分仓库报告：** [SEM](SMARK-MCP-PHASE2-R3-SEM.md) · [Linux Runner](SMARK-MCP-PHASE2-R3-LINUX-RUNNER.md) · [Windows Runner](SMARK-MCP-PHASE2-R3-WINDOWS-RUNNER.md)

## 0. 结论

**联合裁决：NO-GO。** 三个仓库均为 **CHANGES_REQUIRED**。

- P0 = 0。
- 新增 **1 项阻断性 P1（R3-X-01）**：两个 Runner 的密钥轮换在"SEM 已提交、响应丢失"时的恢复路径会**删除新私钥的唯一副本**，使主机身份永久失效。该缺陷在 Windows 与 Linux 两端**均已在真实基线 `sem-server` 进程上端到端复现**，且与身份协议 §6.4 / §9 / §12 的明文要求相悖。
- 上一轮 SEM 的 4 项 P1、4 项 P2 **确认关闭**（claim 栅栏有可靠的跨进程证据）；Linux 2 项 P1 确认关闭；Windows 1 项 P2 关闭、1 项 P2 只关闭了一半。
- 数据通道服务端存在 **3 项阻断性 P2**（R3-SEM-01 投递永不离开活动态、R3-SEM-02 dispatch placement 未实现却被表述为"闭环通过"、R3-SEM-03 claim 交接无恢复路径），会改变"数据通道闭环已完成"的验收结论。
- 真实环境证据：身份通道在 Windows 本机的审计链可独立复核；Linux 真机与跨设备场景**只能部分独立佐证**；数据通道的 Runner 侧真实设备证据**不存在**（已被如实披露）。
- 上一轮验收报告的"阻断性 P1 = 0 / 允许进入 R3"**不能作为放行依据**：R3-X-01 位于该轮审查确认为"正确"的轮换路径内。

宁可保留 NO-GO。下面的发现不以 Phase 2 已投入的工作量为减轻条件。

## 1. 审查范围与精确 SHA（基线核验）

| 仓库 | 分支 | 指定 SHA | 远端 tip | 基线后的新提交 | 工作区 | PR | GitHub CI（基线 SHA） |
|---|---|---|---|---|---|---|---|
| smark-sem | `fix/rdc-r1-hardening` | `a62e728b2a810165597a652b5e84898d04159b14` | 同指定 SHA | 无 | 干净 | [#28](https://github.com/luqizheng/smark-sem/pull/28) Draft、OPEN，base `feat/runner-data-channel-v1` @ `22a363a`（栈式于 #24 → main），MERGEABLE / CLEAN | runs 47538727335（CI, pull_request）、47538723408（CI, push）、47538727340（contract）全部 success |
| smark-linux-runner | `feat/linux-sem-identity-r2` | `7d90146a6a59dfe15725462db3d51c875b648891` | 同指定 SHA | 无 | 干净 | 无 PR | run 47535796118（Linux process core, push）success |
| smark-window-runner | `feat/windows-sem-identity-r2` | `adc5174b4fe42fb3c7c63629fae1ea6aec9af507` | 同指定 SHA | 无 | 干净 | 无 PR | run 47538494156（C# Windows Desktop Agent Spike CI, push）success |

补充事实：

- 三个指定 SHA 在审查开始、取证结束、撰写本报告时三次复核**均等于远端分支 tip**，因此不存在需要同时报告的"最新 HEAD"。
- smark-sem 远端 `main` = `4c4bce7`（本地 `main` 停留在 `b1ee501`，本轮未使用本地 main）。
- `a62e728` 相对 Phase-E 验收报告记载的 HEAD `64dcfc0` 只多 2 个纯文档提交（`4612bd4`、`a62e728`，仅新增 `docs/reviews/SMARK-MCP-PHASE2-FINAL-ACCEPTANCE.md`）；可执行代码与测试逐字节相同。
- 两个 Runner 仓库的 check-runs API 因会话 token scope 返回 403，CI 结论取自 `gh run list --commit <sha>`（快照见 `r3-evidence/outputs/ci/ci-snapshot.txt`）。
- 审查宿主上预先存在一个 `sem-server.exe` 进程（PID 20768，非本轮启动），全程未触碰。

各分支相对其基线的提交（已逐条阅读）：

- smark-sem `22a363a..a62e728`：6 个提交、28 个文件（+3056 / −94）—— `dc3d94b` 修复、`64dcfc0` live-socket 测试、其余 4 个为审查/验收文档。
- smark-linux-runner `b451c29..7d90146`：1 个提交、5 个文件（+116 / −415）。
- smark-window-runner `cc25a81..adc5174`：3 个提交、8 个文件（+440 / −11）。

## 2. 审查方法与独立性

**独立性。** 审查者未参与任何被审提交。上一轮报告中的 `FIXED` / `PASS` 标注**只用于提取"待复核清单"，不作为关闭依据**；每一条关闭结论都必须由下列至少一类证据支撑。

证据分级（全文沿用）：

| 标记 | 含义 |
|---|---|
| 【源码】 | 在指定 SHA 上阅读源码、迁移、协议文档得出的结论 |
| 【复跑】 | 仓库自带的测试 / 静态分析由审查者在本机或容器重新运行 |
| 【探针】 | 审查者在仓库之外搭脚手架，对**真实基线 `sem-server` 进程**构造场景取得的输出 |
| 【CI】 | GitHub Actions / PR 状态的只读查询快照 |
| 【他人报告】 | 上一轮文档中的陈述（不单独作为关闭依据） |

做了什么：

1. **源码**：SEM 的 `identity/data_api.rs`、`identity/runner_api.rs`、`identity/store.rs`、`execution_api.rs`、`sem-application/identity.rs`、`apps/sem-server` 的 `cli.rs` / `main.rs`、迁移 0006–0008、两份协议草案与 OpenAPI、全部数据通道测试；Linux `src/sem_identity/*` 全部与 `smark-identity-ctl`；Windows `WindowRunner.Sem` 全部关键文件与测试。
2. **复跑**（摘要见 `r3-evidence/outputs/test-summaries.txt`）：
   - smark-sem：`cargo test --workspace` **184 通过 / 0 失败 / 0 忽略**（容器 PostgreSQL 16）；`cargo fmt --check`、`cargo clippy --workspace --all-targets --all-features -- -D warnings` 均通过；6 组契约校验通过。
   - smark-linux-runner（`rust:1-bookworm` 容器）：`cargo test` **134 通过 / 0 失败 / 1 忽略**；fmt、clippy 通过。
   - smark-window-runner（.NET 10，Release x64）：`dotnet test` **353 项中 352 通过、1 失败**；失败项是基线既有竞态 `JournalFailure_DoesNotAffectExecutionFacts`（单独运行 8/8 通过，不在身份分支 diff 内）。
   - 共享 fixture：`runner-identity-crypto-v1.json`（sha256 `01b54f84…`）与 `runner-identity-v1-fixtures.json`（`4585a962…`）在三仓库逐字节一致；`runner-data-session-crypto-v1.json`（`8b133955…`）仅 SEM 持有。
3. **探针**（源码与输出均在 `r3-evidence/`）：
   - 丢响应 TCP 代理：转发请求、读完 SEM 响应后不回传——用于制造"SEM 已提交、客户端不知道"。
   - 两侧 Runner 探针：对照运行与故障运行、重启恢复、错误文本伪造、authority 接受矩阵。
   - SEM 跨进程探针：平台通道走官方 Rust SDK（RFC 9421 真签名），Runner 通道为自写 JCS/Ed25519 客户端；覆盖 8 个场景。
   - 两个 psql 会话的锁序复现；87 例 authority/origin 输入在三端实现上的对照。
4. **真实环境证据核验**：见 §6。

没做什么（如实声明）：未做渗透或模糊测试；TLS 路径未验证（Owner 决策延期，且两端客户端对 `https` fail-closed、无可用 TLS 能力面）；未逐行阅读 SEM 的 domain crate 与 SDK 的非客户端部分；Linux 侧在容器内而非真机裸金属上运行 Runner 探针；Windows 侧轮换故障后的数据库状态未在临时库销毁前落盘（由代理日志与 Linux 侧落库输出替代说明）。

对三个仓库的影响：零。探针通过 `git archive` 副本或仓库外目录运行；审查结束时三仓库 `git status` 为空、HEAD 未变。

## 3. 上一轮问题关闭情况

### 3.1 smark-sem（SEM-R2-01 … 12）

| ID | 原级别 | R3 结论 | 依据 |
|---|---|---|---|
| SEM-R2-01 claim 事务从不填充 execution 绑定 | P1 | **关闭** | 【源码】`data_api.rs:978-987` 同事务绑定，`rows_affected != 1` 即回滚整拍。【探针】`bound=true, binding_epoch=7, bound_to_this_runner=true`，平台快照可读到 `runner_id` 与 `binding_epoch=7` |
| SEM-R2-02 派发资格谓词不满足协议 §12 | P1 | **关闭** | 【源码】`data_api.rs:941-974`。【探针】`accepting_work=false` / supervisor failed / 无新鲜资源报告三种反向各返回 0 条投递；撤销会话后长轮询在 **661 ms** 内返回 `403 SESSION_REVOKED`（CLI 在第 476 ms 完成）。未解决 uncertain、prompt 超限两项由仓库测试覆盖【复跑】 |
| SEM-R2-03 release 与 queued claim 无互斥栅栏 | P1 | **关闭**（残余见 R3-SEM-07） | 【源码】`execution_api.rs:399-415`、claim 谓词 `release_requested_at IS NULL`。【探针】bound release 受理，release 交接恰一次（第一次 1 条、再次 0 条） |
| SEM-R2-04 Session 签发跨两个事务 | P2 | **关闭** | 【源码】`data_api.rs:261-384` 单事务。【探针】同 `request_id` 重放返回 200。残余：并发重复请求得到 `409 CHALLENGE_ALREADY_USED` 而非稳定的 200 回执（非阻断，记录） |
| SEM-R2-05 Resource Report 无语义校验与有界保留 | P2 | **关闭** | 【源码】`data_api.rs:713-780`、`runner_api.rs:153-185`【复跑】负向 ×10 全绿 |
| SEM-R2-06 Observation CHECK 未封闭 started 的 exit 列 | P2 | **关闭** | 【源码】迁移 0008【复跑】直接 SQL 负向 ×2 全绿 |
| SEM-R2-07 OD-01 liveness / 资源 TTL 参数 | Owner 决策 | 实现到位，**决策仍待 Owner** | 见 §7；本轮未改动任何取值 |
| SEM-R2-08 OD-02 revoke-session CLI | Owner 决策 | 实现到位，**决策仍待 Owner** | 【探针】跨进程调用：撤销即拒、重复执行幂等 |
| SEM-R2-09 签名 base64 四变体 | P3 | 维持原裁决（不改） | 【他人报告】沿用身份通道裁决 |
| SEM-R2-10 协议草案 §14 实现状态 | P3 | **关闭** | 【源码】草案 §14 末尾已有实现状态段；新增漂移见 R3-SEM-10 |
| SEM-R2-11 数据通道错误码契约交叉校验缺失 | P3 | **仍开放**（结转） | 【源码】草案 §14.5 自述未做；R3-SEM-10 的错误码漂移正是它本可拦住的 |
| SEM-R2-12 长轮询重验的写放大 | P3 | 维持记录（结转） | 【源码】未变 |

### 3.2 claim 栅栏专项（任务书逐项）

| # | 检查点 | 结论 | 证据 |
|---|---|---|---|
| 1 | claim 是否可靠填充 `execution.runner_id` / `binding_epoch` | **是** | 【源码】`data_api.rs:978-987`：与 claim 同一事务，`WHERE execution_id = $3 AND binding_epoch IS NULL` 首绑即赢；影响行数不为 1 即回滚。【探针】见 SEM-R2-01 |
| 2 | 全生命周期 | 服务端各步骤语义正确，**但末段无法闭合** | 【探针】会话签发 → 心跳 → 资源 → 投递 → 两路并发 poll 仅一路拿到 → 回执 accepted（重放 duplicate）→ started / exited 观测 201 → bound release 受理 → 恰一次交接 → **退出后投递仍为 `receipt_accepted`，同机第二条投递被唯一索引拒绝**（R3-SEM-01） |
| 3 | 是否存在"claim 成功但未绑定"的窗口 | **未发现** | 绑定与 claim 同事务；失败回滚；谓词在加锁前已排除已绑定的执行 |
| 4 | 是否有只校验 runner、忽略 `binding_epoch` 的路径 | **未发现栅栏绕过** | 【源码】全仓库 `execution` 绑定列的唯一写入点是 `data_api.rs:979`；`execution_api.rs:426` 只写 `release_id` 与状态。观测端点校验 `execution_id + binding_epoch`（【探针】错 epoch、错 execution_id 均 `412 STALE_BINDING_EPOCH`）；平台 bound release 校验期望 epoch（`execution_api.rs:365-389`）。回执端点按 `delivery_id` 定位并校验 runner 归属、只接受 `delivered`（`:1108-1115`），请求内本就不含 epoch（协议 §8.3）——V1 无重绑路径，不构成绕过 |
| 5 | 旧 epoch 请求能否通过 | **否** | 同上；V1 不存在自动重绑，绑定后 epoch 不变 |
| 6 | 是否存在绕过栅栏的更新 | **未发现** | `recover-key` 不写 `execution` 表（审计亦如实标注 `execution_state_changed: false`） |
| 7 | 数据库事务一致性 | **一致** | 两路并发 poll 恰得一条；claim 单事务提交；唯一异常是锁序倒置的死锁（R3-SEM-07），由 PostgreSQL 整体中止一方，无半提交 |
| 8 | 异常退出 / 响应丢失后的不一致 | **存在缺口** | 幽灵执行（R3-SEM-03）；exited 观测不触发投递终结（R3-SEM-01）；`failed` 状态全仓库无写入者；`recover-key` 不感知绑定（R3-SEM-04） |
| 9 | 会话撤销 / 轮换对进行中长轮询的影响 | **立即终止** | 【探针】661 ms 内 `403`；轮换后旧会话 `403 SESSION_REVOKED`（"bound to a superseded key version"） |
| 10 | release 与 queued claim 的先后与竞态 | **两种先后都正确** | 【复跑】两序测试全绿；【探针】bound 路径；【探针】并发时死锁见 R3-SEM-07 |

**小结：claim 栅栏本身可靠，有可复现的跨进程证据。** 栅栏之后的生命周期收尾（终态、对账、恢复）是本节新发现集中的地方。

### 3.3 smark-linux-runner（LNX-R2-01 … 09）

| ID | 原级别 | R3 结论 | 依据 |
|---|---|---|---|
| LNX-R2-01 `https://` 未 fail-closed，且启用 rustls TLS | P1 | **关闭** | 【源码】`config.rs:211` 拒绝 https；`Cargo.toml:35` `reqwest` 无 TLS feature，`Cargo.lock` 中 rustls / native-tls / openssl 均为 0 命中。【探针】`https://` 命中延期错误被拒，`HTTPS://` / `HtTp://` 作为非法 origin 被拒；构造器首行调用 `validate()`（`client.rs:115`），因此构造同样被拒 |
| LNX-R2-02 `sem_origin` 接受 path / query / fragment / 尾斜杠 | P1 | **关闭** | 【源码】`config.rs:167`。【探针】87 例矩阵中全部 origin 语法类用例与 Windows 判定一致 |
| LNX-R2-03 identity 目录无跨进程锁 | P2 | **仍开放**（结转） | 【源码】`store.rs` 未变 |
| LNX-R2-04 client 流程零专属测试 | P2 | **仍开放**（结转，建议升级为阻断） | 【源码】全仓库无任何测试构造 `SemIdentityClient`；R3-X-01 正是从这个缺口漏出去的 |
| LNX-R2-05 enroll 成功后残留 pending | P3 | **关闭** | 【源码】`client.rs:218-228`【复跑】 |
| LNX-R2-06 promote 与 clear-pending 之间崩溃 | P3 | **关闭** | 【源码】`client.rs:420-432`【复跑】 |
| LNX-R2-07 redeem 响应无 SEM 签名断言 | P3（协议注记） | 维持（Owner 决策） | 涉及协议变更，本轮未动 |
| LNX-R2-08 `clear_private` 未 fsync 目录 | P3 | **关闭** | 【源码】`store.rs:278-294`【复跑】 |
| LNX-R2-09 `verify_challenge` 缺 runner_id 预检 | P3 | **关闭** | 【源码】`client.rs:651-655`【复跑】 |

### 3.4 smark-window-runner（WIN-R2-01 … 09）

| ID | 原级别 | R3 结论 | 依据 |
|---|---|---|---|
| WIN-R2-01 身份客户端未接入任何宿主进程 | P1（集成缺口） | **仍开放**（结转） | 【源码】引用 `WindowRunner.Sem.csproj` 的仍只有其测试工程 |
| WIN-R2-02 origin 接受尾斜杠 | P2 | **关闭** | 【源码】`SemConfig.cs:265-302`【探针】与 Linux 逐例一致 |
| WIN-R2-03 服务端 `error.detail` 原文进入异常消息 | P2 | **部分关闭** | `detail` 已净化（【探针】CR/LF/ESC 全部去除）；**`error.code` 仍原样进入消息** → R3-WIN-01 |
| WIN-R2-04 promote 与 clear-pending 之间崩溃 | P3 | **关闭** | 【源码】`SemIdentityClient.cs:394-400`【复跑】 |
| WIN-R2-05 enroll 成功后残留 pending | P3 | **关闭** | 【复跑】 |
| WIN-R2-06 authority 语法 parity | P3 | **关闭**（Windows 侧） | 【探针】与 SEM 在 authority 形态上逐例一致；Linux 侧的缺口见 R3-LNX-02 |
| WIN-R2-07 `Validate()` 放行 `https://` | P3 | **关闭** | 【源码】`SemConfig.cs:79-85`【探针】 |
| WIN-R2-08 种子托管 string 的 GC 残影 | P3 | 维持记录（结转） | .NET 固有限制 |
| WIN-R2-09 DPAPI Protect 异常裸逃逸 | P3 | **关闭** | 【复跑】 |

## 4. 新增发现

严重级别定义沿用任务书：P0；P1（核心身份、授权、执行安全失效）；P2（重要安全或可靠性问题）；P3；INFO。"是否阻断"逐条结合实际影响说明，不按级别机械判定。

### R3-X-01 — P1（**阻断**）密钥轮换"结果未知"的恢复路径删除新私钥，主机身份永久失效

**仓库：** smark-linux-runner 与 smark-window-runner（两端同一缺陷）；涉及 smark-sem 的轮换幂等语义。

**位置**

| 端 | 文件:行 | 内容 |
|---|---|---|
| Linux | `src/sem_identity/store.rs:70-77` | `RotationPending` 只保存 `request_id`、版本与密钥，**不保存请求 payload** |
| Linux | `src/sem_identity/client.rs:433-448` | 创建 pending 时只写 request_id / 新版本 / 新公钥 / 新私钥种子 |
| Linux | `src/sem_identity/client.rs:454-459` | 循环内**每次尝试都取新 challenge 并重新签名** |
| Linux | `src/sem_identity/client.rs:521-524` | `PAYLOAD_CONFLICT` → `clear_rotation_pending()` |
| Windows | `src-csharp/WindowRunner.Sem/IdentityStore.cs:54-64` | `RotationPending` 同样不含请求 payload |
| Windows | `SemIdentityClient.cs:406-424`、`:426-429` | 每次尝试取新 challenge 重签；`Unknown → continue` |
| Windows | `SemIdentityClient.cs:467-470` | `PAYLOAD_CONFLICT` → `ClearRotationPending()` |
| SEM | `crates/sem-application/src/identity.rs:757-769` | 轮换指纹**包含 `challenge_id`、`nonce`、`signature`** |
| SEM | `identity.rs:820-823` | 同 `request_id` 先查幂等锚，指纹不同 → `PayloadConflict` |
| 协议 | `docs/protocol/RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md:448` | §6.4："retry the **exact same** rotation request with the same request_id and **identical payload** … If the response was lost after commit … the same request retry is the recovery path" |
| 协议 | 同文件 `:542`、`:609` | §9 要求持久化 "rotation request ID/**payload**"；§12 验收项 "Both clients resolve lost … rotation responses using the same request ID and exact payload" |

**调用链**

```
rotate / RotateAsync
  → 载入或创建 pending（不含请求 payload）
  → [尝试 1] 取 challenge → 签名 → POST /internal/runner/v1/keys/rotations
        SEM：事务提交（旧钥撤销、新钥启用、current_key_version = v+1）
        网络层：响应丢失 → Attempt::Unknown → continue
  → [尝试 2] 取【新】challenge → 用旧钥对新 transcript 重新【签名】→ 同 request_id 再 POST
        SEM：rotate_key → rotation_request_get 命中 → rotation_replay_outcome 比对指纹
             指纹含 challenge_id / nonce / signature，与首次不同 → 409 PAYLOAD_CONFLICT
  → 客户端：clear_rotation_pending()   ← 新私钥的唯一副本在此被删除
  → 返回 Protocol 错误；本地仍停留在旧版本
```

**复现**（`r3-evidence/outputs/rotation/`，两端步骤相同）

1. 以基线源码启动真实 `sem-server`，前面放丢响应代理，只丢弃**第一条** `runner.key.rotation` 的响应。
2. Runner 探针：注册 → 认证 → 轮换 → 再认证 → 重跑轮换。
3. 对照运行去掉丢弃规则。

**结果（两端逐项一致）**

| 步骤 | Windows | Linux |
|---|---|---|
| 注册 / 认证 | kv1，成功 | kv1，成功 |
| 轮换（响应被丢弃） | 代理日志：SEM 对首个请求返回 **201**；重试得到 **409 PAYLOAD_CONFLICT**；本地仍 kv1；`rotation_pending_after = ABSENT (pending private key deleted)` | 首个请求 **201**；重试 **409**；本地仍 kv1；目录内只剩 `identity.json` |
| 轮换后再认证 | `401 SIGNATURE_INVALID` | `401 SIGNATURE_INVALID` |
| 重跑轮换 | `RotationConflict`（SEM 返回 `412 STALE_KEY_VERSION`，提示走管理员恢复） | 同左 |
| 对照运行（无丢弃） | 轮换到 kv2，再认证成功，pending 已清除 | 同左 |
| SEM 落库状态 | —（未落盘，见证据包说明） | `runner.current_key_version = 2`；`kv1 = revoked`、`kv2 = active`；`idempotent_rotation` 记录 `1 → 2 rotated` |

即：**SEM 已在 kv2，而 kv2 私钥已不存在**；本地旧钥 kv1 已被 SEM 撤销。该主机此后无法认证，只能走 `admin runner recover-key`（需 900 s 静默窗口、证据引用、人工安装新公钥）。

**影响**

- 触发条件是"轮换请求的响应没有回到 Runner"：网络抖动、代理超时、进程在响应到达前被终止。轮换是计划内的周期操作，触发概率不可忽略，且**一次即致命**。
- 违反协议 §6.4、§9、§12；并与上一轮 Windows 审查"轮换：…不存在本地把身份搞成永久不可用的路径"的确认结论相矛盾。
- 这是两个 Runner **彼此一致、但与协议和 SEM 实现不一致**的语义：两端都按"challenge 一次性，结果未知就取新 challenge 重试"的纪律实现，而该纪律对轮换不成立。

**为何前几轮没有发现**

- Linux：client 流程零测试（LNX-R2-04）。
- Windows：单测 `rotation_unknown_outcome_keeps_the_anchor_and_the_active_key`（`SemIdentityClientTests.cs:861-893`）用 `FakeSemHandler` 对所有轮换请求抛异常——服务端从未"提交"，所以重试永远不会撞上幂等锚；该测试还显式断言同一 `request_id` 下出现 3 个不同的 `challenge_id`，把偏离协议的语义固化成了期望。
- 真实环境验收只跑了轮换的正常路径，没有故障注入。

**修复建议**（方案选择属 Owner 决策，本轮未实施、也未代为选定）

- 方案 A（只改客户端，不动 wire）：pending 中持久化完整请求 payload；结果未知时**逐字节重放**同一请求。SEM 对已提交的轮换会先命中幂等锚并返回原结果；若得到确定性的 `CHALLENGE_EXPIRED`，说明该请求不可能已提交（已提交的会先被幂等锚命中），此时才允许用新 `request_id` 重新发起，**保留同一把 pending 新钥**。
- 方案 B（改 SEM 语义，不改 wire 形状）：轮换指纹只取语义字段（`request_id`、`computer_id`、`new_public_key`、`new_key_version`、`authority`），允许换 challenge 重签后被识别为同一轮换。
- 无论选哪种：`PAYLOAD_CONFLICT` 不应清除 pending 私钥；两端都应补"真实 SEM 进程 + 提交后响应丢失"的集成测试，并把上述 Windows 单测的断言改为协议语义。

**阻断：是。**

### R3-SEM-01 — P2（**阻断**，#28 合并与 wire-freeze 之前）投递在 release 交接 / 进程退出后永不离开活动态，C3 单槽被永久占用

**位置：** `crates/sem-infrastructure/src/identity/data_api.rs:994-1004`（release 交接只写 `release_delivered_at`）；`data_api.rs:1245-1273`（观测只插行，不触碰投递状态）；`execution_api.rs:399-415`（release 只把 queued 置为 retracted 或打上 `release_requested_at`）；`migrations/0006_runner_data_channel.sql:68-69`（状态枚举）与 `:83-85`（partial unique index `uq_delivery_active_per_computer` 覆盖 `queued`、`delivered`、`receipt_accepted`）。

【源码】全仓库**没有**生产代码写入 `failed`，也没有任何路径把 `delivered` / `receipt_accepted` 迁出活动集合。状态机只有三条迁移：`queued → delivered`、`delivered → receipt_accepted`、`queued → retracted`。

**调用链：** claim → `delivered` → 回执 → `receipt_accepted` → `exited` 观测（201）→ 平台 bound release → poll 交接 release（`release_delivered_at` 置位）→ **状态仍是 `receipt_accepted`** → 同机下一条投递插入 → `duplicate key value violates unique constraint "uq_delivery_active_per_computer"`。

**复现：** `run-sem-probe.sh lifecycle`，输出 `r3-evidence/outputs/data-channel/sem-probe.jsonl` 记录 1：`delivery_row_after_exit_observation.state = receipt_accepted`；`delivery_row_after_handout.state = receipt_accepted`；`second_delivery_for_same_computer_after_exit` 为上述唯一约束错误。

**影响：** 每台 Computer 完成一次执行后，它的唯一投递槽位就永久被占，协议 §8.5 的"每台 Computer 至多一个非终结投递"退化为"每台 Computer 一生一次投递"。今天因为投递创建路径尚不存在（R3-SEM-02），问题只在测试与探针中可见；但状态机语义已写进协议草案与迁移，一旦 placement 落地就会成为首发故障。

**修复建议：** 由 Owner 定义终态迁移（例如：`exited` 观测被接受且 release 已交接后，投递进入终态），同步更新协议 §8.5 / §10、迁移 CHECK 与 partial index，并补"退出后同机可再次投递"的集成测试。属于语义变更，须 Owner 决策。

**阻断：是。** 在终态定义落地前合并 #28，等于把一个必然要改的状态机冻结进主干。

### R3-SEM-02 — P2（**阻断**"闭环通过"的验收结论与联合 GO）dispatch placement 未实现：平台提交不产生投递，全部测试投递由 SQL 植入

**位置：** `execution_api.rs:164-236`（submit 只写 `inbox` 与 `execution`）；协议草案 §8.1（`RUNNER-SEM-DATA-CHANNEL-V1-DRAFT.md:180`，"SEM **may** create a `queued` delivery"）；`crates/sem-protocol/src/runner_data.rs:36` 的 `COMPUTER_SLOT_OCCUPIED` 没有任何发出点。

【源码】仓库内 7 处 `INSERT INTO execution_delivery` **全部位于测试**：`tests/execution_api.rs:311`、`tests/runner_data_channel.rs:322, 392, 1516, 1537, 1751`、`tests/runner_data_channel_live_socket.rs:321`。live-socket 测试自己的注释（`:312-313`）写明"平台通道不直接创建投递（selection policy 为后续工作）"。

**复现：** `sem-probe.jsonl` 记录 1：`platform_submit = accepted`，`delivery_rows_created_by_platform_submit = 0`，`poll_after_platform_submit_deliveries = 0`。

**影响：**

- "平台提交 → claim"这条闭环**当前不存在**。Phase-E 验收报告 §4.4 把"平台提交 → claim"写成同一闭环的连续步骤，§7 写"基本数据通道闭环通过（服务端 + 真 socket 证据）"——措辞超出了可验证的事实。
- 协议草案 §14.6 与测试注释是如实披露的；验收报告的结论段没有同步这一限定。

**修复建议：** (a) 在验收报告与 PR #28 描述中明确"placement（投递创建与选择策略）未实现"；(b) 由 Owner 决定 placement 是否属于 #28 的范围——若属于，需实现创建期的 `COMPUTER_SLOT_OCCUPIED` 拒绝路径，并补真实 submit → poll 的集成测试；(c) placement 落地之前，不把数据通道表述为"闭环"。

**阻断：** 阻断联合 GO 与"闭环通过"的验收结论。对 #28：合并前至少完成 (a)。

### R3-SEM-03 — P2（**阻断** wire-freeze 与 Runner 侧数据通道客户端开工之前）claim 交接为 at-most-once 且没有恢复路径（幽灵执行）

**位置：** `data_api.rs:941-945`（claim 只取 `state = 'queued'`）；`:978-987`（绑定）；`:1049-1056`（事务提交后才返回）；协议 §8.2 与 §10（"claim cannot repeat for the same `delivery_id`"）。

**调用链：** poll 事务提交（投递置为 `delivered`，execution 完成绑定）→ **HTTP 响应丢失** → Runner 不知道 `delivery_id` → 再次 poll：`queued` 已不存在 → 0 条投递；不存在"向同一 Runner 重新提供其未回执投递"的路径，也没有操作员工具。

**复现：** `sem-probe.jsonl` 记录 3–5。`ghost-poll`：`Err(transport: error sending request …)`。`ghost-verify`：投递 `delivered` 且 `receipted = false`；execution 已绑定（epoch 3）；Runner 再次 poll 得 0 条；平台快照显示 `Accepted` + `binding_epoch = 3`；平台对这条**Runner 从未拿到的**执行发起 bound release，被受理（`BoundReleaseAccepted`）。

**影响：** 一次响应丢失就会产生"平台认为在跑、Runner 不知道"的执行；平台随后基于错误前提走 release；槽位被占（叠加 R3-SEM-01）。协议 §4.1 规定不自动重派，这是正确的；但"把未回执的投递重新提供给**同一个** Runner"不属于重派，目前缺失。

**修复建议：** Owner 决策：(a) poll 对"本 Runner 已 delivered、未回执、且无 started 观测"的投递幂等地重新返回；或 (b) 提供按 Runner 查询其活动投递的端点；或 (c) 纳入 §14.4 的对账契约。任一方案落地前协议不应冻结。

**阻断：** 是（wire-freeze 与 G1-c-4 之前）；不单独阻断 #28 以 Draft 形式存在。

### R3-SEM-04 — P2（不阻断合并；恢复流程被实际依赖之前必须处理）`recover_key` 的静默门与审计不感知数据通道绑定

**位置：** `crates/sem-application/src/identity.rs:1038-1047`（静默门只看 `last_authenticated_at`）；`:1052-1057`（注释"V1 没有 execution ↔ runner 绑定"在引入数据通道后已不成立）；`identity/store.rs:758-766`（只统计全库 `accepted` 执行）；`identity.rs:1098-1108`（审计写 `runner_execution_binding_available: false`）。

**复现：** `sem-probe.jsonl` 记录 6。Runner 持有绑定执行（epoch 7，投递 `receipt_accepted`）时：`recover-key` 先因"99 s 内有认证"被拒；把 `last_authenticated_at` 回拨 1000 s 后恢复成功；恢复后 `still_bound = true`，旧 Runner 的身份认证返回 `401`、数据会话返回 `403 SESSION_REVOKED`（superseded key version）。

**影响：** 恢复只换身份密钥、不动执行，这是设计意图，审计也如实标注了作用域。但被恢复的 Runner 此后再也无法为它已绑定的执行回执、观测或取走 release（身份与会话都已失效）——与 R3-SEM-01 叠加后槽位永久被占。操作员若依据审计里的 `runner_execution_binding_available: false`，会误以为无需核对绑定。

**修复建议：** 恢复前查询并如实报告该 Runner 的活动绑定与活动投递；把 `accepted_executions_scope` 从 `database_wide_unscoped` 改为按 Runner 归属；在恢复流程文档中要求先完成 release 或对账。

### R3-SEM-05 — P2（不阻断 #28；Owner 决策）没有撤销 Runner 身份或退役 Computer 的管理面

**位置：** `apps/sem-server/src/cli.rs:284-419`（admin 子命令全集：`computer create-enrollment / list`、`enrollment revoke`、`runner recover-key / revoke-session`、`identity audit / service-key / runtime-role`）。【源码】生产代码对 `runner` 表的 UPDATE 只有两处（`store.rs:469` 写 `last_authenticated_at`、`:483` 写 `current_key_version`），**没有任何代码写入 `runner.status = 'revoked'`**；`RunnerStatus::Revoked` 只在 `store.rs:50`、`:380` 被解析与格式化。协议草案 `:145`（"on runner revocation"）、`:322`（"runner `active`"）与架构文档 `runner-enrollment-and-cryptographic-identity-draft.md:95`（"Compromise: SEM revokes the key/Runner…"）都假定该能力存在。

**影响：** 一个正在被滥用的身份，无法通过任何受支持的操作撤销：`recover-key` 在 Runner 活跃时 fail-closed（900 s）；`revoke-session` 只终结会话，Runner 可用同一身份重新签发；`enrollment revoke` 只对未兑换的注册码有效。协议 §12 的"runner active"谓词因此没有可用的撤销输入。

**修复建议：** Owner 决定是否在 V1 增加 `admin runner revoke`（写状态 + 审计）与 `admin computer retire`；至少在运维文档中写明当前的处置路径。

### R3-SEM-06 — P2（不阻断 #28；Owner 决策；平台通道既有行为）平台 inbox 幂等只以 `request_id` 为键

**位置：** `execution_api.rs:180-192`（`INSERT INTO inbox (request_id, …) … ON CONFLICT (request_id) DO NOTHING`）；`:193-222`（`execution` 已存在时直接 INSERT，唯一约束冲突被映射为 500 `SEM_STORAGE_FAILED`，`retryable: true`）；`:225-227`（`inserted` 为空即返回 `Duplicate`，**不比对 payload**）。

**复现：** `sem-probe.jsonl` 记录 1：同 `execution_id`、不同 body、新 `request_id` → `SEM_STORAGE_FAILED`（retryable = true），库中 prompt 仍为旧值。该错误对同一请求是确定性的，按 `retryable` 重试永远不会成功。

【源码】另一面：同 `request_id`、不同 body → 直接 `Duplicate`，没有任何冲突提示；而 Runner 通道的 redeem / rotation / session 都会比对 payload 并返回 `409 PAYLOAD_CONFLICT`。

**影响：** `execution_id` 冲突被误报为存储故障（错误日志 `sem storage failure`、徒劳的重试）；平台无法得知内容不一致；平台通道与 Runner 通道的幂等纪律不一致。

**修复建议：** Owner 决策：inbox 记录并比对 payload 指纹（同 id 异 payload → 明确的 409）；`execution_id` 冲突返回确定性的 4xx 并带上实际绑定。不改 wire 形状。

### R3-SEM-07 — P3（不阻断）claim 与 release 的加锁顺序相反，可触发 PostgreSQL 死锁

**位置：** claim 事务先锁投递行再更新 `execution`（`data_api.rs:941-987`）；release 事务先 `FOR UPDATE` 锁 `execution` 行再更新 `execution_delivery`（`execution_api.rs:325-332` → `:399-415`）。

**复现：** `r3-evidence/outputs/deadlock/deadlock-probe.json`——两个 psql 会话按两种顺序交错加锁，PostgreSQL 报 `deadlock detected`（SQLSTATE 40P01），release 侧成为牺牲者；claim 侧完整提交。

**影响：** 平台 release 恰好与同一执行的 claim 并发时，release 收到一次性的 500 `SEM_STORAGE_FAILED`（retryable），重试即可。结果安全，只是错误被归为存储故障。

**修复建议：** 两个事务统一加锁顺序（例如都先锁 `execution` 行再锁投递行）。

### R3-SEM-08 — P3（不阻断）观测端点接受针对"从未下发"的 queued 投递的 started / exited

**位置：** `data_api.rs:1200-1207` 只拒收 `retracted` 与 `failed`，没有要求投递处于 `delivered` 或 `receipt_accepted`。

**复现：** `sem-probe.jsonl` 记录 7：对一条 `queued`（从未被 poll 取走）的投递提交 started 与 exited，均返回 `201`。

**影响：** 真实 Runner 在 poll 返回之前不知道 `delivery_id`，可利用性低；但语义上观测应当只属于已交给该 Runner 的投递。

**修复建议：** 观测端点增加状态前置条件（与回执端点 `:1108-1115` 的做法一致）。

### R3-SEM-09 — P3（不阻断）`data_session.revoked` 审计行的 `computer_id` 为空，在 `identity audit` 中不可见

**位置：** `crates/sem-application/src/identity.rs:358-371`（审计插入时 computer_id 传 `None`）；`apps/sem-server/src/cli.rs:476-493`（`identity audit` 按 `WHERE computer_id = $1` 过滤）。

**复现：** `sem-probe.jsonl` 记录 2：`identity_audit_cli_shows_issuance = true`，`identity_audit_cli_shows_revocation = false`；审计行本身存在，`computer_id: null`。

**影响：** 按 Computer 取证时看不到该 Computer 上发生的会话撤销，审计链不完整。

**修复建议：** 撤销时带上 `computer_id`。

### R3-SEM-10 — P3（不阻断）协议草案与实现的若干漂移

| # | 草案 | 实现 |
|---|---|---|
| a | §11（`:310`）错误码 `SESSION_CHALLENGE_PURPOSE_MISMATCH` | `CHALLENGE_PURPOSE_MISMATCH`（`data_api.rs:1412`、OpenAPI `runner-data-channel-v1-draft.yaml:195`、测试 `runner_data_channel.rs:610`） |
| b | §6.2 标题（`:137`）"Session policy (V1 values; deployment-tunable via env…)" | 会话 TTL 是常量 `600`（`data_api.rs:52`），没有环境旋钮 |
| c | §13（`:334`）"revocation on rotation is an UPDATE in the rotation transaction" | 轮换不 UPDATE 会话行；旧会话的 `revoked_at` 保持为空，靠中间件比对 `key_version` 拒绝（【探针】`old_session_row_after_rotation.revoked_at = null`，同时旧会话请求返回 403）。安全效果等价，描述不符 |
| d | §8.5（`:264`）Runner 上报的 `active_execution_count` 与 SEM 账本不一致时标记 `inconsistent` 并暂停派发 | 心跳只存储该字段，没有不一致标记逻辑 |
| e | §8.3 回执 `200/201` | 实现只返回 200 |
| f | 平台快照包含 `delivery_id` | 恒为 `None`（`execution_api.rs:280`） |

**影响：** 单项都小；但 (a) 说明 §14.5 的机械交叉校验缺失（SEM-R2-11）已经在产生未被发现的不一致，(b)(c) 会误导实现 Runner 客户端的人。

**修复建议：** 以实现为准修订草案（或反之，由 Owner 定），并落实 §14.5。

### R3-SEM-11 — P3（不阻断）观测数据只写不读

**位置：** `execution_observation` 只有 INSERT（`data_api.rs:1245-1253`）；平台通道的 `get_execution`（`execution_api.rs:246-285`）不返回任何观测。

**影响：** 平台无法通过 SEM 读取 started / exited / uncertain 事实；§4.1 的"不确定性原则"所需的观测台账对平台不可见。

**修复建议：** Owner 决定是否纳入 V1；不纳入则在协议中写明。

### R3-SEM-12 — INFO（已知延期项）未认证的 challenge 签发没有速率限制；过期会话没有清扫

**位置：** `runner_api.rs:466-502`、`identity.rs:567-637`；协议 §15.3 自述限速延期。

**探针：** `sem-probe.jsonl` 记录 8：300 次未认证 challenge 请求全部 200，耗时 1861 ms，challenge 行数 1 → 301。

### R3-SEM-13 — INFO 平台对端密钥 id 硬编码

`crates/sem-infrastructure/src/state.rs:30`：`insert_base64("ai-pm-key-v1", …)`。平台侧签名 key id 必须恰好是这个字符串，否则 401。记录，供配置化时参考。

### R3-SEM-14 — INFO canonical JSON 依赖 `serde_json` 的 `BTreeMap` 键序

`crates/sem-protocol/src/canonical.rs:22-27` 的注释已说明；工程未启用 `preserve_order`（`cargo tree` 核实），当前成立。三端共享向量可捕获回归。记录。

### R3-SEM-15 — INFO 默认监听 `0.0.0.0:8080`，运行时角色策略默认 `any`

`apps/sem-server/src/main.rs`。两条通道共用一个监听器（`http.rs`）。部署文档要求显式绑定与角色；默认值偏宽松。记录。

### R3-LNX-01 — P3（不阻断）服务端 `error.code` 与 `error.detail` 原样进入错误文本（Linux 侧日志伪造）

**位置：** `src/sem_identity/error.rs:42-45`（`Display`：`server rejected ({status} {code}): {detail}`）；`:66-73`（`from_envelope` 原样携带）；`:4-5` 的模块注释假定"服务端保证 detail 是安全文本"；`src/bin/smark-identity-ctl.rs:219-222` 用 `eprintln!("error: {error}")` 输出。

**复现：** `r3-evidence/outputs/error-forgery/lnx-error-forgery.json`：本地服务返回含 CR/LF/ESC 的 `code` 与 `detail`，错误文本中 `has_crlf = true`、`has_escape = true`。

**影响：** 与 WIN-R2-03 同类：明文内网模式下，在途攻击者可让 `smark-identity-ctl` 的 stderr 出现伪造的日志行。上一轮只在 Windows 侧记录并修复了 `detail`，Linux 侧既未修复也未记录。

**修复建议：** 与 Windows 的 `SanitizeDetail` 对齐，并对 `code` 一并净化。

### R3-LNX-02 — P3（不阻断）authority 形态规则与 SEM / Windows 存在差异；上一轮对照表有两格不准确

**87 例同一输入在三端实现上的结果**（`r3-evidence/outputs/authority-matrix/`）：

- 三端判定完全一致：**59 例**（15 例全部接受，44 例全部拒绝）。
- origin 语法类（scheme、path、query、fragment、userinfo、尾斜杠、空白等）：Linux 与 Windows **逐例一致**。
- Windows 与 SEM 在 authority 形态上逐例一致。
- **Linux 与另外两端不一致的 7 例**：

| 输入类别 | SEM | Windows | Linux | 说明 |
|---|---|---|---|---|
| IPv6 大写十六进制（`[FD00::1]:8443`） | 拒 | 拒 | **收** | `config.rs:80-97` 只做 `Ipv6Addr` 解析，不要求规范文本 |
| IPv6 展开写法（`[fd00:0:0:0:0:0:0:1]:8443`） | 拒 | 拒 | **收** | 同上 |
| IPv4-mapped（`[::ffff:192.168.2.145]:8443`，点分与十六进制两种） | 拒 | 拒 | **收** | 同上 |
| IPv4-compatible（`[::192.168.2.145]:8443`） | 拒 | 拒 | **收** | 同上 |
| authority 总长 254（主机 249 + `:8080`） | 收 | 收 | **拒** | `config.rs:71` 对整个 authority 用 `> 253`，而非"authority ≤ 255、主机 ≤ 253" |
| authority 总长 255（主机 250 + `:8080`） | 收 | 收 | **拒** | 同上 |

- 另有 1 例三端诊断不同但均安全收敛：`http://0x7f.0.0.1:8443`——SEM 接受（当作 DNS 名），Windows 在构造器拒绝（`System.Uri` 会把主机规范化，Host 逐字节门生效），Linux 两层都接受，错误要等到请求时由 SEM 的 Host 检查给出（Linux 构造器没有对应的规范化检查，`client.rs:114-144`）。

**影响：** 所有差异都在服务端 Host 逐字节检查处 fail-closed，没有安全绕过。问题在于：(a) Linux 比 SEM 宽松的 5 例会让配置错误推迟到请求时才暴露；(b) Linux 比 SEM 严格的 2 例会拒绝 SEM 认为合法的配置；(c) 上一轮 `SMARK-MCP-PHASE2-CROSS-REPO-R2.md` §3 的两格与实测不符——"authority 上限：Linux 255（主机 253）"（实为整个 authority ≤ 253）与"IPv4-mapped IPv6：Linux 全拒"（实为接受）。

**修复建议：** Linux 采用 SEM `CanonicalAuthority::parse` 的同一套规则；把本轮 87 例矩阵纳入三仓库共享 fixture；更正对照表。

### R3-LNX-03 — INFO identity 目录只校验权限位，不校验属主

`src/sem_identity/store.rs:102`、`:131`、`:229` 检查 `mode & 0o077 == 0`，但不检查目录与文件的属主是否为当前用户。以 root 运行时可读写他人的 0700 目录。记录；daemon 接线时与 LNX-R2-03 一并考虑。

### R3-LNX-04 — INFO `ChallengePurpose` 没有 `data_session`

`src/sem_identity/wire.rs:101-104` 只有 `Authenticate | KeyRotation`。与"尚无数据通道客户端"的现状一致；接入 G1-c-4 时需扩展并消费 `runner-data-session-crypto-v1.json`。记录。

### R3-WIN-01 — P3（不阻断）`error.code` 未净化，仍可进入异常消息

**位置：** `src-csharp/WindowRunner.Sem/SemErrors.cs:48-56`（只对 `Detail` 调用 `SanitizeDetail`，注释写明"The machine-readable `Code` is never altered"）；`:156-162`（`Code` 原样格式化进 `Message`）。

**复现：** `r3-evidence/outputs/error-forgery/win-error-forgery.json`：`code_crlf` → `message_has_crlf = true`；`code_ansi` → `message_has_esc = true`；对照 `detail_crlf_control` → 全部为 false（detail 净化有效）。

**影响：** WIN-R2-03 的攻击面只关了一半：`code` 来自未认证的明文响应，同样能伪造日志行。

**修复建议：** 对 `Code` 做白名单校验（只允许 `[A-Z0-9_]+`）或同等净化。

### R3-WIN-02 — INFO（不归因本轮）既有竞态测试

`WindowRunner.Core.Tests.SupervisorTimeoutAndJournalTests.JournalFailure_DoesNotAffectExecutionFacts`（`Core.Tests/SupervisorTimeoutAndJournalTests.cs:300`，Expected 2 / Actual 1）。存在于未改动的基线，单独运行 8/8 通过。上一轮已记录为"既有竞态"。本轮如实报告：本地整套运行 352 / 353，GitHub CI 对 `adc5174` 为 success。

## 5. 跨仓库联合审查

### 5.1 身份系统

| 场景 | 三端语义 | R3 结论 | 证据 |
|---|---|---|---|
| Bootstrap / 信任锚 | pinned key id 比对 → 验签 → 独立重建 canonical transcript 逐字节比对 → 新鲜度，之后才签 PoP；响应签名的密钥永不成锚；无 TOFU | **一致** | 【源码】两端验证序相同；【复跑】两份共享 fixture 在三仓库逐字节一致，三端的向量测试全绿 |
| Enroll | `request_id` + payload 先落盘后发送；确定性拒绝清 pending 且绝不自动重注册；崩溃残留自愈 | **一致** | 【探针】两端对真实 SEM 注册成功；残余 LNX-R2-07（redeem 响应无签名断言，Owner 决策） |
| Authentication | purpose = authenticate；challenge 单次消费；签名前预检 runner_id / key_version | **一致** | 【探针】两端认证成功 |
| Key Rotation（正常路径） | pending 先落盘 → 当前钥授权 → 确认后才 promote | **一致** | 【探针】两端 v1 → v2，再认证成功 |
| **Key Rotation（响应丢失）** | 协议要求同 `request_id` + 相同 payload 重放 | **两端彼此一致，但都与协议和 SEM 相反** | **R3-X-01** |
| 旧钥拒绝 | SEM 只取 active 密钥（`store.rs:495`）；数据会话中间件比对 `current_key_version`（`data_api.rs:171`） | **一致、有效** | 【探针】轮换后旧钥认证 401；旧会话 403 |
| SEM 重启 | 身份在 PostgreSQL；服务密钥来自密钥文件 | **有效** | 【探针】SEM 重启后，两端用持久化身份认证成功 |
| Runner 重启 | Linux：`identity.json`（0600）；Windows：`identity.dpapi`（DPAPI CurrentUser） | **有效** | 【探针】两端新进程加载持久化身份并认证成功 |
| 会话身份 | `runner_data_session` 绑定 `(computer_id, runner_id, key_version)`，TTL 600 s，会话 id 仅为内网 bearer 材料 | **有效** | 【探针】撤销 / 轮换后即时 fail-closed |
| 执行身份 | `execution.runner_id` / `binding_epoch`，首绑即赢 | **有效** | §3.2 |
| **身份撤销** | 会话撤销有 CLI 且有效；Runner 身份撤销**没有管理面** | **不完整** | R3-SEM-05 |

### 5.2 Claim → Binding → Execution → Receipt → Observation → Release → Revoke

| 步骤 | 服务端行为 | R3 证据 | 结论 |
|---|---|---|---|
| Claim | 单事务：重验会话（FOR SHARE）→ 锁一条 `queued` 投递 → 绑定 execution → commit | 并发两路 poll 恰得一条；三种资格反向各 0 条 | 正确 |
| Binding | `WHERE execution_id = $3 AND binding_epoch IS NULL`；全仓库唯一写入点 | 平台快照可读到 epoch | 正确 |
| Execution | 平台快照状态 `Accepted` + `runner_id` + `binding_epoch` | 探针记录 1 | 正确；`delivery_id` 恒为空（R3-SEM-10 f） |
| Receipt | 只接受 `delivered`；重放 duplicate；跨 Runner 404 | 首次 accepted、重放 duplicate | 正确 |
| Observation | 校验 `execution_id + binding_epoch`；`observation_id + payload_hash` 幂等 | 错 epoch / 错 execution_id → 412 | 正确；queued 投递可被观测（R3-SEM-08） |
| Release | unbound 仅在无绑定时受理；bound 校验 epoch；queued 直接 retracted；交接恰一次 | `BoundReleaseAccepted`；交接 1 次后 0 次 | 正确；并发死锁（R3-SEM-07） |
| **终结** | **没有终态迁移** | 退出后仍 `receipt_accepted` | **R3-SEM-01** |
| **对账 / 恢复** | **没有** | 幽灵执行 | **R3-SEM-03、R3-SEM-04** |
| Revoke（会话） | CLI 幂等；每次使用 fail-closed；不动执行状态 | 661 ms 内 403 | 正确；审计行不可见（R3-SEM-09） |
| Revoke（Runner 身份） | **没有管理面** | — | **R3-SEM-05** |

### 5.3 通信协议与 wire contract

- 【源码】`22a363a..a62e728` 之间 `crates/sem-protocol`、`sdks/`、OpenAPI、共享 fixture **没有任何文件变更**——修复分支没有引入 wire 变更，本轮独立确认。
- 两个 Runner 的 `ChallengePurpose` 都只有 `Authenticate | KeyRotation`，没有 `data_session`（与"尚无数据通道客户端"一致，记录）。
- 未闭环的协议差异：轮换丢失响应的恢复语义（R3-X-01）；错误码命名（R3-SEM-10 a）；Linux 对服务端错误文本不做净化而 Windows 净化了一半（R3-LNX-01 / R3-WIN-01）；authority 形态 7 例差异（R3-LNX-02）。**这些都需要在 wire-freeze 之前给出解释或修订。**

### 5.4 Authority Parity

见 R3-LNX-02 的 87 例矩阵。结论：origin 语法三端语义一致；authority 形态 SEM 与 Windows 一致，Linux 有 7 例差异，全部 fail-closed。身份协议 §3.1 仍写"MUST use HTTPS"，而两端实现对 `https` fail-closed、只支持 internal-http——实现立场是 Owner 决策（TLS 延期），但协议文字尚未对齐，列为 Owner 待决项。

### 5.5 Windows 与 Linux 的实现差异（身份、权限、协议）

| 维度 | Linux | Windows | 评估 |
|---|---|---|---|
| 私钥保护 | 文件权限 0700 / 0600，无用户级加密 | DPAPI CurrentUser + 应用绑定熵 | 平台差异，均 fail-closed；Linux 不校验目录属主（INFO） |
| TLS 能力面 | 无（reqwest 无 TLS feature） | 无（仅 http scheme） | 一致 |
| 重定向 | `Policy::none()`，硬错误 | `AllowAutoRedirect = false` → OutcomeUnknown | 语义略异，均不跟随 |
| 构造器规范化检查 | 无 | 有（`System.Uri` 规范化 + Host 逐字节门） | R3-LNX-02 |
| 错误文本净化 | 无 | 仅 `detail` | R3-LNX-01 / R3-WIN-01 |
| 跨进程锁 | 无 | 无（CLI 每次独立进程） | LNX-R2-03 |
| client 流程测试 | **零** | 121 项 | LNX-R2-04——R3-X-01 在两端的漏检原因不同，结果相同 |
| 宿主接线 | 无 daemon，仅 CLI | 未接入任何宿主 | WIN-R2-01 及其 Linux 同构项 |

## 6. 真实环境证据核验

原则：不因为报告写了 PASS 就认定通过；区分真实网络、真实进程与进程内 Mock；证据不足的明确标注。

| 验收声明（Phase-E 报告 §4） | 原始证据类型 | R3 独立核验 | 判定 |
|---|---|---|---|
| #1 Windows Runner 首次注册（15:32:16.99） | 本机 `sem_live` 审计链 | 读取本机 `sem_live` 库：`enrollment.redeemed` / `runner.enrolled`，computer `5a710b74…`，时间戳一致 | **可复核** |
| #2 身份认证 kv1（15:32:17.04） | 审计 | `runner.authenticated` kv1，时间戳一致 | **可复核** |
| #3 轮换 1 → 2（15:32:17.07） | 审计 | `runner.key_rotated` 1 → 2；该 Runner 当前 kv = 2 | **可复核** |
| #4 旧钥拒绝 | 测试内断言，无落库行 | 负向事件本就不产生审计行；R3 探针在独立环境复现"轮换后旧钥认证 401" | 语义成立；**原证据强度仅为测试断言** |
| #5 SEM 重启后恢复（15:32:47.92） | 审计 + 重启日志 | `runner.authenticated` kv2 时间戳一致；重启日志存在 | **可复核** |
| #6 Runner 新进程恢复 | 测试进程 | R3 在两端独立复现 | **可复现** |
| #7–#12 Linux 真机 | 真机上的审计表与二进制，未导出 | 从本机经真实网络访问 `10.1.1.20:18080`：health 200；对 computer `d3b29964…` 签发 challenge → runner `cb040194…`、**kv = 2**；canonical transcript 与独立重建逐字节一致；SEM 签名用真机服务公钥（key id `sem-identity-97aa1328`）验证**有效** | **部分佐证**：终态与"注册 → 轮换到 v2"一致；单次事件 #8、#10、#11、#12 无法独立确认 |
| #13–#17 跨设备 | 同上 | computer `a00fb755…` → runner `d83ab8fa…`、**kv = 2**，签名有效 | **部分佐证**：#13–#15 的终态一致；#16、#17 无法独立确认 |
| §4.4 数据通道真实环境 | 单进程双 socket 测试；投递由 SQL 植入；撤销走 SQL UPDATE | 归类为**进程内集成测试**，不是真实环境。R3 跨进程探针在回环上独立确认了服务端各步语义 | 服务端语义成立；**Runner 侧真实设备的数据通道证据不存在**（报告已披露） |
| 网络方向 | Windows → Linux 可用；Linux → Windows 受阻 | R3 只从 Windows 侧访问 Linux 真机（可用）。**Linux → Windows：被中间网络设备拦截，不是已确认的防火墙问题。不得将网络环境限制误判为 Runner 实现缺陷。** | 限制如实保留 |

其它核验说明：

- 真机 SEM 的二进制据称为本轮修复 HEAD 的交叉构建，R3 无法验证其哈希——**未验证**。
- 真机 PostgreSQL 的审计表未导出，R3 只能通过 challenge 签发间接读取身份终态。
- Phase-E 报告写作时 Windows CI 为 in_progress；现已收敛为 success（run 47538494156）。
- 所有真实环境证据都只覆盖**正常路径**；R3-X-01 说明轮换的故障路径从未被真实验证。

**结论：身份通道的真实环境证据在 Windows 本机充分，在 Linux 真机与跨设备场景为部分充分；数据通道只有服务端单侧的进程内证据。不足以支撑联合 GO。**

## 7. §14.2 / §14.3 专项检查

本轮只核对实现现状并列出待决项，**没有把任何建议值当作或升级为正式架构决策**。

### 7.1 §14.2 — 45 s / 120 s / 120 s

- **实现现状：** `DataDispatchPolicy`（`crates/sem-infrastructure/src/identity/runner_api.rs:117-185`）读取 `SEM_DISPATCH_LIVENESS_SECONDS`（默认 45）、`SEM_DISPATCH_RESOURCE_TTL_SECONDS`（默认 120）、`SEM_DISPATCH_PROMPT_MAX_BYTES`（默认 4 MiB）、`SEM_RESOURCE_REPORT_RETAIN`（1…10000）。非法值拒绝启动。
- **第三个 120 s（suspect / stale 带）没有对应旋钮，也没有实现。** 谓词只使用 healthy 带；协议草案 §12（`:328`）如实写明其余带"remain unimplemented, fail-closed"。
- **取值范围：** 前三个旋钮没有上限，设得极大等于关闭新鲜度约束；只有 `RETAIN` 有上下界。
- **协议没有规定心跳周期。** 45 s 的 healthy 带隐含 Runner 心跳周期必须明显小于 45 s，但草案中没有任何心跳周期的条文或建议值。
- **与其它超时的关系：** 会话 TTL 600 s、challenge TTL 60 s、恢复静默 900 s；活跃 Runner 至少每 600 s 重新认证，因此永远不会满足 900 s 静默窗口——设计自洽。长轮询最大等待 30 s 小于 45 s。
- **状态：** 实现为可调旋钮 + 建议默认值；**Owner 尚未确认。**

### 7.2 §14.3 — revoke-session CLI

- **实现现状：** `sem-server admin runner revoke-session --session-id <UUID> --operator <ID> --reason <TEXT>`（`apps/sem-server/src/cli.rs:383-410`）。三个旗标全部必填；幂等（重复执行报告 already-revoked，不产生新审计）；追加审计 `data_session.revoked`；之后的每次数据通道使用都 fail-closed；不释放、不改派、不改任何执行状态。
- **身份与权限检查：** 这是**本机管理 CLI**。信任来源是"能在 SEM 主机上、以持有数据库凭据的角色运行该二进制"；`--operator` 是自报身份，只用于审计归属；没有远程鉴权面（协议把远程管理面列为范围之外）。所需数据库权限由运行时角色校验（`identity runtime-role verify`）覆盖。
- **探针验证：** 跨进程撤销后心跳 `403`；进行中的长轮询 661 ms 内 `403`；重复撤销幂等。
- **缺口：** 没有列出会话的命令，操作员只能从 `data_session.issued` 的审计明细里找 `session_id`，而撤销事件本身在该视图中不可见（R3-SEM-09）。
- **状态：** 已实现；**旗标形态待 Owner 确认。**

## 8. P0 / P1 / P2 / P3 统计

**R3 新增发现：22 项**

| 级别 | 数量 | 编号 |
|---|---|---|
| P0 | 0 | — |
| P1 | 1 | R3-X-01（跨仓库，阻断） |
| P2 | 6 | R3-SEM-01、02、03（阻断，各自的阻断范围见各条）、R3-SEM-04、05、06（不阻断合并） |
| P3 | 8 | R3-SEM-07、08、09、10、11；R3-LNX-01、02；R3-WIN-01 |
| INFO | 7 | R3-SEM-12、13、14、15；R3-LNX-03、04；R3-WIN-02 |

按仓库：SEM 15 项（P2 ×6、P3 ×5、INFO ×4）；Linux Runner 4 项（P3 ×2、INFO ×2）+ 共享的 P1；Windows Runner 2 项（P3 ×1、INFO ×1）+ 共享的 P1。

**累计未关闭（结转自上一轮）：8 项**

| 级别 | 数量 | 编号 |
|---|---|---|
| P1 | 1 | WIN-R2-01（集成缺口：阻断真机验证与接线，不阻断身份库合并） |
| P2 | 2 | LNX-R2-03、LNX-R2-04 |
| P3 | 5 | LNX-R2-07、WIN-R2-08、SEM-R2-09、SEM-R2-11、SEM-R2-12 |

口径说明：WIN-R2-03 判为"部分关闭"，其残余只以 R3-WIN-01 计入新增 P3，不重复计数；SEM-R2-09 与 WIN-R2-08 是"维持记录"的已接受项。

**合计未关闭：30 项**（P0 0 · P1 2 · P2 8 · P3 13 · INFO 7）。其中带阻断属性的 5 项见下表。

**阻断项汇总：**

| 编号 | 级别 | 阻断范围 |
|---|---|---|
| R3-X-01 | P1 | 两个 Runner 分支的合并与接线；联合 GO |
| R3-SEM-01 | P2 | #28 合并、wire-freeze |
| R3-SEM-02 | P2 | 联合 GO、"闭环通过"的验收结论；#28 合并前须披露并定界 |
| R3-SEM-03 | P2 | wire-freeze、Runner 侧数据通道客户端开工（G1-c-4） |
| WIN-R2-01（结转） | P1 | 真机验证路径与宿主接线（不阻断身份库合并） |

## 9. 未完成事项与审查局限

1. TLS / HTTPS 路径未验证（Owner 决策延期；两端 fail-closed）。
2. Linux → Windows 方向未测（网络环境限制，非 Runner 缺陷）。
3. 真机 SEM 的二进制哈希与审计表未能导出核验。
4. Windows 侧轮换故障后的数据库状态未落盘（由代理日志与 Linux 侧落库输出替代说明）。
5. 未做渗透、模糊或并发压力测试；死锁只用两个会话的最小交错复现。
6. 本轮没有对 SEM 的 domain crate 与 SDK 非客户端部分逐行阅读。
7. 未修复任何问题——需要修改源码的事项应另行形成修复任务书。

## 10. Owner 待决事项

| # | 事项 | 关联 | 需要决定的内容 |
|---|---|---|---|
| OD-R3-01 | 轮换幂等与重试语义 | R3-X-01 | 方案 A（客户端逐字节重放）或方案 B（SEM 指纹只取语义字段） |
| OD-R3-02 | 投递终态 | R3-SEM-01 | 何时离开活动集合；对应的协议与迁移变更 |
| OD-R3-03 | dispatch placement 范围 | R3-SEM-02 | 是否属于 #28；不属则如何披露 |
| OD-R3-04 | 未回执投递的重新提供 / 对账 | R3-SEM-03 | 重新提供、查询端点，或纳入 §14.4 |
| OD-R3-05 | `recover-key` 与绑定的关系 | R3-SEM-04 | 恢复前是否必须先完成 release / 对账 |
| OD-R3-06 | Runner 身份撤销 / Computer 退役 | R3-SEM-05 | 是否纳入 V1 |
| OD-R3-07 | 平台 inbox 幂等键 | R3-SEM-06 | 是否比对 payload 指纹 |
| OD-R3-08 | §14.2 参数 | §7.1 | 确认 45 / 120 / 120；心跳周期建议值；旋钮上限；suspect / stale 带 |
| OD-R3-09 | §14.3 CLI 旗标形态 | §7.2 | 确认 `--session-id --operator --reason`；是否需要按 Runner 批量撤销与会话列表 |
| OD-R3-10 | 会话 TTL 是否可调 | R3-SEM-10 b | 草案 §6.2 标题与实现取其一 |
| OD-R3-11 | redeem 响应签名断言 | LNX-R2-07 | 协议变更，是否批准 |
| OD-R3-12 | 协议的 TLS 条款 | §5.4 | §3.1 "MUST use HTTPS" 与当前 internal-http 立场如何对齐 |
| OD-R3-13 | 观测读取面 | R3-SEM-11 | 是否纳入 V1 |
| OD-R3-14 | LNX-R2-04 的阻断属性 | LNX-R2-04 | 审查者建议升级为阻断（R3-X-01 即由此漏出） |

## 11. 各仓库结论与联合裁决

| 仓库 | 结论 | 理由 |
|---|---|---|
| smark-sem | **CHANGES_REQUIRED** | 上轮 4 项 P1、4 项 P2 关闭属实，claim 栅栏可靠；但投递生命周期无法收尾（R3-SEM-01）、placement 未实现却被表述为闭环（R3-SEM-02）、交接无恢复路径（R3-SEM-03），以及 3 项不阻断的 P2 |
| smark-linux-runner | **CHANGES_REQUIRED** | 上轮 2 项 P1 关闭属实；R3-X-01 的 P1；client 流程零测试（LNX-R2-04）使这类缺陷无法在本地被发现；authority 规则与 SEM 有 7 例差异 |
| smark-window-runner | **CHANGES_REQUIRED** | 上轮 P2 基本关闭；R3-X-01 的 P1，且现有单测把错误语义固化成了期望；`error.code` 未净化；WIN-R2-01 结转 |

**联合 GO 条件逐条核对**

| GO 的必要条件 | 结果 |
|---|---|
| P0 = 0 | 满足 |
| 阻断性 P1 = 0 | **不满足**（R3-X-01） |
| 身份语义三端一致 | **不满足**：正常路径一致，轮换响应丢失的恢复语义两端一致地偏离协议 |
| claim 栅栏有可靠证据 | 满足 |
| 撤销有效 | **部分满足**：会话撤销有效；Runner 身份撤销没有管理面 |
| 真实环境证据充分 | **不满足**：数据通道只有服务端进程内证据；故障路径从未被真实验证 |
| 没有未解释的协议差异 | **不满足**：R3-X-01、R3-SEM-10、R3-LNX-01 / 02、R3-WIN-01 |

### 联合裁决：**NO-GO**

**明确 NO-GO 的原因（按严重程度）：**

1. **R3-X-01**——一次丢失的轮换响应就让主机身份永久失效，两端均已复现，且上一轮审查与真实验收都没有覆盖这条路径。
2. **数据通道的生命周期不闭合**——投递没有终态、placement 未实现、交接没有恢复路径。"基本数据通道闭环通过"的验收结论不成立。
3. **验收结论与可验证事实不符**——Phase-E 报告的"阻断性 P1 = 0"与"闭环通过"两条都无法被独立复核支持。

## 12. 下一阶段建议

1. **停止推进 #28 的合并**（保持 Draft），不要以 Phase-E 验收报告作为放行依据。
2. **另行形成修复任务书（R3-1）**，与审查分离，建议优先级：
   - (a) 两端 Runner 的轮换丢失响应恢复（R3-X-01），同批解决 LNX-R2-04：用真实 `sem-server` 进程的集成测试覆盖"提交后响应丢失"。
   - (b) SEM 投递终态、placement 定界与披露、未回执投递的恢复路径（R3-SEM-01 / 02 / 03）。
   - (c) `recover-key` 的绑定感知（R3-SEM-04）；Owner 决策后的 R3-SEM-05 / 06。
   - (d) P3 批量：锁序、观测前置条件、审计 `computer_id`、协议漂移、Linux 错误文本净化与 authority 规则、Windows `code` 净化、§14.5 契约校验器扩展。
3. **R4 复验入口**（修复后）：轮换丢失响应场景在两端对真实 SEM 的集成测试；幽灵投递与槽位释放场景；恢复门的绑定感知；87 例 authority 矩阵作为三仓库共享 fixture 回归；数据通道错误码进入契约校验器。
4. **补强真实环境证据**：Runner 侧数据通道客户端存在之后，在真机上补 heartbeat / poll 链路；导出真机审计表；**Linux → Windows 方向继续记录为"被中间网络设备拦截"，不视为 Runner 缺陷**；在真实网络上补一次轮换故障注入。
5. **流程**：保持审查者与修复者分离；验收报告的措辞与可验证事实逐条对应（本轮的两处偏差——"阻断性 P1 = 0"与"闭环通过"——都源于用测试通过代替了故障路径验证）；避免由同一会话同时产出修复与验收结论。

## 附录：证据索引

| 发现 | 证据文件（`r3-evidence/outputs/`） | 探针 |
|---|---|---|
| R3-X-01 | `rotation/win-rotation-lost-response.json`、`lnx-rotation-lost-response.json`、`proxy-w-drop.jsonl`、`proxy-l-drop.jsonl`、`linux-db-state.txt`；对照 `*-rotation-control.json`、`proxy-*-pass.jsonl` | `drop_proxy.py`、`windows-R3Probes.cs`、`linux-r3_probe.rs` |
| R3-SEM-01 / 02 / 06 | `data-channel/sem-probe.jsonl` 记录 1 | `sem-probe-main.rs`（`lifecycle`） |
| R3-SEM-03 | 记录 3–5 | `ghost-setup`、`ghost-poll`、`ghost-verify` |
| R3-SEM-04 | 记录 6 | `recovery` |
| R3-SEM-05 / 09 | 记录 2 | `revoke` |
| R3-SEM-07 | `deadlock/deadlock-probe.json` | `deadlock_probe.py` |
| R3-SEM-08 | 记录 7 | `obs-queued` |
| R3-SEM-12 | 记录 8 | `flood` |
| R3-SEM-10 | 【源码】各条所列行号 | — |
| R3-LNX-01 / R3-WIN-01 | `error-forgery/` | 两侧探针 |
| R3-LNX-02 | `authority-matrix/` | `sem-probe-main.rs`（`authority-matrix`）与两侧探针 |
| SEM / Runner 重启恢复 | `restart-recovery/` | 两侧探针 |
| 真机佐证 | `remote-real-machine/` | `verify_remote_challenge.py` |
| 测试 / 静态分析 / CI | `test-summaries.txt`、`ci/ci-snapshot.txt` | — |
