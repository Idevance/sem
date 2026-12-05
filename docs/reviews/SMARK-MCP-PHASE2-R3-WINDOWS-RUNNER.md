# SMARK-MCP-PHASE2-R3-WINDOWS-RUNNER — smark-window-runner R3 独立复审

- **轮次：** R3（独立复审，不是修复）。本轮未修改 smark-window-runner 的任何文件。
- **审查基线：** `feat/windows-sem-identity-r2` @ `adc5174b4fe42fb3c7c63629fae1ea6aec9af507`（审查期间远端 tip 未变；工作区干净）
- **PR：** 无（分支已推送；GitHub CI run 47538494156 "C# Windows Desktop Agent Spike CI" success）
- **审查日期：** 2026-12-06
- **上级报告：** [R3 联合报告](SMARK-MCP-PHASE2-R3-INDEPENDENT-REVIEW.md)；证据见 [`r3-evidence/`](r3-evidence/README.md)

## 0. 结论

**CHANGES_REQUIRED。**

- 上一轮的 P2（WIN-R2-02 尾斜杠）与 5 项 P3（WIN-R2-04 / 05 / 06 / 07 / 09）**关闭属实**；WIN-R2-03 只关闭了一半（`detail` 已净化，`error.code` 未净化）。
- 新增 **1 项阻断性 P1（R3-X-01，与 Linux 共有）**：密钥轮换在"SEM 已提交、响应丢失"时的恢复路径会删除新私钥的唯一副本。**已在本分支代码构建的 Runner 与基线源码构建的 `sem-server.exe` 上端到端复现。**
- 现有单测 `rotation_unknown_outcome_keeps_the_anchor_and_the_active_key` 把偏离协议的语义断言成了期望——这不是"漏写测试"，而是测试固化了错误行为。
- WIN-R2-01（身份客户端未接入任何宿主）继续结转。
- 另有 P3 ×1、INFO ×1。

## 1. 基线与验证

| 项 | 结果 |
|---|---|
| 相对基线的提交 | `cc25a81..adc5174`：3 个提交、8 个文件（+440 / −11）——`da5e49b` 修复、`ef0af28` 与 `adc5174` 测试 |
| `dotnet test`（.NET 10，Release x64，整个 solution） | 353 项：352 通过、1 失败 |
| 失败项 | `WindowRunner.Core.Tests.SupervisorTimeoutAndJournalTests.JournalFailure_DoesNotAffectExecutionFacts`（`Core.Tests/SupervisorTimeoutAndJournalTests.cs:300`，Expected 2 / Actual 1）；单独运行 8/8 通过；不在身份分支 diff 内 |
| GitHub CI（基线 SHA） | run 47538494156 success（Phase-E 报告写作时为 in_progress，现已收敛） |
| 共享 fixture | 与 SEM、Linux 逐字节一致（`01b54f84…`、`4585a962…`） |
| 宿主接线 | 引用 `WindowRunner.Sem.csproj` 的仍只有 `WindowRunner.Sem.Tests.csproj`（WIN-R2-01） |

## 2. R3 复审入口逐项对照

对应 `WINDOWS_RUNNER_SECURITY_REVIEW.md` §6 列出的 6 个入口。

| # | 入口 | R3 结论 | 证据 |
|---|---|---|---|
| 1 | origin 四类负向（含尾斜杠）+ `Validate()` https 拒绝 + authority parity | **满足** | 【源码】`SemConfig.cs:265-302`、`:79-85`；【探针】87 例矩阵中 origin 语法与 Linux 逐例一致、authority 形态与 SEM 逐例一致；【复跑】 |
| 2 | detail 净化单测 | **满足**（但不完整） | 【探针】`detail` 含 CR / LF / ESC 时消息中全部去除；`code` 未净化 → R3-WIN-01 |
| 3 | 两个崩溃窗口的自愈单测 | **满足** | 【源码】`SemIdentityClient.cs:394-400`；【复跑】全绿 |
| 4 | Protect 异常包装用例 | **满足** | 【复跑】 |
| 5 | `dotnet test` 全绿 + GitHub CI | **基本满足** | 本地 352 / 353（既有竞态）；CI success |
| 6 | 与 Linux 的对照表 | **完成，发现差异** | 见 Linux 报告 R3-LNX-02 |

## 3. 上轮发现关闭情况

| ID | 原级别 | R3 结论 | 关键依据 |
|---|---|---|---|
| WIN-R2-01 | P1（集成缺口） | **仍开放** | 未接入任何宿主 |
| WIN-R2-02 | P2 | **关闭** | `SemConfig.cs:265-302` |
| WIN-R2-03 | P2 | **部分关闭** | `SemErrors.cs:60-76` 净化 `detail`；`code` 仍原样 → R3-WIN-01 |
| WIN-R2-04 | P3 | **关闭** | `SemIdentityClient.cs:394-400` |
| WIN-R2-05 | P3 | **关闭** | enroll-pending 清理 |
| WIN-R2-06 | P3 | **关闭** | authority parity（Windows 侧） |
| WIN-R2-07 | P3 | **关闭** | `SemConfig.cs:79-85` |
| WIN-R2-08 | P3 | 维持记录 | .NET 固有限制 |
| WIN-R2-09 | P3 | **关闭** | Protect 异常包装 |

## 4. 新增发现

### R3-X-01 — P1（**阻断**）轮换"结果未知"的恢复路径删除新私钥

**位置**

| 文件:行 | 内容 |
|---|---|
| `src-csharp/WindowRunner.Sem/IdentityStore.cs:54-64` | `RotationPending` 不保存请求 payload |
| `SemIdentityClient.cs:406-424` | 每次尝试取新 challenge、重新签名 |
| `SemIdentityClient.cs:426-429` | `AttemptKind.Unknown → continue` |
| `SemIdentityClient.cs:467-470` | `PAYLOAD_CONFLICT` → `ClearRotationPending()` |

```csharp
for (var attemptIndex = 0; attemptIndex < Math.Max(maxAttempts, 1); attemptIndex++)
{
    var envelope = await RequestVerifiedChallengeAsync(identity, ChallengePurpose.KeyRotation, …);   // 新 challenge
    var proof = Transcripts.AuthSignedBytes(envelope, _config.Authority, rotation);
    var signature = Ed25519.Sign(currentSeed, proof);                                                   // 新签名
    ...
    if (failure.Code == "PAYLOAD_CONFLICT")
    {
        _store.ClearRotationPending();        // 新私钥的唯一副本在此被删
    }
```

**复现**（Windows 宿主：Runner 探针 → `127.0.0.1:18191` 丢响应代理 → `127.0.0.1:18190` 基线 `sem-server.exe`；证据在 `r3-evidence/outputs/rotation/`）

| 步骤 | 结果 | 证据 |
|---|---|---|
| 注册 | kv1 | `identity.dpapi` |
| 轮换前认证 | 成功 | assertion `575961a0…` |
| 轮换（首个响应被丢弃） | 代理日志：首个请求 SEM 返回 **201**（已提交）；重试 **409 PAYLOAD_CONFLICT**；`local_key_version_after = 1`；`rotation_pending_after = ABSENT (pending private key deleted)`；`files_after` 只剩 `identity.dpapi` | `proxy-w-drop.jsonl`、`win-rotation-lost-response.json` |
| 轮换后再认证 | `server rejected (401 SIGNATURE_INVALID): proof-of-possession signature invalid` | 同上 |
| 重跑轮换 | `RotationConflict`：SEM 返回 `412 STALE_KEY_VERSION`，提示走管理员恢复；`local_key_version_final = 1` | 同上 |
| 对照（无丢弃） | v1 → v2，再认证成功（assertion `465cb78f…`），pending 已清除 | `proxy-w-pass.jsonl`、`win-rotation-control.json` |

**与协议的冲突。** 协议 §6.4（`smark-sem/docs/protocol/RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md:448`）要求"retry the exact same rotation request with the same request_id and identical payload"；§9（`:542`）要求持久化"rotation request ID/payload"；§12（`:609`）列为验收项。SEM 的轮换指纹包含 `challenge_id`、`nonce`、`signature`，换 challenge 重签的请求一定被判为 `PAYLOAD_CONFLICT`。

**与上一轮结论的关系。** `WINDOWS_RUNNER_SECURITY_REVIEW.md` §4 写道："Rotation（WIN-ID-04 裁定）：… 除 WIN-R2-04/05 崩溃窗口小节外，不存在本地把身份搞成永久不可用的路径。" 本发现推翻该结论：丢失一次轮换响应即可。

**测试把错误语义固化成了期望。** `SemIdentityClientTests.cs:861-893`：

```csharp
var rotations = sem.Requests.Where(request => request.Path == Rotations).ToList();
// Every attempt re-signs over a fresh challenge but carries the same anchor and key material.
Assert.Equal(3, rotations.Count);
Assert.Single(rotations.Select(request => (string)request.Json["request_id"]!).Distinct());
...
Assert.Equal(3, rotations.Select(request => (string)request.Payload["challenge_id"]!).Distinct().Count());
```

该测试的 `FakeSemHandler` 对所有轮换请求抛 `HttpRequestException`，服务端从未"提交"，所以重试永远不会撞上 SEM 的幂等锚；测试还显式断言同一 `request_id` 下出现 3 个不同的 `challenge_id`——这正是触发 `PAYLOAD_CONFLICT` 的条件。

**影响。** 任何一次轮换响应丢失都让该主机身份永久失效，只能走 `admin runner recover-key`。轮换是计划内的周期操作。Phase-E 的真实环境验证只覆盖了轮换的正常路径。

**修复建议（方案属 Owner 决策）。** 方案 A：`RotationPending` 持久化完整请求 payload，结果未知时逐字节重放；只有拿到确定性的 `CHALLENGE_EXPIRED` 才换 `request_id` 重发并保留同一把 pending 新钥。方案 B：SEM 指纹只取语义字段。无论哪种：`PAYLOAD_CONFLICT` 不得清除 pending；把上述单测改为协议语义，并补"真实 `sem-server` + 提交后响应丢失"的集成测试。

**阻断：是。**

### R3-WIN-01 — P3（不阻断）`error.code` 未净化，仍可进入异常消息

- **位置：** `src-csharp/WindowRunner.Sem/SemErrors.cs:48-56`（只对 `Detail` 调用 `SanitizeDetail`，注释写明"The machine-readable `Code` is never altered"）；`:156-162`（`Code` 原样格式化进 `Message`）。
- **复现：** `r3-evidence/outputs/error-forgery/win-error-forgery.json`。

| 用例 | 消息含 CR/LF | 消息含 ESC |
|---|---|---|
| `code` 含 CRLF 伪造行 | **true** | false |
| `code` 含 ANSI 转义 | false | **true** |
| 对照：`detail` 含 CRLF / ESC | false | false |

- **影响：** WIN-R2-03 的攻击面只关了一半。`code` 与 `detail` 一样来自未认证的明文响应。
- **修复建议：** 对 `Code` 做白名单校验（只允许 `[A-Z0-9_]+`）或同等净化。

### R3-WIN-02 — INFO（不归因本轮）既有竞态测试

`JournalFailure_DoesNotAffectExecutionFacts`，存在于未改动的基线，单独运行 8/8 通过；上一轮已记录。本地整套 352 / 353，GitHub CI 对 `adc5174` 为 success。

## 5. 与 Linux / SEM 的对照

| 维度 | Windows | Linux | 结论 |
|---|---|---|---|
| 注册 / 认证 / 正常轮换 | 通过真实 SEM 验证 | 通过真实 SEM 验证 | 一致 |
| **轮换响应丢失** | 删 pending 私钥 → 身份失效 | 同 | **两端彼此一致，但与协议相反** |
| SEM 重启后新进程认证 | 成功（assertion `f24456d1…`，存储 kv2） | 成功 | 一致 |
| origin 语法 | — | — | 逐例一致 |
| authority 形态 | 与 SEM 逐例一致 | 7 例差异 | Windows 侧无缺口 |
| 错误文本净化 | 仅 `detail` | 无 | 均不完整 |
| 构造器规范化检查 | 有（Host 逐字节门，`SemIdentityClient.cs:102-112`） | 无 | Windows 更严 |
| 私钥保护 | DPAPI CurrentUser + 应用绑定熵 | 文件 0700 / 0600 | 平台差异，均 fail-closed |

## 6. 真实环境证据（Windows 本机与跨设备部分）

| 验收声明（Phase-E 报告 §4） | R3 独立核验 | 判定 |
|---|---|---|
| #1 首次注册（15:32:16.99） | 本机 `sem_live` 库审计链：`enrollment.redeemed` / `runner.enrolled`，computer `5a710b74…` | **可复核** |
| #2 身份认证 kv1（15:32:17.04） | `runner.authenticated` kv1，时间戳一致 | **可复核** |
| #3 轮换 1 → 2（15:32:17.07） | `runner.key_rotated` 1 → 2；Runner 当前 kv = 2 | **可复核** |
| #4 旧钥拒绝 | 只有测试内断言，没有落库行 | 语义成立（R3 探针独立复现 401）；**原证据强度仅为测试断言** |
| #5 SEM 重启后恢复（15:32:47.92） | `runner.authenticated` kv2 时间戳一致；重启日志存在（15:32:36Z） | **可复核** |
| #6 Runner 新进程恢复 | R3 独立复现 | **可复现** |
| #13–#15 跨设备注册 / 认证 / 轮换 | Linux 真机 SEM 上 computer `a00fb755…` → runner `d83ab8fa…`、**kv = 2**，challenge 签名对真机服务公钥验证有效 | **部分佐证**（终态一致） |
| #16、#17 旧钥拒绝 / 重启恢复 | 真机审计表未导出 | **无法独立确认** |

- **网络方向：Windows → Linux 已验证可用。Linux → Windows 被中间网络设备拦截，不是已确认的防火墙问题。不得将网络环境限制误判为 Runner 实现缺陷。**
- 所有真实环境证据都只覆盖正常路径；R3-X-01 说明轮换的故障路径从未被真实验证。本轮的故障注入在 Windows 本机对基线 `sem-server.exe` 完成。
- Windows 侧轮换故障后的数据库状态未在临时库销毁前落盘；服务端状态由代理日志（201 → 409 → 412）与随后的 401 证明，Linux 侧同一场景的落库输出见 `rotation/linux-db-state.txt`。

## 7. Owner 待决（Windows）

| # | 事项 | 关联 |
|---|---|---|
| OD-R3-01 | 轮换幂等与重试语义（方案 A / B） | R3-X-01 |
| — | WIN-R2-01 的接线时点（对接任务） | WIN-R2-01 |
| — | `error.code` 的净化方式 | R3-WIN-01 |

## 8. 结论与 R4 入口

**结论：CHANGES_REQUIRED。**

R4 入口：

1. 轮换响应丢失场景对真实 `sem-server` 的集成测试：首个响应丢失后，Runner 最终持有 kv2 并能认证。
2. `rotation_unknown_outcome_keeps_the_anchor_and_the_active_key` 改为协议语义（逐字节重放；结果未知时 pending 保留）。
3. `error.code` 净化的负向测试。
4. `dotnet test` 全绿 + GitHub CI 在修复 HEAD 上收敛。
