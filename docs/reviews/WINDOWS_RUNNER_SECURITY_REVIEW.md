# WINDOWS_RUNNER_SECURITY_REVIEW — smark-window-runner 身份实现独立复审 R2（Phase B）

- **审查分支基线：** `feat/windows-sem-identity-v1` @ `cc25a81b5456bb8c78ffdacc184e3769484364b9`
  （已核对 origin 一致，工作区干净；Windows CI run 47531386373 SUCCESS。）
- **审查日期：** 2026-12-05
- **修复状态（Phase C/D）：** WIN-R2-02/03/04/05/06/07/09 修复已落地（origin 尾斜杠拒绝、Validate 层 https 门、detail 净化、双崩溃窗口自愈、authority parity、DPAPI 包装）；WIN-R2-01 保持裁定不变。修复 HEAD：`da5e49b`（分支 `feat/windows-sem-identity-r2`）；逐条 FIXED 标记见联合复审 `SMARK-MCP-PHASE2-CROSS-REPO-R2.md`。
- **审查方式：** 固定 SHA 只读源码审查（独立审查代理执行 + 主审复核），对照 SEM
  协议、Rust 侧实现与共享 fixtures；复核 G1（smark-sem PR #26）的 G1-P1-02 / G1-P2-01。
- **范围：** `git diff a7f6697..HEAD`（+5504/−79，28 文件；全部 `WindowRunner.Sem` /
  `.Sem.Tests` + fixtures + 文档/CI；未改动任何既有生产文件）。密码学栈核实：
  **NSec.Cryptography 26.4.0（P/Invoke 原生 libsodium）**，非纯 C# 实现。

## 0. 结论

**CHANGES_REQUIRED（有限）— 身份库本体质量高；1 项 P1 为集成缺口（不阻断本分支
合并，阻断真实设备验证），2 项 P2 + 5 项 P3 随本轮修复。**

- P0：0
- P1：1（WIN-R2-01，集成缺口——阻断 G3 真机验证，不阻断身份库合并）
- P2：2（随本轮修复）
- P3：6（5 项随本轮修复，1 项记录）

既有问题确认：`JournalFailure_DoesNotAffectExecutionFacts` 存在于未改动基线
`a7f6697`（`WindowRunner.Core.Tests`，本分支对该目录 diff 为 0 行）——**与本轮
身份分支无关，不归因、不扩大修复**。

## 1. P1

### WIN-R2-01 — P1：身份客户端未接入任何宿主进程（WIN-ID-01 裁定）

**证据：** 全仓库 7 个 csproj 中唯一引用 `WindowRunner.Sem` 的是其测试工程；
`WindowRunner.Core`/`.Windows`/`.Desktop` 及 Rust host 均无引用（grep 零命中）。
WPF 桌面端明确声明占位（`MainWindow.xaml.cs:291`）；仓库自身已在
`docs/architecture/SEM-INTEGRATION.md:3,:132` 记录该缺口。

**裁定：** 属**有记录的分阶段交付**（G1-b 只做身份库），不阻断本分支合并；
但**阻断**真实设备验证（enroll/auth/rotate 无法从测试之外驱动）与后续
Desktop Agent 接线。处置：Phase E 以文档既定的 console harness / tests 路径
驱动真机验证；daemon/Desktop Agent 接线属于被暂停的对接任务
（SMARK-RUNNER-SEM-INTEGRATION-AND-COMPLETION-01）在新基线上的后续工作。

## 2. P2（随本轮修复）

### WIN-R2-02 — P2：origin 语法接受尾斜杠，与目标 `scheme://authority` 精确语法及 Linux 接受集不一致（G1-P1-02）

**证据：** `SemConfig.cs:246-278` `OriginAuthorityComponent`：authority 之后
仅允许恰好 `"/"`（`:273-276`）——`http://host:8443/` 被接受；`/path`、`?q`、
`#f`、`//` 被拒绝。无测试钉住该行为。请求构造 `new Uri(_origin, path)`
（`SemIdentityClient.cs:774`）：当前接受集下与 Linux 拼接产物字节相同，
但接受集本身与要求语法（authority 后必须为空）不符。

**修复：** authority 之后必须为空（拒绝尾斜杠）；补正/负向测试；与 Linux
共享同一 fixture 表（Phase D 出对照）。

### WIN-R2-03 — P2：服务端 `error.detail` 原文进入异常消息（明文通道日志伪造）

**证据：** `SemErrors.cs:41-51`（Detail 原文携带）、`:133-139`（直接格式化进
`IdentityClientException.Message`）。明文 HTTP 模式下 on-path 可返回任意
detail 文本进入操作员可见日志/消息（key_id 已有 `Quote()` 转义，detail 是
唯一未转义的可攻击者控制字符串）。

**修复：** 格式化前净化 detail（去 CR/LF/控制字符、限长），复用 `Quote()` 风格。

## 3. P3（5 项随本轮修复，1 项记录）

| ID | 位置 | 说明 | 处置 |
|---|---|---|---|
| WIN-R2-04 | `SemIdentityClient.cs:426-427` | promote 与 clear-pending 两写之间崩溃 → 残留 rotation-pending 使 Status 误报、下次轮换可卡住（仅 STALE_KEY_VERSION/PAYLOAD_CONFLICT 分支自动解缠） | 修复：装载自愈——`pending.NewKeyVersion <= identity.KeyVersion` 即视为已 promote，清理 pending |
| WIN-R2-05 | `SemIdentityClient.cs:152-155, 204-205` | enroll 成功后崩溃残留 enroll-pending（含一次性注册码），无任何清理路径，违反 store 自身契约 | 修复：identity 存在且 pending 存在时清理 |
| WIN-R2-06 | `SemConfig.cs:144-145, 147, 306-313` vs Rust `authority.rs` | authority 语法 parity 缺口：总长 253 vs Rust 255/主机 253 拆分；接受 IPv4-mapped IPv6（Rust 全拒）；`\` 无显式拒绝（传递性拒绝，无纵深） | 修复：与 Rust 对齐（255/253 拆分、拒 IPv4-mapped、显式拒 `\`） |
| WIN-R2-07 | `SemConfig.cs:256` vs `SemIdentityClient.cs:90-95` | `Validate()` 放行 `https://`，https 拒绝仅在 client 构造器（AllowInsecureTransport 不能绕过，已有测试锚定） | 修复：`Validate()` 同步拒绝 https（与 Linux 修复 LNX-R2-01(a) 对齐） |
| WIN-R2-09 | `IdentityStore.cs:275-282` | DPAPI `Protect` 的 `CryptographicException` 裸逃逸（Unprotect 有包装），破坏 `IdentityErrorKind` 纪律 | 修复：catch 并包装为 Store 错误 |
| WIN-R2-08 | `IdentityStore.cs:24` 等 | 种子以托管 string 存在，GC 堆有 Base64 残影（.NET 固有限制）；字节缓冲均已 zeroize、NSec 句柄 dispose 清零 | 记录：V1 可接受，后续以 byte[] DTO / 平台安全存储重访 |

**WIN-ID-02 行为澄清（非缺陷）：** DPAPI CurrentUser + 应用绑定熵，盘上帧
`magic ‖ SHA-256(blob) ‖ blob` 逐字节防篡改 + 固定时间比较；**无显式 ACL 代码**
（继承默认 ACL，已在 `IdentityStore.cs:91-92` 与 SEM-INTEGRATION.md 记录为债务）。
服务账户无加载的用户配置文件时 Protect/Unprotect 失败 → fail-closed，属设计内
（操作员恢复），本轮不改。

## 4. 已确认正确（审查确认清单）

- **信任验证序**：challenge 先 pinned-key-id 比对 → 验签 → 独立重建 canonical
  transcript 逐字节比对 → computer_id/purpose 绑定 → 偏移上限新鲜度，**之后**才签
  PoP；assertion 全验证后才返回；响应签名的密钥永远不可能成为信任锚（pin 强制）。
- **JCS 子集**：ASCII 键 Ordinal 排序、重复键拒绝、≤2^53-1 无前导零、
  serde_json 兼容转义、孤立代理拒绝、UTF-8 无 BOM——与 Rust 侧逐域一致。
- **Transcript parity**：与 Rust `auth_transcript`/`challenge_envelope_transcript`/
  `identity_assertion_transcript` 逐字段一致，domain 前缀相同。
- **https fail-closed（G1-P2-01 的 Windows 侧，符合既定策略）**：client 构造器
  无条件拒绝 https；scheme 强制 `http`；`AllowInsecureTransport` 不能绕过。
- **HttpClient 卫生**：`AllowAutoRedirect=false`（302 → OutcomeUnknown，真回环
  socket 测试锚定）；超时 10s/30s；1 MiB 响应增量上限；无密钥头；DTO ToString 脱敏。
- **Store**：原子写（temp+WriteThrough+Flush(toDisk)+Move）；损坏绝不覆写；
  Open 拒绝相对路径/重解析点。
- **Enroll 状态机**：锚先落盘；同 RequestId 原文重放；确定性拒绝清 pending
  且绝不自动重注册；5xx/传输错误 = OutcomeUnknown 保锚。
- **Rotation（WIN-ID-04 裁定）**：pending 先落盘后授权；确认成功才 promote；
  STALE_KEY_VERSION = 受控操作员恢复，不发明身份；除 WIN-R2-04/05 崩溃窗口
  小节外，不存在本地把身份搞成永久不可用的路径。
- **既有竞态**：`JournalFailure_DoesNotAffectExecutionFacts` 在基线 a7f6697
  可复现、不在本分支 diff 内——如实记录，不归因本分支。

## 5. 测试覆盖（10 文件，114 tests）

- CryptoVectorTests 11：共享 fixture 全量（含 NSec 逐字节重签、篡改/跨钥拒绝）。
- SemIdentityClientTests ~31：https 拒绝、Host 逐字节门、真 socket 重定向不跟随、
  enroll/auth/rotate 全流程（锚持久化/恢复/确定性拒绝/STALE_KEY_VERSION 调解）。
- SemConfigTests 8、IdentityStoreTests 7、CanonicalJsonTests 7、WireTests 10、
  Ed25519Tests 5、TranscriptTests 4 + 测试基建（FixedClock/FakeSemHandler/RawHttpServer）。
- Fixtures：两个 fixture 文件与 SEM 仓库副本 `cmp` 逐字节一致；provenance 要求
  消费共享向量、禁自造期望值——已核实执行。
- 缺口：尾斜杠 origin 行为无测试（WIN-R2-02）、崩溃窗口无测试（WIN-R2-04/05）、
  detail 传播无测试（WIN-R2-03）——修复时一并补齐。

## 6. 修复后 R3 复审入口

1. origin 四类负向（含尾斜杠）+ `Validate()` https 拒绝 + authority parity 用例。
2. detail 净化单测。
3. 两个崩溃窗口的自愈单测。
4. Protect 异常包装用例。
5. `dotnet test` 全绿（Release x64 + default-platform）+ GitHub CI。
6. 与 Linux 的 origin/authority 正负 fixture 对照表（Phase D）。
