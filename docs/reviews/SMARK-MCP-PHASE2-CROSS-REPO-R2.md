# SMARK-MCP Phase 2 — 跨仓库联合复审（Phase D，2026-12-05）

前置：三仓库 R2 独立审查（本目录 SEM / LINUX / WINDOWS 三份 SECURITY_REVIEW）
的全部阻断发现已在独立分支修复并验证。本文件是修复后的跨仓库一致性复审记录。

## 1. 修复后基线（新 HEAD）

| 仓库 | 分支 | 修复 HEAD | 基于 | CI |
|---|---|---|---|---|
| smark-sem | `fix/rdc-r1-hardening` | `dc3d94b` | feat/runner-data-channel-v1 @ 22a363a | CI SUCCESS（rust job，head_sha=dc3d94b）+ 本地 fmt/clippy(--all-features)/全量测试/契约校验全绿 |
| smark-linux-runner | `feat/linux-sem-identity-r2` | `7d90146` | feat/linux-sem-identity-v1 @ b451c29 | 「Linux process core」SUCCESS + rust:1-slim 容器内 fmt/clippy/test 全绿 |
| smark-window-runner | `feat/windows-sem-identity-r2` | `da5e49b` | feat/windows-sem-identity-v1 @ cc25a81 | 本地全 solution 351 tests 绿；GitHub CI 提交时进行中（结果以 Checks 为准） |

修复内容对照：SEM（SEM-R2-01..08）、Linux（LNX-R2-01/02/05/06/08/09）、
Windows（WIN-R2-02/03/04/05/06/07/09）逐条见各自 SECURITY_REVIEW 文档
（已由主审标注「FIXED @ HEAD」）。

## 2. 共享 fixture 一致性（字节级）

| Fixture | SEM | Linux | Windows | SHA-256 |
|---|---|---|---|---|
| `runner-identity-crypto-v1.json` | tests/protocol/fixtures | tests/fixtures | src-csharp/WindowRunner.Sem.Tests/fixtures | `01b54f84ac8d5de499d0612f4ed69d9187a9edd8fd3a0f21bae01a00e39af914`（三方一致） |
| `runner-identity-v1-fixtures.json`（authority shape 表） | tests/protocol/fixtures | tests/fixtures | WindowRunner.Sem.Tests/fixtures | `4585a9625182ed5c3452375f6e780db281f60a22f0f92f7deef56426366a7695`（三方一致） |
| `runner-data-session-crypto-v1.json` | tests/protocol/fixtures | —（无数据通道客户端） | — | `8b133955…`（仅 SEM；消费方随 G1-c-4 接入时拷贝） |

结论：三端继续消费同一组发布向量，无本地自造期望值；数据通道向量暂无第二消费方，与其"runner 客户端未实现"的状态一致。

## 3. Origin / 传输策略跨平台一致性（G1-P1-02 / G1-P2-01 关闭裁定）

修复后两侧语义对照（代码级逐条比对 + 各自单测覆盖同一矩阵）：

| 场景 | Linux（config.rs） | Windows（SemConfig.cs） | 一致 |
|---|---|---|---|
| `http://host:port`，authority 逐字节相同 | 接受 | 接受 | ✓ |
| 尾斜杠 `http://host:port/` | 拒绝（R2-02） | 拒绝（WIN-R2-02） | ✓ |
| path / query / fragment | 拒绝 | 拒绝 | ✓ |
| `https://` | **validate() 层拒绝**（deferred 错误） | **Validate() 层拒绝** | ✓ |
| 非 http/https scheme | 拒绝 | 拒绝 | ✓ |
| userinfo（`@`） | 拒绝 | 拒绝 | ✓ |
| 默认端口 80/443 | 拒绝 | 拒绝 | ✓ |
| 大写主机（authority 失配） | 拒绝 | 拒绝 | ✓ |
| authority 上限 | 255（主机 253） | 255（主机 253） | ✓ |
| `\` 显式拒绝 | 否（label 语法传递拒绝） | 是（显式） | 等效（两侧均不可通过） |
| IPv4-mapped IPv6 | 全拒 | 全拒（R2-06） | ✓ |
| 明文 HTTP 门禁 | `allow_insecure_transport` 显式 | `AllowInsecureTransport` 显式 | ✓ |
| 3xx 重定向 | `Policy::none()`，硬错误 | `AllowAutoRedirect=false` → OutcomeUnknown | ✓（均不跟随） |
| TLS 能力面 | reqwest 无 TLS feature | HttpClient 仅见 http scheme | ✓（两端均无可用 TLS 面） |
| 超时/响应上限 | 10s/30s + 1 MiB | 10s/30s + 1 MiB | ✓ |

传输安全立场：两端一律 internal-http + 显式 opt-in，https fail-closed，
与 AGENTS.md 规则 2（TLS 延期至 SEM 2.0 之后）一致；任何对 `https` 的
启用都须先经 owner 决策并三端同步。

## 4. 身份生命周期一致性

- 注册：两侧 request_id 幂等锚点先落盘后发送、确定性拒绝清 pending 且绝不
  自动重注册、崩溃残留自愈（LNX-R2-05 / WIN-R2-05 同语义）。
- 认证：同一 4 步信任序（pinned key id → 签名 → 独立重建 transcript 逐字节
  比对 → 偏移上限新鲜度）后才签 PoP；challenge 单次消费、失败取新挑战。
- 轮换：pending 先落盘、信封 request_id == rotation.request_id、确认后才
  promote、STALE_KEY_VERSION 一律 operator reconciliation；崩溃窗口自愈
  （LNX-R2-06 / WIN-R2-04 同语义：stale pending（版本 ≤ 活跃版本）清除重开）。
- 信任锚：pinned key 自洽（指纹重推导）、无 TOFU、响应签名密钥永不成锚。
- LNX-R2-07（协议注记）：redeem 响应目前无 SEM 签名断言（challenge/verify/
  rotation 均有）。内网明文模式下 on-path 可篡改 runner_id 绑定（信任锚不可
  篡改）。**记录为对 SEM 协议的改进请求：redeem 响应建议补充 SEM 签名断言
  （协议变更，须 owner 批准，不属本轮修复）。**

## 5. 数据通道一致性（服务端单侧）

- 服务端实现（SEM dc3d94b）与草案 §6–§12 对齐：R1/R2 全部阻断项已修复，
  §12 谓词完整落地（含长轮询逐拍重验与 execution 绑定同事务填充——跨仓库
  影响见 SEM_SECURITY_REVIEW §1）。
- Runner 侧数据通道客户端**不存在**（Linux 无 daemon、Windows 未接线）——
  这是既定的阶段边界：G1-c-4 接入工作属于被 owner 暂停的
  SMARK-RUNNER-SEM-INTEGRATION-AND-COMPLETION-01 会话，须以本修复后的
  新基线为起点，且须先消费 `runner-data-session-crypto-v1.json` 向量。

## 6. 已知残留（不阻断，均有归属）

| 项 | 归属 |
|---|---|
| WIN-R2-01 身份客户端未接宿主（阻断真机验证路径的选择） | 被暂停的对接任务（console harness/Desktop 接线） |
| LNX-R2-03 跨进程 flock、LNX-R2-04 client 流程测试缺口 | Linux runner 后续（daemon 前置） |
| WIN-R2-08 种子托管 string 残影（.NET 固有限制） | 记录，未来 byte[] DTO/安全存储 |
| redeem 响应无签名断言（LNX-R2-07） | SEM 协议改进请求，owner 决策 |
| SEM 契约校验器向数据通道错误码扩展（§14.5） | SEM 后续债务 |
| §14.2（45s/120s/120s）、§14.3 CLI 旗标形、§14.4 reconciliation | owner 未决项，已如实标注 |

## 7. 裁定

**跨仓库一致性达标；三轮修复未引入任何 wire 变更**（DTO/错误码/签名
transcript 全部未动；共享向量 SHA 不变）。可进入 Phase E 真实环境联调；
联调证据齐备后按仓库分别申请 PR 评审（Draft → 独立复审 → 合并）。
