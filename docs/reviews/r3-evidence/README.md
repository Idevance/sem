# R3 独立审查证据包

本目录是 [SMARK-MCP-PHASE2-R3-INDEPENDENT-REVIEW.md](../SMARK-MCP-PHASE2-R3-INDEPENDENT-REVIEW.md)
及其三份分仓库报告的可复现证据。所有内容均由 R3 审查者在三个被审仓库**之外**搭脚手架采集：
不含任何业务源码改动，不改 wire contract，不含任何密钥、种子或私钥材料。

## 基线

| 仓库 | 分支 | SHA |
|---|---|---|
| smark-sem | `fix/rdc-r1-hardening` | `a62e728b2a810165597a652b5e84898d04159b14` |
| smark-linux-runner | `feat/linux-sem-identity-r2` | `7d90146a6a59dfe15725462db3d51c875b648891` |
| smark-window-runner | `feat/windows-sem-identity-r2` | `adc5174b4fe42fb3c7c63629fae1ea6aec9af507` |

## 采集环境（审查结束后已全部销毁）

- **Windows 宿主**（win32 10.0.26300 x64，Git Bash）：基线源码构建的 `sem-server.exe` 作为**独立进程**运行
  （`SEM_RUNNER_CHANNEL_MODE=internal-http`，监听 `127.0.0.1:18190` / `18191`），PostgreSQL 16 容器 `sem-ci-postgres`，
  临时库 `sem_r3w`。
- **Linux 侧**：`rust:1-bookworm` 容器内从基线源码构建 Linux 原生 `sem-server`，与 Runner 探针同容器运行，
  临时库 `sem_r3l`；`SEM_RUNNER_PUBLIC_AUTHORITY=127.0.0.1:18194`（经丢包代理）。
- **Windows Runner 探针**：`adc5174` 的 `git archive` 副本 + 追加的探针测试（`R3Probes.cs`，.NET 10 Release x64）。
- **Linux Runner 探针**：`7d90146` 的 `git archive` 副本 + 追加的探针测试（`r3_probe.rs`）。
- **SEM 跨进程探针**：独立 crate（`sem-probe-main.rs`），平台通道走官方 Rust SDK（RFC 9421 真签名），
  Runner 通道用自写的 JCS/Ed25519 客户端（只依赖 `sem-protocol` 的 DTO）。
- **丢包代理**（`drop_proxy.py`）：把请求转发给 SEM、读完 SEM 的完整响应后**不回传**给客户端，直接关闭连接。
  日志只记录 `message_type / request_id / challenge_id / new_key_version / sem_status / action`，不记录签名与密钥。

## 目录

```
probes/                             审查者脚手架源码（只读证据，不属于任何仓库）
  drop_proxy.py                     丢响应代理
  deadlock_probe.py                 claim / release 锁序倒置复现（两个 psql 会话）
  verify_remote_challenge.py        用真机服务公钥验证 SEM challenge 信封签名（JCS + Ed25519）
  sem-probe-main.rs                 SEM 跨进程探针（8 个场景）
  sem-probe-Cargo.toml
  linux-r3_probe.rs                 Linux Runner 探针（轮换对照 / 故障、日志伪造、authority 矩阵、重启恢复）
  windows-R3Probes.cs               Windows Runner 探针（同上）
  run-sem-probe.sh / start-sem.sh   Windows 侧驱动脚本
  run-lnx.sh / run-all-lnx.sh       容器内 Linux 侧驱动脚本
outputs/
  rotation/                         R3-X-01：两端轮换对照与故障运行、代理日志、Linux 侧落库状态
  data-channel/sem-probe.jsonl      R3-SEM-01..06、R3-SEM-08、R3-SEM-12 的探针输出
  deadlock/deadlock-probe.json      R3-SEM-07
  authority-matrix/                 R3-LNX-02 / 跨仓库 authority 对照（87 例输入 + 三端结果）
  error-forgery/                    R3-LNX-01 / R3-WIN-01
  restart-recovery/                 SEM 重启 + Runner 新进程恢复（两端）
  remote-real-machine/              Linux 真机 SEM（10.1.1.20:18080）challenge 信封与验签输出
  ci/ci-snapshot.txt                基线 SHA 的 GitHub Actions / PR 状态快照（只读 gh 查询）
  test-summaries.txt                三仓库测试 / 静态分析复跑摘要
```

## 复现步骤（每条发现）

| 发现 | 步骤 |
|---|---|
| **R3-X-01** | 1) 起基线 SEM（`start-sem.sh <db> 127.0.0.1:18191 127.0.0.1:18191`）；2) `drop_proxy.py --listen 127.0.0.1:18191 --upstream 127.0.0.1:18190 --drop-match '"runner.key.rotation"' --drop-count 1`；3) 签发注册码；4) Windows：`R3_LIVE=1 R3_ORIGIN=http://127.0.0.1:18191 … dotnet test --filter r3_rotation_lost_response`；Linux：容器内 `run-all-lnx.sh`。对照运行去掉 `--drop-*`（`proxy-*-pass.jsonl`）。 |
| **R3-SEM-01/02/03/06/08/12** | 起基线 SEM（不经过代理），`run-sem-probe.sh lifecycle ghost-setup ghost-poll ghost-verify obs-queued flood`，输出追加到 `sem-probe.jsonl`。 |
| **R3-SEM-04** | `run-sem-probe.sh recovery`（注意：见下文 `time_warp` 说明）。 |
| **R3-SEM-05/09** | `run-sem-probe.sh revoke`（含 `admin runner revoke-session` 跨进程调用与 `admin identity audit` 对照）。 |
| **R3-SEM-07** | `deadlock_probe.py <db> <execution_id> <delivery_id> <runner_id> <session_id>`（两个 psql 会话按 claim / release 的语句形状交错加锁）。 |
| **R3-LNX-01 / R3-WIN-01** | 本地 TCP 服务返回 `error.code` / `error.detail` 含 CR/LF/ESC 的 400 响应，观察错误 Display / `Exception.Message`。 |
| **R3-LNX-02** | 同一份 `inputs.json` 分别喂给 SEM `CanonicalAuthority::parse`、Linux `RunnerSemConfig::validate` + `SemIdentityClient::new`、Windows `RunnerSemConfig.Validate` + 构造器。 |
| **真机佐证** | `POST http://10.1.1.20:18080/internal/runner/v1/auth/challenges`，再用 `verify_remote_challenge.py <服务公钥文件> 10.1.1.20:18080 <响应文件…>`。 |

## 未纳入本包的内容（及原因）

- `sem-live/envkeys.txt`、`sem-live/keys/`：审查用临时 SEM 的平台对端密钥 / 签名密钥 / 服务身份密钥（一次性密钥，随临时环境销毁）。
- `evidence/sem-probe-state.json`：探针临时 Runner 的私钥种子。
- `evidence/r3-recovery-public-key.b64`、`sem-live/service-pub.txt`：一次性公钥，无证据价值。
- **Windows 侧轮换故障后的数据库查询输出**：会话内查询过但未在临时库删除前落盘。Windows 侧的服务端状态由
  `proxy-w-drop.jsonl`（首个轮换请求 SEM 返回 **201**、重试 **409**、重跑 **412**）与
  `win-rotation-lost-response.json`（随后认证 **401**）共同证明；Linux 侧同一场景的落库输出见 `rotation/linux-db-state.txt`。

## 需要如实说明的取证副作用

1. **recovery 场景**中，为模拟 900 s 静默窗口流逝，审查者把临时库中该 Runner 的 `last_authenticated_at` 回拨了 1000 s
   （记录字段 `time_warp`）。这是对**审查临时库**的修改，不涉及任何被审仓库或真实环境。
2. **真机佐证**时，在 `10.1.1.20:18080` 的 SEM 上为两台计算机各创建了 1 条 60 s 过期的 challenge 行（未消费，不含机密）。
3. 所有 SEM / Runner 交互均为 `internal-http` 明文模式（与 Phase E 相同的部署模式）；TLS 路径未验证（两端客户端对 `https` fail-closed，且无可用 TLS 能力面）。
4. 探针中的投递行由探针用 SQL 植入——这与仓库自带测试的做法相同，原因见 R3-SEM-02（生产代码不存在投递创建路径）。
