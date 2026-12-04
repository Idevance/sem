# Runner Identity V1 — 可信 HTTPS Ingress 部署验证清单

> **状态更新（2026-12-04，owner 决定）：传输安全（HTTPS / TLS 终结 / 前置 TLS
> Ingress）的实现延期至 SEM 2.0 之后（AGENTS.md 规则 2）。** 本文保留为 2.0
> 实现时的输入清单；在 2.0 之前**不实现、不演练、不验收**前置 TLS Ingress，
> 第 5 节的部署验证不会执行。因此 RIV1-P1-02 / IR-04 的部署验证状态是
> **延期（未验证）**，不是已通过。


状态：**部署验证项未在本地/CI 环境执行**。本文明确区分「自动化测试已验证」
与「必须在真实部署环境验证」两部分，不把前者当作后者。

## 1. 信任模型（如实声明）

- `X-SEM-Trusted-Ingress-Token` 只认证 **ingress → SEM backend** 这一跳：
  证明请求确实经过配置的可信 ingress，而不是客户端直连。
- 该令牌 **不是 TLS 本身**，也不提供传输加密；TLS 由 ingress 终结。
- 该令牌 **不证明进程退出、不证明主机隔离、不替代 Runner PoP 签名**。
- SEM 无法在应用层验证 ingress 配置（header 剥离、网络隔离）；这些
  只能由部署侧保证，并通过本文第 5 节的部署验证清单确认。

## 2. 部署拓扑要求

```
Runner (HTTPS 强校验) ── TLS ──> 可信 Ingress (TLS 终结)
                                    │  剥离客户端同名 header
                                    │  注入内部令牌
                                    ▼
                          SEM backend :8080（仅内网/loopback 可达）
```

- SEM backend **必须**绑定私有接口或 Unix socket，或由防火墙/网络策略
  限制为仅 ingress 可达；不得暴露在不可信网络。
- SEM 以 `SEM_RUNNER_CHANNEL_MODE=https` 启动，并配置
  `SEM_RUNNER_TRUSTED_INGRESS_TOKEN`（≥32 字节，来自 secret 管理）。

## 3. Ingress 配置要求

1. 终结 TLS（证书链完整、协议下限 TLS 1.2，建议 1.3）。
2. **删除**外部客户端传入的 `X-SEM-Trusted-Ingress-Token`（大小写不敏感），
   然后注入内部共享令牌；不得透传客户端值。
3. 令牌只配置在 ingress 与服务端，不写入镜像、不写入代码仓库。
4. 日志中令牌必须脱敏（不得记录完整 header 值）。
5. Runner 端要求（另一仓库）：证书强校验、禁止跳过校验配置、禁止跨
   origin 重定向跟随。

## 4. 自动化测试已覆盖（本地/CI）

`crates/sem-infrastructure/tests/runner_identity_ingress_gate.rs`：

| 场景 | 期望 |
|---|---|
| `disabled`（默认） | 503 fail-closed |
| `https` + 未配置令牌 | 503 fail-closed |
| `https` + 配置弱令牌（<32B） | 503 fail-closed（纵深防御，绕过启动校验也不放行） |
| `https` + 缺失/错误令牌 | 403 |
| `https` + 正确令牌 | 放行到业务层 |
| `internal-http`（显式受控内网） | 不读取 ingress 令牌 |

`apps/sem-server/src/main.rs` 单测：启动时令牌必填、≥32 字节、非 https
模式不读取。

常量时间比较由 `constant_time_token_eq`（长度不等即 false，逐字节 XOR
累积）实现；其语义由上述 403 用例覆盖。

## 5. 部署验证清单（必须真实环境执行，本地/CI 未验证）

以下各项 **在本地与 CI 中均未验证**，属于上线前置部署验证：

- [ ] Runner → ingress TLS 握手成功，证书链与主机名校验通过；降级协议
      被拒绝。
- [ ] 直连 SEM backend（绕过 ingress）：连接被网络策略拒绝（连接超时/
      拒绝均算通过），且即使可达也无令牌 → 403。
- [ ] 带伪造 `X-SEM-Trusted-Ingress-Token` 的外部请求经 ingress 后，
      服务端收到的是 **ingress 注入值**（伪造被剥离）——用错误值+正确值
      对照验证。
- [ ] 令牌轮换流程演练：ingress 与服务端同时换新值，旧值立即失效（403）。
- [ ] 服务端与 ingress 日志抽查：无令牌明文泄漏。
- [ ] `SEM_RUNNER_CHANNEL_MODE=https` 启动审计日志/启动日志记录 transport
      模式与令牌就绪状态。
- [ ] 备份/配置管理检查：令牌不出现在仓库、镜像层、CI 变量日志中。

## 6. 不在本文范围

- TLS 证书签发与续期流程（部署平台职责）。
- ingress 高可用与限流（限流整体延期 SEM 2.0）。
- Runner 客户端 TLS 实现验证（另一仓库，需其独立 CI/部署验证）。
