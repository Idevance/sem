# SEM SDK 集成指南

- 状态:**DRAFT — 对应 PR #6 的 SDK 骨架;协议基线未批准前仅供开发对接**
- 读者:Cognivance 后端(Rust)、Cognivance 前端(TS)、运维(发布与凭据)
- 关联:D-12(PR #4,Rust SDK 设计)/ D-13(ops 只读面)/ D-14(前端 SDK 设计)/ [sdks/README.md](../../sdks/README.md)

## 1. 总览与拓扑

```text
┌─────────────┐  RFC9421/9530 Ed25519 签名 HTTPS   ┌──────────────┐
│  cognivance 后端  │ ──────────────────────────────────▶│     SEM      │
│ (sem-sdk)   │   POST /internal/sem/v1/executions │  (PR#1 骨架)  │
└─────────────┘   GET  /internal/sem/v1/executions └──────┬───────┘
                                                          │ WSS cognivance.runner.v1
┌─────────────┐  GET /ops/sem/v1/*(bearer JWT, 只读)      ▼
│ ai-frontend │ ──────────────────────────────────▶ Runner
│ (ops-client)│                                    (连接/心跳/资源)
└─────────────┘
```

两条独立通道,**不得混用**:

- **Rust SDK(`cognivance-sem-sdk`)**:cognivance 后端 → SEM,服务对服务,每次请求/响应双端 Ed25519 签名;仅 3 个操作(submit / get / release)。
- **TS SDK(`@cognivance-sem/ops-client`)**:浏览器 → SEM ops 只读面,短签 JWT(`aud=sem-ops-read`),仅 GET,无自动重试。

## 2. 从内网源获取包

### 2.1 Rust(Kellnr)

消费侧 Cargo.toml(与主平台仓现有 `digua_*` 写法一致,**精确钉版**):

```toml
[dependencies]
sem-protocol = { version = "=0.1.0", registry = "kellnr" }
sem-sdk      = { version = "=0.1.0", registry = "kellnr" }
```

`.cargo/config.toml`(见 `sdks/rust/.cargo/config.toml` 同款):

```toml
[registries.kellnr]
index = "sparse+http://192.168.2.12:16444/api/v1/crates/"
protocol = "sparse"
[source.kellnr]
registry = "sparse+http://192.168.2.12:16444/api/v1/crates/"
```

注意:SDK 的 MSRV 是 **1.85**;`sdks/rust/Cargo.lock` 钉了若干 1.85 兼容的传递依赖(裸 `cargo update` 会破坏 MSRV,见 sdks/README「Known skeleton limitations」)。

### 2.2 npm(Verdaccio)

`.npmrc`(ai-frontend 已有同款模式):

```ini
@cognivance-sem:registry=http://192.168.2.12:14873/
```

```bash
pnpm add @cognivance-sem/ops-client
```

## 3. cognivance 后端接入(cognivance-sem-sdk)

### 3.1 接线位置(沿 D-12/审计结论的既定缝)

```text
pm-application     定义 port trait(如 SemExecutionPort),不含 SEM HTTP 类型
pm-infrastructure  用 sem-sdk 实现 port(SemSdkAdapter),对应 openai_adapter.rs 模式
ai-pm-worker       Outbox dispatch loop 调 port;重试决策在业务侧
```

SDK **不做**的事(合同硬规则):不读 Outbox、不开 SQL、不做持久重试、不解释 prompt、不托管 SEM→Cognivance 回调端点(回调收数是 cognivance 自己的 Inbox,见 D-12 §7)。

### 3.2 客户端构造

```rust
use std::sync::Arc;
use sem_sdk::{
    Ed25519RequestSigner, Ed25519ResponseVerifier, SemClient, SemClientConfig,
    StaticPeerKeys, TransportSecurity,
};

let mut peer_keys = StaticPeerKeys::new();
peer_keys.insert_base64("sem-key-v1", &sem_public_key_b64)?; // 来自密钥分发

let config = SemClientConfig {
    base_url: url::Url::parse("https://sem.internal.example")?,
    transport_security: TransportSecurity::Https { pins: vec![] }, // 无 insecure 逃生口
    request_signer: Arc::new(Ed25519RequestSigner::new(&ai_pm_private_key_b64, "ai-pm-key-v1")?),
    response_verifier: Arc::new(Ed25519ResponseVerifier::new(Arc::new(peer_keys))),
    request_timeout: std::time::Duration::from_secs(10),
    max_response_bytes: 2 * 1024 * 1024,
};
let client = SemClient::new(config)?;
```

- 私钥材料由部署侧注入(环境/密钥服务);SDK 的 `Debug` 不输出私钥。
- **公钥与 keyid**:SEM 的响应签名 keyid(当前向量口径 `sem-test-key-v1`,正式以部署为准)必须在 `StaticPeerKeys` 注册;keyid 轮换 = 同时注册新旧两把,过渡期后移除旧键。

### 3.3 三个操作的调用要点

| 操作 | 必须由调用方生成 | 语义 |
|---|---|---|
| `submit_execution` | `request_id`(幂等键)、`message_id` | 202 = SEM 落库接受,**不代表** Runner 已绑/Harness 已起 |
| `get_execution` | `request_id`、`message_id`、可选 `If-None-Match` | 只读基础设施快照;404 = SEM 不认识该 id,不是"空任务" |
| `request_release` | `request_id`、`message_id`、`release_id`、tagged `ExpectedBinding` | unbound 形态禁止携带 stop_policy;歧义结果不猜测 disposition |

同一逻辑重试必须**原样复用** `request_id`/`message_id` 与语义 body(改 body 换 key = 409 IdempotencyConflict)。

### 3.4 错误处理(12 类,`SemSdkError`)

| 变体 | 触发 | 建议动作 |
|---|---|---|
| `Configuration` | 配置非法 | 修配置,属启动期失败 |
| `Authentication` / `UnverifiedPreAuthentication` | 签名拒收 / 未签名 401·413 | 检查凭据与 keyid;后者 body 不可信,只记录状态码 |
| `Protocol` | 响应未签名/校验失败/形状非法/超限 | **fail-closed**:记录并告警,不得当作业务结果 |
| `Validation` | 签名的 400/422 | 改请求本身;原样重试必然复现 |
| `IdempotencyConflict` | 签名的 409(非 fencing) | key 撞了不同 body:换新 key 或复用原 body |
| `FencingConflict(DispatchWins{actual_binding_epoch})` | 409 BINDING_ALREADY_ESTABLISHED | 用返回的 `actual_binding_epoch` 改发 **bound** release;禁止用旧 key 重试 |
| `FencingConflict(StaleBindingEpoch)` | 412 | 读最新状态后做**新**业务决策;禁止改 epoch 复用旧 key |
| `NotFound` | 签名的 404 | 核对 execution_id 归属;按未知处理,不得虚构排队态 |
| `RateLimited` | 签名的 429 | 退避由业务/worker 决定;SDK 不自动重试 |
| `TransientService` | 签名的 5xx | 可业务级重试,**同 request_id 同 body** |
| `Transport` | 发送前失败(connect 等) | 可直接重试(请求未达) |
| `OutcomeUnknown` | 超时/中途断连 | **先 `get_execution` 对账再决策**,永远不猜 |

### 3.5 双端互备约定

- SEM 端点变更(路径/头/枚举)必须先改 `sdks/rust/crates/sem-protocol`(单一模型源)并发版,消费方跟随;禁止消费侧自建 wire 类型。
- fixtures 双向同步:SDK 测试 fixtures 来自 PR#5 协议树(见 PROVENANCE),协议变更两侧同改。

## 4. ai-frontend 前端接入(@cognivance-sem/ops-client)

### 4.1 初始化

```ts
import { createSemOpsClient } from '@cognivance-sem/ops-client';

const client = createSemOpsClient({
  baseUrl: import.meta.env.VITE_SEM_OPS_BASE,        // 如 https://sem.internal.example
  tokenProvider: () => semOpsTokenService.current(),  // 宿主自管 token 生命周期
  requestTimeoutMs: 10_000,
  maxResponseBytes: 1024 * 1024,
});
```

- **token**:audience `sem-ops-read`,scope 含 `sem-ops-read`;签发/刷新由部署的授权服务负责,SDK 只透传(不存储、不刷新、不解释)。与 cognivance `/api` 通道的 JWT **不是同一张票**,不得复用 token 存储。
- **CORS**:SEM 侧按部署白名单放行来源;前端无需额外配置。

### 4.2 读取与展示

```ts
const runners = await client.listRunners({ transportState: 'connected' });
const detail  = await client.getRunner(id);
const health  = await client.getHealth();
```

展示硬规则(D-13 §3,违反即误导运维):

1. **六维独立展示**:transport / liveness / admission / capacity / dispatch_eligibility / supervisor_state 各自渲染;不得自创单一"在线"判定。
2. `display_summary` 是 SEM 预计算的唯一汇总(online ⇔ transport=connected 且 liveness=healthy),**不隐含** admission/capacity——"在线但不可派单"是合法状态,必须同时显示。
3. `capacity=unknown`、`resource_snapshot.freshness=stale|unknown` 显示为"未知",**不得显示为 0**。
4. `active_execution_count` 是 SEM 派发计数,不得渲染为 Run/任务状态列表。

### 4.3 错误处理

所有失败抛 `SemOpsError` 子类(`SemOpsAuthError`/`Forbidden`/`NotFound`/`RateLimited`/`Server`/`Network`/`Protocol`);`SemOpsApiError` 带 `status`/`problem`/`rawBody`。SDK 不重试——401 走宿主的重新授权流程,网络错误由页面给出重试按钮(用户行为,不是 SDK 行为)。

## 5. 发布与凭据(运维)

- 发布脚本:`scripts/publish-internal.sh <rust|npm|docker|all> [--dry-run]`;目标与守则见脚本头注与 [plan.md](../../plan.md)。
- 凭据(环境变量,不入仓):`KELLNR_TOKEN`、`SEM_NPM_TOKEN`;docker 用 daemon 凭据。
- Docker:当前仓内无服务镜像(PR#1 未合入),`docker` 子命令有明确守卫;镜像命名 `<registry>/cognivance-sem/<name>:<version>`,构建/推送用 IP 形式 `192.168.2.182:8000`(本机 daemon 对域名形式 EOF),推完回打域名标签。

## 6. 版本与升级策略

- 内网发布统一版本口径:rust workspace 版本 = npm 包版本(脚本强制校验)。
- 消费方**精确钉版**(`=x.y.z`);SDK minor 仅在 wire 允许时新增字段;删字段/缩枚举 = 换 major = 换 URL 路径段。
- 公网发布(crates.io/npmjs/GHCR)**暂缓**,前置条件与触发策略见 [plan.md](../../plan.md) §2。
