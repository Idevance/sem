# PLAN.md — cognivance-sem 发布路线

- 状态:**进行中 / 部分暂缓**
- 更新:2026-12-04

## 1. 已实现:内网发布(scripts/publish-internal.sh)

| 目标 | 地址 | 凭据(环境变量) | 内容 |
|---|---|---|---|
| Kellnr | `sparse+http://192.168.2.12:16444/api/v1/crates/`(registry 名 `kellnr`) | `KELLNR_TOKEN` | `sem-protocol`、`sem-sdk`(先 protocol 后 sdk) |
| Verdaccio | `http://192.168.2.12:14873/` | `SEM_NPM_TOKEN` | `@cognivance-sem/ops-client`(版本与 rust workspace 单一口径) |
| 内部 Docker | `zhcoder-docker-registry.com:8000`(IP 192.168.2.182:8000) | daemon 凭据 | `docker/*.Dockerfile` → `cognivance-sem/<name>:<version>`;构建/推送用 IP 形式(本机 daemon 域名形式 EOF 坑),推完回打域名标签 |

安全守则:registry 必须显式,禁止回退公网;凭据只走环境变量;发布需工作区干净; `--dry-run` 全链可演练。

## 2. 暂缓:公网发布(GitHub Actions)——本轮不实现

目标:协议基线(PR #5)与 D-12 SDK 设计(PR #4)获批、PR #1 服务骨架合入、SDK 版本稳定(≥0.2)之后,把 SDK 发布到公网,供无内网访问的外部消费者使用。

### 2.1 前置条件(全部满足才可开工)

1. **协议批准**:six-event 基线 + D-04 签名 profile 获正式批准(当前 Draft;公网发布意味着对外承诺 wire 兼容,Draft 不可出公网)。
2. **semver 承诺**:SDK 版本与 API major 一一对应(D-12 §8);公网包不再接受无迁移的字段删除。
3. **双源策略拍板**:内网 Kellnr/Verdaccio 与公网源的版本对齐规则(建议:内网为主、公网同步发同版本号;不允许公网独有版本)。
4. **秘钥入 GitHub**:repo secrets 配置 `CRATES_IO_TOKEN`(crates.io)、`NPMJS_TOKEN`(npmjs,`@cognivance-sem` scope 需先在 npmjs 创建 org 或改公网包名)、GitHub Token 自带 `packages:write` 足够推 GHCR。
5. **发布触发策略**:仅 git tag(`sdk-rust-vX.Y.Z` / `sdk-ts-vX.Y.Z` / `docker-vX.Y.Z`)触发,禁止分支直发;tag 即承诺。

### 2.2 公网目标与工作流草图(未实现,届时新建 `.github/workflows/publish-public.yml`)

| 产物 | 公网源 | 工作流要点 |
|---|---|---|
| `cognivance-sem-protocol` / `cognivance-sem-sdk`(crates.io 包名,与内网包名一致,2026-11-29 Cognivance 品牌统一) | crates.io | `cargo publish -p … --token $CRATES_IO_TOKEN`;先 protocol 后 sdk;crates.io 不接受重复版本 → tag 幂等性靠 `cargo-owner` 校验 |
| `@cognivance-sem/ops-client` | npmjs.org | `npm publish --access public`; `files` 白名单已限定 `dist/`;provenance(`--provenance`)建议开启 |
| `ghcr.io/luqizheng/smarm-sem/<name>:<version>` | GHCR | 服务镜像出现后才可做;buildx 多平台(amd64+arm64)、SBOM、按 tag 只读 |

工作流骨架(示意,不落地):

```yaml
# .github/workflows/publish-public.yml  (暂缓,勿创建)
# on:
#   push:
#     tags: ["sdk-rust-v*", "sdk-ts-v*", "docker-v*"]
# jobs: 每产物一 job → 先在内部源同版本已在场(assert)→ 公网 publish
```

### 2.3 显式非目标(暂缓期间)

- 不向公网发布 Draft 协议基线对应的任何包;
- 不做公网 Docker 镜像(服务端实现未落地);
- 不做双源漂移检测之外的对账自动化。

## 3. 里程碑顺序

> 2026-12-04 记录：Computer Identity & Enrollment V1（SEM Service Identity Key、
> ComputerId 签发、一次性注册码、Runner 注册/认证/轮换/丢钥恢复、身份审计）
> 已在 `feat/computer-identity-enrollment-v1` 分支实现并通过本地全量测试
> （真 PostgreSQL 集成 + fmt + clippy）；尚未通过独立安全审查，不构成任何
> 发布承诺。详见 docs/architecture/computer-identity-enrollment-v1-implementation-design.md。

1. PR #1 骨架合入 → server 实现 → `docker/` 首个 Dockerfile → `publish-internal.sh docker` 解锁;
2. PR #4/#5 评审批准 → SDK 版本升 0.2 → 内网首版正式发布;
3. §2 前置条件满足 → 落地 `publish-public.yml`(本文件届时同步更新为实施记录)。

## 4. SEM 2.0 Roadmap（候选事项，尚未承诺）

本节记录明确推迟到 SEM 2.0 再评估的能力。列入 Roadmap 不代表已经批准设计或实现，也不构成 SEM 1.x 的依赖。

### 4.1 Runner 通信传输升级评估：WSS 持久双向连接

- **状态**：Deferred to 2.0 / Evaluation only。
- **决策**：SEM 1.x 不以 WSS 持久连接作为交付前提；不为此引入 Runner WSS 服务端、长连接会话管理或相关运行时基础设施。
- **2.0 评估目标**：重新评估 SEM ↔ Runner Supervisor 是否需要由当前 1.x 采用的通信机制升级为 WSS（WebSocket Secure）持久双向连接。
- **评估内容**：
  1. 对比 WSS、HTTPS 短请求/轮询及 HTTP 长轮询在任务下发延迟、双向控制、断线恢复、代理/防火墙穿透和运维复杂度方面的差异；
  2. 评估连接认证、Computer/Runner 身份绑定、密钥轮换、重连与重复投递、消息幂等、fencing 和进程退出证据的完整性；
  3. 评估 Windows Desktop Runner 与 Linux Runner 的连接生命周期、后台运行和网络切换行为；
  4. 只有在明确收益、协议边界和迁移兼容策略后，才决定是否采用 WSS。
- **边界**：无论采用何种传输方式，Computer-level single-execution、身份认证、执行 fencing、断线后状态不确定性处理和进程退出证据要求均独立成立，不能依赖 WSS 本身保证。
- **启动条件**：SEM 1.x 的核心执行生命周期和 Runner 通信路径已有可运行基线，并积累足够的实际运行数据后，再启动 2.0 评估。

