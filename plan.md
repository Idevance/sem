# PLAN.md — cognivance-sem 发布路线

- 状态:**进行中 / 部分暂缓**
- 更新:2026-11-29(PR #6 SDK 骨架落地后)

## 1. 已实现:内网发布(scripts/publish-internal.sh)

| 目标 | 地址 | 凭据(环境变量) | 内容 |
|---|---|---|---|
| Kellnr | `sparse+http://192.168.2.12:16444/api/v1/crates/`(registry 名 `kellnr`) | `KELLNR_TOKEN` | `sem-protocol`、`sem-sdk`(先 protocol 后 sdk) |
| Verdaccio | `http://192.168.2.12:14873/` | `SEM_NPM_TOKEN` | `@cognivance-sem/ops-client`(版本与 rust workspace 单一口径) |
| 内部 Docker | `zhcoder-docker-registry.com:8000`(IP 192.168.2.182:8000) | daemon 凭据 | `docker/*.Dockerfile` → `cognivance-sem/<name>:<version>`;构建/推送用 IP 形式(本机 daemon 域名形式 EOF 坑),推完回打域名标签 |

安全守则:registry 必须显式,禁止回退公网;凭据只走环境变量;发布需工作区干净;`--dry-run` 全链可演练。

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
| `@cognivance-sem/ops-client` | npmjs.org | `npm publish --access public`;`files` 白名单已限定 `dist/`;provenance(`--provenance`)建议开启 |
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

1. PR #1 骨架合入 → server 实现 → `docker/` 首个 Dockerfile → `publish-internal.sh docker` 解锁;
2. PR #4/#5 评审批准 → SDK 版本升 0.2 → 内网首版正式发布;
3. §2 前置条件满足 → 落地 `publish-public.yml`(本文件届时同步更新为实施记录)。


## 4. Computer-level single-execution policy (2026-12-03)

- [x] Product invariant confirmed: multiple Computers may execute different Tasks in parallel; each stable Computer may have at most one active or infrastructure-uncertain Execution.
- [x] Full policy recorded at `docs/protocol/COMPUTER-LEVEL-SINGLE-EXECUTION-POLICY.md`.
- [x] Authority boundary and Execution Message Protocol Draft now reference the policy; this does not authorize implementation.
- [ ] Audit SEM implementation for stable Computer identity and atomic Computer-level reservation (not merely runner_id/connection-level locking).
- [ ] Audit Runner Supervisor local single-process enforcement, duplicate delivery, process-exit evidence and orphan reconciliation.
- [ ] Audit SEM restart recovery, uncertain-state quarantine, release idempotency and binding_epoch fencing.
- [ ] Reconcile AI-PM migration 0053 / `lease_client_id` semantics with SEM-selected Computer identity and current dispatch path.
- [ ] Update protocol schemas/OpenAPI and bilateral contract tests only after identity and lifecycle review.

**Non-goal:** same-Computer multi-task / multi-slot execution. ADR-SEM-26 remains historical and cannot be used to enable it.


## 5. Computer-level single-execution implementation audit (2026-12-03)

- [x] Static code audit completed: `docs/audit/computer-single-execution-2026-12-03.md`.
- [x] Confirmed current main has Platform HTTP inbox/get/release API only; Runner WSS execution engine is not wired into service runtime.
- [x] Confirmed SEM domain/persistence have no stable ComputerId or Computer-level reservation/unique guard.
- [ ] Design stable Computer enrollment identity and multi-Runner-to-Computer mapping.
- [ ] Design durable atomic one-active-or-uncertain-Execution reservation per Computer.
- [ ] Implement Runner WSS lifecycle and local Supervisor single-Harness mutual exclusion only after contract approval.
- [ ] Add cross-repo tests for same-Computer contention, different-Computer parallelism, duplicate delivery, disconnect/reconnect, process orphan, release race and SEM restart.

No implementation or migration is authorized by this audit. Same-Computer multi-slot execution is out of scope.


## 6. Computer identity and reservation design draft (2026-12-03)

- [x] Drafted technical options for stable Computer identity, Runner mapping, atomic one-slot reservation, local process mutual exclusion and recovery: `docs/architecture/computer-identity-and-single-execution-design-draft.md`.
- [x] Recommended V1: one active host-level Runner Supervisor per Computer; multiple Agent CLI/provider profiles remain selectable capabilities within that Runner.
- [ ] Confirm V1 Runner topology and Computer identity enrollment/lifecycle.
- [ ] Resolve Computer identity relationship to AI-PM `devenv.device` / `lease_client_id`.
- [ ] Review candidate SEM persistence/transaction design and failure recovery.
- [ ] Approve bilateral protocol/schema changes before implementation.
