# Idevance SEM

> **Idevance SEM** — Server Execution Management。
> *Intelligence that moves ideas forward. — 让智能推动构想走向实现。*
>
> Idevance 产品体系：主产品 **Idevance**；五个 Project 分别为 AI-PM（`Idevance/ai-pm`）、SEM（本仓库 `Idevance/sem`）、Runner（`Idevance/window-runner` / `Idevance/linux-runner`）、Artifact（`Idevance/artifact-service`）和 LMMS（`Idevance/infra`）。

Standalone Server Execution Management (SEM) service for the Idevance platform.

## Central Idevance Protocol Registry

Cross-repository communication contracts are indexed in the [Idevance Protocol Registry](https://github.com/Idevance/dev-ai-om/tree/main/protocol). Before implementing or changing an integration, consult the [Protocol Catalog](https://github.com/Idevance/dev-ai-om/blob/main/protocol/catalog/README.md), use its Protocol ID, and follow the repository's AGENTS.md protocol-first rule. Local OpenAPI/schema files remain linked implementation artifacts; the central registry records the bilateral behavioral contract and lifecycle.

## Repository boundary

This repository owns the execution infrastructure:

- Runner enrollment, connection and authentication at the SEM edge
- Runner control protocol and transport
- Infrastructure-only execution dispatch and resource admission
- Runtime-control coordination and authenticated Runner process observations
- SEM-local persistence and recovery
- Platform–SEM integration contracts, the supported Rust SDK and SEM architecture documentation

The Idevance Platform remains authoritative for Project, Task, Run/business execution state, approvals, HIR/Barrier, business commands, business results and audit state. SEM is an execution-message transport and runtime manager: it routes opaque prompts, coordinates Runner runtime commands, records Runner-reported infrastructure observations and releases SEM-side reservations when instructed by Idevance. Runner Supervisor owns local Harness process start/stop and OS process identity. SEM must not connect to or share the Platform PostgreSQL database, mirror business state, or interpret prompt content.

## Integration

- Idevance's durable Outbox worker calls SEM through the **Rust SDK provided and versioned by the SEM Project**. Idevance owns Outbox persistence, business authorization and durable retry scheduling; the SDK owns typed SEM API calls, transport/authentication primitives and protocol compatibility.
- Idevance → SEM uses the versioned HTTP/HTTPS service contract over the company private network. HTTP is permitted only on the restricted internal network; HTTPS supports enterprise CA or explicitly pinned self-signed certificates. Certificate verification must never be disabled.
- SEM → Idevance reports infrastructure delivery, process and cleanup facts through an Idevance-owned callback endpoint. SEM owns the event schema and shared conformance fixtures; Idevance owns callback authentication, Inbox transaction, Run observation and ACK-after-commit.
- SEM ↔ Runner transport is governed by the versioned Runner protocol. Persistent WSS (WebSocket Secure) is deferred to the SEM 2.0 roadmap for evaluation; it is not a SEM 1.x implementation prerequisite. See [SEM 2.0 Roadmap](plan.md#4-sem-20-roadmap-candidate-items-not-committed).
- Harness → Idevance MCP for all project/task context, business state transitions and business results. SEM does not provide business context or call business Claim/Lease/Task/HIR/Barrier APIs.

No distributed transaction and no shared database. Cross-service delivery is at-least-once, idempotent and reconciled. The SDK does not poll or own the Idevance Outbox and does not make business retry decisions.

## Current status

**Architecture migration in progress. No production SEM implementation is declared complete.**

SEM-02E–02J and the original V1 domain/state/security/recovery designs are historical source-audit material; they are not implementation contracts. The active review baseline is indexed in [SEM Architecture README](docs/architecture/server-execution-management/README.md) and tracked by the [Bilateral Documentation Completion Register](docs/architecture/SEM-DOCUMENTATION-COMPLETION-REGISTER.md). Start with the [authority-boundary model](docs/architecture/SEM-AUTHORITY-BOUNDARY-AND-EXECUTION-MESSAGE-MODEL.md), [D-05 lifecycle and crash-consistency draft](docs/architecture/server-execution-management/lifecycle-state-machines-and-crash-consistency-draft.md), [SEM SDK and Consumer Integration Contract](docs/architecture/sem-sdk-and-consumer-integration-contract-draft.md), [draft SEM SDK public API](docs/architecture/sem-sdk-public-api-design-draft.md), [SDK source compatibility audit](docs/architecture/sem-sdk-source-compatibility-audit.md), [replacement execution-message protocol draft](docs/protocol/PLATFORM-SEM-EXECUTION-MESSAGE-PROTOCOL-DRAFT.md), and [identity/lifecycle/fencing/delivery contract draft](docs/protocol/EXECUTION-IDENTITY-LIFECYCLE-FENCING-DELIVERY-CONTRACT-DRAFT.md). Platform-owned code and migrations remain in Idevance/ai-pm.

## Confirmed operating constraints

- Runner supervision defaults to unattended; supervised mode is opt-in.
- Runner CPU, memory and workspace-volume telemetry informs SEM capacity admission and concurrency.
- Workspace/worktree backups are not required; durable process registry and execution evidence are operational state, not workspace backup.
- Each repository has one authoritative Git `origin`.
- RabbitMQ exists as a separate single-instance service without clustering. SEM correctness must not depend on it; any future use is limited to optional non-authoritative wake-up/notification acceleration.

## Implementation status

**已实现 + 已测试（real-PostgreSQL 集成测试）但尚未通过独立安全审查；均非生产安全声明。**

- Platform↔SEM 执行通道：`/internal/sem/v1` 三端点（Inbox 幂等受理 / 快照 ETag / release fencing），D-04 RFC 9421+9530 双向签名（SDK `idevance-sem-sdk`）。
- **Runner 身份通道 `/internal/runner/v1`（2026-12-04，V1）**：SEM Service Identity Key（首启自动生成 + 文件持久化 + fail-closed）、SEM 签发不可变 ComputerId、一次性注册码（`ComputerId + RandomCode`，256-bit，只存 SHA-256 verifier）、Runner 本机密钥 + 首次注册原子兑换、challenge-response proof-of-possession（Ed25519 + RFC 8785 JCS，domain separation）、在线密钥轮换（旧钥证明、原子切换、并发恰一）、管理员授权身份丢失处理（Runner revoke + 同 Computer B-same 重新注册；旧 recover-key mutation path 已移除）。实现与验收矩阵见 [computer-identity-enrollment-v1-implementation-design](docs/architecture/computer-identity-enrollment-v1-implementation-design.md)；wire 契约见 [runner-identity-v1 OpenAPI](docs/protocol/openapi/runner-identity-v1-draft.yaml) 与 [JSON Schema](docs/protocol/json-schema/runner-identity-v1.schema.yaml)。
- Runner 通道传输门禁：`SEM_RUNNER_CHANNEL_MODE` 默认 `disabled`（fail-closed）；`https` 模式要求前置 TLS 终结；V1 无进程内 TLS 终结（已知限制）。注册码不得经明文 HTTP。**传输安全（HTTPS / TLS / 前置 TLS Ingress）的实现延期至 SEM 2.0 之后（AGENTS.md 规则 2）**；在此之前 `https` 模式只是「声明 + 令牌门禁」，未做部署验证。
- 运行时角色边界（迁移 0005）：升级时自动把既有 `sem_app` 授权收敛为精确边界——业务表恰 S/I/U/D、审计表恰 S/I、**迁移账本对运行时角色与 PUBLIC 严格只读（恰 SELECT）**、PUBLIC 的写权限（含 grant option 与列级授权）一律清除；集群级不可修复状态 fail-closed 并给出 remediation；库内断言 `sem_verify_runtime_role_boundary` 按**有效权限**（直接授权 ∪ PUBLIC ∪ 成员继承面）逐项验证，可经 `sem-server admin identity runtime-role verify` 独立调用；`SEM_MIGRATE_ON_START=false` + `SEM_RUNTIME_ROLE_POLICY=restricted` 是生产启动组合（迁移与运行时角色分离）。最小权限模型与升级预检见设计文档 §10.2/§10.3。
- Runner 通道 authority 边界：通道启用时必须配置 `SEM_RUNNER_PUBLIC_AUTHORITY`（canonical `host[:port]`）；签名 transcript 的 authority 只来自该配置，请求 `Host` 必须与之逐字节相同（否则 `400 AUTHORITY_MISMATCH`），服务端不做任何归一化，也不读取 forwarded-host 头。
- SEM Service Identity Key 信任锚：`sem-server admin identity service-key show` 导出公钥与 SHA-256 指纹（不输出私钥）；`service-key generate --out <path>` 为轮换生成新钥且绝不覆盖既有文件；`SEM_SERVICE_KEY_MUST_EXIST=true` 时文件缺失即 fail-closed。首次部署 / 重新部署 / 轮换流程见 [信任锚 Runbook](docs/integration/runner-identity-trust-bootstrap-runbook.md)（轮换的信任集部分为设计）。
- 未实现（明确非目标/Roadmap）：WSS 持久连接与 Runner 调度派发（SEM 2.0 评估）、Computer-level execution slot、远程管理员认证、Runner 客户端（属 Runner 仓库）。
- SDK skeletons (Draft; consumer code only):
  - `sdks/rust` — `idevance-sem-protocol` wire models + `idevance-sem-sdk` (Platform→SEM signed client) for the Idevance backend.
  - `sdks/typescript/ops-client` — `@cognivance-sem/ops-client` (existing TypeScript package scope retained pending a separate compatibility review; frontend SDK for the read-only SEM ops surface).
  - See [sdks/README.md](sdks/README.md) for scope, fixture provenance and known skeleton limitations.

## Repository structure

- docs/architecture/ — SEM architecture, contracts, audit, decisions
- docs/migration/ — repository-boundary migration record
- docs/protocol/ — [Platform–SEM–Runner Protocol V1](docs/protocol/PLATFORM-SEM-RUNNER-PROTOCOL-V1.md); OpenAPI/JSON-Schema drafts (including the ops read surface draft); active replacement Platform–SEM message protocol and execution identity/lifecycle/fencing/delivery contract drafts
- sdks/ — Draft SDK packages (Rust workspace + TypeScript ops client); see [sdks/README.md](sdks/README.md)
- docs/integration/ — consumer integration guide ([SEM SDK 集成指南](docs/integration/sem-sdks-integration-guide.md))
- scripts/ — CI validators and [internal publishing](scripts/publish-internal.sh) (Kellnr / Verdaccio / internal docker registry; public publishing is planned in [plan.md](plan.md), not implemented)
- src/ — SEM modular-monolith implementation (not yet migrated/created)
- tests/ — SEM unit, integration, contract, and concurrency tests

## Non-goals

- No Platform database access from SEM
- No duplicate authority for Run/Lease/Generation/HIR
- No Runner-side Platform MCP claim/command polling control plane
- No Redis/Kafka/RabbitMQ requirement for execution safety
- No Workspace backup; workspaces are disposable/rebuildable and are not process-exit evidence

## Development policy

Architecture and transaction contracts must be reviewed before implementation. The initial service should be a modular monolith, not a fleet of microservices.

**Security review gate:** The protocol and companion contract drafts cover delegated Harness identity, a proposed Runner-bound bootstrap, independent Idevance authorization-generation vs SEM binding-epoch fencing, uncertain-Runner quarantine, idempotent lifecycle messaging, and the distinction between delivery submission and Task completion. These are review requirements, not implemented features.


## Owner-directed V1 target — concurrent Runs per Computer (2026-12-16)

The Owner selected multiple independent Task/Run executions concurrently on one Computer, subject to resource-aware admission and atomic reservations. See [DEV-DECISION-008](https://github.com/Idevance/dev-ai-om/blob/main/docs/dev/decisions/DEV-DECISION-008-multi-task-parallel-execution.md) and [ADR-SEM-26 Owner reaffirmation](https://github.com/Idevance/ai-pm/blob/master/docs/architecture/server-execution-management/adr-sem-26-owner-reaffirmation-multi-run-2026-12-16.md).

The current central HTTP V1 protocol is still Draft. Its former single-slot exclusion has been removed in the central draft, and an owner-directed amendment now records the logical requirements. SEM provider-owned work remains: define/reconcile HTTP resource telemetry and atomic per-Run+Generation reservation semantics, fairness/default profiles/thresholds, and conformance tests. This README records the target only; it does not claim provider implementation or protocol ratification is complete.
