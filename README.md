# cognivance-sem

> **Cognivance SEM** — Server Execution Management。
> *Intelligence that moves ideas forward. — 让智能推动构想走向实现。*
>
> Cognivance 生态：主平台 **Cognivance**（`luqizheng/ai-pm`）· 执行管理 **cognivance-sem**（本仓库，
> GitHub 仓库名暂为 `luqizheng/smark-sem`，2026-11-29 项目更名）· 制品服务 **cognivance-artifact-service**
> （`luqizheng/smark-artifact-service`）。

Standalone Server Execution Management (SEM) service for the Cognivance platform.

## Repository boundary

This repository owns the execution infrastructure:

- Runner enrollment, connection and authentication at the SEM edge
- Runner control protocol and transport
- Infrastructure-only execution dispatch and resource admission
- Runtime-control coordination and authenticated Runner process observations
- SEM-local persistence and recovery
- Platform–SEM integration contracts, the supported Rust SDK and SEM architecture documentation

The Cognivance Platform remains authoritative for Project, Task, Run/business execution state, approvals, HIR/Barrier, business commands, business results and audit state. SEM is an execution-message transport and runtime manager: it routes opaque prompts, coordinates Runner runtime commands, records Runner-reported infrastructure observations and releases SEM-side reservations when instructed by Cognivance. Runner Supervisor owns local Harness process start/stop and OS process identity. SEM must not connect to or share the Platform PostgreSQL database, mirror business state, or interpret prompt content.

## Integration

- Cognivance's durable Outbox worker calls SEM through the **Rust SDK provided and versioned by cognivance-sem**. Cognivance owns Outbox persistence, business authorization and durable retry scheduling; the SDK owns typed SEM API calls, transport/authentication primitives and protocol compatibility.
- Cognivance → SEM uses the versioned HTTP/HTTPS service contract over the company private network. HTTP is permitted only on the restricted internal network; HTTPS supports enterprise CA or explicitly pinned self-signed certificates. Certificate verification must never be disabled.
- SEM → Cognivance reports infrastructure delivery, process and cleanup facts through an Cognivance-owned callback endpoint. SEM owns the event schema and shared conformance fixtures; Cognivance owns callback authentication, Inbox transaction, Run observation and ACK-after-commit.
- SEM ↔ Runner transport is governed by the versioned Runner protocol. Persistent WSS (WebSocket Secure) is deferred to the SEM 2.0 roadmap for evaluation; it is not a SEM 1.x implementation prerequisite. See [SEM 2.0 Roadmap](plan.md#4-sem-20-roadmap-candidate-items-not-committed).
- Harness → Cognivance MCP for all project/task context, business state transitions and business results. SEM does not provide business context or call business Claim/Lease/Task/HIR/Barrier APIs.

No distributed transaction and no shared database. Cross-service delivery is at-least-once, idempotent and reconciled. The SDK does not poll or own the Cognivance Outbox and does not make business retry decisions.

## Current status

**Architecture migration in progress. No production SEM implementation is declared complete.**

SEM-02E–02J and the original V1 domain/state/security/recovery designs are historical source-audit material; they are not implementation contracts. The active review baseline is indexed in [SEM Architecture README](docs/architecture/server-execution-management/README.md) and tracked by the [Bilateral Documentation Completion Register](docs/architecture/SEM-DOCUMENTATION-COMPLETION-REGISTER.md). Start with the [authority-boundary model](docs/architecture/SEM-AUTHORITY-BOUNDARY-AND-EXECUTION-MESSAGE-MODEL.md), [D-05 lifecycle and crash-consistency draft](docs/architecture/server-execution-management/lifecycle-state-machines-and-crash-consistency-draft.md), [SEM SDK and Consumer Integration Contract](docs/architecture/sem-sdk-and-consumer-integration-contract-draft.md), [draft SEM SDK public API](docs/architecture/sem-sdk-public-api-design-draft.md), [SDK source compatibility audit](docs/architecture/sem-sdk-source-compatibility-audit.md), [replacement execution-message protocol draft](docs/protocol/PLATFORM-SEM-EXECUTION-MESSAGE-PROTOCOL-DRAFT.md), and [identity/lifecycle/fencing/delivery contract draft](docs/protocol/EXECUTION-IDENTITY-LIFECYCLE-FENCING-DELIVERY-CONTRACT-DRAFT.md). Platform-owned code and migrations remain in luqizheng/ai-pm.

## Confirmed operating constraints

- Runner supervision defaults to unattended; supervised mode is opt-in.
- Runner CPU, memory and workspace-volume telemetry informs SEM capacity admission and concurrency.
- Workspace/worktree backups are not required; durable process registry and execution evidence are operational state, not workspace backup.
- Each repository has one authoritative Git `origin`.
- RabbitMQ exists as a separate single-instance service without clustering. SEM correctness must not depend on it; any future use is limited to optional non-authoritative wake-up/notification acceleration.

## Implementation status

- Rust modular-monolith skeleton: [Draft PR #1](https://github.com/luqizheng/smark-sem/pull/1); Format, Test and Clippy pass on the current head.
- The skeleton exposes only liveness and does not yet connect to Platform or SEM PostgreSQL.
- No production Runner transport, service authentication, dispatch, process supervision or persistence implementation exists yet.
- SDK skeletons (Draft; consumer code only, no SEM service implementation):
  - `sdks/rust` — `cognivance-sem-protocol` wire models + `cognivance-sem-sdk` (Platform→SEM signed client, D-12 design on PR #4) for the Cognivance backend.
  - `sdks/typescript/ops-client` — `@cognivance-sem/ops-client` (frontend SDK for the read-only SEM ops surface; D-13/D-14 designs).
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

**Security review gate:** The protocol and companion contract drafts cover delegated Harness identity, a proposed Runner-bound bootstrap, independent Cognivance authorization-generation vs SEM binding-epoch fencing, uncertain-Runner quarantine, idempotent lifecycle messaging, and the distinction between delivery submission and Task completion. These are review requirements, not implemented features.
