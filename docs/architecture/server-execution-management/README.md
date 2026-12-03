# Server Execution Management (SEM) — Architecture Review Baseline

> **Status: Architecture convergence in progress — documentation only.** This directory is the SEM architecture source of truth in `luqizheng/smark-sem`. No implementation, database migration, runtime configuration change, Phase 0 or merge is authorized by these drafts.

## 1. Current architecture direction

SEM is an independently deployable infrastructure service in the Cognivance dependency stack. It transports opaque execution messages and manages Runner/Harness runtime infrastructure. It does **not** own or interpret Cognivance business workflows.

- Cognivance owns Project, Task, business Run/attempt, business authorization, Task transitions, review/acceptance, and the decision that a runtime is no longer needed.
- SEM owns its execution delivery ledger, Runner registration/connectivity, capability and supervision metadata, resource telemetry/reservations, binding epochs, and infrastructure delivery/release observations.
- Runner Supervisor owns local Harness process launch, process identity, stop/termination and positive process-exit observation.
- Harness obtains business context and performs business operations directly through Platform MCP. Harness must not obtain Task context or mutate Task state through SEM.
- SEM treats prompt/body and Cognivance authorization bootstrap material as opaque bytes. It may enforce transport/routing/size/encryption/retention constraints but must not parse business meaning or turn business payload fields into dispatch authority.
- **cognivance-sem provides and owns the supported SEM SDK; Cognivance consumes that SDK.** Cognivance must not maintain a parallel SEM HTTP client or duplicate protocol/authentication/retry models.

## 2. Ownership boundary

| Concern | Authority |
|---|---|
| Task / Requirement / Project / approval / acceptance / HIR / business audit | Cognivance |
| Business Run/attempt and authorization_generation | Cognivance |
| SEM execution_id, delivery/release ledger and binding_epoch | SEM |
| Runner registration, capability, supervision mode and resource telemetry | SEM |
| Local process identity, process start/exit evidence and local stop lifecycle | Runner Supervisor |
| Harness Task context, progress and result submission | Platform MCP |
| SEM API, wire schemas, SDK source/releases and compatibility | cognivance-sem |
| Platform Outbox, callback ingress, Inbox transaction and business mapping | Cognivance |
| Prompt/body business meaning | Opaque to SEM |

SEM must not connect to or share the Cognivance PostgreSQL database. SEM has its own database for infrastructure facts only. No Task, Requirement, approval, HIR, Barrier or business Run state is mirrored into SEM.

## 3. Confirmed deployment and operating constraints

- Cognivance ↔ SEM: versioned HTTP or HTTPS service contract over the company private network; HTTPS is optional and supports enterprise CA or explicitly trusted self-signed certificates. No public internet ingress. Durable Outbox/Inbox and idempotent reconciliation remain mandatory.
- Platform↔SEM message schemas are transport-independent. HTTPS clients must validate an explicitly configured trust chain or certificate/public-key pin; self-signed certificates are supported, but disabling verification is not.
- HTTP is allowed only on a restricted internal network and has no wire confidentiality; authentication, request integrity, replay defense and audit remain mandatory. Sensitive fields requiring confidentiality need HTTPS or application-layer protection.
- Runner registration and WSS accept enterprise CA or explicitly pinned self-signed server certificates. Certificate lifecycle and trust distribution are D-09 requirements.
- Cognivance's Outbox worker calls SEM through the cognivance-sem-owned Rust SDK; the SDK does not own/poll the Outbox or make business retry decisions.
- SEM → Cognivance infrastructure events use an Cognivance-owned callback endpoint. SEM owns the event schema and conformance fixtures; Cognivance owns callback ingress, durable Inbox transaction and ACK-after-commit.
- Runner ↔ SEM: authenticated persistent WSS connection for delivery and infrastructure observations.
- The two services use independent databases; no cross-database transaction is assumed.
- Platform Outbox has one authoritative consumer in Cognivance. SEM does not consume the Platform database directly.
- RabbitMQ already exists as a separate single-instance service without clustering. It is not a required authority or correctness dependency for SEM; it may only be considered later for non-authoritative wake-up/notification acceleration.
- Runner supervision defaults to **unattended**. A supervised mode is optional and must be explicit.
- Runner reports CPU, memory and workspace-volume capacity/availability; SEM uses fresh telemetry plus its own reservations for admission/concurrency.
- Workspace/worktree backup is not required. Process registry and durable execution evidence are operational state, not workspace backups.
- Each repository has one authoritative Git `origin`.
- SEM must not infer process exit from heartbeat loss, WSS disconnect, timeout, missing workspace or command receipt.

## 4. Normative review documents

0. [Bilateral Documentation Completion Register](../SEM-DOCUMENTATION-COMPLETION-REGISTER.md) — authoritative development gate, P0/P1 decision register and readiness checklist.

These documents are the active design-review set. They are still drafts and must be reconciled before implementation.

1. [SEM Authority Boundary and Execution Message Model](../SEM-AUTHORITY-BOUNDARY-AND-EXECUTION-MESSAGE-MODEL.md) — service responsibility and opaque business payload boundary.
1.1. [SEM SDK and Consumer Integration Contract](../sem-sdk-and-consumer-integration-contract-draft.md) — SEM-owned SDK, Cognivance consumption, transport, retries, versioning and callback boundary.
1.1.1. [D-12 SEM SDK Public API Design](../sem-sdk-public-api-design-draft.md) — proposed three-operation Rust client, typed errors, signing, idempotency, conditional reads, release fencing and acceptance criteria.
1.1.2. [SEM SDK Source Compatibility Audit](../sem-sdk-source-compatibility-audit.md) — source-verified workspace/runtime/HTTP/TLS/registry findings.
1.2. [Runner Enrollment and Cryptographic Identity Draft](../runner-enrollment-and-cryptographic-identity-draft.md) — Runner proof of possession, Cognivance trust record and WSS identity.
1.3. [Delegated Harness Grant and Credential Broker Draft](../delegated-harness-grant-and-credential-broker-draft.md) — exact attempt grant, one-time bootstrap, short-lived MCP token and local broker.
1.4. [Runner Host Isolation and Permanent-Loss Recovery Draft](../runner-host-isolation-and-permanent-loss-recovery-draft.md) — Linux-only V1 process containment using host systemd + cgroup v2; permanent host loss uses visible alerting, quarantine and auditable on-site operator intervention (no cloud/BMC integration).
2. [Platform–SEM Execution Message Protocol Draft](../../protocol/PLATFORM-SEM-EXECUTION-MESSAGE-PROTOCOL-DRAFT.md) — bilateral message directions, envelopes, delivery and release.
2.1. [Runner–SEM WebSocket Protocol and Dispatch Contract Draft](../../protocol/RUNNER-SEM-WSS-PROTOCOL-DRAFT.md) — WSS authentication, heartbeat, resource telemetry, delivery ACK, reconnect/replay and dispatch readiness.
2.2. [Platform–SEM OpenAPI 3.1 Draft](../../protocol/openapi/platform-sem-v1-draft.yaml) — initial HTTP endpoint contract.
2.3. [Platform–SEM JSON Schema](../../protocol/json-schema/platform-sem-v1.schema.yaml) and [Runner–SEM WSS JSON Schema](../../protocol/json-schema/runner-sem-v1.schema.yaml), [Runner–SEM handshake JSON Schema](../../protocol/json-schema/runner-sem-handshake-v1.schema.yaml) — initial message validation baselines; cursor domains are explicitly separated between WSS transport, Runner journal and SEM per-execution event stream.
2.4. [D-04 Protocol Acceptance Matrix](../../protocol/D04-PROTOCOL-ACCEPTANCE-MATRIX.md) — bilateral positive, negative, replay and failure-path acceptance cases.
2.5. [D-04 Independent Protocol Review](../../protocol/D04-INDEPENDENT-PROTOCOL-REVIEW.md) — current contract audit and P0/P1 closure requirements; disposition: Changes Required.
3. [Lifecycle State Machines and Crash Consistency Draft](./lifecycle-state-machines-and-crash-consistency-draft.md) — D-05 source-aligned Task/Run mapping, normative SEM/Runner transition tables, uncertainty recovery, crash consistency and 102-case acceptance matrix and Linux systemd 250+ / cgroup v2 process-owner profile with durable unit-retention and launch-tombstone rules.
3.1. [D-05 Independent Architecture Audit](./d05-independent-architecture-audit.md) — source compatibility and adversarial review of process creation, release/start races, exit evidence and recovery; disposition: Changes Required.
3.2. [D-05 Linux Launch, Release and Exit-Proof Addendum](./d05-linux-launch-release-exit-proof-addendum.md) — challenge contract for systemd/cgroup crash consistency, lost D-Bus replies, release races and durable exit evidence; P0 remains open pending Linux failure-injection.
3.3. [Linux systemd Integration and Failure-Injection Test Plan](./linux-systemd-integration-test-plan.md) — required real-host test profile, deterministic crash/race injection, evidence artifacts and ratification gates.
4. [Execution Identity, Lifecycle, Fencing and Delivery Contract Draft](../../protocol/EXECUTION-IDENTITY-LIFECYCLE-FENCING-DELIVERY-CONTRACT-DRAFT.md) — delegated Harness identity, three lifecycles, process fencing and Git evidence.
5. [Consistency Review](./consistency-review.md) — source-audit findings and cross-document invariants.
6. [Code Contract Mapping](./code-contract-mapping.md) — current source responsibilities and candidate adapter boundaries.
7. [Repository Migration Record](../../migration/REPOSITORY-MIGRATION.md) — repository ownership and document migration history.

## 5. Required design packages still to close

- Runner enrollment and key trust: independently verifiable Runner identity, key rotation, revocation and recovery.
  - **Update 2026-12-04:** the V1 implementation slice (service identity key, ComputerId issuance, one-time codes, redemption, HTTP proof-of-possession, rotation, authorized recovery + audit) is implemented and integration-tested; see [computer-identity-enrollment-v1-implementation-design.md](../computer-identity-enrollment-v1-implementation-design.md). Independent security review and the WSS transport layer remain open.
- Delegated Harness credential bootstrap: ticket format, redemption endpoint, credential broker IPC, token storage, expiry and revocation.
- Complete wire contract: canonical OpenAPI/JSON Schema, all request/event/ack/error envelopes, version negotiation and compatibility. Initial Draft schemas exist; D-04 remains open pending complete payloads, security/canonicalization decisions, validation and cross-repository contract fixtures.
- SDK contract and release engineering: public API proposal exists; final ratification, async/runtime/TLS proof, distribution, semver policy, support window and bilateral CI remain open.
- Lifecycle and recovery: durable state machines, duplicate/out-of-order messages, process start/exit, uncertain Runner quarantine, release/start races and host isolation.
- Resource admission: telemetry freshness, reservations, concurrency model, disk pressure and starvation/fairness policy.
- Git delivery: execution-scoped ref, credential provisioning, verification, cleanup and trust boundaries.
- Operations: deployment topology, secrets, network isolation, service identity/authentication, health/readiness, observability, retention, disaster recovery and operator procedures.
- Implementation plan: repo ownership, module/port boundaries, dependency graph, ordered milestones and measurable acceptance tests.

## 6. Historical documents

Older SEM-02E–02J, V1 domain/state/security/recovery/runbook/testing and Protocol V1 documents describe a superseded Platform Claim/Lease/Task/HIR/Barrier control-plane model. They are retained for audit and migration traceability only. Each historical document is marked accordingly; none is an implementation source. When a historical statement conflicts with the active review documents above, the active authority-boundary direction governs.

## 7. Development gate

Development may begin only after:
- all required design packages above are complete;
- Cognivance and SEM contracts are reviewed together and have no unresolved ownership or wire-level contradictions;
- security and failure-recovery invariants have explicit acceptance tests;
- SDK public API, release/version compatibility and bilateral consumer CI are approved;
- implementation sequence, rollback/forward-recovery strategy and operational readiness criteria are approved;
- the user explicitly authorizes the implementation phase.

Until then, work remains documentation and architecture review only.
