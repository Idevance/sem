# SEM / AI-PM Bilateral Documentation Completion Register

- Status: **OPEN — architecture and contract design is not yet complete**.
- Review date: 2026-11-25.
- Scope: `luqizheng/smark-sem` and its upstream consumer `luqizheng/ai-pm`.
- This register is the single checklist for reaching a development-ready documentation baseline.
- No implementation, migration, runtime configuration, Phase 0 or PR merge is authorized by this register.

## 1. Development gate

Implementation is prohibited until every P0 item is resolved in normative documents, both repositories reference the same contract versions, and the user explicitly authorizes development.

"Document exists" is not completion. A document is complete only when:
1. it has a named authority/owner and normative status;
2. all normative terms, identifiers, states and error outcomes are defined;
3. all request/response/event schemas are exact and versioned;
4. retry, duplicate, timeout, restart, crash and uncertain outcomes are specified;
5. security and authorization checks are explicit and testable;
6. cross-document and cross-repository references are consistent;
7. acceptance tests cover normal, adversarial and recovery paths.

## 2. Fixed architecture invariants

These are the current user-confirmed constraints and must not be reopened casually:

- SEM is a separate service/repository and a downstream dependency consumed by AI-PM.
- SEM is an infrastructure message transport/runtime manager, not an AI-PM business orchestrator.
- Business payloads (including prompt/body) are opaque to SEM.
- AI-PM owns Project, Requirement, Task, business Run/attempt, authorization, Task transitions, review/acceptance and the decision to release a runtime.
- Harness gets Task context and performs business operations only through AI-PM MCP.
- SEM owns its execution/delivery/release ledger, Runner connectivity/registration metadata, resource telemetry/reservations and binding_epoch.
- Runner Supervisor owns local Harness process start/stop, process identity and positive process-exit evidence.
- AI-PM and SEM use independent databases; SEM has no AI-PM DB access.
- AI-PM→SEM is a versioned internal HTTP/HTTPS contract over the company private network, with durable Outbox/Inbox and idempotent reconciliation; HTTPS is optional in V1 and supports enterprise CA or self-signed certificates. No public internet ingress is provided. Runner↔SEM remains authenticated WSS with the same internal certificate trust options.
- AI-PM→SEM uses the cognivance-sem-owned, versioned Rust SDK over the versioned HTTP/HTTPS API; AI-PM owns durable Outbox/Inbox and retry scheduling. Runner↔SEM is authenticated WSS.
- SEM→AI-PM infrastructure events use an AI-PM-owned callback endpoint; cognivance-sem owns event schemas/fixtures, while AI-PM owns callback ingress, Inbox transaction and ACK-after-commit.
- No cross-database transaction; delivery is at-least-once, idempotent and reconciled.
- Runner default supervision is unattended; supervised mode is explicit.
- Runner CPU/memory/workspace-volume telemetry informs SEM admission/concurrency.
- Workspace backup is not required; process registry/evidence are operational state, not workspace backup.
- Each repository has one authoritative Git origin.
- Existing RabbitMQ is a separate non-clustered singleton; it is not an authority or correctness dependency. Optional wake-up use requires a separate decision.

## 3. Required normative document set

| Package | Required content | Current status |
|---|---|---|
| Architecture authority | service responsibilities, data ownership, trust boundaries, forbidden dependencies | Draft exists; needs final ratification |
| Deployment topology | process placement, network zones, ports, TLS, secrets, storage, HA assumptions | Incomplete |
| Runner identity/enrollment | device enrollment, key possession, attestation, planned rotation, revocation, re-enrollment | **V1 enrollment/authentication/rotation implemented and tested; lifecycle invalidation remains design-only.** R5 adopted B-same: `runner revoke` + re-enrollment on the same ComputerId. R6 (2026-12-06; audit refinement 2026-12-08) adds generation-scoped receipt replay, mandatory `--expected-runner-id`, invalidation of all pre-revocation unconsumed codes, corrected revoke/redeem lock ordering: Computer serialization uses `FOR NO KEY UPDATE` (compatible with the implicit FK `FOR KEY SHARE` during Runner insertion), with a PostgreSQL two-session deadlock regression test required, and an audit requirement to append one existing-action `enrollment.revoked` event per code actually invalidated in the same transaction (linked by the parent's persisted event ID; no new action/migration). The HTTP protocol draft is aligned (§4.4/§8/§10/§12). The pre-R6 `recover-key` CLI remains in the implementation baseline as historical code; decided IDL-OD-08 (owner approval, 2026-12-08) requires removal/disablement of its CLI/application mutation path before `runner revoke` ships; source removal and verification remain pending. R4-X independent report is published at `docs/reviews/r4-independent-expert-review-2026-12-06.md` @ `55afa94`. Current design status: **DRAFT — owner-directed same-executor design review completed 2026-12-08; separate independent review waived by owner; no independent security approval, implementation authorization, or merge authorization**. The 900s quiescence gate is not enforced on revoke; this is an explicit security downgrade, never an equivalent guarantee |
| Delegated Harness identity | grant schema, bootstrap exchange, token scope, audit, revocation | Draft exists; **P0 open** |
| Platform–SEM wire protocol | OpenAPI/JSON Schema, all endpoints/events/ACK/error shapes, versioning | Draft examples exist; **P0 open** |
| SEM SDK and consumer integration | SEM-owned Rust SDK, AI-PM consumption, transport/auth, retries, errors, semver and bilateral CI | Draft exists; API/release details open |
| Runner–SEM wire protocol | WSS handshake, message schemas, sequencing, reconnect, backpressure | Superseded V1 exists; replacement incomplete |
| Lifecycle/state machines | AI-PM Run, SEM Execution, Runner Process, delivery/release and transitions | Draft exists; needs formal state tables |
| Process fencing/recovery | disconnect, host loss, process proof, rebind, termination/isolation | Draft exists; **P0 open** |
| Resource admission | telemetry, freshness, reservation, concurrency, disk pressure, fairness | Partial; needs concrete algorithm |
| Git delivery | credential injection, execution ref, push/fetch verification, cleanup | Partial; **P1 open** |
| Operations/security | secrets, TLS, logging, metrics, retention, backup/restore, upgrades, incident runbook | Incomplete |
| Implementation architecture | Rust modules, ports/adapters, database schema ownership, dependency graph | Incomplete |
| Test/acceptance | contract tests, security tests, process integration, chaos/recovery, load tests | Draft matrix exists; needs executable cases |

## 4. P0 design decisions to close

### D-01 — Runner identity trust chain

The current proposal is recorded in [Runner Enrollment and Cryptographic Identity Draft](./runner-enrollment-and-cryptographic-identity-draft.md). It adopts the GitLab-Runner-style operator workflow:

1. An SEM administrator creates a scoped, short-lived, single-use registration credential in SEM.
2. The operator runs `sem-runner register --registry https://sem.internal.example --registration-token <TOKEN> --ca-cert /etc/sem/internal-ca.crt` (or use an explicitly configured certificate/public-key pin for a self-signed endpoint) on the Runner host.
3. Runner generates its own Ed25519 keypair locally; only the public key is sent to SEM.
4. SEM atomically consumes the registration credential, assigns immutable `runner_id`, and binds the public key.
5. The installed Runner authenticates its long-lived outbound WSS connection with challenge-response proof of possession. The registration token is never reused for WSS or MCP.

Authority is split deliberately: SEM owns infrastructure enrollment, Runner identity, key versions, connection/admission state and revocation. AI-PM owns business grants and exact Task/Run authorization. SEM-issued Runner identity is not business authorization.

Platform↔SEM supports HTTP or HTTPS on the private network; HTTPS certificate validation accepts explicitly trusted enterprise/self-signed certificates and never permits silent verification bypass. Runner registration and WSS also accept explicitly provisioned internal trust material. See the transport deployment profile in the architecture README. The same WSS connection is the dispatch channel; SEM must not open a fresh connection or poll Runner for every task. Dispatch eligibility is a derived predicate, not a socket-open boolean. It requires an authenticated current WSS session, fresh application heartbeat, fresh same-boot resource telemetry, healthy Supervisor, accepting-work admission state and sufficient capacity after durable reservations. Transport ping/pong alone is insufficient. A delivery is sent only after reservation and binding epoch are durable; missing ACK or WSS loss causes reconciliation, not blind reassignment.

The proposal remains pending ratification and D-04/D-09 contract closure. Open details include exact API/CLI schemas, token hashing and idempotency, key storage, WSS challenge canonicalization, heartbeat intervals/deadlines, identity assertion/key distribution, and the owner-approved removal/disablement of the pre-R6 `recover-key` command (IDL-OD-08, 2026-12-08; implementation pending). The R5/R6 B-same revoke/re-enrollment lifecycle is design-only; owner-directed same-executor design review completed 2026-12-08, including correction of the FK-related lock-order deadlock edge and passing exact-head contract CI. Separate independent review was waived by the owner and is not claimed.

**2026-12-04 implementation record (pre-R5 baseline):** The V1 subset (SEM service identity key auto-provisioning, immutable SEM-issued ComputerId, `ComputerId + RandomCode` one-time codes stored as SHA-256 verifiers, atomic redemption binding the Runner public key, HTTP challenge-response proof of possession over Ed25519 + RFC 8785 JCS with explicit domain separation, old-key-proof online rotation with atomic switch, and the pre-R5 administrator `recover-key` local CLI with append-only audit) is **implemented and covered by real-PostgreSQL integration tests** on `feat/computer-identity-enrollment-v1`. It has **not** passed an independent security review and must not be described as production-security-verified. WSS session transport remains a SEM 2.0 roadmap item. Normative implementation mapping and residual limitations: [computer-identity-enrollment-v1-implementation-design.md](./computer-identity-enrollment-v1-implementation-design.md).
**R5/R6 lifecycle disposition:** the pre-R5 `recover-key` command remains an implemented historical baseline capability, but the R5/R6 design deprecates it and does not treat it as the supported V1 identity-loss path. Owner decision IDL-OD-08 (2026-12-08) approves removal/disablement of the legacy CLI/application mutation path; source removal and verification remain pending.

**Required invariants:** registration token is bootstrap-only; Runner private key never leaves the host; WSS online does not prove process exit; disconnect does not prove process death; SEM cannot issue AI-PM grants; and no replacement Runner may start the same logical execution until the old binding/process is safely fenced.

### D-02 — Delegated grant and bootstrap protocol

A detailed proposal is now recorded in [Delegated Harness Grant and Credential Broker Draft](./delegated-harness-grant-and-credential-broker-draft.md). It recommends an AI-PM-owned exact-scope grant, one-time Runner-key-bound bootstrap ticket, opaque short-lived MCP token, local credential broker/proxy and per-request application-service authorization. The exact token/wire schema and Harness proxy transport remain open.

Specify the exact AI-PM-owned grant record/claims and lifecycle:
- grant_id, jti, tenant/project/task/run/attempt/execution tuple, authorization_generation;
- Runner identity/key binding, operation allow-list, delegating actor, Harness executor identity;
- issue/not-before/expiry, one-time redemption, revocation and consumed state;
- token audience, signing/verification keys, key rotation and replay prevention;
- credential broker API/IPC and injection into Harness MCP without prompt, argv, workspace or ordinary logs;
- per-call authorization at AI-PM application-service boundary;
- audit schema and secret redaction.

Explicitly prohibit reuse of human JWT/API keys, SEM service JWT, Runner WSS credential and existing `cpk_`.

### D-03 — Permanent Runner loss and process isolation

A safety proposal is recorded in [Runner Host Isolation and Permanent-Loss Recovery Draft](./runner-host-isolation-and-permanent-loss-recovery-draft.md). User decision (2026-11-25): V1 Runner OS is Linux-only. The selected V1 architecture candidate is a host-managed systemd transient service per execution on cgroup v2, with Supervisor as a host systemd service and Harness in a distinct unprivileged identity. Windows/non-systemd/cgroup-v1 hosts and Runner containers without a trusted host-side broker are unsupported. This closes the V1 OS-scope choice, but systemd D-Bus idempotency, unit retention/GC, cgroup exit evidence and crash behavior still require Linux integration/failure-injection proof. Permanent host loss is now a user-confirmed V1 operating decision: visible alert + quarantine + auditable on-site operator intervention; no cloud/VM power API or BMC/IPMI integration. The minimal manual-resolution audit/authorization behavior and Linux failure-injection proof remain to be completed.

Specify what constitutes independently verifiable host fencing:
- cloud/VM power-off or revoke compute lease;
- container/VM runtime isolation;
- host agent/management plane proof;
- physical/manual operator procedure where no reliable remote control plane exists.

Define which evidence is trusted, who can issue it, how it is signed/audited, and when SEM may release reservations or allow a new binding. A timeout, WSS disconnect, expired heartbeat or MCP grant revocation is never sufficient.

### D-04 — Complete bilateral protocol

Narrative and machine-readable Draft contracts exist for both directions: [Platform–SEM Execution Message Protocol](../protocol/PLATFORM-SEM-EXECUTION-MESSAGE-PROTOCOL-DRAFT.md), [Runner–SEM WSS Protocol](../protocol/RUNNER-SEM-WSS-PROTOCOL-DRAFT.md), [OpenAPI 3.1](../protocol/openapi/platform-sem-v1-draft.yaml), the Platform–SEM and Runner–SEM JSON Schemas, and the [D-04 acceptance matrix](../protocol/D04-PROTOCOL-ACCEPTANCE-MATRIX.md). Cryptographic algorithm families are selected as Draft baselines: Ed25519 + RFC 9421 + RFC 9530 for Platform↔SEM HTTP; Ed25519 + RFC 8785 JCS for Runner WSS proof-of-possession.

The HTTP response contract now has an explicit candidate split between authenticated application errors and pre-authentication failures. Deterministic signed 404 vectors now cover both Platform GET and SEM callback directions; Python/Node verify exact request context and direction-specific correlation. Unsigned 401/early-413 fixtures are also checked for absence of protocol signature/correlation headers and IDs in the body. Authenticated 400/404/409/412/422/429/500 responses are signed and correlated only to the authenticated Idempotency-Key; pre-authentication 401 and early 413 responses contain no protocol correlation identifiers or response signatures. Application-level 429 is signed and carries Retry-After. OpenAPI defines direction-specific signed error components and a structurally restricted pre-authentication error envelope. D04-H78..H85 cover middleware order, correlation safety, rate limiting and signing failure.

The callback receiver design in [AI-PM PR #9](https://github.com/luqizheng/ai-pm/pull/9) now specifies reuse of `integration.inbound_event`, full-envelope JCS replay identity, exact Inbox column mapping, Run-row lock order, READ COMMITTED conflict recovery and 39 PostgreSQL/JCS acceptance cases. A shared callback envelope vector is pinned to SEM; a Rust canonicalizer candidate is evaluated but not selected. No AI-PM migration, callback route, production JCS dependency or runtime receiver is implemented.

WP-SEM-P0-CLOSURE-R1 (2026-11-28): the Platform–SEM event union is six-way. `execution.unbound_release_applied` closes the P0-07 event-shape gap at contract level: strict tombstone schema (no Runner/binding/stop-fence/process-exit fields), tagged `expected_binding` release condition (`unbound`/`bound(epoch)`, legacy alias rejected by schema), `release_disposition` on release acceptance, `binding_epoch` echo on `409 BINDING_ALREADY_ESTABLISHED`, `released_unbound` snapshot state, protocol §7.1/§7.2 ratified-draft text with the ten-case binding-projection consumer contract (P0-06), and fixture/validator/matrix coverage including direction-confusion and three-sequence-namespace cases (D04-F01..F10, H48..H51, H107). CI enforces all of it; runtime dispatch/release sequencer implementation does not exist.

The [D-04 Independent Protocol Review](../protocol/D04-INDEPENDENT-PROTOCOL-REVIEW.md) remains **CHANGES REQUIRED**. Deterministic Python/Node fixtures and schema CI do not prove live HTTP middleware request-context association, response nonce replay storage, reverse-proxy behavior, full signed-error vectors, production Rust JCS integration, two-connection PostgreSQL concurrency, or bilateral callback runtime interoperability. WSS handshake/session lifecycle and producer/receiver evidence mapping also require runtime tests. D-04 remains Draft / P0 OPEN and is not an implementation authorization.

### D-05 — State machines and crash consistency

Detailed proposal: [Lifecycle State Machines and Crash Consistency Draft](./server-execution-management/lifecycle-state-machines-and-crash-consistency-draft.md). It defines the source-aligned AI-PM Task/Run/attempt model, full 31-edge TaskStatus matrix and guards, SEM Execution and Runner Supervisor transition tables, uncertain-state recovery edges, durable-before-effect rules, release/start linearization requirements, independent fencing, Linux systemd/cgroup v2 process-owner profile, Runner event-stream replay and 102 acceptance cases. It remains Draft / Review. Linux V1 architecture candidate now specifies systemd 250+, Type=exec, ExitType=cgroup, RemainAfterExit=yes, CollectMode=inactive, Restart=no, KillMode=control-group, GetUnit/job reconciliation and durable launch tombstones; exact distro behavior still needs integration proof. Independent transition-matrix review, D-04 schemas, the minimal manual-resolution audit/authorization behavior and Linux systemd integration proof remain open. A focused [Linux launch/release/exit-proof challenge addendum](./server-execution-management/d05-linux-launch-release-exit-proof-addendum.md) now makes lost D-Bus reply handling, sole-broker privilege, waiting/running job release behavior, bracketed exit evidence and retention proof obligations explicit. D-05 now has 102 acceptance cases. The [Linux systemd Integration and Failure-Injection Test Plan](./server-execution-management/linux-systemd-integration-test-plan.md) defines the real-host test profile, deterministic fault injection, evidence artifacts and ratification gates; this is a separate test plan, not D-10 (implementation architecture). D-03's permanent-host-loss draft now defines a dedicated `runner.quarantine.resolve` capability, explicit inconclusive/physically-isolated dispositions, append-only operator audit, no process-exit fabrication and no reuse of old-host capacity before fresh re-enrollment. A D-04 cross-check pins the seven durable Runner message branches and adds negative tests for missing journal cursors. Runner process-exit events now carry immutable evidence_id, evidence_schema_version and a JCS/SHA-256 evidence_digest; SEM persists the complete event before durable-sequence ACK, and Runner retains raw evidence until ACK. No second evidence transport is introduced; the Linux systemd integration test plan must prove journal durability, digest generation, replay and post-ACK retention. The addendum does not close P0-02/P0-03/P0-04; real-host Linux failure-injection evidence remains mandatory.

Independent review: [D-05 Independent Architecture Audit](./server-execution-management/d05-independent-architecture-audit.md). Disposition: **CHANGES REQUIRED**. Follow-up edits correct the AI-PM source mapping, strengthen launch/release linearization requirements, recommend a durable Runner event stream, and add ten acceptance cases. Linux systemd/cgroup launch and durable exit proof remain P0 until integration-tested; D-04 machine-readable schemas remain open. Keep PR #3 Draft; no implementation.

WP-SEM-P0-CLOSURE-R1 update (2026-11-28, branch `docs/d05-linux-proof-contract`): D-04 now carries six SEM events — the new `execution.unbound_release_applied` dispatch-fence tombstone has a strict schema branch, OpenAPI definitions, positive/negative fixtures and D04-H89–H100/H107 acceptance cases; the release request uses the strict tagged `expected_binding` (`unbound` / `bound(epoch)`) with `release_disposition` on the acceptance response and `binding_epoch` on `BINDING_ALREADY_ESTABLISHED` errors; D04-H48–H51 pin direction-confusion, three-sequence-namespace, duplicate-event-id and duplicate-sequence coverage; protocol §7.2 fixes the ten-case binding-projection consumer contract (P0-06) matching the AI-PM single-table `delivery.task_run_sem_execution` projection. The Linux systemd test plan now classifies every obligation into automated/real-host/fault-injection/manual categories with a systemd ≥ 250 behavior-consistency checklist (§2.4) and a NOT RUN ledger (§10): real-host, fault-injection and manual categories were NOT executed in this round. Contract artifacts are CI-validated; runtime implementation remains unauthorized and P0-06/P0-07 runtime closure stays open.

### D-06 — Delegated MCP application-service contract

Define every allowed MCP operation, request/response schema, exact resource scoping, required grant checks and audit event. Prove read and write paths both reject cross-task/project/tenant access. Keep formal review/approval and manual completion human-only. Preserve existing Task state machine semantics; do not let process exit or submission equal Task completion.

## 5. P1 design decisions to close

### D-07 — Remote Git delivery

Specify:
- repository credential source and least-privilege scope;
- how credentials reach the Harness without SEM visibility;
- execution-scoped branch/ref naming and uniqueness;
- baseline commit locking and allowed push semantics;
- remote verification and changed-file computation from Git objects;
- force-push/rebase policy, protected branch behavior, retries and partial push;
- ref retention/cleanup and audit;
- whether Runner-signed local-worktree attestation is needed.

### D-08 — Resource admission and fairness

Specify CPU, memory and workspace-volume reservation units; telemetry freshness; reservation expiry; reconciliation after SEM restart; overcommit policy; concurrency caps per Runner/profile/tenant; queue ordering, starvation prevention, cancellation and supervised-mode constraints. Do not treat telemetry as a perfect guarantee.

### D-09 — Deployment and operations

Specify service topology and private-network ingress/egress; HTTP/HTTPS selection; enterprise CA and self-signed certificate trust provisioning/pinning; mandatory certificate validation; certificate renewal/rotation/overlap/revocation; service identities; request authentication/integrity/replay defense; secret source/rotation; database migrations; health/readiness; rolling upgrades; compatibility window; observability; log redaction; event/prompt retention; incident response; disaster recovery and operator access. Clarify whether SEM DB needs backup/restore and what data can be rebuilt. Workspace backup remains out of scope.

### D-10 — Implementation architecture and repository ownership

Specify SEM modular-monolith crate/module boundaries, ports/adapters, database repository boundaries, HTTP/WSS adapters, Runner Supervisor contract, AI-PM outbox adapter, configuration ownership, dependency direction and test fixture strategy. Identify every AI-PM change separately from SEM changes. No direct shared database or implicit schema coupling.

### D-11 — Implementation sequence and acceptance

Define ordered milestones only after D-01–D-10 are closed. For every milestone specify:
- source repositories/files/modules;
- migration/API/protocol impact;
- prerequisites and forbidden parallel work;
- unit, integration, contract, concurrency, security and failure-injection tests;
- observable acceptance evidence and rollback/forward-recovery procedure.

## 6. Source compatibility findings already established

- Existing AI-PM `cpk_` credential is reusable and device-wide, and maps to the device owner's HumanActor; it is not a delegated Harness identity.
- Current device registration does not establish a cryptographic Runner public-key identity.
- Existing MCP authorization is human membership / project-scoped in key paths, not an execution grant bound to exact Task/Run/attempt/generation.
- Existing broad MCP permissions do not replace exact per-operation resource authorization.
- The current source has human-only formal review guards; those must remain hard gates.
- Existing remote Git evidence behavior does not prove Runner-local worktree HEAD and needs a separately specified remote evidence contract.

See the AI-PM [Harness identity and business fencing review](https://github.com/luqizheng/ai-pm/blob/docs/sem-02e-architecture-convergence/docs/architecture/server-execution-management/harness-identity-and-business-fencing-review.md).

## D-12 — SEM SDK provider and consumer contract

The user-confirmed provider/consumer direction is: **smark-sem provides and owns the supported SDK; AI-PM consumes it.** The provider/consumer boundary is recorded in [SEM SDK and Consumer Integration Contract](./sem-sdk-and-consumer-integration-contract-draft.md); the proposed three-operation API, error model, signing boundary, retry/idempotency semantics and acceptance suite are in [D-12 SEM SDK Public API Design](./sem-sdk-public-api-design-draft.md).

Required closure:
- Freeze the Rust crate name, workspace placement and distribution/release channel.
- Audit async runtime and HTTP dependency compatibility with AI-PM before selecting the implementation stack.
- Review and ratify the three typed client methods for execution submission, query/reconciliation and release against the final D-04 OpenAPI/JSON Schemas.
- Freeze structured error categories, idempotency behavior, timeout uncertainty and bounded retry primitives.
- Define SDK/API major-version compatibility, support window, deprecation and release notes.
- Decide whether shared protocol models and callback-verification primitives belong in the SDK crate or a companion crate.
- Add SEM schema/fixture validation and AI-PM pinned-SDK bilateral compile/contract CI.

The SDK must not own AI-PM Outbox, database, durable retry scheduling, business retry decisions, Task state or callback transaction. The callback receiver and Inbox remain AI-PM-owned. A source compatibility audit now recommends an isolated `sem-sdk` crate over canonical `sem-protocol`, Tokio 1 + reqwest 0.12/native-tls as a candidate, and internal Kellnr distribution subject to SEM CI access verification. Explicit certificate/public-key pinning must be proven independently from CA-chain validation. See [SEM SDK Source Compatibility Audit](./sem-sdk-source-compatibility-audit.md). The public API proposal is available for bilateral review but is not ratified. This is a Draft contract; no SDK code is authorized.

## 7. Document status vocabulary

- **Normative / Frozen:** approved by user; implement exactly.
- **Draft / Review:** detailed proposal exists; not yet approved.
- **Historical / Superseded:** preserve for audit only; never implement.
- **Open:** no sufficiently complete design yet.
- **Verified in source:** fact confirmed in a named source revision; not a design approval.

No item becomes Normative / Frozen solely because it is written in a draft or linked from a README.

## 8. Final readiness checklist

- [ ] D-01 Runner identity trust chain approved.
- [ ] D-02 Delegated grant/bootstrap approved.
- [ ] D-03 V1 permanent-host-loss operating mode (visible alert + quarantine + on-site operator disposition) user-confirmed; minimal manual-resolution audit/authorization behavior and process-isolation proof remain open.
- [ ] D-04 Both wire protocols fully machine-readable, independently validated, cross-repository compatible and approved (initial Draft artifacts exist; not complete).
- [ ] D-05 All lifecycle/state machines and crash races closed (detailed draft exists; open decisions and cross-contract ratification remain).
- [ ] D-06 MCP operation/resource authorization contract approved.
- [ ] D-07 Remote Git evidence and credentials approved.
- [ ] D-08 Resource admission/fairness approved.
- [ ] D-09 Deployment, security and operations approved.
- [ ] D-10 Implementation architecture and repository ownership approved.
- [ ] D-11 Milestones and acceptance evidence approved.
- [ ] D-12 SEM SDK provider/consumer API, versioning, release and bilateral CI approved.
- [ ] AI-PM and SEM document sets cross-reviewed with no contradictions.
- [ ] User explicitly authorizes implementation.

**Current conclusion: NOT READY FOR DEVELOPMENT.** Continue documentation and review only.

### D-12 review disposition update — 2026-11-25

The SDK provider/consumer direction remains user-confirmed, but the API is **NOT RATIFIED / CHANGES REQUIRED**. The current D-12 review has identified the following hard closure gates:

- D-04 now has a Draft authenticated/pre-authentication error split: authenticated application errors are signed and direction-correlated; pre-authentication 401/early-413 are unsigned and carry no protocol IDs. D04-H78..H85 record the boundary. Deterministic signed-error vectors, normative ratification, replay/freshness, key rotation and live middleware proof remain open.
- Conditional GET 304 must define ETag behavior, signed response semantics and mandatory no-body behavior.
- Tokio/reqwest/native-tls is a compatibility candidate only; integrated SEM workspace resolution and explicit CA/pin/hostname/expiry tests are absent.
- Internal Kellnr is a distribution candidate only; SEM CI publish/read access and immutable release/rollback proof are absent.
- SDK-to-OpenAPI/schema/header/idempotency/error mapping traceability and bilateral AI-PM compile/contract CI are required. AI-PM PR #9's callback Inbox design currently has 44 acceptance cases, but no Rust JCS implementation, migration or PostgreSQL concurrency proof.
- Source audit provenance must distinguish AI-PM master code/manifests from the separate, unmerged AI-PM PR #9 design branch.

See [D-12 Public API Design](./sem-sdk-public-api-design-draft.md) and [SDK Source Compatibility Audit](./sem-sdk-source-compatibility-audit.md). The current reviewed API remains documentation only. No SDK implementation, migration, runtime configuration or merge is authorized.

WP-SEM-P0-CLOSURE-R2 update (2026-11-29, branch `docs/d05-linux-proof-contract`): the release request is now a strict two-branch oneOf — the unbound branch (`UnboundReleaseRequest`) forbids `stop_policy`, `binding_epoch` and every Runner/process identity; the bound branch (`BoundReleaseRequest`) requires `binding_epoch >= 1` AND a well-formed `stop_policy`. `409 BINDING_ALREADY_ESTABLISHED` is schema-conditioned, not description-only: the conditional error contract requires `execution_id` and `binding_epoch >= 1`, pins `class=conflict` and `retryable=false`, and forbids `binding_epoch` on any other error code (zero is never a placeholder). A seventh SEM infrastructure event, `execution.host_isolation_resolution_applied`, carries the D-03 `runner.quarantine.resolve` resolution reference (`resolution_id`, exact fenced host tuple, per-affected-binding epoch) — one event per affected execution binding, process-exit-free, never a rebind authorization by itself (protocol §7.3, matrix §4.6 D04-H108..H113). CI now also triggers on `docs/architecture/**` and `README.md` and runs `scripts/validate_sem_docs.py` (internal link resolution, D04-H case-ID uniqueness — 113 unique H-case IDs — and schema/protocol/register event-catalogue agreement across the seven event types: `execution.binding_established`, `execution.delivery_status`, `harness.process_observed`, `execution.release_status`, `execution.infrastructure_uncertain`, `execution.unbound_release_applied`, `execution.host_isolation_resolution_applied`). Runtime implementation of the dispatch/release sequencer and of operator-resolution event production remains unauthorized and open.
