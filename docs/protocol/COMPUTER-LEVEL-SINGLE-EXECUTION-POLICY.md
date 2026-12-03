# Computer-Level Single-Execution Policy

- Status: **User-confirmed product scheduling invariant; protocol implementation mapping pending**
- Decision date: 2026-12-03
- Applies to: AI-PM Platform, SEM, Runner Supervisor and all supported AI Agent providers.
- Related AI-PM decision: `docs/architecture/decisions/PDO-F07-MULTI-COMPUTER-SINGLE-TASK.md` in `luqizheng/ai-pm`.

## 1. Product objective

Multiple physical or virtual computers, each equipped with one or more AI Agent tools, form a shared execution pool. AI-PM plans and schedules project work across the pool. Different computers may execute different tasks concurrently, but **one computer may execute at most one Task/Execution at a time**.

The optimization target is cluster-wide mergeable delivery throughput, not multiple simultaneous Agent tasks on one computer.

## 2. Required invariant

For each stable Computer identity, at most one Execution may be active or infrastructure-uncertain at any time. The reservation remains held from acceptance/assignment until the associated Harness process is reliably terminated, cleanup is confirmed, and the execution ledger is reconciled.

A business Task becoming completed/cancelled/failed does not by itself prove that its local process has stopped. A Runner disconnect, heartbeat timeout, SEM restart, stale resource report, or changed boot_id also does not prove termination. If process state is uncertain, the Computer remains quarantined and cannot receive another Execution.

Multiple Agent providers, CLIs, models, profiles, or credentials installed on the same Computer do not create additional execution slots. They are alternative execution capabilities selected for the single active Task.

## 3. Identity semantics

| Identity | Meaning | Stability |
|---|---|---|
| Computer identity (`computer_id`) | SEM-issued immutable identity of one physical/virtual machine; scope of the single-execution invariant | Never changes during ordinary operation or Runner key rotation; recovery must preserve or explicitly retire the original identity |
| Runner identity | Authenticated SEM execution endpoint/service instance | May change on reinstall/restart or when multiple Runner instances exist |
| Runner boot / connection | One process boot or transport connection | Ephemeral; never the Computer concurrency key |
| Execution ID | One AI-PM-authorized execution attempt | Immutable for retries of transport delivery; a new business attempt gets a new ID |
| Binding epoch / generation | Fences Runner binding and stale delivery/release operations | Monotonically advanced according to the execution contract |
| Harness process identity | Exact local OS process identity and start/boot evidence | Runner Supervisor reports and reconciles it |
| Agent provider/profile | Codex, Claude Code, or another configured tool/profile | Capability configuration only; not a machine identity or slot |

A Computer may have multiple Runner registrations only if SEM can still enforce the invariant across all registrations using the same stable Computer identity. If deployment requires exactly one Runner per Computer, enrollment must enforce that relationship; it must not be an undocumented assumption.

### 3.1 Computer enrollment and cryptographic identity

- SEM is the sole authority that allocates `computer_id`; a Runner must never choose, edit or replace it.
- On first SEM service initialization, SEM automatically generates a durable service signing keypair. Its private key remains on the SEM service and is distinct from every Runner private key.
- For a new Computer, SEM issues a one-time enrollment code composed of `ComputerId + RandomCode`. The random component is high entropy, expiring, revocable and single-use. SEM stores only its verifier/hash and consumes it atomically.
- The Runner generates its own private/public keypair locally and redeems the code by submitting the code and public key. SEM binds that public key to the code's ComputerId and creates the Runner registration. The Runner private key never leaves the host.
- Subsequent authentication proves possession of the enrolled Runner private key. Planned key rotation is authorized by the old key and preserves ComputerId; it does not consume a new enrollment code.
- Lost-key recovery requires an explicit SEM administrator-authorized procedure. It must preserve the original ComputerId and must not clear active/uncertain execution reservations without independent process/host isolation evidence.
- Registration codes are bootstrap credentials only; they are never used for reconnects, heartbeats or execution delivery.

## 4. Responsibility split

- **AI-PM** owns Project/Task/Run, task dependencies, readiness, authorization, business priority, project-level quotas, retry decisions and business completion.
- **SEM** selects an eligible Computer/Runner and atomically reserves the Computer's single execution capacity before delivering an Execution. It rejects a second active or uncertain Execution for that Computer.
- **Runner Supervisor** enforces local process mutual exclusion, prevents duplicate Harness starts, reports exact process identity/exit/cleanup observations, and does not start a replacement while the previous process is uncertain.
- **Harness/Agent** performs only the authorized Task and uses AI-PM MCP for business context and mutations. It does not self-claim another Task or bypass AI-PM scheduling.

AI-PM determines which business tasks may run in parallel across the cluster. SEM's Computer-level reservation is the infrastructure admission gate after a concrete Computer is selected. These are complementary controls, not competing business schedulers.

## 5. Dispatch and reservation semantics

1. AI-PM identifies Ready, authorized, dependency-satisfied candidate Runs and applies priority/fairness/project quota rules.
2. SEM chooses a Computer/Runner based on connectivity, authorization, supervision mode and resource health.
3. SEM atomically verifies that the stable Computer has no active or uncertain Execution and reserves its single capacity before delivery.
4. The same execution_id/idempotency key may be redelivered; duplicate delivery must resolve to the existing disposition and must not create a second Harness process.
5. Different Computers may accept different tasks concurrently.
6. If every Computer is busy, offline, resource-unknown or quarantined, candidates remain queued. SEM must not use multiple slots on one Computer to increase throughput.
7. Resource telemetry may rank or reject a new assignment but cannot release an existing reservation or prove process termination.

## 6. Failure and recovery

- Runner disconnect / heartbeat loss: mark infrastructure state uncertain and retain the Computer reservation.
- Runner boot_id change: inventory local processes and reconcile with the durable execution ledger before accepting new work.
- Natural/non-zero process exit: Runner reports process identity, exit code and observation evidence; AI-PM decides business consequences and retry.
- Task terminal before process cleanup: keep the Computer unavailable until cleanup evidence and reconciliation permit release.
- Duplicate or delayed release: enforce execution_id + generation/binding_epoch fencing; an old release must not terminate or free a newer execution.
- SEM restart: recover active and uncertain reservations from durable state; never reconstruct free capacity from missing connections alone.

## 7. Historical ADR-SEM-26

ADR-SEM-26, “Runner resource-aware same-machine concurrency scheduling”, is explicitly marked **Historical — Not an Implementation Contract**. Its same-Runner multi-task objective is not part of the current product policy and must not be used to relax the single-execution-per-Computer invariant.

Its resource observation and conservative admission ideas may still inform selection of a Computer for its one active task, provided they do not introduce multiple concurrent tasks on that Computer.

## 8. Implementation gates

Before implementation or changing any uniqueness constraint, audit and prove:

1. AI-PM migration 0053's exact unique-index DDL, predicate, key columns and execution-path coverage; clarify whether `lease_client_id` is a stable Computer identity.
2. Whether SEM has a durable atomic reservation keyed by Computer identity, rather than only runner_id or connection identity.
3. Whether multiple Runner registrations on one Computer can bypass the reservation.
4. Runner Supervisor local process mutual exclusion, duplicate-delivery handling, process identity and orphan reconciliation.
5. SEM restart recovery, release idempotency, binding_epoch/generation fencing and uncertain-state quarantine.
6. Actual deployment mapping of Computer ↔ Runner ↔ Agent Provider and configured concurrency limits.

This policy does not authorize code changes, migrations, dropping indexes, or enabling multi-slot execution. Any remediation must follow the evidence audit and a separately reviewed implementation plan.
