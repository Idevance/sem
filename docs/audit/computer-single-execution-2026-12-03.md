# Computer-Level Single-Execution — Current Implementation Audit

- Audit date: 2026-12-03
- Repository snapshot: `luqizheng/smark-sem/main` at the reviewed current tree; key source files listed below.
- Method: static source, migration, protocol and architecture-document review.
- Status: **implementation gap confirmed; no runtime/deployment verification**.
- Product baseline: [Computer-Level Single-Execution Policy](../protocol/COMPUTER-LEVEL-SINGLE-EXECUTION-POLICY.md).

## 1. Executive conclusion

The user-confirmed target is multiple computers executing different Tasks in parallel, with at most one active or infrastructure-uncertain Execution per stable Computer.

**The current SEM main branch does not yet implement the Runner execution engine. Therefore it cannot currently prove or enforce this product invariant for SEM-dispatched work.** This is an implementation gap, not evidence that a working multi-slot scheduler conflicts with the product policy.

No migration or runtime change is recommended in this audit. The next implementation design must first define stable Computer identity and Computer-level atomic reservation, then add Runner delivery and local process mutual exclusion under the same invariant.

## 2. Source evidence

| Area | Current evidence | Finding |
|---|---|---|
| HTTP service routes | `crates/sem-infrastructure/src/http.rs` | Exposes `/health/live` and merges the Platform execution HTTP API; no Runner WSS route is wired. |
| Server assembly | `apps/sem-server/src/main.rs` | Opens SEM PostgreSQL, runs migrations, loads Platform request-verification and SEM response-signing keys, then starts the HTTP service. No Runner/session manager is assembled. |
| Platform execution API | `crates/sem-infrastructure/src/execution_api.rs` | Implements signed Platform request verification, inbox idempotent submit, execution snapshot read, and release-request acceptance. |
| Execution state | `execution_api.rs::parse_state` | Current read path recognizes only `accepted` and `release_requested`; no bound/delivering/starting/running/released Runner lifecycle is implemented in this API. |
| SEM domain identities | `crates/sem-domain/src/lib.rs` | Defines `RunnerId`, `ConnectionId`, `DispatchOperationId`; no stable `ComputerId` or computer enrollment aggregate. |
| SEM persistence | `migrations/0001_sem_inbox.sql` | Defines `inbox`, `execution`, `release_log`; execution row has nullable `runner_id`, but no Computer identity, Runner registration/connection tables, process registry, resource reservation, or Computer-level uniqueness constraint. |
| Runner enrollment | `docs/architecture/runner-enrollment-and-cryptographic-identity-draft.md` | Still a revised proposal requiring user review; defines SEM-issued Runner identity, not an enforced one-Computer/one-Runner relation or shared Computer capacity. |
| Detailed execution contract | `docs/protocol/EXECUTION-IDENTITY-LIFECYCLE-FENCING-DELIVERY-CONTRACT-DRAFT.md` | Still Draft; describes Runner selection and resource reservations as intended behavior, not proof of implementation. |

## 3. Important distinction: design intent vs code

The detailed execution contract says SEM should select an eligible Runner, reserve resources atomically, track binding epochs, and quarantine uncertain processes. These are design requirements, not current implementation facts.

The historical ADR-SEM-26 describes same-Runner multi-task resource scheduling but is explicitly marked **Historical — Not an Implementation Contract**. Its multi-task objective must not be carried into the current product baseline. Resource telemetry may later help choose a Computer for its one active task; it must not create multiple task slots on one Computer.

## 4. Required implementation design before code

1. Define a stable, authenticated `ComputerId` independent of `RunnerId`, `ConnectionId`, `boot_id`, `execution_id` and OS process identity.
2. Define the enrollment relationship: either multiple Runner instances may belong to one Computer and share one capacity, or a strictly enforced one-Runner-per-Computer rule is adopted. The former is more robust to reinstall/restart topology changes.
3. Add durable SEM Computer-level reservation semantics. Reservation acquisition must be atomic across competing scheduler workers and across all Runner registrations for that Computer.
4. Ensure request acceptance alone does not allocate an execution slot if no Computer is selected yet; reservation and delivery need explicit durable state transitions.
5. Implement Runner WSS enrollment/connection, binding epoch, idempotent delivery and process event reporting.
6. Implement Runner Supervisor local single-Harness mutual exclusion and durable process registry.
7. Preserve the Computer reservation across disconnect, SEM restart, uncertain process exit, and cleanup failure. Release only after reliable process termination evidence and ledger reconciliation.
8. Add bilateral tests for concurrent offers to the same Computer, separate Computers in parallel, duplicate delivery, disconnect/reconnect, Runner restart, orphan process, release races and SEM restart recovery.

## 5. Cross-repository coordination

AI-PM migration 0053 enforces one active Run per `lease_client_id`, and the direct Client Registry claim path sets this field to `devenv.device.id`. However, AI-PM SEM dispatch uses the Run UUID as SEM execution_id and does not assign the selected Computer to `lease_client_id`. Therefore that AI-PM partial unique index does not enforce the SEM Computer reservation.

The SEM design must own the atomic infrastructure reservation after choosing the actual Computer, while AI-PM continues to own business Task/Run state and candidate priority. Do not duplicate the business Run state machine in SEM.

## 6. Audit limitations

- Static source and document review only.
- No SEM database was connected; actual deployed schema/data was not inspected.
- No deployed Runner registration, number of physical Computers, or Computer↔Runner mapping was inspected.
- No Runner WSS execution runtime exists in the reviewed main-branch service wiring; no process lifecycle integration test was run.
- No Rust test suite or end-to-end test was rerun in this audit.
- Protocol and enrollment documents remain Draft/review-pending.

## 7. Recommendation

Treat stable Computer identity + atomic single-execution reservation + Runner process mutual exclusion as a prerequisite for enabling SEM Runner dispatch. Do not add same-Computer multi-slot execution. Do not change AI-PM migration 0053 until the complete cross-repository identity and execution mapping is designed and reviewed.
