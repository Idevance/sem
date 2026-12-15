# SEM D-1 Implementation Review — Writer Inventory and Lock Order

- Date: 2026-12-15
- Branch: feat/sem-d1-delivery-allocation
- Base: 949bbc8be52f3fa682556af019ea30eaa7ec01c5
- Status: Review evidence; final independent review pending

## 1. Production writer inventory

Source-wide search of the SEM Rust source tree at the task baseline, followed by review of the D-1 branch additions:

| Data | Production writer / callsite | Mutation |
|---|---|---|
| Inbox | execution_api.rs::submit_execution | Insert idempotency row; D-1 adds canonical payload_hash |
| Execution | execution_api.rs::submit_execution | Insert accepted execution |
| Execution | execution_api.rs::request_release | Lock execution; persist release_id / release state |
| Execution | identity/data_api.rs::claim_once | Lock execution and set runner_id + binding_epoch only when claim succeeds |
| Allocation outbox | execution_api.rs::submit_execution | Insert one allocation intent in acceptance transaction |
| Allocation outbox | allocator.rs::lease_next | Lease pending/retry/expired-lease item in short transaction |
| Allocation outbox | allocator.rs::process_leased | Complete, retry, cancel or dead-letter under execution-first lock |
| Allocation outbox | allocator.rs::reconcile_one_stale_queued | Requeue after safe pre-claim retraction |
| Allocation outbox | execution_api.rs::request_release | Cancel allocation intent before touching delivery |
| Execution delivery | allocator.rs::process_leased | Insert provisional queued delivery; no execution binding mutation |
| Execution delivery | allocator.rs::reconcile_one_stale_queued | Lock and retract stale queued delivery before reallocation |
| Execution delivery | execution_api.rs::request_release | Retract queued delivery or mark release handover |
| Execution delivery | identity/data_api.rs::claim_once | Transition queued → delivered |
| Execution delivery | identity/data_api.rs::claim_release | Record release handover |
| Execution delivery | identity/data_api.rs::receipt_endpoint | Transition delivered → receipt_accepted |
| Execution observation | identity/data_api.rs::observation_endpoint | Append immutable observation facts |

Identity enrollment/key/session code mutates Computer, Runner, key, challenge and session rows but does not write execution, execution_delivery or allocation outbox rows. Test-only direct inserts are excluded from the production writer inventory.

## 2. Lock-order inventory

D-1 cross-table order is **execution → allocation outbox → delivery**.

| Transaction | Lock / write order | Notes |
|---|---|---|
| Platform acceptance | Inbox insert → Execution insert → Outbox insert | One transaction; no delivery creation in request handler |
| Outbox lease acquisition | Outbox row only → commit | This transaction never waits for an execution lock; avoids an outbox→execution cycle |
| Allocator processing | Execution FOR UPDATE → Outbox FOR UPDATE → candidate read → Delivery insert → Outbox completion | C3 partial unique index arbitrates concurrent Computer slot contention; no Computer row lock is taken |
| Stale queued reallocation | Execution FOR UPDATE → Outbox FOR UPDATE → Delivery FOR UPDATE → retract → Outbox retry_wait | Claim and reallocation serialize on the same execution row |
| Unbound/bound release | Execution FOR UPDATE → Outbox update → Delivery update → release ledger / execution state | Cancels allocation before delivery mutation |
| Runner claim | Session/Runner/Computer revalidation → Execution FOR UPDATE → Delivery update | Claim does not lock outbox; execution is the binding linearization point |
| Receipt | Delivery FOR UPDATE → receipt state update | Does not acquire execution or outbox lock |
| Observation | Delivery FOR UPDATE → append observation | Does not acquire execution or outbox lock |

## 3. Concurrency reasoning

1. Two allocator workers selecting the same outbox item are serialized by the committed lease row; only the lease owner can process it.
2. A worker crash after lease commit leaves a bounded lease that can be reclaimed after expiry. A crash during the processing transaction rolls back delivery insertion and outbox completion together.
3. Two executions racing for one Computer may both observe a free slot, but the existing C3 partial unique index permits only one active delivery. The losing insert uses ON CONFLICT DO NOTHING and the outbox enters retry_wait.
4. Allocation and release serialize on execution. Release first cancels the outbox and prevents resurrection; allocation first creates a queued row that release retracts before commit.
5. Claim and stale reallocation serialize on execution. Claim first sets the binding and prevents reallocation. Reallocation first terminally retracts the old queued delivery before claim can proceed.
6. Receipt and observation handlers may hold delivery locks, but they do not subsequently wait for execution/outbox locks; they cannot close a cycle with execution-first transactions.
7. The allocator does not lock Computer rows. Claim revalidates active Computer status under the existing session/identity revalidation transaction; C3 remains the final slot concurrency guard.

## 4. Fencing and lifecycle invariants

- Queued delivery is provisional; execution.runner_id and execution.binding_epoch remain NULL until claim commits.
- V1 provisional delivery token is binding_epoch=1. Safe pre-claim replacement uses a new delivery_id and still epoch 1 because no binding was committed.
- A retracted delivery is terminal and cannot be claimed, receipted or used for observations.
- No automatic post-claim rebind or uncertain reconciliation is implemented.
- Release cancellation and stale reallocation never recreate work for released, bound, uncertain or terminal executions.
- Capability and supervision-mode matching are omitted from D-1 as instructed.

## 5. Remaining review gates

- Independently inspect the branch diff and migration 0009.
- Confirm the full CI run for the final code head.
- Review whether the deployment environment starts the SEM server with Runner channel enabled; allocator is intentionally disabled when the channel mode is Disabled.
- Dedicated metrics/exporter and authenticated operator retry command remain follow-up work; current operational evidence is structured tracing plus the allocation outbox runbook.
- No production migration or deployment has been performed.
