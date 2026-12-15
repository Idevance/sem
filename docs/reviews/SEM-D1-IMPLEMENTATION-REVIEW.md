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

## 6. Fix round 2026-12-15 (bug-fix task, this branch HEAD)

### 6.1 Defect found and fixed — duplicate-acceptance repair ignored active deliveries

`submit_execution`'s duplicate-retry repair path inserted a missing allocation
intent as `pending` unconditionally. For an execution that already carries an
active delivery (`queued`/`delivered`/`receipt_accepted`) but lost its intent
row, this requeued allocation work: the allocator would then create a second
provisional delivery for the same execution. Reproduced by integration test
(duplicate retry against a queued delivery produced intent `pending` with one
existing delivery) and fixed:

- `execution_api.rs` duplicate-repair now uses the same `has_delivery`-aware
  insert as `reconcile_one_missing_outbox` (active delivery → intent
  `completed`; only terminal deliveries leave the execution allocatable).
  `FOR UPDATE OF e SKIP LOCKED` defers to a concurrent release/claim; the
  allocator reconciliation pass is the durable backstop.
- `migrations/0009_execution_allocation_outbox.sql` upgrade backfill had the
  same defect class and now applies the identical `has_delivery`-aware CASE.
  Note: 0009 exists only on this unmerged feature branch, so the in-place
  revision affects no applied environment; every test database is provisioned
  from the migration chain per run.

No lifecycle or protocol semantics were changed: the fix aligns two repair
paths with the already-reviewed reconciliation semantics (BUG-03 answer:
`queued`/`delivered`/`receipt_accepted` are valid-delivery states repairing to
`completed`; `retracted`/`failed` are terminal and allow a safe reallocation
under a new `delivery_id`).

### 6.2 BUG-05 attempt-counting rule (explicit)

`attempt_count` increments exactly once per successful lease acquisition in
`lease_next` — including takeover of an expired lease left by a crashed worker,
because every takeover begins a real processing attempt. `FOR UPDATE SKIP
LOCKED` losers never touch the row; `dead`/`completed`/`cancelled` items are
never leased again, so those states can never double-increment. Backoff delay
is capped at 60s (`min(2^min(attempts,6), 60)`); terminal state `dead` is
entered at `attempt_count >= 100` (MAX_ATTEMPTS) or age > 24h (MAX_AGE_HOURS)
and is never auto-retried by the ordinary worker loop (operator runbook §3/§4
is the only requeue path).

### 6.3 Migration 0009 review conclusion

- `ADD COLUMN inbox.payload_hash` (nullable + octet CHECK) is metadata-only in
  PostgreSQL 11+; no table rewrite at production scale.
- Backfill is a single indexed pass over `idx_execution_allocation_candidates`
  with `ON CONFLICT DO NOTHING`; idempotent; creates no delivery and no binding.
  Cost is proportional to currently accepted-unbound-unreleased executions,
  which is bounded in steady state.
- Constraints: state CHECK set, `attempt_count >= 0`, lease-consistency CHECK
  (`leased` ⇔ owner+expiry present), completed ⇔ `completed_at` NOT NULL — all
  hold for every writer path (verified per writer below).
- Privileges match the 0005 runtime-role shape: `sem_app` gets exactly
  SELECT/INSERT/UPDATE/DELETE; write privileges revoked from PUBLIC.
- Indexes cover both allocator queries (pending/retry partial index ordered by
  `next_attempt_at, created_at`; expired-lease partial index) and bounded
  reconciliation (partial candidate index on `execution`).
- Downgrade boundary: no automatic downgrade is provided (repo convention:
  forward-only sqlx migrations). Rollback is documented in the operator runbook
  §5: stop/disable the worker, retain rows, never delete deliveries or reset
  binding fields; any destructive schema rollback requires a separate reviewed
  migration.
- Operational note: indexes are created without CONCURRENTLY (sqlx migrations
  run inside a transaction). On a production-scale `execution` table the
  candidate partial index build takes a write-blocking share lock for its
  duration; schedule the migration window accordingly.
- Transition legality is enforced by application discipline (each state change
  names its precondition under row locks), not by DB triggers; the CHECK
  constraints remain the structural floor. Release cancelling a `dead` intent
  is intentional: the platform abandoned the execution, so the dead-letter is
  closed rather than resurrected.

### 6.4 Lock-order proof (supplementary to §2/§3)

Global order: **execution → allocation outbox → delivery**, with runner /
computer row locks only ever taken as FK KEY SHARE locks at leaf-insert
positions.

1. `submit_execution`: Inbox insert/lock → execution insert/lock → outbox
   insert. Only writer touching Inbox; no other transaction takes Inbox after
   execution, so the Inbox-first prefix cannot close a cycle.
2. `request_release`: execution FOR UPDATE (fencing anchor) → outbox cancel →
   delivery retract/handover-mark → release ledger → execution state.
3. `lease_next`: outbox row only, commits immediately; it never waits for an
   execution lock while holding an outbox lock, so no outbox→execution edge
   exists. A lease granted against a concurrently-releasing execution loses
   cleanly: `request_release` cancels the leased row (lease owner cleared), and
   `process_leased` re-validates state=leased ∧ owner=self under the execution
   lock before any effect.
4. `process_leased`: execution FOR UPDATE → outbox FOR UPDATE → candidate read
   → delivery INSERT (FK KEY SHARE on runner row at leaf) → outbox completion.
5. `reconcile_one_missing_outbox`: execution FOR UPDATE SKIP LOCKED → outbox
   insert (new row; ON CONFLICT DO NOTHING for the concurrent-insert race).
   Single execution lock plus a new-row insert cannot cycle.
6. `reconcile_one_stale_queued`: execution FOR UPDATE → outbox FOR UPDATE →
   delivery FOR UPDATE, with full re-validation under the locks.
7. Runner claim (`claim_once`): session/runner/computer FOR SHARE → execution
   FOR UPDATE (binding linearization point) → delivery UPDATE with the full
   eligibility predicate re-run. Claim never touches the outbox.
8. Receipt / observation: delivery-row locks only; they never wait for
   execution or outbox locks afterwards (observation FKs point only at the
   delivery row it already holds), so they cannot close a cycle with
   execution-first transactions.

Pairwise outcomes proven by integration tests at this HEAD: claim×release,
claim×stale-reallocation (both orders), reconcile×release (real signed
release), reconcile×allocator, two reconcile workers, two allocator workers,
computer slot contention, expired-lease recovery, attempt boundaries,
terminal-intent and terminal-delivery preservation, concurrent duplicate
acceptance (one Inbox row + one execution + one intent).

### 6.5 Real production-endpoint concurrency verification (this branch HEAD)

All claim-time concurrent-pair scenarios are exercised through the real
production endpoints only — no copied production SQL in any of them — with
deterministic PostgreSQL row-lock barriers (`delivery_lock_barrier` +
`pg_blocking_pids`) in `crates/sem-infrastructure/tests/execution_api.rs`.
Barrier parking is runtime evidence of the execution-row lock because every
writer's production statement order takes execution first (§6.4): parking on
the delivery step is only reachable while holding the execution lock.

- **TEST-01 Claim-first** (`real_claim_wins_and_parks_stale_reconciliation_on_execution_lock`):
  the real poll claim parks on its delivery UPDATE under a delivery-row
  barrier; the production stale reconciliation
  (`reconcile_one_stale_queued`) is then proven parked on the
  claim-held execution lock. After the barrier commits, the claim binds
  (delivered, epoch 1, exactly one delivery) and reconciliation re-validates
  under the lock and bails without a second delivery.
- **TEST-02 Reconciliation-first** (`real_poll_cannot_retrieve_retracted_delivery_after_reconciliation_wins`):
  dispatch eligibility is flipped off through the real heartbeat endpoint
  (`accepting_work=false`); the real reconciliation parks on the delivery-row
  barrier while holding the execution lock; eligibility is restored through
  the real heartbeat endpoint in that parked-but-uncommitted window, and the
  real poll claim is proven (`pg_blocking_pids`) parked on the
  reconciliation-held execution lock — the poll genuinely waits while the
  reconciliation transaction is open. After the barrier commits, the
  reconciliation retracts (`retracted` + `retry_wait`); the claim re-runs the
  eligibility predicate under the lock and wins nothing: empty deliveries,
  execution unbound, the retracted row never revived, no second delivery.
- **TEST-03 Release-first** (`real_claim_and_real_release_serialize_on_execution_lock`,
  sequence ②): a second real Runner/Computer fixture carries the scenario
  (sequence ① of the same test already covers claim-first × release with the
  real signed DispatchWins 409). The real signed `SemClient.request_release`
  parks on the delivery-row barrier holding the execution lock (fencing
  anchor `execution FOR UPDATE` first by statement order); the real poll
  claim is proven parked on the release-held execution lock — it genuinely
  waits while the release transaction is open. After the barrier commits, the
  release retracts the queued delivery and cancels the allocation intent
  (`retracted` + `cancelled`, disposition `UnboundReleaseFenced`), the poll
  returns empty deliveries, the execution stays unbound, `allocate_one` is a
  no-op for the released execution, and no `retracted`+`bound` contradiction
  can arise.

**Heartbeat fixture direct writes** (`UPDATE runner_heartbeat_state`) remain
only in TEST-01: there the claim is already parked holding the session row
`FOR SHARE`, so the real heartbeat endpoint (whose middleware updates
`runner_data_session.last_seen_at`) would build a
heartbeat→claim→barrier circular wait in that window (reproduced and
located previously). TEST-02 needs no direct write at all — both eligibility
flips go through the real endpoint in windows where no claim is parked.

**Test-infrastructure determinism hardening at this HEAD** (each driven by a
real reproduction under full-parallel runs; no production code touched, no
sleep-based ordering introduced — `pg_blocking_pids` remains the only
ordering synchronization):

- `#[sqlx::test]` pools cap at 5 connections while parked claim/reconcile/
  release transactions legitimately hold their connections until the barrier
  commits; barrier and probe traffic therefore uses a dedicated observer pool
  connected to the same test database (`observer_pool`), so observation
  capacity never starves behind parked writers (PoolTimedOut reproduced).
- Observation deadlines are 30 s (60 s for R3-01's request wrappers). On
  timeout the wait dumps the full `pg_stat_activity` state of the test
  database into the panic message, so a broken barrier leaves an auditable
  scene.
- The real signed test client (`client()`) uses a 60 s request timeout: a
  release request racing a parked transaction on a saturated runner must
  outlive the 30 s observation window, or it dies client-side and the lock
  evidence is lost (10 s timeout reproduced).

Local verification at this HEAD: `cargo fmt --all -- --check` green;
workspace suite 212/212 green including repeated full-parallel runs of the
barrier binary; `cargo clippy --workspace --all-targets -- -D warnings` green.
CI at the test-change commit `267b1e6` (2026-12-15): push CI run
`49523360439` green (Format/Test/Clippy); the same head also ran green as
PR-CI `49523373406` and SEM Protocol Contract Validation `49523373533`
(PR #39 context). This review update lands as a docs-only commit on top; its
own push re-runs the identical test code and is checked before handoff.

### 6.6 Gates still open

- Independent review of this fix round, the revised migration, and this
  real-endpoint concurrency round — **pending**. Nothing above is Approved;
  the D-1 protocol set remains Draft and must not be marked Approved or
  Active by this work.
