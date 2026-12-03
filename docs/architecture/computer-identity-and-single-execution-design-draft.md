# Computer Identity and Single-Execution Reservation — Design Draft

- Status: **Technical design proposal / not approved for implementation**
- Date: 2026-12-03
- Product invariant: multiple Computers may execute different Tasks in parallel; one stable Computer may execute at most one active or infrastructure-uncertain Execution.
- Related: [Computer-Level Single-Execution Policy](../protocol/COMPUTER-LEVEL-SINGLE-EXECUTION-POLICY.md), [Current Implementation Audit](../audit/computer-single-execution-2026-12-03.md).

## 1. Goals and non-goals

### Goals

1. Give each physical/virtual computer a stable SEM-recognized identity that survives Runner process restart and authenticated control-channel reconnect.
2. Atomically reserve one and only one execution slot per Computer across concurrent scheduler workers.
3. Allow different Computers to execute different Tasks concurrently.
4. Allow multiple Agent providers/CLIs to be installed on one Computer while selecting only one provider for its active Task.
5. Preserve the reservation through disconnects, process uncertainty, SEM restarts and cleanup failures.
6. Keep AI-PM as the only authority for Task/Run business state and retry decisions.

### Non-goals

- Multiple concurrent Task executions on one Computer.
- A persistent Agent organization tree or a separate Agent Work Unit state machine.
- SEM interpreting Task IDs, prompts, approvals or business completion.
- Replacing AI-PM Task/Run/DAG/Lease systems.

## 2. Proposed identity model

Introduce a stable SEM-owned `computer_id` distinct from `runner_id`.

| Identity | Owner | Lifecycle | Purpose |
|---|---|---|---|
| `computer_id` | SEM | Host enrollment → active → revoked/retired | Stable identity and concurrency scope for one physical/virtual computer |
| `runner_id` | SEM | Runner installation registration → active/revoked | Authenticated Runner service identity |
| `connection_id` | SEM | One authenticated WSS connection | Fences stale transport sessions |
| `boot_id` | Runner Supervisor | One OS/Runner boot cycle | Reconcile local process inventory after restart |
| `execution_id` | AI-PM | One authorized execution attempt | Opaque cross-service execution correlation |
| `binding_epoch` | SEM | Incremented on binding/rebinding | Fences stale delivery, observations and release |
| `process_identity` | Runner Supervisor | Exact OS process instance | Positive process-start/exit evidence |
| Agent profile | Host configuration | Versioned configuration | Select Codex/Claude Code/etc. for the one active Task |

The `computer_id` is a random SEM-issued identity, not a hardware fingerprint. Hostnames, IP addresses, MAC addresses and hardware serials are mutable/privacy-sensitive metadata and must not be identity keys. A `computer_id` is immutable for the lifetime of that enrolled Computer: neither Runner nor an operator may edit it or replace it during ordinary key rotation.

### 2.1 SEM service identity and first-time Computer enrollment

SEM creates a durable service identity on first initialization:

- SEM generates a service signing keypair automatically during initial service setup.
- The SEM service private key remains exclusively under SEM control and is never sent to a Runner. It is not a Computer key or a Runner key.
- The service identity and private key must survive ordinary process restarts and upgrades; startup must not silently generate a replacement identity. Key custody, backup, rotation and recovery are separate security requirements.
- The exact cryptographic algorithm and storage mechanism remain subject to security review.

For each new Computer enrollment, an authenticated SEM administrator asks SEM to issue a one-time enrollment code:

- SEM itself allocates the immutable `computer_id`.
- The displayed code has two components: `ComputerId + RandomCode`.
- `RandomCode` is a cryptographically random, high-entropy, single-use secret. It is scoped to that Computer and SEM service instance, expires, and can be revoked before redemption.
- SEM stores only a verifier/hash of the random component, together with the target `computer_id`, expiry, status and audit metadata. The raw random component is displayed only when issued.
- Redemption is atomic. Concurrent or repeated attempts can bind at most one Runner key to that enrollment; a consumed code cannot be reused.

Before redemption, the Runner generates its own signing keypair locally. It submits the enrollment code and its public key to SEM. SEM validates the code, atomically consumes it, creates the Runner registration and binds the submitted public key to the already-issued `computer_id`. The Runner private key never leaves the host. The registration code is not used for reconnects or ordinary execution delivery.

After enrollment, the Runner proves possession of its private key for authenticated SEM control-channel sessions. Planned key rotation is authorized by proof of possession of the currently trusted private key and binds a new public key to the same immutable `computer_id`. Loss of the current private key requires an explicit administrator-authorized recovery/re-enrollment procedure; it must not silently create a new Computer identity or release old uncertain execution reservations.

## 3. Runner topology options

### Option A — one active Runner service per Computer (recommended V1)

- One host-level Runner Supervisor is enrolled for each Computer.
- The Supervisor may manage multiple configured Agent providers/CLI profiles.
- SEM enforces at most one active Runner registration per Computer.
- Runner Supervisor launches at most one Harness process at a time.
- This is the simplest topology and aligns with the current user requirement without adding multi-Runner host complexity.

### Option B — multiple Runner registrations per Computer

- Multiple Runner instances may be registered to one Computer.
- Every Runner must cryptographically bind to the same `computer_id`.
- SEM must reserve capacity by `computer_id`, never by `runner_id`.
- Runner Supervisor instances must share a host-level lock/process registry or a single host agent must arbitrate them.
- This offers more deployment flexibility but increases enrollment, local mutual-exclusion and recovery complexity.

**Recommendation:** implement Option A for V1, but retain the separate `computer_id` and `runner_id` model so a future Option B does not require redefining the invariant. Option A must be enforced by SEM's enrollment transaction, not merely documented operationally.

## 4. Persistence proposal

Candidate SEM-owned tables (names are illustrative):

### `computer`

- `computer_id` primary key
- `public_key` / `key_version` or a normalized key table
- `status`: active / quarantined / revoked / retired
- `display_name`, `platform`, optional labels
- `created_at`, `last_seen_at`, `revoked_at`

### `computer_enrollment_code`

- enrollment record ID
- target `computer_id` foreign key
- random-code verifier/hash (never the raw code)
- expiry, consumed/revoked state and audit metadata
- atomic single-use redemption constraint

### `runner`

- `runner_id` primary key
- `computer_id` foreign key
- runner public-key identity, key version, status
- supported Agent profiles/capabilities
- supervision policy and enrollment audit metadata
- V1 unique active Runner per Computer (partial unique index or transactionally guarded enrollment)

### `runner_connection`

- `connection_id` primary key
- `runner_id`, `boot_id`, session sequence, authenticated/connected/last-heartbeat facts
- no concurrency authority independent from `computer_id`

### `execution`

Extend the current execution ledger with selected `computer_id`, `runner_id`, `binding_epoch`, delivery/process lifecycle facts and current version. Request acceptance remains distinct from actual Computer assignment.

### `computer_execution_slot`

- `computer_id` primary key — the single slot
- `execution_id` unique foreign key
- `binding_epoch`
- `state`: reserved / bound / delivering / starting / running / releasing / uncertain
- reservation and last-observed timestamps

The primary key on `computer_id` is the database-level single-slot guard. Acquisition must occur in the same SEM transaction that selects/locks the Computer and binds the execution. The slot is retained through uncertain/releasing states and deleted or marked free only after positive process termination evidence and ledger reconciliation. Exact DDL, lock ordering and crash recovery require a separate review.

An alternative is a partial unique index on `execution(computer_id)` over active states. The dedicated slot table is preferred because it separates capacity reservation from execution history and makes uncertain occupancy explicit.

## 5. Dispatch transaction

1. AI-PM submits an opaque execution request with stable `execution_id` and idempotency key. SEM durably accepts it into its queue; acceptance alone does not mean a Computer has been assigned.
2. SEM scheduler selects an eligible Computer/Runner based on registration, authenticated connection, supervision mode, Agent profile and resource health.
3. In one SEM transaction:
   - lock the Computer row (stable lock order);
   - verify Computer active/not quarantined;
   - verify its current Runner is eligible;
   - insert `computer_execution_slot(computer_id, execution_id, binding_epoch, state='reserved')`;
   - bind the selected Computer/Runner and advance execution state/version.
4. Unique conflict means the Computer is busy; SEM tries another Computer or leaves the request queued. It must not create another slot.
5. After commit, SEM delivers the request over the authenticated Runner control channel (transport selected separately; persistent WSS is deferred to 2.0).
6. Runner Supervisor durably deduplicates `delivery_id`, acquires a host-local single-process lock, writes its process registry, launches the selected Agent profile and reports exact process identity.
7. The same execution request retry reuses the original `execution_id`; duplicate delivery returns the existing disposition and cannot start a second Harness.
8. Different Computers can reserve and run independent executions concurrently.

The SEM transaction is the authoritative Computer capacity gate. AI-PM does not need to know the selected Computer before SEM chooses it; AI-PM records the infrastructure binding returned by SEM for observability and recovery correlation.

## 6. Release and uncertainty

- AI-PM decides business completion/cancellation and sends a release instruction.
- SEM validates `execution_id + binding_epoch`, marks the slot releasing, and sends a stop request.
- Runner Supervisor performs graceful/forced stop under policy and reports exact process-exit/cleanup evidence.
- SEM marks the execution released and frees the Computer slot only after the positive evidence is accepted and reconciled.
- control-channel disconnect, missing heartbeat, missing PID in a later process listing, workspace deletion, or Task terminal status cannot free the slot.
- If the host is permanently lost and cannot prove termination, the slot remains quarantined until an independently verified host isolation/retirement procedure is completed. Human override must be explicit, audited and must not falsely claim the process exited.

## 7. AI-PM integration

- AI-PM remains authoritative for Project, Task, Run, dependencies, readiness, authorization, priority, project quotas and business retry.
- SEM remains authoritative for Computer enrollment, Runner identity, slot reservation, delivery, process observations and release evidence.
- AI-PM migration 0053's `uq_task_run_device_active` continues to protect the direct Client Registry Device claim path. It must not be assumed to protect SEM dispatch, because SEM selects the Computer after request submission and the current SEM path does not populate `lease_client_id`.
- AI-PM may persist SEM's returned `computer_id`, `runner_id`, `binding_epoch` as infrastructure correlation/read-model data; it must not create a second Computer-slot state machine.
- SEM must not write AI-PM business state or infer Task completion from process observations.

## 8. Required acceptance tests

1. Two scheduler workers concurrently offer different Tasks to the same Computer: exactly one reservation succeeds.
2. Two different Computers concurrently accept different Tasks: both succeed.
3. Same Computer has multiple Agent profiles: only one active Harness process exists.
4. Duplicate Platform request and duplicate Runner delivery: one logical execution and one process.
5. Runner disconnect before ACK, after ACK, during start, and while running: slot remains held until reconciliation.
6. Runner process exits naturally before release; release then converges idempotently.
7. Release arrives before process start completes: late start is fenced.
8. Old binding release/observation after rebind: rejected by epoch fencing.
9. SEM restart with active and uncertain slots: all occupancy restored, no optimistic free slot.
10. Host key loss/re-enrollment: old slot and old process authority are not silently inherited.
11. A valid one-time enrollment code binds at most one Runner public key to the SEM-issued ComputerId; replay and concurrent redemption fail.
12. Planned Runner key rotation requires proof using the currently trusted private key and preserves ComputerId.
13. SEM service restart preserves its service identity; it does not silently regenerate the service key.
14. Attempt to register a second active Runner for the same Computer under V1 Option A: rejected transactionally.
15. AI-PM retry creates a new execution_id only after the old attempt's safety/recovery policy permits it.

## 9. Open design questions before implementation

- Should V1 strictly enforce one active Runner registration per Computer (recommended), or support multiple Runner registrations sharing one Computer slot from day one?
- Which OS-protected storage mechanisms are supported for the Runner private key on Windows and Linux?
- Which durable secret store and backup/recovery policy protect the SEM service private key?
- What exact host-isolation/retirement evidence permits an operator to release a permanently unreachable Computer slot?
- What exact administrator-authorized recovery ceremony is required when the Runner private key is lost, while preserving the immutable ComputerId?
- Should AI-PM's existing `devenv.device` identity be linked to SEM `computer_id`, or remain a separate legacy Client Registry identity with an explicit mapping?

No code, migration, protocol schema, or deployment change is authorized by this draft. Resolve these questions and complete bilateral review first.
