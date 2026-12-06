# Runner Identity Renewal and Recovery Lifecycle V1 — Cross-Repository Design

- Status: **PROPOSAL / REVISION_READY_FOR_INDEPENDENT_REVIEW**
- Date: 2026-12-06
- Scope: SEM + Linux Runner + Windows Runner identity lifecycle
- Baseline: SEM `main` at `4c4bce7038d1d67b49fdea13e74bf94ce85810a9`
- Related tracking: [SEM #30](https://github.com/luqizheng/smark-sem/issues/30), [Linux #16](https://github.com/luqizheng/smark-linux-runner/issues/16), [Windows #8](https://github.com/luqizheng/smark-window-runner/issues/8)
- R3 context: [Independent review PR #29](https://github.com/luqizheng/smark-sem/pull/29)

> This document is a design proposal, not an approved protocol revision. It does not change wire contracts, database schema, production code, or R3 findings. Where existing behavior is described, it is explicitly separated from recommendations.

## 1. Executive decision proposal

**Do not introduce Re-enrollment as a third identity lifecycle protocol in V1.** The codebase already has two distinct mechanisms with different authorization properties:

1. **Planned key renewal:** authenticated Runner key rotation through the existing `POST /internal/runner/v1/keys/rotations` endpoint. The current key proves possession and authorizes the next key version.
2. **Lost-key / unavailable-key recovery:** SEM-host-local administrator command `sem-server admin runner recover-key`. It does not require the old private key; it requires an active Computer, the current active Runner, operator/reason/evidence references, and a hard 900-second no-successful-authentication gate.

Keep those paths separate. Do not make the initial enrollment redemption endpoint accept an already-enrolled Computer, do not add an anonymous recovery HTTP endpoint, and do not add a third Re-enrollment API/state machine unless a later approved use case proves the existing two paths insufficient.

This recommendation reduces protocol surface and preserves the current security distinction:

| Situation | Correct existing mechanism | Authorization |
|---|---|---|
| Planned renewal; current private key available | Online key rotation | Proof signed by current active key |
| Current private key lost/unavailable | SEM local `recover-key` | Trusted SEM host operator + mandatory evidence references + quiescence gate |
| Computer retired/revoked | Neither | Fail closed; no identity resurrection |

**Critical independent defect:** R3-X-01 remains open. The clients must persist and replay the exact original rotation request payload for the same `request_id`; they must not regenerate challenge/nonce/signature under that ID, and must not delete the pending private key while the result is unknown or conflicting. This defect is not resolved by this lifecycle design.

## 2. Authority and non-goals

### 2.1 Authority boundary

- **SEM** is authoritative for ComputerId, RunnerId, active public key, key_version, Runner/Computer status, identity audit and infrastructure lifecycle.
- **Runner** generates and protects private key material, persists exact idempotency anchors, executes the SEM identity protocol and reports local operational state.
- **AI-PM** owns business Task semantics, task authorization, approval, acceptance and knowledge publication. SEM and Runner do not implement or replace professional Agents, task planning, business workflow or business authorization.
- A successful identity operation is not an execution grant, process-exit proof, host-isolation proof, or execution-slot release.

This follows SEM `AGENTS.md` rule 3 and the existing identity protocol's statement that identity assertions are not access tokens or execution grants.

### 2.2 Explicit non-goals

- No PREPARE/COMMIT/CONFIRM protocol.
- No new Re-enrollment HTTP endpoint, anonymous recovery endpoint, or new identity state machine.
- No production code or wire DTO change in this design PR. A narrowly scoped SEM database migration may be required for the recovery-operation uniqueness guard; this remains a design decision pending migration/schema review.
- No automatic enrollment-code re-issue for an already-active Computer.
- No execution release, reservation transfer, process termination, or host-isolation claim as a side effect of key recovery.
- No TLS/HTTPS implementation, proxy configuration, or deployment rehearsal. SEM `AGENTS.md` rule 2 defers transport security work until after SEM 2.0.
- No changes to Runner's role: Runner launches and supervises mature external Agent tools; it does not implement Agent reasoning, planning, decomposition or business orchestration.

## 3. Baselines and source-of-truth map

### 3.1 Repository baselines

| Repository | Relevant branch | Exact HEAD | Relation to main | Merge base | Notes |
|---|---|---|---|---|---|
| SEM | `main` | `4c4bce7038d1d67b49fdea13e74bf94ce85810a9` | baseline | — | This design PR branches from this commit |
| Linux Runner | `feat/linux-sem-identity-r2` | `7d90146a6a59dfe15725462db3d51c875b648891` | diverged; +3 / -2 | `b991613a6b384794777bb3907483caf045b80313` | Identity client exists only on this feature branch, not Linux main |
| Windows Runner | `feat/windows-sem-identity-r2` | `adc5174b4fe42fb3c7c63629fae1ea6aec9af507` | diverged; +4 / -2 | `a7f6697a6e7b136464d25b0bd78801b240511771` | Identity client exists only on this feature branch; Desktop Agent is not wired to it |

The two Runner feature branches are not fast-forward equivalents of main. Any future integration must explicitly reconcile their divergence; do not silently merge them as part of this design.

### 3.2 SEM implementation facts

| Capability | Source | Current behavior |
|---|---|---|
| Issue one-time enrollment | `crates/sem-application/src/identity.rs::issue_enrollment`; `apps/sem-server/src/cli.rs` | SEM creates an immutable Computer and one-time code; code is shown once and stored server-side as a verifier |
| Redeem enrollment | `crates/sem-application/src/identity.rs::redeem_enrollment`; `crates/sem-infrastructure/src/identity/runner_api.rs` | Atomic single-use code consumption, new Runner creation, initial public-key binding and idempotency record |
| Authenticate | `crates/sem-application/src/identity.rs::issue_challenge/verify_authentication` | Challenge is purpose/identity/key-version bound; Runner proves possession of active private key |
| Planned rotation | `crates/sem-application/src/identity.rs::rotate_key`; `runner_api.rs` | Old key authorizes new public key; SEM atomically revokes old key, activates next key, increments version and records idempotency/audit |
| Lost-key recovery | `crates/sem-application/src/identity.rs::recover_key`; `apps/sem-server/src/cli.rs` | SEM-local admin operation; preserves ComputerId/RunnerId; rotates active key/version without old-key proof |
| Recovery gates/tests | `crates/sem-infrastructure/tests/runner_identity_recovery_gate.rs` | Real PostgreSQL tests cover quiescence, old-key invalidation, transaction rollback, auth-vs-recovery serialization, and no execution-table writes |

The protocol contract is `docs/protocol/RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md`. Its enrollment and rotation sections specify idempotency and exact retry semantics. It explicitly says lost private-key recovery is an administrator-controlled SEM-side procedure, outside the Runner HTTP API.

The architecture implementation record is `docs/architecture/computer-identity-enrollment-v1-implementation-design.md`. Its recovery section is the most direct source for the 900-second gate and the limits of execution/host isolation evidence.

### 3.3 Linux Runner facts (feature branch only)

| Area | Source | Observed behavior / gap |
|---|---|---|
| Identity client | `src/sem_identity/client.rs` | Enroll, authenticate and rotate client; existing identity blocks a fresh enroll |
| Identity store | `src/sem_identity/store.rs` | Identity and pending documents use restrictive permissions and crash-conscious temp-write/fsync/rename/directory-fsync behavior; corruption fails closed |
| Operator CLI | `src/bin/smark-identity-ctl.rs` | Separate process from any future long-running Runner integration; supports enroll/authenticate/rotate/status |
| Rotation retry | `SemIdentityClient::rotate` | Re-fetches challenge while reusing request_id; `PAYLOAD_CONFLICT` currently clears pending rotation — R3-X-01 |
| Process coordination | identity store/client | No shared cross-process identity-directory lock was found in the reviewed feature branch. The reviewed branch has a separate CLI process; if multiple invocations or a future long-running client can touch the same identity directory concurrently, they can race pending-state transitions. Enforce a single-writer boundary before enabling that topology |

The Linux repository's reviewed feature-branch tree contains no root `AGENTS.md`. Before implementation/integration, add repository-local governance rules requiring SEM contract authority, no protocol dialects, credential hygiene, fail-closed identity handling, accurate execution-exit claims, and the external-Agent-only Runner boundary. That governance addition is not part of this design-only PR.

### 3.4 Windows Runner facts (feature branch only)

| Area | Source | Observed behavior / gap |
|---|---|---|
| Identity client | `src-csharp/WindowRunner.Sem/SemIdentityClient.cs` | Enroll, authenticate and rotate client; existing identity blocks fresh enroll |
| Identity store | `src-csharp/WindowRunner.Sem/IdentityStore.cs` | DPAPI CurrentUser-protected documents; temp write, flush-to-disk and replace; unavailable user profile fails closed |
| Concurrency | `SemIdentityClient` | Instance-local `SemaphoreSlim`; not a cross-process lock. Separately, `WindowRunner.Desktop/App.xaml.cs` acquires `SingleInstanceGuard` before constructing the Supervisor, so the current Desktop Agent application boundary enforces one primary process and forwards secondary launches to it. Preserve that guard and keep SEM identity lifecycle ownership inside the primary interactive user-session process |
| Rotation retry | `RotateAsync` | Re-fetches challenge while reusing request_id; `PAYLOAD_CONFLICT` currently clears pending rotation — R3-X-01 |
| Desktop integration | Desktop Agent | Client library exists on feature branch, but Desktop Agent is not yet wired to it |

Windows integration must preserve the single-process Desktop Agent, interactive user-session lifecycle, DPAPI user/profile binding, Tray/login behavior and explicit Exit semantics. Do not convert this to a Windows Service as part of identity work.

## 4. Existing lifecycle sequences

### 4.1 Initial enrollment (existing behavior)

```mermaid
sequenceDiagram
    participant Admin as SEM operator
    participant SEM as SEM identity service
    participant Runner as Runner host
    Admin->>SEM: Create Computer + one-time enrollment code
    SEM-->>Admin: Immutable ComputerId + one-time code
    Admin->>Runner: Provision code + SEM trust configuration
    Runner->>Runner: Generate keypair; persist pending request and private key
    Runner->>SEM: POST enrollments/redeem (request_id, code, public key)
    SEM->>SEM: Consume code + create Runner + bind key + audit (transaction)
    SEM-->>Runner: RunnerId + key_version
    Runner->>Runner: Persist active identity; erase enrollment secret
```

Facts:
- ComputerId is created by SEM, immutable, and is not chosen by Runner.
- V1 allows one active Runner registration per Computer.
- Redeeming a new enrollment code for an already-active Computer is not the current re-enrollment mechanism; the active-Runner uniqueness constraint prevents treating ordinary redemption as a replacement path.
- Same enrollment `request_id` + same payload replays the original outcome; same ID + different payload conflicts.
- Enrollment response loss must be recovered by exact replay, not by generating another key or creating another Computer.

### 4.2 Planned key rotation (existing behavior)

```mermaid
sequenceDiagram
    participant Runner
    participant SEM
    Runner->>Runner: Generate next keypair; durably persist pending key
    Runner->>SEM: Request key_rotation challenge
    SEM-->>Runner: Signed single-use challenge
    Runner->>Runner: Verify SEM signature; sign rotation transcript with current key
    Runner->>SEM: POST keys/rotations (request_id, exact payload)
    SEM->>SEM: Validate old-key proof; atomic key switch + idempotency + audit
    SEM-->>Runner: New key_version
    Runner->>Runner: Atomically promote pending key; retain no stale pending state
```

Protocol V1 specifies immediate old-key revocation after the SEM transaction commits; there is no overlap period. Unknown mutating outcomes must retry the exact same request ID and payload. A fresh challenge is not interchangeable with the original challenge for an already-created signed rotation request.

### 4.3 Lost-key recovery (existing behavior)

```mermaid
sequenceDiagram
    participant Operator as SEM host operator
    participant Runner as Replacement/rebuilt Runner host
    participant SEM as SEM local admin + identity DB
    Runner->>Runner: Generate replacement key; protect and durably persist private key
    Operator->>Operator: Confirm host isolation and reconcile execution ledger externally
    Operator->>SEM: admin runner recover-key (ComputerId, public key, operator, reason, evidence refs)
    SEM->>SEM: Check Computer active, active Runner, evidence fields, 900s gate
    SEM->>SEM: Atomic revoke old key + activate next version + update Runner + append audit
    SEM-->>Operator: Recovery result + next key_version
    Operator->>Runner: Convey approved recovery result through controlled local procedure
    Runner->>Runner: Adopt already-persisted replacement key and record version
```

The final two steps are **not yet a standardized Runner workflow**. The server-side command exists, but a safe, documented cross-platform adoption procedure remains a design gap. F-01 below defines the required operator operation ID, exact retry, and read-back contract. No Runner HTTP self-service recovery endpoint exists.

## 5. Recovery semantics and hard safety boundaries

### 5.1 What SEM recover-key enforces

The current SEM application implementation:
1. Validates the new public key and non-empty reason/evidence references.
2. Requires the Computer to remain active and finds its active Runner/current active key.
3. Rejects recovery if SEM observed a successful authentication within the last `RECOVERY_QUIESCE_SECONDS = 900`.
4. Reads a database-wide pending-execution count for audit context.
5. In one transaction, revokes the old active key, inserts the next active key, updates Runner.current_key_version, and appends the audit event.
6. Rolls back the complete key transition if a later transactional write, including audit, fails.

### 5.2 What the gate does not prove

- 900 seconds without successful authentication is an activity observation, not proof of process exit or host isolation.
- Evidence references supplied by the operator are recorded as unverified references; SEM does not independently verify the referenced evidence.
- The V1 pending-execution count is database-wide and cannot be attributed to a particular Runner because V1 lacks the required execution-to-runner binding.
- Recovery does not write execution, inbox, release-log, reservation, or process-exit state. It releases zero execution slots.
- A recovered identity does not authorize an old process or a replacement process to resume a previously bound execution.
- Computer retirement is terminal for this flow: recover-key rejects a non-active Computer. No identity resurrection path is proposed here.

### 5.3 Local key adoption safety invariant

**The replacement private key must be durably protected on the Runner host before its public key is handed to the SEM operator.** Otherwise, SEM could commit the new public key and revoke the old key while the Runner has no recoverable copy of the corresponding private key.

After SEM reports success:
- Runner must not attempt ordinary authentication with the revoked old key.
- Runner must adopt only the exact locally persisted replacement key whose public-key fingerprint was provided to the operator.
- The key_version recorded locally must match the operator-confirmed SEM result.
- If local adoption/persistence fails, retain the replacement private key and pending recovery record; stop identity-dependent operation and require controlled operator reconciliation.
- Never regenerate a new key automatically after SEM may have committed the supplied public key.
- Do not clear the recovery journal solely because an operator command returned success; first verify local durable adoption and record the matching version/fingerprint.

This proposal intentionally does not prescribe a new wire API for recovery confirmation. The operator runbook and platform-specific local journal format require independent review before implementation.

### 5.4 F-01 correction proposal — idempotent operator recovery and authoritative read-back

**Problem being corrected:** the current `recover-key` command has no stable operation ID, its audit detail has no replacement-key fingerprint, and its output does not let an operator reconcile a lost response. Re-running the current command performs another key-version transition. This is a P1 blocker; the following is a proposed correction, not current behavior.

**Operation preparation and identity**

1. Before any SEM mutation, Runner creates a cryptographically random UUID `recovery_operation_id` and durably stores it with the protected replacement private key, ComputerId, expected RunnerId, source key version, and SHA-256 fingerprint of the 32-byte replacement public key.
2. The operator receives that operation ID and the matching public key through the existing controlled local procedure. The CLI requires `--recovery-operation-id`, `--expected-runner-id`, and `--expected-source-key-version` on every `recover-key` invocation. SEM must compare the supplied expected RunnerId and source key version with the locked current active Runner/key before a new mutation; mismatch fails closed. The ID is scoped to one immutable ComputerId; it is not an HTTP request ID and does not create a Runner-facing recovery endpoint.
3. The operation payload digest binds the operation ID, ComputerId, expected RunnerId, expected source key version, public-key fingerprint, operator, exact reason bytes, and both evidence-reference byte strings. Reusing the same operation ID with any different bound value is a conflict. In particular, a different public-key fingerprint must always fail closed.

**SEM transaction and idempotency**

1. `recover_key` validates the operation ID and canonical digest, then performs a read-only lookup by `(computer_id, recovery_operation_id)` before requiring an active Computer/Runner or applying the quiescence gate. If a prior event exists, compare the digest and return the historical receipt (or conflict) without mutation. If no event exists, validate the Computer is active, lock its active Runner row, and **recheck the operation lookup after acquiring the lock** before evaluating the 900-second gate or applying a new key version. This second lookup closes the race where another invocation committed while this invocation waited for the Runner-row lock. If the Computer/Runner is inactive and no prior event exists, reject the new operation.
2. If a prior event exists and its stored payload digest matches, return its original RunnerId, source/target versions, fingerprint and timestamp as an idempotent replay; do not mutate keys or append a second recovery event. If any bound value differs, return a deterministic conflict and do not mutate.
3. For a new operation, keep the existing 900-second gate and all current safety checks. In the same transaction as old-key revocation/new-key activation/version update, append the recovery audit event containing `recovery_operation_id`, `expected_runner_id`, `expected_source_key_version`, actual RunnerId, public-key SHA-256 fingerprint, payload digest, `canonicalization_version`, actual source/target key versions and existing evidence/audit details. The receipt must record the canonicalization version under which the payload digest was computed (P3-3), so a future reader can judge digest equivalence — or refuse to judge it — from the receipt alone (encoding rules in §5.5).
4. Add a database uniqueness guard for `(computer_id, recovery_operation_id)` on `runner.key_recovered` events. The preferred minimal candidate is a partial unique expression index over `identity_audit_event(computer_id, ((detail->>'recovery_operation_id')::uuid))`, restricted to `action = 'runner.key_recovered'`, non-null `computer_id`, and rows containing the operation-ID detail key. UUID casting makes alternate textual UUID spellings compare as the same identifier instead of bypassing a text index. Pair it with a database CHECK constraint for rows that contain this field (P3-1): when `detail` has a `recovery_operation_id` property, its JSON value must be a JSON string whose text is the canonical lowercase hyphenated UUID form. The predicate must test the JSON type explicitly, not merely the extracted text, so it rejects every non-string JSON value: JSON number, JSON boolean, JSON object, JSON array, and JSON null — including an explicit `null` literal, because the key-presence test (`detail ? 'recovery_operation_id'`) is true for a null-valued property and cannot be the only gate. A string value that is not the canonical UUID spelling (uppercase, unhyphenated, braced, URN form, or any other variant the PostgreSQL `::uuid` cast would silently accept) must also be rejected, so non-canonical representations cannot bypass the uniqueness guard. In shape, the predicate is: `(NOT (detail ? 'recovery_operation_id')) OR (jsonb_typeof(detail->'recovery_operation_id') = 'string' AND detail->>'recovery_operation_id' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')`. As written it applies to any row containing the property regardless of `action`, which is deliberately stricter than the `runner.key_recovered`-restricted index; no other action may use this property name. This prevents malformed values from making index creation/inserts fail unpredictably. Historical recovery events without this property remain valid and outside the index: an absent property satisfies the constraint, and rows written by the current implementation (`crates/sem-application/src/identity.rs::recover_key`) contain no such property. Before implementation, verify the UUID cast is accepted as immutable by the target PostgreSQL version, validate the CHECK constraint against existing data, inspect the query plan, and follow migration conventions. If any of these checks fail, stop and evaluate a dedicated recovery-operation table rather than weakening the invariant. The Runner-row lock is the normal serialization mechanism; the database guard is the final invariant against alternate writers or future code paths. Do not silently assume no migration is needed.

**Migration feasibility notes (author-side source inspection; not independent approval)**

- The existing table is `identity_audit_event(event_id, occurred_at, action, computer_id, runner_id, enrollment_code_id, key_version, operator, detail JSONB)` per migration `0002_computer_identity.sql` (P3-4); `action` already permits `runner.key_recovered`.
- Migration `0004_identity_audit_append_only.sql` protects audit rows from UPDATE/DELETE/TRUNCATE and grants the runtime `sem_app` role SELECT/INSERT. A new index and CHECK constraint are schema objects owned by the migration role; they do not require weakening append-only behavior or granting runtime mutation rights.
- Existing historical recovery events have no `recovery_operation_id` field in the current implementation. The proposed CHECK must explicitly allow the field to be absent, preserving those records.
- The migration must be additive and must not update historical audit rows. Build/validate the CHECK and unique index without changing the meaning of existing events. If validation discovers malformed rows that contain the new field, stop for explicit data review; do not rewrite immutable audit history.
- The transaction must insert the recovery audit event and switch the active key in the same database transaction, as today. The audit receipt must persist expected RunnerId and expected source key version as well as actual RunnerId and source/target versions, so the digest can be reconstructed and independently verified. A uniqueness violation must abort/rollback the complete key transition. The application must then load the winning operation receipt and compare the canonical digest; same operation ID + same digest returns the original receipt, while a different digest returns conflict. The receipt must preserve every digest input, including expected RunnerId and expected source key version, plus the `canonicalization_version` under which the digest was computed (P3-3), so digest equivalence can be judged from the receipt alone. Never treat a bare unique-violation as success.
- Initial lookup by `computer_id + recovery_operation_id` occurs before active-state/quiescence checks for historical replay. For a new operation, lock the active Runner, re-query the operation ID after acquiring the lock, then apply current-state gates and mutate. The unique index remains the final race guard for concurrent or alternate writers.

**Migration execution runbook (P3-2).** The migration is executed in exactly this order; each step's evidence is recorded before proceeding:

1. **Check existing data (pre-flight).** Record the row count of `identity_audit_event` and scan for rows whose `detail` contains the `recovery_operation_id` property, testing each against the type + canonical-UUID predicate of the CHECK above. With the current implementation this scan is expected to find zero rows (no code path writes the property yet); the scan must still run and its result recorded, because the later stop decision depends on measured data, not assumptions.
2. **Add the CHECK as NOT VALID.** `ALTER TABLE identity_audit_event ADD CONSTRAINT ... CHECK (...) NOT VALID`. This is a catalog-only change under a brief ACCESS EXCLUSIVE lock; no table scan occurs.
3. **Validate the CHECK.** `ALTER TABLE identity_audit_event VALIDATE CONSTRAINT ...` performs the full-table scan. On PostgreSQL 16 (the major version pinned by this repository's CI, `postgres:16`), validation takes only a SHARE UPDATE EXCLUSIVE lock: concurrent SELECT/INSERT on the audit table continue and the append-only triggers are unaffected; it does not hold ACCESS EXCLUSIVE during the scan. The brief ACCESS EXCLUSIVE window is limited to the step-2 catalog change. Plain `ADD CONSTRAINT` without `NOT VALID` would scan under an ACCESS EXCLUSIVE lock and must not be used here. Concurrent DDL on the table is blocked while validation runs.
4. **Stop on nonconforming data.** If step 1 or step 3 finds any row containing the property that is not a canonical UUID string, stop the migration there and enter explicit human data review. Do not auto-repair, rewrite, or delete the offending rows — history is immutable (the 0004 append-only triggers reject UPDATE/DELETE/TRUNCATE) — and the migration does not proceed until a data owner has reviewed the rows and decided; the resolution itself must not mutate audit rows.
5. **Create the partial unique expression index only after CHECK validation passes.** The current migration runner (`sqlx::migrate!("../../migrations")` in `apps/sem-server/src/main.rs`) executes each migration file inside a transaction, so `CREATE INDEX CONCURRENTLY` is unavailable in this flow; use a plain `CREATE INDEX` for the partial unique expression index. A plain build takes a SHARE lock that blocks concurrent INSERTs on the audit table (reads continue) for the build duration.
6. **Check the index creation result.** Confirm the index exists and is valid (catalog inspection, `pg_index.indisvalid`), confirm it is the expected partial expression index over the `::uuid` cast with the intended `action`/field predicates, and inspect the query plan (`EXPLAIN`) of the operation-ID lookup to confirm the index is actually used.
7. **Migration acceptance.** Re-run the step-1 scan (all rows conform), re-confirm `sem_app` still holds only SELECT/INSERT on `identity_audit_event` and the append-only triggers are in place, and record all evidence as the migration acceptance record.

**Expected impact at V1 audit-table scale.** The table accrues one row per identity event, including one per successful authentication (`runner.authenticated`), so its size is driven by fleet activity, not by a fixed bound. V1 is a small-fleet deployment; at such row counts the step-3 validation scan and the step-5 index build are expected to complete in well under a second, and the step-2 ACCESS EXCLUSIVE window is metadata-only. The runbook nevertheless requires step 1 to measure the actual size and schedule the change window from that measurement instead of assuming it. If a future deployment grows the table to where a SHARE-locked index build is unacceptable, that is a schema-review trigger to revisit migration conventions (e.g. non-transactional migration support for `CREATE INDEX CONCURRENTLY`), not a reason to skip any validation step.

5. A repeated invocation with the same operation ID and same payload must return the original outcome even after process restart or lost CLI output. A repeated invocation with a different fingerprint/payload must fail without changing the active key.

**Authoritative read-back**

Add a read-only SEM-local command, e.g. `sem-server admin identity recovery-status --computer-id ... --recovery-operation-id ...`, which returns:
- the matching committed recovery audit event (operation ID, expected and actual RunnerId, expected and actual source key version, target version, public-key fingerprint, operation digest, canonicalization version and timestamp); and
- the currently active key version and SHA-256 public-key fingerprint, obtained from the authoritative key table.

The command returns the historical receipt including expected RunnerId and expected source key version. It reports `MATCHED_ACTIVE` only when ComputerId, expected/recorded RunnerId, target key version and fingerprint all match. If the audit event is absent, the operation is unresolved/not committed. If the event exists but the active key version or fingerprint differs, report `COMMITTED_NOT_CURRENT`/mismatch and fail closed; never tell Runner to adopt a historical key that is no longer active. It exposes public-key fingerprints only, never private material. The existing generic audit listing may remain for investigation but is not a substitute for this machine-checkable result.

**Runner adoption rule**

Runner adopts the pending private key only after the read-back reports `MATCHED_ACTIVE` and all returned identifiers/fingerprint/version match its protected local recovery journal. A lost `recover-key` response is resolved by re-running the exact same command with the same operation ID and same payload, then using read-back; it is never resolved by generating another key or invoking a new operation ID. Keep the protected journal until local active-key promotion is durable and the matching result is recorded.

**Why this is not a three-phase protocol:** it adds no network handshake and no PREPARE/COMMIT/CONFIRM endpoint. It makes the existing local administrative mutation idempotent and queryable, with the audit transaction as the durable outcome record. The unique storage mechanism is subject to schema review; this proposal does not claim it is migration-free.

### 5.5 F-03 correction — historical replay is not current-key adoption

A second-pass author-side adversarial check found that the first F-01 revision did not fully separate historical idempotency from current lifecycle eligibility. This is a design self-review, not an independent review or approval.

**Deterministic operation digest**

The operation digest must not depend on language-specific JSON serialization or CLI argument order. Define a versioned, domain-separated canonical byte encoding, e.g. the ASCII domain `SMARK-SEM-RUNNER-RECOVERY-V1\0`, followed by fixed-order fields for the canonicalization version, ComputerId, recovery operation ID, expected RunnerId, expected source key version, 32-byte public-key fingerprint, operator identifier, exact reason bytes, and both evidence-reference byte strings. Hash those bytes with SHA-256 and persist the canonicalization version. Specify UTF-8 validity and reject invalid/control-character input at the CLI boundary; do not silently trim or normalize fields after digest creation. Retries reconstruct the same canonical bytes.

**Deterministic encoding rules (P2-1).** The canonical encoding is defined once and both implementations must follow it byte-for-byte:

- **Integer encoding.** Every integer that participates in the digest — field values and length prefixes alike — is encoded as an unsigned 64-bit big-endian integer when the participating field is defined as u64. `key_version` is `u64` in the application layer (`crates/sem-application/src/identity.rs`) and `BIGINT` with `CHECK (key_version >= 1)` in migration `0002_computer_identity.sql`, so the expected source key version is encoded as an unsigned 64-bit big-endian value after validating it is >= 1; an out-of-domain value fails closed and is never bit-reinterpreted. If a future participating integer field is defined with a different fixed width or signedness, its digest encoding must be pinned to that exact width and sign in the canonicalization spec (for example, a hypothetical i32 field would encode as signed 32-bit big-endian two's complement); implicit widening, truncation, or sign reinterpretation between a field's defined type and its digest encoding is forbidden.
- **Byte order.** Big-endian, always. Neither implementation may use platform-default endianness: Rust must serialize through explicit `to_be_bytes` (not `NativeEndian`), and C# must write bytes explicitly (e.g. `BinaryPrimitives.WriteUInt64BigEndian`), not through `BitConverter.GetBytes`, whose output order follows the platform. The canonical bytes are therefore identical on any supported host regardless of architecture.
- **UUID-valued fields.** ComputerId, recovery operation ID, and expected RunnerId are encoded as their canonical lowercase hyphenated UUID text form (36 UTF-8 bytes) after the canonical-form validation of P3-1; no alternate textual or binary UUID spelling may enter the digest.
- **Fixed-width vs length-prefixed fields.** Fixed-width fields are written directly: the expected source key version as 8 bytes, the public-key fingerprint as its 32 raw SHA-256 bytes. Variable-width fields (canonicalization version, operator identifier, exact reason bytes, and both evidence-reference byte strings) are written as a u64 big-endian byte-count prefix followed by the field's UTF-8 bytes. The encoding itself permits zero-length fields; existing field-level validation (non-empty reason/evidence/operator) still applies before digest computation.
- **Canonicalization version.** The canonicalization version is an ASCII decimal string (initial value `1`, pinned in the canonicalization spec at implementation approval). It participates in the digest as an ordinary length-prefixed field placed immediately after the domain tag, and it is persisted in the receipt as a JSON string (§5.4, P3-3). Any change to the domain tag, field order, field set, or encoding rules bumps the version. A digest is only ever compared against a receipt that recorded the same canonicalization version; an unknown version fails closed — the implementation may neither recompute under a guessed version nor declare two digests equivalent across versions.
- **Persisted digest form.** The digest is persisted, compared, and displayed as a 64-character lowercase hexadecimal string — never as raw bytes inside the receipt detail, and never as uppercase or base64 variants that would make equality checks representation-dependent.

**Cross-platform digest test vectors (P2-1).** Identical inputs must produce identical canonical bytes and an identical digest on the Rust (Linux Runner) and C# (Windows Runner) implementations. The vector set is defined once as shared fixture files checked into both repositories byte-for-byte (never generated at test time), each vector specifying the complete input tuple plus the expected canonical byte sequence (hexadecimal) and the expected digest (lowercase hexadecimal). Required coverage: (a) a minimal happy-path vector; (b) a vector with multi-byte UTF-8 (e.g. CJK characters) in the operator identifier, reason, and evidence references; (c) expected-source-key-version boundary vectors (1 and 2^63 − 1, the BIGINT domain edges); (d) negative vectors that must be rejected before digest computation — invalid UTF-8, control characters, non-canonical UUID spellings, and out-of-domain key versions (0 and 2^63); (e) one vector per digest input proving every field is covered by the hash (modifying that field changes the digest). Both implementations' test suites must consume the same fixture files, and any divergence between computed and expected canonical bytes or digests is a hard CI failure, not a warning.

**Replay ordering and inactive identities**

A same-ID/same-digest replay is a historical idempotency lookup, not a new recovery attempt. Resolve it before applying new-operation eligibility checks such as Computer-active, Runner-active, and the 900-second gate. The lookup must work even if the Computer or Runner has since been retired/revoked. Return the original committed receipt with `replay=true`; do not reactivate anything. A same ID with a different digest always conflicts, regardless of current lifecycle state. For a genuinely new operation ID, all existing active Computer/Runner and quiescence checks still apply.

**Three distinct read-back outcomes**

The read-only status command must return one of:

- `NOT_COMMITTED`: no committed operation record exists (or `UNRESOLVED` if the implementation cannot distinguish an in-flight transaction safely).
- `COMMITTED_NOT_CURRENT`: the historical operation exists, but Computer is inactive, Runner is not the active Runner or is revoked, key version has moved, or active-key fingerprint differs.
- `MATCHED_ACTIVE`: in one consistent database snapshot, Computer is active, the recorded Runner remains the active Runner and is active, current key version equals the operation target version, and active-key fingerprint equals the recorded replacement fingerprint.

Return the historical operation receipt separately from the current identity snapshot. The current-state check must include Computer and Runner lifecycle status, not merely the public-key row. It must read the current Computer/Runner/key state consistently (single SQL statement or transaction snapshot).

**Runner adoption rule**

Only `MATCHED_ACTIVE` authorizes local key adoption. A historical replay receipt alone never does. If a response was lost and the identity was subsequently retired/revoked or the key superseded, exact replay still returns the original receipt, but status is `COMMITTED_NOT_CURRENT`; Runner must retain its protected journal and must not adopt the historical key. The status read is an observation, not a lease: a later rotation/revocation may make the key unusable, and identity adoption never grants execution permission.

This correction adds no network handshake, no Runner-facing recovery endpoint, and no PREPARE/COMMIT/CONFIRM protocol.



### 5.6 F-04 author-side schema feasibility clarification

The source-level migration review confirms that the existing append-only audit table can carry the recovery receipt without changing its authority model. The minimal candidate is an additive CHECK constraint plus a partial unique expression index over the UUID-cast operation ID, not a plain text expression index. The migration must preserve all historical audit rows and must not grant UPDATE/DELETE/TRUNCATE to `sem_app`. This is a design refinement only; the exact PostgreSQL-version behavior, migration execution, index plan, and concurrency behavior still require independent validation and database-backed tests.

The unique-violation path is part of the correctness contract: rollback the losing transaction, fetch the committed receipt, compare the full canonical operation digest, and return either exact replay or payload conflict. A uniqueness conflict by itself is never proof that the caller's payload matches.

### 5.7 P3-5 risk register — Computer-status TOCTOU for a future retirement command

Recorded facts from the current code (observations, not new behavior):

- The schema admits a retired Computer (`computer.status` CHECK in migration `0002_computer_identity.sql`), and `recover_key` rejects a non-active Computer (`crates/sem-application/src/identity.rs`), but no command in the codebase ever writes a Computer to `retired`: `retired_at` is only ever set to `None`. Computer retirement does not exist in V1.
- `recover_key` reads the Computer row with a plain read (`computer_get`) — it does not lock the Computer row — and then locks the active Runner row (`runner_lock_active_by_computer`). The Computer-active decision is therefore not serialized against any future concurrent writer of Computer status; the Runner-row lock does not cover this window because retirement mutates the Computer row.

Risk (time-of-check-to-time-of-use): once a Computer retirement command exists, it could commit between `recover_key`'s unlocked Computer-status read and `recover_key`'s key-switch commit. The outcome would be a key transition committed on a Computer whose retirement was concurrent with — or committed before — the recovery, defeating the intended terminal invariant that no key transition may commit on a retired Computer (§5.2, fail-closed "no identity resurrection").

Carried-forward requirement (future work; explicitly not implemented by this design PR): when a Computer retirement command is implemented, `recover_key` must lock the Computer row and re-check its status inside the same transaction that performs the key switch, and the retirement command must mutate Computer status under the same Computer-row lock within its own transaction, so the two operations serialize on the row. The retirement command's design must be reviewed jointly against this requirement; until that locking protocol exists and is reviewed, no Computer retirement command should ship.

This entry only registers the risk and the future requirement. This PR does not implement retirement and does not modify `recover_key`.

## 6. Minimal state model (client-local proposal)

This is a local operational model, not a new SEM database state machine or wire enum.

| Local state | Meaning | Permitted next action |
|---|---|---|
| `Enrolled(v)` | Active local identity at confirmed version v | Authenticate; initiate planned rotation |
| `RotationPending(v→v+1, exact_request)` | New private key and exact signed rotation request durably stored; SEM result unresolved | Replay exact request only; do not re-challenge/re-sign/delete key |
| `RecoveryPrepared(v→v+1, public_fingerprint)` | Replacement key protected locally; public key may be submitted to operator | Wait for operator action; no ordinary identity operation |
| `RecoveryCommittedAwaitingAdoption(v+1)` | Operator confirms SEM recovery committed matching fingerprint/version; local active record not yet durably promoted | Retry local adoption from persisted private key; no old-key authentication |
| `RecoveryAdopted(v+1)` | Local key and version match SEM result and are durable | Resume authentication only after separate execution-safety policy permits |
| `IdentityBlocked(reason)` | Corrupt store, mismatch, retired Computer, ambiguous recovery, or irrecoverable local state | Fail closed; operator intervention |

Do not persist raw private keys in logs, command-line arguments, workspace files or Agent environments. Linux and Windows retain their native protection mechanisms.

## 7. Failure and recovery matrix

| Failure point | SEM may have committed? | Required Runner behavior | Operator action |
|---|---:|---|---|
| Before planned rotation request is sent | No | Keep old active identity; retain pending new key/request as appropriate | Retry same prepared operation |
| Rotation request sent; response lost | Yes | Replay exact same request_id and exact signed payload; never obtain a new challenge for that ID | None unless bounded retries remain unresolved |
| Rotation returns PAYLOAD_CONFLICT | Ambiguous / earlier payload may have committed | Preserve pending private key and exact payload; block further rotation; do not clear pending | Reconcile against SEM idempotency/audit record through supported operator path |
| Runner crashes after rotation commit, before local promotion | Yes | On restart replay exact original request to obtain original result, then promote pending key | None if exact request material survived |
| Replacement key generated but not handed to SEM | No | Retain or safely abandon pending recovery material; current identity remains as-is if still usable | Decide whether to proceed or cancel |
| SEM recover-key rejects due to recent authentication | No | Keep recovery-prepared state; do not assume old host is isolated | Investigate active host/identity; wait only if operationally safe |
| SEM recover-key commits; operator response lost | Yes | Retain prepared key; do not use old key; do not generate another replacement key | Re-run the exact command with the same operation ID/payload; use `identity recovery-status` and require `MATCHED_ACTIVE` |
| SEM commits; Runner local store write fails | Yes | Keep replacement private key in protected pending storage; remain blocked; never clear pending | Repair local storage/profile, then retry adoption |
| Runner restarts after SEM recovery but before adoption | Yes | Load protected pending recovery material and require operator-confirmed matching version/fingerprint | Reconcile from SEM audit/current key state |
| Computer retired | No recovery allowed | Fail closed; no automatic re-enrollment | Create a new Computer only through explicit lifecycle/admin decision |
| Execution/process state uncertain | Identity update may succeed | Do not resume old execution, claim process exit, or release capacity | Use the independent execution recovery/fencing/release workflow |

**Important distinction:** R3-X-01 is the rotation unknown-outcome defect. The lost-key recovery local adoption gap is separate and must not be used to widen or defer the R3 minimal fix.

## 8. Platform-specific implementation boundaries (future work)

### 8.1 Linux Runner

- Preserve the feature branch's protected identity store and atomic persistence guarantees.
- Add a single-writer boundary across the identity CLI and any long-running Runner process before they share the same identity directory. An instance-local mutex is insufficient across processes.
- Store exact rotation request material durably before network submission. The retry path must replay those exact bytes/semantic fields with the same request ID.
- Add a protected recovery-pending record containing the new private key, public-key fingerprint, source key version, and adoption status; do not put secrets in argv/logs/workspace.
- Add a root `AGENTS.md` before implementation, because the reviewed branch currently has none.

### 8.2 Windows Runner

- Keep DPAPI CurrentUser protection and explicitly document that the same Windows user/profile context is required to recover pending identity material.
- Preserve temp-write/flush/replace semantics and fail closed if DPAPI cannot unprotect the pending record.
- Preserve the existing `App.OnStartup` `SingleInstanceGuard` boundary (acquired before Supervisor construction); the client-local semaphore is not a substitute for it. Keep SEM identity lifecycle ownership inside the primary interactive user-session process rather than introducing a Windows Service or changing explicit Exit semantics.
- Ensure the Desktop Agent integration, not only the class library, owns startup recovery and operator-visible blocked status.
- Persist exact signed rotation request material in a DPAPI-protected pending record before network submission.

### 8.3 SEM

- Keep online rotation and admin lost-key recovery as separate use cases and authorization boundaries.
- Keep the existing recovery transaction and audit semantics; do not add a recovery HTTP endpoint in this proposal.
- Any future recovery adoption support must be local/operator-mediated unless a separately reviewed secure channel is approved.
- Do not change execution state or release reservations as a side effect of identity recovery.

## 9. R3-X-01 minimal corrective scope (independent)

The minimum safe client correction is:

1. Before the first mutating rotation request, durably persist the complete request anchor: request_id, challenge_id, nonce, authority, current/new key versions, new public key, signature, and exact serialized payload (or an equivalently lossless representation).
2. When the outcome is unknown, replay the same request ID and exact same payload. Do not request another challenge, replace nonce, regenerate signature, or otherwise change any fingerprinted field.
3. On `PAYLOAD_CONFLICT`, preserve the pending private key and request material. Treat it as a reconciliation-required terminal state, not permission to delete pending material.
4. Promote the pending key only after SEM confirms the matching committed result.
5. Add fault-injection tests for response loss after commit, process crash before promotion, repeated exact replay, altered-payload conflict, and restart with pending state.
6. Run the same shared fixtures and semantic tests in Linux and Windows clients.

This does not require a three-phase protocol. It repairs the existing idempotency contract. The R3 finding closes only after implementation and independent review; this design PR does not close it.

## 10. Test and independent verification matrix

| Layer | Required tests |
|---|---|
| SEM application | Existing recovery gates remain green; Computer retired rejection; key version monotonicity; old-key revocation; audit rollback; same-operation replay before lifecycle/quiescence gates; same-ID/different-payload conflict; expected RunnerId mismatch; expected source key version mismatch; duplicate/concurrent invocation; idempotency uniqueness guard; replay after retirement/revocation; replay after a later key rotation |
| SEM HTTP/CLI | No anonymous recovery endpoint; admin command requires operation ID/expected RunnerId/expected source key version/operator/reason/evidence refs; stale expected identity/version rejected; lost-output exact retry; read-only recovery-status returns audit + Computer/Runner lifecycle + active fingerprint from one snapshot; NOT_COMMITTED vs COMMITTED_NOT_CURRENT vs MATCHED_ACTIVE; no secret leakage |
| Linux store | Crash points around temp write/fsync/rename/dir fsync; corrupt/truncated pending file; restrictive permissions; multi-process lock contention |
| Linux client | Exact rotation replay after lost response and restart; PAYLOAD_CONFLICT preserves pending key; recovery journal persists operation ID; adoption requires MATCHED_ACTIVE + exact identifiers/version/fingerprint |
| Windows store | DPAPI user/profile unavailable; crash points around temp write/flush/replace; corrupted pending data; no secret output |
| Windows client | Exact rotation replay after lost response and restart; PAYLOAD_CONFLICT preserves pending key; DPAPI journal persists operation ID; adoption requires MATCHED_ACTIVE + exact identifiers/version/fingerprint |
| Cross-platform | Same canonical request fixtures, fingerprints, status semantics and failure matrix; shared canonical-digest test vectors per §5.5 (identical canonical bytes and digest for the same input on Rust and C#; divergence is a hard CI failure); no platform-specific wire dialect |
| Real E2E | SEM + Linux Runner + Windows Runner; drop response after server commit; kill client before local promotion; restart; verify same IDs/version/key and audit outcome |
| Execution safety | Prove identity recovery leaves execution/release state unchanged; separately verify execution fencing/recovery policy |

Tests in a library or mock HTTP harness are not evidence of real Desktop Agent/SEM or Linux Runner/SEM end-to-end integration. Record those separately.

## 11. Compatibility and migration

- Existing enrolled Computer/Runner identities remain unchanged.
- Existing online rotation endpoint remains supported; no protocol version bump is proposed.
- Existing enrollment redemption remains initial enrollment only; it is not repurposed for active identities.
- Existing Runner versions that implement the current defective retry behavior must not be considered safe for unattended rotation until R3-X-01 is fixed.
- Linux and Windows feature branches remain feature branches until their divergence from main is reconciled and the common protocol fixtures are consumed.
- A SEM migration may be required for a uniqueness guard on recovery operation IDs; decide only after validating the existing audit-table constraints, append-only guarantees and migration conventions. No Runner wire-protocol migration is proposed.
- No TLS work is included; transport-security work remains deferred until after SEM 2.0 by owner rule.

## 12. Owner decisions required

| ID | Decision | Recommendation | Why it remains an Owner decision |
|---|---|---|---|
| IDL-OD-01 | Confirm no new Re-enrollment API/state machine in V1 | Approve reuse of online rotation + admin recover-key | This changes the earlier exploratory Re-enrollment direction |
| IDL-OD-02 | Confirm the operator-mediated recovery operation contract and UX | Stable local operation UUID; exact CLI retry; read-only audit + active-key fingerprint read-back; protected local journal | CLI/Desktop UX and operator workflow are product/operations choices |
| IDL-OD-03 | Decide whether Linux identity CLI and future Runner process share one directory | If shared, require OS-level single-writer lock | Deployment topology is not yet frozen |
| IDL-OD-04 | Confirm Windows single-process Desktop Agent owns identity lifecycle | Preserve current user-session model | Must align with Desktop Agent startup/Tray/Exit decisions |
| IDL-OD-05 | Define whether a recovered Runner may accept new executions before separate execution fencing is complete | Default deny until execution-safety policy says otherwise | Identity recovery itself cannot prove old process isolation |
| IDL-OD-06 | Decide branch integration order for Linux/Windows identity feature branches | Reconcile divergence explicitly after design approval | Both feature branches are ahead/behind main |

## 13. Review checklist and status

- [x] SEM main implementation, protocol draft, architecture design and recovery integration test inspected.
- [x] Linux identity feature branch inspected and exact HEAD/merge base recorded.
- [x] Windows identity feature branch inspected and exact HEAD/merge base recorded.
- [x] Cross-repository authority boundary stated.
- [x] Normal rotation and lost-key recovery separated.
- [x] R3-X-01 kept independent and explicitly open.
- [x] No wire/schema/code changes included.
- [ ] Linux and Windows owners review platform-specific sections.
- [x] First adversarial security/architecture review completed; F-01/F-02 require this revision and re-review.
- [ ] Independent security/architecture re-review.
- [ ] Owner decisions IDL-OD-01..06 recorded.

**Independent-review findings resolution (2026-12-06).** This revision resolves: P2-1 (deterministic digest encoding rules + cross-platform test-vector requirement, §5.5); P3-1 (explicit rejection of non-string and non-canonical UUID `detail` values in the CHECK predicate, §5.4); P3-2 (ordered migration execution runbook with lock-impact analysis, §5.4); P3-3 (`canonicalization_version` added to the recovery receipt and read-back, §5.4); P3-4 (`identity_audit_event` column list corrected against migration `0002_computer_identity.sql`, `enrollment_code_id` added). P3-5 (Computer-status TOCTOU) is registered as a carried-forward risk in §5.7, without implementing retirement or modifying `recover_key`. R3-X-01 remains open and independent of this resolution. No code, migration, DTO, or API was changed by this revision, and nothing described here is current behavior unless explicitly marked as such.

**REVISION_READY_FOR_INDEPENDENT_REVIEW — Draft only. F-01/F-02/F-03 remain unapproved until independent re-review. Do not merge or implement based solely on this proposal.**
