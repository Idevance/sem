# Runner Identity Renewal and Recovery Lifecycle V1 — Cross-Repository Design

- Status: **DRAFT — owner-directed same-executor design review completed 2026-12-08; separate independent review waived by owner. This is not an independent security review or production approval.**
- Date: 2026-12-06
- Scope: SEM + Linux Runner + Windows Runner identity lifecycle
- Baseline: SEM `main` at `4c4bce7038d1d67b49fdea13e74bf94ce85810a9`
- Related tracking: [SEM #30](https://github.com/luqizheng/smark-sem/issues/30), [Linux #16](https://github.com/luqizheng/smark-linux-runner/issues/16), [Windows #8](https://github.com/luqizheng/smark-window-runner/issues/8)
- R3 context: [Independent review PR #29](https://github.com/luqizheng/smark-sem/pull/29)
- R5 inputs: R4 architecture audit (`docs/reviews/r4-runner-recovery-digest-responsibility-audit-2026-12-06.md` @ `f472f6f`, branch `docs/review-r4-recovery-digest-audit-2026-12-06`) and R4-X independent expert review (`docs/reviews/r4-independent-expert-review-2026-12-06.md` @ `55afa94`, branch `docs/review-r4-independent-expert-review-2026-12-06`, now published on origin)

> This document is a design proposal, not an approved protocol revision. It does not change wire contracts, database schema, or production code. Nothing in §5–§8 is implemented. The pre-R6 SEM baseline contains enrollment/redeem, challenge-response authentication, planned rotation, and a legacy `recover-key` command; R6 excludes that command from the supported lifecycle. Owner decision IDL-OD-08 (2026-12-08) approves removal/disablement of its CLI/application mutation path before enabling revoke; no fallback or parallel mutation path is permitted.

## 1. Executive decision proposal

**Direction decision (owner directive, 2026-12-06, R5 phase): the loss-of-identity path is Revoke + Re-enrollment, retaining the same ComputerId ("B-same").** The owner adopted this direction after the R4 audit (`APPROVED_WITH_SIMPLIFICATION`) and the R4-X independent expert review (`CHANGES_REQUIRED`) both concluded that the previously proposed operator-mediated key-recovery correction (F-01 and its companion machinery) is not justified for V1. R5 revises this proposal accordingly: it deletes the F-01 machinery and the recovery canonicalization spec, and designs a `runner revoke` administrative command plus a re-enrollment flow that reuses the existing, already-tested enrollment endpoint. The complete deletion manifest is Appendix A; the new design items and their security analysis are §5 and Appendix B.

The lifecycle keeps three distinct mechanisms with different authorization properties:

| Situation | Correct mechanism | Authorization |
|---|---|---|
| Planned renewal; current private key available | Online key rotation (`POST /internal/runner/v1/keys/rotations`), unchanged | Proof signed by current active key |
| Identity invalidation: key lost/unavailable, key compromised (including live-key theft), host replacement, unrecoverable local Runner state | `runner revoke` (new SEM-local admin command, §5.2) followed by re-enrollment through the **existing** redeem endpoint (§5.4) — B-same keeps the ComputerId and issues a new RunnerId | Trusted SEM host operator; mandatory `--operator`/`--reason`; append-only audit receipt |
| Legacy `recover-key` command present in the pre-R6 code baseline | **OWNER-DECIDED FOR REMOVAL/DISABLEMENT (IDL-OD-08, 2026-12-08).** It is not a supported V1 identity-loss path and must not ship enabled alongside `runner revoke`. | Historical baseline only; B-same is the sole supported V1 identity-loss path |
| Computer retired/revoked | Neither | Fail closed; no identity resurrection |

Explicitly retained decisions:

- **No new HTTP endpoint and no anonymous path.** B-same re-enrollment reuses the existing `POST /internal/runner/v1/enrollments/redeem` contract byte-for-byte; the only new surface is a SEM-local administrative command. The earlier rejection of a *third protocol* (a new Re-enrollment API/state machine or anonymous recovery endpoint) stands; reusing the existing first protocol plus one small admin primitive is a different shape than what was rejected.
- **R3-X-01 remains open and independent.** Planned rotation's exact-replay defect is not touched by this revision; see §9.
- **Execution fencing remains an independent deliverable.** Nothing here implements or closes the execution fencing §8 acceptance (§5.5).

**Critical independent defect (unchanged):** R3-X-01 remains open. The clients must persist and replay the exact original rotation request payload for the same `request_id`; they must not regenerate challenge/nonce/signature under that ID, and must not delete the pending private key while the result is unknown or conflicting. This defect is not resolved by this lifecycle design.

## 2. Authority and non-goals

### 2.1 Authority boundary

- **SEM** is authoritative for ComputerId, RunnerId, active public key, key_version, Runner/Computer status, identity audit and infrastructure lifecycle. This includes the authority to revoke a Runner registration (§5.2).
- **Runner** generates and protects private key material, persists exact idempotency anchors, executes the SEM identity protocol and reports local operational state.
- **AI-PM** owns business Task semantics, task authorization, approval, acceptance and knowledge publication. SEM and Runner do not implement or replace professional Agents, task planning, business workflow or business authorization.
- A successful identity operation — enrollment, rotation, recovery, or revocation — is not an execution grant, process-exit proof, host-isolation proof, or execution-slot release.

This follows SEM `AGENTS.md` rule 3 and the existing identity protocol's statement that identity assertions are not access tokens or execution grants.

### 2.2 Explicit non-goals

- No PREPARE/COMMIT/CONFIRM protocol.
- No new Re-enrollment HTTP endpoint, anonymous recovery endpoint, or new identity state machine. Re-enrollment reuses the existing redeem endpoint unchanged.
- No production code or wire DTO change in this design PR. The design requires **one additive database migration** (extend the `identity_audit_event.action` CHECK allow-list with `runner.revoked`, §5.2 step 5); this remains a design decision pending migration/schema review.
- No automatic enrollment-code re-issue for an already-active Computer, and no automatic re-enrollment by the Runner. Every re-enrollment is operator-mediated.
- No execution release, reservation transfer, process termination, or host-isolation claim as a side effect of key recovery **or of revocation**.
- No TLS/HTTPS implementation, proxy configuration, or deployment rehearsal. SEM `AGENTS.md` rule 2 defers transport security work until after SEM 2.0.
- No changes to Runner's role: Runner launches and supervises mature external Agent tools; it does not implement Agent reasoning, planning, decomposition or business orchestration.
- **Withdrawn in R5 (see Appendix A):** the F-01/F-03/F-04 correction machinery — `recovery_operation_id` gates, ten-field canonical digest, idempotent recovery receipts and uniqueness guards, `identity recovery-status` read-back, the Runner protected recovery journal, the recovery-local state machine states and adoption gates, the Runner Identity Recovery Canonicalization Spec V1, and the three-repository vector governance. Their only purpose was to make the operator-mediated offline key handover of the old design safe; the B-same direction removes that handover entirely, and with it the machinery's reason to exist.
- **Revocation and re-enrollment are not one atomic transaction.** They are two operator-mediated transactions with a defined, safe in-between state (a Computer with no active Runner, §5.4); this document must never describe them as atomic.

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
| Redeem enrollment | `crates/sem-application/src/identity.rs::redeem`; `crates/sem-infrastructure/src/identity/runner_api.rs` | Atomic single-use code consumption, new Runner creation, initial public-key binding and idempotency record |
| Authenticate | `crates/sem-application/src/identity.rs::issue_challenge/verify_authentication` | Challenge is purpose/identity/key-version bound; Runner proves possession of active private key |
| Planned rotation | `crates/sem-application/src/identity.rs::rotate_key`; `runner_api.rs` | Old key authorizes new public key; SEM atomically revokes old key, activates next key, increments version and records idempotency/audit |
| Legacy `recover-key` (deprecated; pre-R6) | `crates/sem-application/src/identity.rs::recover_key`; `apps/sem-server/src/cli.rs` | SEM-local admin operation in the pre-R6 baseline; preserves ComputerId/RunnerId and rotates active key/version without old-key proof; not a supported V1 identity-loss path |
| Recovery gates/tests | `crates/sem-infrastructure/tests/runner_identity_recovery_gate.rs` | Real PostgreSQL tests cover quiescence, old-key invalidation, transaction rollback, auth-vs-recovery serialization, and no execution-table writes |
| Runner revocation | schema `migrations/0002_computer_identity.sql` (`runner.status IN ('active','revoked')`, partial unique index `uq_runner_active_per_computer`) | **Schema-expressible but commandless**: no code path writes `status='revoked'`, the audit action enum has no `runner.revoked`, and no CLI surface exists. §5.2 designs the command; it is not implemented |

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
- V1 allows one active Runner registration per Computer, enforced by the database-level partial unique index `uq_runner_active_per_computer` (`WHERE status='active'`).
- Redeeming a code for a Computer that already has an active Runner fails deterministically with `409 COMPUTER_ALREADY_HAS_RUNNER`; the whole transaction aborts, so the code is **not** consumed by the failed attempt. When the active Runner is revoked (§5.2), all outstanding unconsumed codes for that Computer are revoked in the same transaction; re-enrollment requires a new code issued after revocation (§5.4.1).
- Same enrollment `request_id` + same payload replays the original outcome; same ID + different payload conflicts.
- Enrollment response loss must be recovered by exact replay, not by generating another key or creating another Computer.
- After a Runner has been revoked (§5.2), redeeming a newly issued code for the same Computer is the designed re-enrollment path (§5.4); the redeem contract itself is unchanged.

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

### 4.3 Legacy `recover-key` command (pre-R6 baseline; deprecated)

The pre-R6 SEM baseline contains a local `recover-key` command that preserves ComputerId/RunnerId and changes the active key without proof from the old key. R4-X independently confirmed that this command has no operation ID or idempotency anchor (a repeated invocation can perform another key-version transition), and that its Computer-status read is unlocked (TOCTOU risk). Its 900-second quiescence gate also permanently blocks recovery while a stolen key continues authenticating.

**R6 disposition (owner decision, 2026-12-08): `recover-key` is approved for removal/disablement.** Remove/disable the legacy SEM CLI and application mutation entry points before `runner revoke` ships; no compatibility fallback or alternate identity-loss path is retained. Do not use `recover-key` when revoke/re-enrollment is inconvenient or temporarily unavailable. No recovery journal, adoption channel, digest, or replacement-key handover protocol is retained.

The old implementation and its tests are baseline evidence only until removal. R6 does not attempt to repair its idempotency or locking defects because it is not retained as a V1 operation. Planned key rotation remains the only in-place key change, and it continues to require proof from the current active key. Loss, compromise, or replacement of an identity is handled only by the B-same revoke + re-enrollment flow in §5.

## 5. Identity invalidation: revocation and re-enrollment (B-same)

### 5.1 Decision record and rationale

**Decided (owner directive, 2026-12-06): identity invalidation = `runner revoke` + re-enrollment on the same ComputerId (B-same).** Inputs: R4 (`APPROVED_WITH_SIMPLIFICATION`) and R4-X (`CHANGES_REQUIRED`, which independently confirmed all five R4 findings). The rationale, restated from those reports and re-verified against source during this revision:

1. **The revocation primitive is required under any direction** (R4-X IR-04). Without it, a live-key theft where the attacker keeps authenticating has no disposition at all: the 900-second gate permanently rejects `recover-key`, rotation needs the stolen key, and Computer retirement does not exist in V1.
2. **The old correction machinery existed only to manage one state**: "SEM committed a replacement key, Runner adoption unknown" — a split-brain created by replacing keys offline through an operator's hands. B-same lets the Runner register through the existing online, idempotent, row-locked redeem transaction (§4.1); the split-brain state disappears rather than being better managed.
3. **Machine continuity was never technically proven by the old design.** The digest's ten fields contain no host attributes, and evidence references were explicitly recorded as unverified. "Same machine" is an operator assertion in every direction; B-same encodes the same assertion explicitly ("operator revokes the old Runner on this Computer and issues a fresh code for it") instead of encoding it implicitly into a key handover.
4. **The old design could not handle the replacement scenario it was meant for**: a still-running old Runner keeps authenticating, so the quiescence gate blocks recovery; the new design revokes first and lets the old Runner's next authentication fail closed.
5. **What B-same costs is recorded, not hidden**: the 900-second protocol-enforced gate is downgraded to operator discipline plus CLI evidence display (§5.6), and RunnerId changes (§5.4). No other safety property of the identity layer depends on the deleted machinery (R4-X §5.3 matrix).

### 5.2 `runner revoke` command design

**New SEM-local administrative command (design only; not implemented by this PR):**

```text
sem-server admin runner revoke --computer-id <uuid> --operator <id> --reason <text>
                               --expected-runner-id <uuid>
```

`--computer-id`, `--expected-runner-id`, `--operator` and `--reason` are all mandatory. `--reason` must be non-empty after trimming. `--expected-runner-id` MUST identify the exact active Runner generation to revoke; the command MUST NOT resolve a target by ComputerId alone. This identifier is both the operator's target confirmation and the idempotency anchor for safe replay across later re-enrollment generations.

The command performs exactly one transaction; every mutation below is inside it, and any failure rolls the entire transaction back, including enrollment-code revocations, key revocation, Runner status change, and audit append:

1. **Lock and re-check the Computer row.** `SELECT ... FROM computer WHERE computer_id=$1 FOR NO KEY UPDATE`. Use `FOR NO KEY UPDATE`, not `FOR UPDATE`: redeem locks the enrollment-code row and then inserts a `runner`; the `runner.computer_id` foreign-key check implicitly takes `FOR KEY SHARE` on the referenced Computer row. PostgreSQL makes `FOR UPDATE` conflict with that implicit lock, which would create a Computer→code / code→Computer deadlock. `FOR NO KEY UPDATE` still serializes concurrent revoke operations and non-key Computer status updates, while remaining compatible with the foreign-key `KEY SHARE` lock. Unknown ComputerId → `COMPUTER_UNKNOWN`; status `retired` → reject (`COMPUTER_RETIRED`), fail closed. Retirement is terminal.
2. **Generation-scoped replay check (read-only).** After locking and validating the Computer row, look up a `runner.revoked` audit receipt for the exact pair `(computer_id, expected_runner_id)`. If found, return that receipt unchanged with `already revoked (replayed receipt)` and perform no writes — even if a newer RunnerId is active and even if fresh enrollment codes now exist. This lookup MUST precede every mutation, so a delayed retry cannot invalidate a later enrollment's code or affect a newer generation. Because the Computer row is locked, concurrent invocations for the same Computer serialize; a waiter observes the first invocation's committed receipt here.
3. **Invalidate outstanding enrollment codes.** Lock all unconsumed, unrevoked enrollment-code rows for this Computer in deterministic primary-key order, revoke them in this transaction, and retain the exact set of rows successfully transitioned for the audit append in step 8. This prevents any code issued before this revocation — including a code left unconsumed after a failed `COMPUTER_ALREADY_HAS_RUNNER` redeem — from becoming a stale credential for a later registration. Do not emit an `enrollment.revoked` event for a row that was already consumed, already revoked, or not actually transitioned by this transaction. The next re-enrollment code MUST be issued only after this transaction commits. Redeem locks its code before attempting Runner insertion; therefore revocation MUST lock/revoke codes before taking the Runner lock.
4. **Lock and validate the exact Runner generation.** Lock the active Runner row for `(computer_id, expected_runner_id)`. If another RunnerId is active, fail with the CLI-level `RUNNER_ID_MISMATCH` and roll back; never revoke whichever Runner happens to be active. If the exact target is neither active nor represented by a prior revocation receipt, fail with `RUNNER_UNKNOWN`. The receipt replay case was handled read-only in step 2.
5. **Display evidence (not a gate).** Read the locked row's `last_authenticated_at` for operator-facing output and the audit receipt (§5.6). There is no quiescence gate on revoke.
6. **Revoke the active key.** `key_revoke(runner_id, current_key_version, now)`. Exactly one active key is expected for an active Runner; if the expected key row is absent or the revoke affects anything other than exactly one active key, fail closed and roll back. `runner.current_key_version` remains a historical record; no active key remains.
7. **Set Runner status to `revoked`.** Use a compare-and-set update: `UPDATE runner SET status='revoked' WHERE runner_id=$1 AND status='active'`. If it affects zero or more than one row, fail closed and roll back the entire transaction. At commit, the row leaves `uq_runner_active_per_computer`, releasing the Computer's active-Runner slot.
8. **Append the append-only audit receipt.** Action `runner.revoked` (new allow-list value; see migration note below), with `computer_id`, `runner_id`, revoked `key_version`, `operator`, and detail:

   ```json
   {
     "reason": "<exact operator reason bytes>",
     "revoked_key_version": 3,
     "invalidated_enrollment_codes": {
       "count": 2,
       "audit_events": "one enrollment.revoked event per code actually revoked in this transaction"
     },
     "sem_observed": {
       "last_authenticated_at": "<ts or null>",
       "quiesce_observation": "recently_authenticated | no_successful_authentication_within_window | never_authenticated",
       "expected_runner_id_supplied": true
     },
     "revoke_scope": {
       "kind": "identity_runner_revocation_only",
       "execution_slots_released": 0,
       "execution_state_changed": false,
       "process_stop_claimed": false
     }
   }
   ```

   This append is in the same transaction as the mutation; if the audit append fails, all prior mutations roll back. The receipt is the durable idempotency result for this exact RunnerId generation.

   **Per-code audit events (same transaction).** Generate and retain the parent `runner.revoked` event ID before inserting that receipt; the exact persisted ID is the child-link target. After appending the `runner.revoked` receipt, append exactly one existing-action `enrollment.revoked` event for each enrollment-code row actually transitioned by step 3, in deterministic enrollment-code-ID order. Each child event has `computer_id` and `enrollment_code_id` populated, `operator` equal to the revoke operator, and `runner_id` **NULL** because the event subject is the enrollment code (not the causal Runner). Its `detail` MUST include `reason: "runner_revocation"`, the exact `triggering_runner_id`, the `triggering_runner_revocation_event_id` of the parent `runner.revoked` receipt, and the operator-supplied revoke reason. The parent receipt's `invalidated_enrollment_codes.count` MUST equal the number of child events. These events are append-only evidence of the individual credential invalidations; the parent receipt is the idempotency anchor. If any child append fails, the entire transaction rolls back, including all code/key/Runner mutations and all audit inserts. A retry after commit replays the parent receipt and emits no duplicate child events. If zero codes were invalidated, the count is zero and no child event is emitted. This reuses the already-allowed `enrollment.revoked` action; no new action value or migration is required for these per-code events.

**Migration note.** The audit action CHECK allow-list (`migrations/0002_computer_identity.sql`) must be extended with `runner.revoked`. `enrollment.revoked` is already an allowed action and is reused for each individual code invalidation; no additional schema or allow-list change is needed for those events. This is an allow-list widening: every existing row satisfies the widened constraint by construction, so the migration may replace the CHECK in one transaction (`DROP CONSTRAINT` + `ADD CONSTRAINT`) as a metadata-only change under a brief `ACCESS EXCLUSIVE` lock; at V1 audit-table scale this window is negligible, and the register's "measure first, do not assume" discipline (§5.4 runbook discipline of the previous revision) applies to scheduling. If schema review prefers the `NOT VALID` + `VALIDATE` two-step pattern instead, that is an acceptable equivalent. No historical row is rewritten; the append-only triggers of migration `0004` are untouched.

**What revoke deliberately does not do.** It does not terminate processes, does not close WSS sessions, does not release reservations or execution slots, does not mutate `execution` rows, does not retire the Computer, does not delete or rewrite any audit history, and does not touch the revoked Runner's historical rows (they remain for the audit chain, §5.4 step 8).

### 5.3 Concurrency, lock order, and TOCTOU analysis

**Lock order for the new admin path.** A first-time `runner revoke` takes locks in this order: **Computer row (`FOR NO KEY UPDATE`) → exact `(computer_id, expected_runner_id)` audit receipt lookup (read-only) → that Computer's outstanding enrollment-code rows (stable primary-key order) → exact Runner row → active key row(s) → append-only audit insert**. The exact-Runner receipt lookup MUST precede all writes. Code rows are locked and revoked before the Runner row because redeem locks a code before attempting Runner insertion. The Computer lock mode is deliberately compatible with the implicit `FOR KEY SHARE` taken by the `runner.computer_id` foreign-key check during redeem; this avoids the hidden reverse edge that an explicit-lock-only analysis misses. The B-same `enrollment issue --computer-id` variant locks the Computer row, re-checks active status and absence of an active Runner, then inserts a fresh code. Rotation and proof verification lock Runner then key rows and never request the Computer or enrollment-code rows. The legacy `recover-key` path is owner-approved for removal/disablement (IDL-OD-08, 2026-12-08); it must not coexist as an enabled mutation path when revoke ships. Database constraints remain final invariants, not substitutes for this application lock protocol.

**Pairwise analysis.** In every pair, one transaction commits first and the other observes a clean, deterministic post-state; there is no interleaving that produces a half-revoked or half-enrolled committed state:

**Required PostgreSQL concurrency regression test.** Use two independent database sessions and barriers to force the critical interleaving: revoke acquires the Computer `FOR NO KEY UPDATE` lock; redeem acquires an outstanding code row and proceeds to `runner` insertion while an active Runner still exists; revoke then attempts to lock that code. The redeem foreign-key check's `FOR KEY SHARE` must not wait on the Computer lock, so redeem must deterministically fail with `COMPUTER_ALREADY_HAS_RUNNER` and release the code row; revoke must then complete and append the parent and per-code audit events. Assert that neither session receives `40P01` (deadlock detected), that all effects are atomic, and that the code cannot be redeemed after revoke commits.

| Pair | Serializable outcome | Mechanism |
|---|---|---|
| `revoke` vs `revoke` (same Computer) | Exactly one revocation; the waiter replays the exact RunnerId receipt in the read-only pre-mutation lookup (§5.2 step 2) | Computer-row `FOR UPDATE`; exact-generation receipt lookup; CAS status update; audit receipt |
| `revoke` vs legacy `recover-key` | No supported concurrency pair exists: IDL-OD-08 requires the legacy mutation path to be removed/disabled before revoke ships. | Owner-approved removal gate |
| `revoke` vs planned rotation | Rotation holds the same Runner-row lock for its whole transaction. Rotate-first: revoke proceeds against the rotated key. Revoke-first: rotation's lock/re-check observes `status='revoked'` (its active-runner lock returns no row) → fails with `RUNNER_UNKNOWN` | Runner-row lock |
| `revoke` vs `redeem` (new code, same Computer) | If revoke locks the outstanding code first: redeem waits and then fails because the code is revoked. If redeem already holds a code while the active Runner still exists, its insert fails with `409 COMPUTER_ALREADY_HAS_RUNNER` and rolls back before revoke can lock that code; revoke then invalidates it. No pre-revocation code can survive the revoke commit. A fresh post-revocation code is issued only after the transaction commits. | Enrollment-code row lock order plus partial unique index `uq_runner_active_per_computer` as the final invariant |
| `revoke` vs challenge issuance / proof verification | After revoke commits: challenge issuance finds no active Runner → `404 RUNNER_UNKNOWN`; an in-flight challenge's proof verification locks the active Runner row, finds none → `404 RUNNER_UNKNOWN` (mapped `RUNNER_UNKNOWN` on this path, `409 RUNNER_NOT_ACTIVE` where a non-active registration row is resolved). Every subsequent authentication attempt of the old identity fails closed with an existing protocol error code; no new code is introduced | Runner-row lock; challenge rows simply expire unconsumed (capacity-only concern, per the protocol's existing position) |
| `revoke` vs future Computer retirement | See §5.3.1 — retirement does not exist in V1; the registered future requirement covers both commands | Prescribed Computer-row lock order |

**The database constraints are the final invariant, not the proof.** The partial unique index and CHECK constraints guarantee no committed state violates “at most one active Runner per Computer” and “revoked ⇒ no active key.” They do not provide generation-scoped retry semantics; those come from the mandatory `expected_runner_id` and the read-only audit receipt lookup before any write. Application serialization (Computer lock, code-row locks, exact Runner-row check, CAS update, same-transaction audit receipt) defines behavior; constraints protect end-state invariants. Both layers are required.

#### 5.3.1 Computer-status TOCTOU register (carried forward, extended)

Recorded facts from the pre-R6 code baseline: the schema admits a retired Computer; legacy `recover_key` read the Computer row without a lock; no command writes `retired`; Computer retirement does not exist in V1. IDL-OD-08 now approves removal/disablement of the legacy mutation path.

Risk (time-of-check-to-time-use): the legacy `recover_key` implementation can race a future Computer-retirement command because its Computer-status read is unlocked. Under the owner-approved IDL-OD-08 disposition it is removed/disabled before revoke ships; no coexistence is permitted. Any future retirement command must serialize on the Computer row with every remaining identity mutation path.

Carried-forward requirement: any future Computer-retirement command must mutate Computer status under the Computer-row lock and serialize with all supported identity mutations. Under the owner-approved IDL-OD-08 disposition, legacy `recover-key` is removed/disabled and is not a supported mutation path. No Computer-retirement command should ship without a reviewed lock protocol.

### 5.4 B-same re-enrollment flow

The full invalidation-and-replacement sequence for one Computer `C`:

```mermaid
sequenceDiagram
    participant Operator as SEM host operator
    participant SEM as SEM local admin + identity DB
    participant OldR as Old Runner (revoked)
    participant NewR as New/repainted Runner host
    Operator->>Operator: Confirm host state per §5.6 checklist
    Operator->>SEM: admin runner revoke --computer-id C --operator --reason
    SEM->>SEM: TX: lock Computer + active Runner R1; revoke active key; status='revoked'; audit runner.revoked
    SEM-->>Operator: Receipt: revoked RunnerId/key_version + last_authenticated_at + warnings
    Note over SEM,OldR: Gap state: C has NO active Runner (defined, safe, non-atomic)
    OldR->>SEM: any authentication attempt
    SEM-->>OldR: 404 RUNNER_UNKNOWN / 409 RUNNER_NOT_ACTIVE (fail closed, every time)
    Operator->>SEM: admin enrollment issue --computer-id C --operator (new one-time code)
    Operator->>NewR: Provision code + SEM trust configuration (existing trusted channel)
    NewR->>NewR: Generate fresh keypair; persist pending request
    NewR->>SEM: POST enrollments/redeem (request_id, code, public key) — unchanged endpoint
    SEM->>SEM: TX: consume code + create Runner R2 + bind key v1 + audit
    SEM-->>NewR: New RunnerId R2 + key_version 1
    NewR->>NewR: Persist active identity; erase enrollment secret
```

Steps and required properties:

1. **Revoke** (§5.2) — commits first, as its own transaction.
2. **Issue a fresh one-time code only after revocation commits** (design-only command variant, §5.4.1). `runner revoke` has invalidated every pre-existing unconsumed code for the Computer; the issuance transaction locks the Computer row, verifies it is active and has no active Runner, and then inserts one new code. The ComputerId is retained; no new Computer row is created.
3. **Redeem through the unchanged existing flow** (§4.1): fresh keypair, fresh `request_id`, single-use code consumption, new `runner` row at `key_version=1`, `enrollment.redeemed` + `runner.enrolled` audit events. The redeem endpoint, DTOs, idempotency and error codes are **unchanged**; the database partial unique index admits the new active Runner precisely because the old one is revoked.
4. **New RunnerId.** The replacement registration receives a fresh SEM-issued RunnerId. The old RunnerId is never reused and never reactivated; `redeem` does not accept or reference it.
5. **Old identity cannot authenticate.** From the revocation commit onward, every authentication attempt of the old registration fails closed with an existing protocol error code (§5.3, pair table). This is unconditional and does not depend on the new registration ever happening.
6. **Old audit history is preserved.** All events of R1 remain in the append-only audit, queryable by ComputerId (`idx_audit_computer`). Nothing is rewritten or deleted.
7. **Traceable old↔new association.** The association is recorded in the append-only audit, which is the single authority for identity history: the `runner.revoked` event names R1 on Computer `C`; the subsequent B-same `enrollment.issued` event records `re_enrollment: true` and `predecessor_runner_id: <most recently revoked RunnerId of C, resolved at issue time>` in its detail. A deliberately **column-based** linkage on the `runner` row was considered and rejected: it would duplicate a fact the audit already carries authoritatively and create a second fact source for identity history. What the audit chain gives, per Computer: `runner.enrolled(R1) → … → runner.revoked(R1) → enrollment.issued(re_enrollment, predecessor R1) → enrollment.redeemed(R2) → runner.enrolled(R2) → …`.
8. **Execution-permission initialization.** The new registration starts with no execution rights whatsoever: no bindings, no reservations, no inherited dispatch eligibility (IDL-OD-05, §5.5). Any execution assignment for R2 is a fresh, independent decision by the execution layer.

**The two operations are not atomic, by design.** Between revocation commit and redemption commit there is an operator-mediated gap in which Computer `C` has **no active Runner**. That gap state is defined and safe: the old identity is already fully invalidated (its authentication fails unconditionally), no new identity exists yet, and nothing in the system depends on `C` having an active Runner. This document forbids describing revoke + re-enrollment as one atomic transaction — they are two independent transactions, and no mechanism couples their commits.

**Behavior of the gap under failures:**

- **SEM restart between the operations.** Both operations are single committed database transactions; after commit their effects are durable and the restart changes nothing. If SEM restarts *during* an operation, that operation's transaction aborts and no part of it is applied; the operator re-runs it (revocation re-run hits the duplicate path and returns the original receipt, §5.2 step 2; code issuance re-run simply issues a fresh code and the unused earlier code expires or is revoked — see §5.7, code leakage).
- **Network interruption between the operations.** Both admin operations are SEM-local. The realistic interruption is the provisioning walk between issuing the code and redeeming it on the Runner host. During that window the gap state simply persists; the code has a bounded TTL (default 600 s, server policy 60–3600 s). An expired code fails with `410 CODE_EXPIRED` and a fresh code is issued; nothing else changes.
- **Concurrent registrations during the gap.** Two codes for the same Computer redeemed concurrently: the partial unique index admits exactly one; the loser's transaction aborts whole (its code is **not** consumed) with `409 COMPUTER_ALREADY_HAS_RUNNER`. The losing code remains unconsumed by that deterministic failure, but it is invalidated if the winning registration is later revoked. The operator must issue a fresh post-revocation code, and the Runner must use a fresh keypair and new request_id. Exact replay of the failed old request is not a re-enrollment mechanism. Concurrent redemption attempts during an uncommitted revocation arbitrate through the unique-index wait described in §5.3.
- **Old Runner comes back online during or after the gap.** Its authentication fails closed every time (§5.3); see §5.7 (old Runner resumption) and §6 (client-local `IdentityBlocked` mapping).
- **Enrollment code leaked or lost during the gap.** See §5.7 (enrollment-code leakage).

#### 5.4.1 Issuing an enrollment code for an existing Computer (design-only command variant)

```text
sem-server admin enrollment issue --computer-id <uuid> --operator <id> [--ttl-seconds N]
```

Design: reuse `enrollment_insert` and the `enrollment.issued` audit event of the existing `issue_enrollment` path, omitting `computer_insert`. In one transaction, lock the Computer row first; require Computer exists (`COMPUTER_UNKNOWN`), is active (`COMPUTER_RETIRED` otherwise), has no active Runner, and has a prior `runner.revoked` receipt; require TTL within 60–3600 seconds. The new code must be issued strictly after the revocation transaction. Audit detail records `re_enrollment: true` and `predecessor_runner_id` equal to the exact RunnerId revoked by the immediately preceding lifecycle action. A Computer with no prior revocation follows the initial-enrollment command, not this variant.

**Operational order.** The prescribed order is **revoke → issue → redeem**. The audit chain is then chronological and self-explanatory. Issuing a code before revocation is not the prescribed path. If an older code exists when revocation occurs, the revoke transaction invalidates it; only a fresh code issued after the revoke commit may be used for B-same re-enrollment.

### 5.5 Security boundaries

The following boundaries are normative for this design; any future text or implementation that contradicts them is a defect:

- **Revoke is not process termination.** Revoking a Runner registration does not stop, signal, or isolate any process. A revoked Runner that keeps running keeps running; it merely loses the ability to prove its identity to SEM from the revocation commit onward.
- **Revoke is not task termination.** Revocation writes no execution state: no execution row, release log, reservation, or binding is created, modified, or released by the identity transaction (audited as `execution_state_changed: false`, §5.2 step 8). In-flight work of a revoked Runner is dispositioned exclusively by the execution layer's existing disconnect/uncertain semantics — the same semantics that already govern a Runner losing connectivity — not by the identity layer.
- **The new Runner does not inherit the old Runner's execution rights.** R2 starts with zero bindings, zero reservations and zero dispatch eligibility. There is no inheritance rule, grace period, or opt-out; any execution capability of R2 is a fresh grant made through the execution layer after R2 exists.
- **An old Runner re-connecting cannot resume old tasks.** Old bindings (where the future binding lifecycle activates them) belong to R1's `runner_id`; R1 can never authenticate again, so it can never establish the authenticated session that dispatch eligibility requires. Resuming any task is a decision of the upper-layer systems (AI-PM business authorization; SEM execution layer fencing), never an automatic consequence of identity events in either direction.
- **Identity changes do not modify execution state.** This is the pre-R6 audited boundary (`recover_key` recorded `execution_slots_released: 0, execution_state_changed: false`); the new revoke transaction preserves it. Identity and execution remain separate fact sources with separate authorities.
- **Execution-right handover depends on Execution Fencing.** The guarantees that a replaced Runner's execution capacity is fenced and safely reassignable belong to the Execution/Identity Fencing contract (`docs/protocol/EXECUTION-IDENTITY-LIFECYCLE-FENCING-DELIVERY-CONTRACT-DRAFT.md`), whose §8 acceptance remains an **independent, open work item**. This design must not be read as delivering, satisfying, or closing that fencing acceptance, and must not be approved as if it did. Until binding activation and fencing acceptance exist, the practical double-execution protection remains "no binding is created" (the `execution.runner_id`/`binding_epoch` columns exist in migration `0001` but are always NULL in this batch), not a delivered fencing mechanism.
- **Human confirmation and task-recovery decisions belong to the upper systems.** SEM records identity facts; it does not decide whether a business task continues, is re-dispatched, or is abandoned. AI-PM owns task fate (SEM `AGENTS.md` rule 3); the execution fencing contract owns capacity fencing.

### 5.6 The 900-second quiescence downgrade (honest record)

**Security-property change, recorded as a downgrade.** The previous direction (`recover-key` as the loss-of-identity path) enforced a protocol-level gate: recovery was rejected unless SEM had observed no successful authentication for 900 seconds (`RECOVERY_QUIESCE_SECONDS`, `crates/sem-application/src/identity.rs::recover_key`). The revocation path has **no such enforced gate** — a revocation of a currently-authenticating registration succeeds. This is a real reduction in enforced protection, accepted deliberately because the gate's protection was the wrong shape for the main invalidation scenarios (it is what made live-key theft unhandled, §5.1 point 4) — but it must never be described as an equivalent guarantee. The design obligations:

1. **The change is recorded** — this section, the completion register, and the owner decision table (IDL-OD-01/IDL-OD-08) all state it.
2. **Pre-revocation host-state confirmation.** The operator procedure for `runner revoke` requires, before invoking the command: (a) a physical/logical determination of what the host is (compromised, repurposed, wiped, unreachable); (b) confirmation of who authorized the invalidation; (c) for compromise events, coordination with the incident response owner. SEM cannot enforce these steps; the command's `--reason` and the audit receipt are the durable record that the operator performed them.
3. **CLI displays `last_authenticated_at`.** The command output prints the locked registration's `last_authenticated_at` (and, derived from it, the quiescence observation string of §5.2 step 5) so the operator sees exactly how recently the identity successfully authenticated before revoking.
4. **Explicit active-process warning.** The command output must contain a fixed warning, in substance: revocation invalidates credentials at the next authentication attempt; it does **not** stop any running process, and a currently-running Runner (or an attacker holding the key) may retain in-memory state and local access until separately stopped or isolated; execute process-level containment through the supervisor/execution layer and host controls independently.
5. **No equivalence claim.** No text in this design, the protocol document, the completion register, or future runbooks may state or imply that operator confirmation plus CLI evidence provides the same security guarantee as the enforced 900-second gate. The gate prevented a class of *accidental* revocation-by-recovery of a live identity (operator error guard); that guard is gone, and its residual value is delegated to operator discipline (point 2) and the auditable receipt. What the enforced gate could never provide — protection against a deliberately authenticating attacker — is what revocation adds.

### 5.7 Named design questions

Each question the R5 directive requires this design to answer explicitly:

**Q1 — Revoke × Redeem concurrency.** Covered in §5.3: a redeem that already holds a code while an active Runner exists fails deterministically with `409 COMPUTER_ALREADY_HAS_RUNNER` and consumes nothing; revoke then invalidates that still-unconsumed code. If revoke locks the code first, redeem waits and then receives `CODE_REVOKED`. A post-revocation enrollment requires a newly issued code, fresh keypair, and new request_id. The unique index remains the final guard for concurrent registrations.

**Q2 — Revoke failure and retry.** Any failure inside the transaction (validation, lock-timeout behavior of the pool, storage error, audit failure) rolls back completely; the identity state is unchanged and the operator re-runs the identical command. Failure after commit with lost output (SEM-local CLI, e.g. closed terminal): re-running the identical command hits the read-only exact-Runner receipt lookup and returns the original audited receipt without a second audit event (§5.2 step 2). Unbounded retry is safe: every non-first invocation is a read-only receipt replay. There is no scenario in which a retry mutates state a second time.

**Q3 — SEM restart.** Before commit: transaction aborts, nothing applied, retry as Q2. After commit: durable (row status, key revocation, audit row); restart is irrelevant to the outcome. No in-memory state participates in revocation. The same holds for the issue step (code row is durable) and redeem (existing idempotency anchors are durable, §4.1).

**Q4 — Enrollment-code leakage.** A leaked unredeemed code is a live single-use secret: revoke it immediately via `admin enrollment revoke` (`CODE_REVOKED` on use). A leaked already-redeemed code is worthless (`CODE_ALREADY_CONSUMED`). Every `runner revoke` also invalidates all outstanding unconsumed codes for that Computer, so pre-revocation codes cannot be used after the slot is released. A leaked fresh post-revocation code remains a live secret until redeemed, expired, or explicitly revoked. If an attacker redeems it first, the legitimate Runner sees `COMPUTER_ALREADY_HAS_RUNNER`; revoke the unexpected registration, issue another fresh code, and investigate the append-only audit. The code's structural defenses remain: 32 CSPRNG bytes, shown once, SHA-256-verifier storage, single use, bounded TTL, explicit revocability.

**Q5 — Old Runner resuming connectivity.** A revoked Runner that regains network access authenticates against a Computer whose active registration is not it (or which has none): challenge issuance → `404 RUNNER_UNKNOWN`; any in-flight challenge proof → `404 RUNNER_UNKNOWN`/`409 RUNNER_NOT_ACTIVE`; a Computer retired in the meantime → `409 COMPUTER_RETIRED`. Every outcome is fail-closed with existing protocol codes. The client-side rule that maps these codes to a local blocked state is §6; SEM-side, resumption attempts are audit-visible only through their failures (failed verifications are not audited as `runner.authenticated`; the audit records successful authentications, so a silent fail-closed stream is the expected signature of a revoked Runner retrying).

**Q6 — Multiple re-enrollments of the same Computer.** Supported and unbounded in count. Each cycle appends its own `runner.revoked`/`enrollment.issued`/`enrollment.redeemed`/`runner.enrolled` chain on the same ComputerId; each new registration is a fresh RunnerId at `key_version=1`; at most one registration is active at any time (partial unique index). No state accumulates on the `runner` table beyond historical rows (small-fleet V1 accepts the row growth; challenge/idempotency rows reference their own RunnerIds by foreign key and remain consistent). The audit chain remains the traceability authority (§5.4 step 7).

**Q7 — Audit association.** §5.4 step 7: audit-level linkage via ComputerId ordering plus the `enrollment.issued` detail fields `re_enrollment`/`predecessor_runner_id`; no second fact source on the `runner` row. Append-only guarantees the chain cannot be silently rewritten (migration `0004`).

**Q8 — Runner-local `IdentityBlocked` migration rules.** §6 defines the client-local model. The new rules: a persisted, previously-working identity that receives `404 RUNNER_UNKNOWN`, `409 RUNNER_NOT_ACTIVE`, or `409 COMPUTER_RETIRED` on the authentication path must enter `IdentityBlocked("server-reported-invalid")` — fail closed, stop identity-dependent operation, preserve all local key material (never self-destruct, never regenerate), do **not** attempt automatic re-enrollment or registration (the existing client guard "existing identity blocks a fresh enroll" stays engaged), and require explicit operator action: SEM-side revocation/re-enrollment per this design, plus an explicit operator-commanded local identity reset/clear on the Runner host before a fresh enroll can occur. The same mapping applies when revocation happens while the client is `RotationPending`: preserve the pending material and enter `IdentityBlocked` (consistent with the R3-X-01 discipline of never clearing pending state on conflict). Client detection of revocation is always server-asserted (the codes above); clients do not guess revocation from transport failures.

**Q9 — New Runner's execution-permission initialization.** None (§5.4 step 8, §5.5): zero bindings, zero reservations, zero dispatch eligibility; IDL-OD-05's default-deny is extended explicitly to re-enrolled registrations. Dispatch eligibility for R2 requires the full derived predicate (authenticated current session, fresh telemetry, healthy supervisor, admission state, capacity) exactly as for any other registration — no shortened path exists.

**Q10 — In-flight tasks of the old Runner.** Dispositioned by the execution layer, not by identity: revocation does not touch execution rows, so in-flight work remains in whatever state the execution layer's disconnect/uncertain semantics assign it (fencing contract §6.3/§6.4). With binding unactivated (V1), there are no bindings to dispose of and no double-execution hazard; once binding activates, fencing — not revocation — owns eviction and safe reassignment, and the fencing §8 acceptance gates that claim (§5.5). Business-level task fate (retry, re-dispatch, abandon) belongs to AI-PM.

## 6. Minimal state model (client-local proposal)

This is a local operational model, not a new SEM database state machine or wire enum. The recovery-local states of the previous revision (`RecoveryPrepared`, `RecoveryCommittedAwaitingAdoption`, `RecoveryAdopted`) are deleted together with the machinery they served (Appendix A).

| Local state | Meaning | Permitted next action |
|---|---|---|
| `Enrolled(v)` | Active local identity at confirmed version v | Authenticate; initiate planned rotation |
| `RotationPending(v→v+1, exact_request)` | New private key and exact signed rotation request durably stored; SEM result unresolved | Replay exact request only; do not re-challenge/re-sign/delete key |
| `IdentityBlocked(reason)` | Corrupt store, mismatch, retired Computer, **server-reported invalid registration** (revoked or replaced), ambiguous rotation, or irrecoverable local state | Fail closed; operator intervention; no automatic re-enrollment, no key regeneration |

Transitions into `IdentityBlocked` — complete list:

1. Local store corruption or an irrecoverable persistence failure (existing rule).
2. Identity-field mismatch between local record and an SEM response (existing rule).
3. **New — server-reported invalid registration:** on the authentication path, `404 RUNNER_UNKNOWN`, `409 RUNNER_NOT_ACTIVE`, or `409 COMPUTER_RETIRED` returned for the persisted identity (§5.7 Q8). The client preserves all local material, stops identity-dependent operation, and surfaces an operator-visible blocked status.
4. **New — revocation during pending rotation:** the codes of rule 3 (or `PAYLOAD_CONFLICT` reconciliation failure per §9) observed while `RotationPending` → `IdentityBlocked`, preserving the pending private key and exact request material (never clear pending on conflict — R3-X-01 discipline).

There is no automatic exit from `IdentityBlocked`. Resolution is always operator-mediated: SEM-side `runner revoke` followed by B-same re-enrollment per §5, then an explicit operator-commanded local identity reset/clear on the Runner host, then a fresh enroll through the normal flow. The deprecated `recover-key` path is not a supported fallback. Do not persist raw private keys in logs, command-line arguments, workspace files or Agent environments. Linux and Windows retain their native protection mechanisms.

## 7. Failure and recovery matrix

| Failure point | SEM may have committed? | Required Runner behavior | Operator action |
|---|---:|---|---|
| Before planned rotation request is sent | No | Keep old active identity; retain pending new key/request as appropriate | Retry same prepared operation |
| Rotation request sent; response lost | Yes | Replay exact same request_id and exact signed payload; never obtain a new challenge for that ID | None unless bounded retries remain unresolved |
| Rotation returns PAYLOAD_CONFLICT | Ambiguous / earlier payload may have committed | Preserve pending private key and exact payload; block further rotation; do not clear pending; enter `IdentityBlocked` if the conflict persists | Reconcile against SEM idempotency/audit record through supported operator path |
| Runner crashes after rotation commit, before local promotion | Yes | On restart replay exact original request to obtain original result, then promote pending key | None if exact request material survived |
| Identity invalidation decided (key lost/stolen, host replaced) | n/a | None yet (no client action precedes the administrative decision) | Execute §5.6 checklist, then `runner revoke` |
| `runner revoke` invoked; command fails before commit | No | None (nothing changed server-side) | Re-run identical command (§5.7 Q2) |
| `runner revoke` commits; CLI output lost | Yes | None (old identity keeps failing closed on its own) | Re-run identical command → original receipt replay (§5.2 step 2) |
| Old Runner attempts authentication after revocation | Yes | Fail closed on `RUNNER_UNKNOWN`/`RUNNER_NOT_ACTIVE`/`COMPUTER_RETIRED`; enter `IdentityBlocked`; preserve keys; no auto re-enrollment (§6) | Execute B-same re-enrollment (§5.4) including explicit local identity reset |
| Re-enrollment code issued; redeem fails `COMPUTER_ALREADY_HAS_RUNNER` | No (failed attempt commits nothing; code not consumed) | Retry with same request_id and payload once the Computer has no active Runner | Verify revocation committed (`identity audit`); do not issue a second code while one is outstanding |
| Re-enrollment code expires or leaks before redeem | No | None (code unusable/expired) | Revoke the code if unredeemed and unexpired; issue a fresh code (§5.7 Q4) |
| Redeem response lost after SEM commit | Yes | Exact replay with same request_id/payload (existing §4.1 discipline) | Confirm via `identity audit` if replay remains unresolved |
| Computer retired | No recovery, no re-enrollment | Fail closed; `IdentityBlocked` | Create a new Computer only through explicit lifecycle/admin decision |
| SEM restarts mid-revocation / mid-redeem | No (transaction aborted) | n/a | Re-run the operation (§5.7 Q3) |
| Execution/process state uncertain | Identity update may succeed | Do not resume old execution, claim process exit, or release capacity | Use the independent execution recovery/fencing/release workflow |

**Important distinction (unchanged):** R3-X-01 is the rotation unknown-outcome defect. The loss-of-identity path of §5 is separate and must not be used to widen or defer the R3 minimal fix.

## 8. Platform-specific implementation boundaries (future work)

### 8.1 Linux Runner

- Preserve the feature branch's protected identity store and atomic persistence guarantees.
- Add a single-writer boundary across the identity CLI and any long-running Runner process before they share the same identity directory. An instance-local mutex is insufficient across processes.
- Store exact rotation request material durably before network submission. The retry path must replay those exact bytes/semantic fields with the same request ID.
- Implement the §6 state model including the new server-reported-invalid transitions; a blocked identity must be operator-visible and must not auto-re-enroll. No recovery-journal or adoption machinery exists anymore — do not reintroduce local recovery-pending records for the revoked path.
- Add a root `AGENTS.md` before implementation, because the reviewed branch currently has none.

### 8.2 Windows Runner

- Keep DPAPI CurrentUser protection and explicitly document that the same Windows user/profile context is required to recover pending identity material.
- Preserve temp-write/flush/replace semantics and fail closed if DPAPI cannot unprotect the pending record.
- Preserve the existing `App.OnStartup` `SingleInstanceGuard` boundary (acquired before Supervisor construction); the client-local semaphore is not a substitute for it. Keep SEM identity lifecycle ownership inside the primary interactive user-session process rather than introducing a Windows Service or changing explicit Exit semantics.
- Ensure the Desktop Agent integration, not only the class library, owns startup recovery and operator-visible blocked status — including the §6 `IdentityBlocked("server-reported-invalid")` surface.
- Persist exact signed rotation request material in a DPAPI-protected pending record before network submission.

### 8.3 SEM

- Keep online planned rotation and the new admin revocation (§5.2) as the supported identity lifecycle operations;
- Do not present the legacy `recover-key` mutation path as a supported V1 identity-loss operation. IDL-OD-08 approves removal/disablement of its CLI/application mutation path before revoke is enabled; no fallback is permitted. Do not add a recovery or revocation HTTP endpoint in this proposal.
- Any future Runner-side automation of identity resolution must be local/operator-mediated unless a separately reviewed secure channel is approved (and any genuine receipt-authentication need is met by service-key signatures, not digests — the R4-03 conclusion, which remains correct).
- Do not change execution state or release reservations as a side effect of identity recovery **or revocation**.

## 9. R3-X-01 minimal corrective scope (independent)

The minimum safe client correction is:

1. Before the first mutating rotation request, durably persist the complete request anchor: request_id, challenge_id, nonce, authority, current/new key versions, new public key, signature, and exact serialized payload (or an equivalently lossless representation).
2. When the outcome is unknown, replay the same request ID and exact same payload. Do not request another challenge, replace nonce, regenerate signature, or otherwise change any fingerprinted field.
3. On `PAYLOAD_CONFLICT`, preserve the pending private key and request material. Treat it as a reconciliation-required terminal state, not permission to delete pending material.
4. Promote the pending key only after SEM confirms the matching committed result.
5. Add fault-injection tests for response loss after commit, process crash before promotion, repeated exact replay, altered-payload conflict, and restart with pending state.
6. Run the same shared fixtures and semantic tests in Linux and Windows clients.

This does not require a three-phase protocol. It repairs the existing idempotency contract. The R3 finding closes only after implementation and independent review; this design PR does not close it. R6 deliberately does not touch the rotation design: the deletion of the recovery machinery (Appendix A) removes nothing rotation depends on — the transcript-JCS fixtures, the rotation idempotency anchor (`runner_key_rotation` + payload fingerprint), and the challenge/proof machinery are all independent of the deleted recovery canonicalization.

## 10. Test and independent verification matrix

| Layer | Required tests |
|---|---|
| SEM application — revocation | `runner revoke` happy path: active key revoked, status `revoked`, audit `runner.revoked` with reason/operator/key version/`last_authenticated_at`; transaction rollback when the audit append fails (no partial revocation); Computer unknown/retired rejection; no active Runner → exact-generation receipt replay or `RUNNER_UNKNOWN` per §5.2 step 2; `--expected-runner-id` mismatch fails closed without mutation; duplicate invocation after lost output replays the exact RunnerId receipt without writes, even after a newer Runner has enrolled; stale replay cannot revoke the newer Runner; concurrent revocations serialize (real-PostgreSQL test: exactly one revocation, loser replays receipt); old identity authentication fails closed after revocation (challenge issuance and proof verification) |
| SEM application — B-same flow | Redeem after revocation on the same ComputerId succeeds with a **new** RunnerId at `key_version=1`; old RunnerId cannot authenticate and cannot be reactivated; revoke invalidates every pre-existing unconsumed code; a fresh code is issued only after revocation; stale code returns `CODE_REVOKED`; concurrent redeems for one Computer are arbitrated by `uq_runner_active_per_computer`; enrollment issue for existing Computer: locks/re-checks Computer, rejects unknown/retired/active-Runner Computers, and requires prior revocation; audit chain per Computer shows `runner.revoked` → `enrollment.issued(re_enrollment, predecessor_runner_id)` → `runner.enrolled`; **no execution-table writes from revoke/issue/redeem** (extends the existing `runner_identity_recovery_gate.rs` discipline) |
| SEM application — unchanged surfaces | Planned rotation tests remain unchanged (R3-X-01 remains an independent client-side defect; server-side rotation semantics untouched). Legacy `recover-key` removal/disablement is an explicit acceptance requirement under decided IDL-OD-08; test that CLI and application mutation entry points are absent/disabled. It is not a supported V1 identity-loss behavior. |
| SEM migration | Audit action enum widening: all pre-existing rows satisfy the widened CHECK; constraint replacement is metadata-only; append-only triggers (`0004`) still reject UPDATE/DELETE/TRUNCATE; `sem_app` role grants unchanged |
| SEM HTTP/CLI | No anonymous recovery/revocation endpoint; `runner revoke` requires `--expected-runner-id`, `--operator` and non-empty `--reason`; output shows `last_authenticated_at`, the active-process warning, and the receipt; lost-output exact re-run returns the original receipt; no secret leakage in output or audit detail |
| Linux store | Crash points around temp write/fsync/rename/dir fsync; corrupt/truncated pending file; restrictive permissions; multi-process lock contention |
| Linux client | Exact rotation replay after lost response and restart; `PAYLOAD_CONFLICT` preserves pending key; `RUNNER_UNKNOWN`/`RUNNER_NOT_ACTIVE`/`COMPUTER_RETIRED` map to `IdentityBlocked` with preserved material and no auto re-enroll |
| Windows store | DPAPI user/profile unavailable; crash points around temp write/flush/replace; corrupted pending data; no secret output |
| Windows client | Same rotation-replay and revocation-mapping suite as Linux, consuming the same fixtures |
| Cross-platform | Same canonical request fixtures, fingerprints, status semantics and failure matrix; shared **transcript-JCS** fixtures (unchanged regime: SEM `tests/protocol/fixtures/`, both clients consume identical files); no platform-specific wire dialect. **Removed from this matrix versus the previous revision:** the recovery-digest canonicalization vectors and three-repository pinned-copy governance — the spec they served is deleted (Appendix A); no digest vectors exist, none are required, and no cross-platform digest conformance may be claimed or referenced |
| Real E2E | SEM + Linux Runner + Windows Runner: full B-same cycle (revoke → invalidate old codes → issue fresh code → redeem → authenticate as new identity → old identity fails; stale revoke replay after R2 enrollment is read-only and cannot revoke R2); drop response after server commit at each mutating step; kill client before local promotion; restart; verify same IDs/version/key and audit outcome; verify execution/release state untouched throughout |
| Execution safety | Prove identity revocation and re-enrollment leave execution/release state unchanged; separately verify execution fencing/recovery policy (fencing §8 acceptance remains its own work item and is **not** satisfied by this matrix) |

Tests in a library or mock HTTP harness are not evidence of real Desktop Agent/SEM or Linux Runner/SEM end-to-end integration. Record those separately.

## 11. Compatibility and migration

- Existing enrolled Computer/Runner identities remain unchanged.
- Existing online rotation endpoint remains supported; no protocol version bump is proposed.
- Existing enrollment redemption remains usable for initial enrollment **and**, after revocation, for B-same re-enrollment; the redeem contract is unchanged — no new endpoint, no DTO change, no new error code (`COMPUTER_ALREADY_HAS_RUNNER`, `RUNNER_NOT_ACTIVE`, `RUNNER_UNKNOWN`, `CODE_*` already cover every client-observable outcome of the new flow).
- Existing Runner versions that implement the current defective rotation retry behavior must not be considered safe for unattended rotation until R3-X-01 is fixed.
- The pre-R6 `recover-key` command is not a supported V1 identity-loss path. Decided IDL-OD-08 requires removal/disablement of its SEM admin CLI and application mutation command surface before `runner revoke` is enabled. No coexistence or fallback is permitted; source removal and verification remain pending.
- **One additive database migration** is required by the design: the `identity_audit_event.action` CHECK allow-list gains `runner.revoked` (§5.2 migration note). Decide only after validating the audit-table constraints, append-only guarantees and migration conventions. No other schema change is proposed; in particular, no migration backs the deleted F-01 machinery (its uniqueness guard, CHECK predicate and receipt fields are withdrawn together with the design).
- The Runner Identity Recovery Canonicalization Spec V1 is **deleted** from the repository in this revision (Appendix A). It never had an implementation, vectors, or a consumer; deleting it removes a Draft protocol-surface commitment, not a working dependency. The transcript-JCS fixture regime (`tests/protocol/fixtures/runner-identity-crypto-v1.json` and companions) is unrelated and unchanged.
- Linux and Windows feature branches remain feature branches until their divergence from main is reconciled and the common protocol fixtures are consumed.
- No TLS work is included; transport-security work remains deferred until after SEM 2.0 by owner rule.

## 12. Owner decisions required

| ID | Decision | Status / Recommendation | Why it is an Owner decision |
|---|---|---|---|
| IDL-OD-01 | Loss-of-identity path direction | **DECIDED (owner directive, 2026-12-06, R5 phase): adopt B-same — `runner revoke` + re-enrollment on the same ComputerId.** This revision implements the decision at design level; the decision itself was made outside this document and is recorded here for the ledger. Supersedes the previous recommendation ("no re-enrollment in V1"); the previously rejected shapes (a third Re-enrollment protocol, anonymous endpoints) remain rejected | Direction, protocol surface, and the §5.6 security downgrade |
| IDL-OD-02 | `runner revoke` command contract and UX | Recommendation: approve §5.2 as written — mandatory ComputerId/expected-runner-id/operator/reason, generation-scoped audit-receipt idempotency, CLI evidence display with §5.6 warnings | CLI/UX and operator workflow are product/operations choices |
| IDL-OD-03 | Decide whether Linux identity CLI and future Runner process share one directory | Unchanged: if shared, require OS-level single-writer lock | Deployment topology is not yet frozen |
| IDL-OD-04 | Confirm Windows single-process Desktop Agent owns identity lifecycle | Unchanged: preserve current user-session model | Must align with Desktop Agent startup/Tray/Exit decisions |
| IDL-OD-05 | Whether a recovered **or re-enrolled** Runner may accept new executions before separate execution fencing is complete | Unchanged and explicitly extended: **default deny** — a re-enrolled registration starts with zero execution rights (§5.4 step 8) | Identity operations cannot prove old process isolation |
| IDL-OD-06 | Branch integration order for Linux/Windows identity feature branches | Unchanged: reconcile divergence explicitly after design approval | Both feature branches are ahead/behind main |
| IDL-OD-07 | ~~Approve the Runner Identity Recovery Canonicalization Spec V1~~ | **WITHDRAWN (R5):** the spec is deleted (Appendix A); no canonicalization approval, version registry, or cross-repository vector governance is proposed anymore. The transcript-JCS fixture regime is unaffected and was never governed by IDL-OD-07 | — |
| IDL-OD-08 | Disposition of the existing `recover-key` command | **DECIDED (owner approval, 2026-12-08): REMOVE/DISABLE the legacy `recover-key` CLI/application mutation path before `runner revoke` ships.** B-same is the sole supported V1 identity-loss path; no fallback or parallel recovery mutation is permitted. Existing implementation/tests are historical baseline evidence only. | Owner approval received; implementation sequencing and independent verification remain required |

## 13. Review checklist and status

- [x] SEM main implementation, protocol draft, architecture design and recovery integration test inspected.
- [x] Linux identity feature branch inspected and exact HEAD/merge base recorded.
- [x] Windows identity feature branch inspected and exact HEAD/merge base recorded.
- [x] Cross-repository authority boundary stated.
- [x] Planned rotation separated from identity invalidation; B-same is the sole supported V1 identity-loss path; legacy `recover-key` is owner-approved for removal/disablement under IDL-OD-08; implementation and verification remain pending.
- [x] R3-X-01 kept independent and explicitly open.
- [x] No wire/schema/code changes included in this design PR (the one required migration is designed, not implemented).
- [ ] Linux and Windows owners review platform-specific sections.
- [x] First adversarial security/architecture review completed.
- [x] Independent security/architecture re-review (R2, 2026-12-06): **APPROVED** at HEAD `6fbae88`; findings C.1–C.6 registered (all P3) — those findings concerned the F-01 machinery, which is now withdrawn; their resolutions are superseded by the withdrawal rather than carried as open items.
- [x] R3 independent review (2026-12-06): **APPROVED_WITH_NON_BLOCKING_NOTES** at HEAD `893e714`; three P3 notes concerned the withdrawn machinery; R3-X-01 remains open (§9).
- [x] R4 architecture audit (2026-12-06, report branch @ `f472f6f`): **APPROVED_WITH_SIMPLIFICATION** — Runner-side digest has no data path; digest responsibility must converge to SEM.
- [x] R4-X independent expert review (2026-12-06, report commit `55afa94` on origin branch `docs/review-r4-independent-expert-review-2026-12-06`): **CHANGES_REQUIRED** — direction reversal to B-same recommended; all five R4 findings independently confirmed.
- [x] **R5 revision (2026-12-06): owner directive adopts B-same; this revision deletes the F-01 machinery and the canonicalization spec (Appendix A) and designs `runner revoke` + B-same re-enrollment (§5).**

- [x] **R6 documentation remediation completed (2026-12-06): generation-scoped replay before writes; invalidate pre-revocation codes; mandatory exact RunnerId; aligned HTTP Protocol and completion register; CI Run 47621771406 passed.**
- [x] Owner-directed same-executor review of R6 completed 2026-12-08. The review identified and corrected the Computer-row `FOR UPDATE` / redeem FK `FOR KEY SHARE` deadlock edge by specifying `FOR NO KEY UPDATE`; exact-head contract CI passed. This is not independent review and does not establish implementation or production security approval.
- [ ] Owner decisions IDL-OD-02..07 recorded (IDL-OD-01 decided; IDL-OD-07 withdrawn; IDL-OD-08 decided).

**R5 revision record (2026-12-06).** R5 adopted B-same and removed the withdrawn recovery-digest machinery. R6 is a corrective follow-up; its additional changes are recorded separately below.

- **R4-01/R4-02/R4-04, IR-01/IR-05** (Runner-side digest unimplementable, PR-internal contradiction, cost without consumer, vector-governance liability) — resolved by deletion: the Runner digest roles, the ten-field digest's cross-platform status, the vector governance, and the canonicalization spec itself are removed; no digest of any kind remains in the loss-of-identity design. The legacy `recover-key` command is owner-approved for removal/disablement under IDL-OD-08 (2026-12-08); implementation remains pending.
- **R4-03** (security over-claim risk) — resolved by absence: no digest exists to over-claim; §5.7 of the withdrawn text's successor obligations live on only as the statement that any future Runner-facing automation needing genuine receipt authenticity must use service-key signatures (§8.3).
- **R4-05** (recover-key non-idempotency) — addressed in the supported V1 design by deprecating the legacy mutation path; the owner-approved disposition is removal/disablement. B-same is the sole supported identity-loss path and revoke replay is generation-scoped by mandatory RunnerId.
- **IR-02** (direction) — implemented: §1, §5.
- **IR-04** (revocation primitive) — designed: §5.2, §5.3.
- **IR-06** (900s downgrade honesty) — §5.6; no equivalence claims anywhere in this document, the protocol document, or the register.
- **IR-07** (status-line staleness; binding wording) — status lines updated (header, §13, tail banner); §5.5 and §5.7 Q10 now state the binding columns exist in migration `0001` but the binding lifecycle is not activated (always NULL in this batch).
- **IR-08(a)** (client revocation mapping) — §6 rules 3–4. **IR-08(b)** (fencing §8 acceptance is a prerequisite for post-binding double-execution claims) — §5.5 final bullet; this design claims no fencing coverage.
- **R3-X-01** — untouched, independent, open (§9).

No code, migration, DTO, or API was changed by this revision, and nothing described in §5–§8 is current behavior unless explicitly marked as such. The R2 resolutions of C.1–C.6 are superseded by the withdrawal of the machinery they patched; their text remains in the git history of this document for audit.

**R6 corrective record (2026-12-06; review response, not implementation).**

R6 corrects issues exposed while translating R4-X into the implementation contract:

- Revoke targets an exact Runner generation. `--expected-runner-id` is mandatory; a delayed retry first reads the append-only receipt for that exact RunnerId and returns it without writes, even if a newer Runner is active. It can never revoke “the current Runner” by ComputerId alone.
- The receipt lookup precedes every mutation. A replay must not revoke fresh enrollment codes belonging to a later lifecycle generation.
- A first-time revoke invalidates all pre-existing unconsumed enrollment codes in the same transaction, before taking the Runner lock. Only a new code issued after the revoke commit may be used for B-same re-enrollment. A failed `COMPUTER_ALREADY_HAS_RUNNER` redeem does not consume its code, but a subsequent revoke invalidates that code.
- The lock order and pairwise behavior are explicit: Computer → read-only exact-generation receipt lookup → outstanding enrollment-code rows → exact Runner → active key → audit append. Redeem's code-row lock is accounted for; revoke does not hold Runner while waiting for code rows.
- A failed redeem cannot be retried with the same code after revocation. The new enrollment attempt uses a newly issued post-revocation code, fresh keypair, and fresh request_id.
- IDL-OD-08 owner decision recorded 2026-12-08: remove/disable the legacy `recover-key` CLI/application mutation path before `runner revoke` ships. This is a design/implementation gate, not a claim that source code has already been changed.

R6 required verification cases: (a) stale revoke retry after R2 has enrolled returns R1's receipt and does not touch R2 or its codes; (b) two concurrent revokes of R1 produce one mutation and one read-only replay; (c) a pre-revocation unused code returns `CODE_REVOKED` after revoke; (d) a fresh post-revocation code redeems as a new RunnerId at key_version 1; (e) audit-append failure rolls back code revocation, key revocation, and Runner status together; (f) redeem/revoke lock interleavings do not deadlock and never allow an old code to survive the revoke commit.

**Appendix A — R5 deletion manifest** (what was deleted, where it lived, why, and what replaces it):

| # | Deleted item | Previous location | Reason | Replacement |
|---|---|---|---|---|
| A-1 | Runner-side Recovery Digest computation role | Canon spec §12.1 role table | No complete data path (fields 7–10 originate at the SEM CLI after journal creation; no defined conveyance channel) — unimplementable as specified (R4-01) | None needed: no digest exists in the design anymore |
| A-2 | Ten-field canonical recovery digest and its encoding rules | Design proposal §5.4/§5.5; Canon spec §§3–10 | Served only the offline key handover of the withdrawn direction; SEM-internal comparisons it enabled (replay/conflict) are replaced by generation-scoped receipt replay (§5.2 step 2) | Audit-receipt-based duplicate detection; existing payload-fingerprint idempotency of redeem/rotation (unchanged) |
| A-3 | `recovery_operation_id` gates, expected-value gates, idempotent recovery receipts, uniqueness-guard CHECK/index and its SQL case matrix, REPEATABLE READ read-back, migration runbook | Design proposal §5.4/§5.5 (F-01/F-03/F-04) | Machinery for the withdrawn operator-mediated key handover; no longer has a consumer | `runner revoke` idempotency via append-only audit receipt (§5.2 step 8), replayed by exact RunnerId in step 2; redeem/rotation idempotency unchanged |
| A-4 | Runner protected recovery journal and local recovery states (`RecoveryPrepared`, `RecoveryCommittedAwaitingAdoption`, `RecoveryAdopted`, adoption gates) | Design proposal §5.3/§6, §8.1; Canon spec §12 | The split-brain state they managed ("SEM committed, adoption unknown") does not exist under online re-enrollment | §6 state model (`Enrolled`/`RotationPending`/`IdentityBlocked`) |
| A-5 | Runner Identity Recovery Canonicalization Spec V1 (504-line protocol document) | `docs/protocol/runner-identity-recovery-canonicalization-v1.md` | Its sole justified use (SEM-internal receipt equality) is withdrawn with F-01; the cross-platform protocol form (domain tag, version registry, fail-closed versions, vector governance) is a permanent liability with no second consumer (R4-X IR-03) | None. The file is deleted; the transcript-JCS regime is untouched and unrelated |
| A-6 | Three-repository vector governance (pinned copies, sync PRs, hard-fail CI) and vector-coverage matrix | Canon spec §§12.2–12.4, §14; design proposal §5.5 vectors paragraph, §10 cross-platform row | Pure liability with no Runner-side consumer (R4-04); the vectors never existed | Existing transcript-JCS fixture regime (unchanged) |
| A-7 | `identity recovery-status` read-back command (`NOT_COMMITTED`/`COMMITTED_NOT_CURRENT`/`MATCHED_ACTIVE`) | Design proposal §5.4/§5.5 | Consumer was the withdrawn adoption gate | Operator inspects `identity audit` (existing command) for investigation; revocation receipts replay via §5.2 step 2 |

Not deleted (verified unaffected): transcript-JCS challenge/assertion canonicalization and its fixtures; rotation idempotency (`runner_key_rotation`, payload fingerprint); redeem idempotency (`runner_enrollment_request`); enrollment-code mechanics; the audit append-only guarantees; all existing protocol error codes. The legacy `recover-key` command is deprecated; removal/disablement is the recommended IDL-OD-08 outcome, pending owner decision.

**Appendix B — R5 additions and security analysis:**

| # | New design item | Section | Security analysis summary |
|---|---|---|---|
| B-1 | `runner revoke` admin command | §5.2 | Closes the live-key-theft disposal gap (R4-X §5.4): a stolen key that keeps authenticating can always be invalidated. Authorization = SEM host operator + mandatory auditable operator/reason. Atomic single transaction; failure-safe; idempotent re-invocation via audit receipt; no execution side effects (audited) |
| B-2 | Lock-order and TOCTOU discipline for revoke | §5.3 | Computer→receipt lookup→enrollment-code rows→Runner→keys lock order; pairwise serialization with revoke/rotation/redeem/challenge; state re-checks after lock acquisition; database constraints positioned as final invariant, not as the correctness proof |
| B-3 | B-same re-enrollment flow | §5.4 | Reuses the already-tested redeem transaction; the only new surface is an admin issuance variant for existing Computers. Gap state (no active Runner) is safe by construction: old identity already fails closed; no inheritance of execution rights; not atomic and never described as such |
| B-4 | Audit-level old↔new association | §5.4 step 7, §5.7 Q7 | Append-only chain per ComputerId plus explicit `predecessor_runner_id` in the issuance detail; single fact source (no denormalized column) |
| B-5 | Client server-reported-invalid mapping | §6 rules 3–4, §5.7 Q8 | Closes IR-08(a): revoked/replaced identities fail closed locally into `IdentityBlocked` with preserved material; no automatic re-enrollment; operator-mediated reset required before a fresh enroll |
| B-6 | Honest 900s downgrade record + operator checklist | §5.6 | The enforced gate is gone for the revocation path; the design states what was lost, what replaces it (evidence display, checklist, warning), and forbids equivalence claims |
| B-7 | Enrollment-code-leak incident procedure for the re-enrollment window | §5.7 Q4 | Detection via unexpected `COMPUTER_ALREADY_HAS_RUNNER`; response via the same revocation command; structural code defenses unchanged |

---

**DRAFT — owner-directed same-executor design review completed 2026-12-08. R6 documentation corrections and the FK-aware lock-order correction are complete; exact-head contract CI passed. R4-X's CHANGES_REQUIRED verdict applies to R5. The owner waived separate independent review; this review is not independent and is not a security or production approval. IDL-OD-08 is DECIDED: owner approved removal/disablement of the legacy `recover-key` CLI/application mutation path (2026-12-08). Do not merge or implement before remaining owner and implementation gates.**
