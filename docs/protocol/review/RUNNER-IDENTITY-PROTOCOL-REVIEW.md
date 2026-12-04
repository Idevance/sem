# Runner Identity HTTP V1 — Formal Protocol Review

- Status: **REVIEW COMPLETE — NOT APPROVED FOR PROTOCOL FREEZE**
- Review date: 2026-12-04
- Reviewed baseline:
  - Server implementation: `feat/computer-identity-enrollment-v1` (PR #10)
  - Client protocol guide: PR #11 branch `docs/runner-identity-http-protocol-v1`
  - Crypto-vector proposal: PR #12 branch `feat/runner-identity-cross-language-vectors`
- Review scope: wire contract, transcript construction, idempotency/retry behavior, endpoint behavior, trust/transport assumptions, and cross-platform implementability.
- This is a repository-level design/code review, not an external penetration test, formal cryptographic audit, or production security certification.

## 1. Decision

**Do not freeze V1 and do not treat the current draft as a stable production contract yet.**

The protocol has a sound overall shape: SEM-issued immutable ComputerId, one active Runner per Computer, locally generated Ed25519 keys, one-time enrollment codes, challenge-response proof of possession, explicit domain separation, and a clear separation between infrastructure identity and AI-PM business authorization.

However, the review found contract/implementation defects and unresolved security controls. The two Runner clients may build isolated prototypes and fixture harnesses, but should not ship or enable unattended production enrollment/authentication until the P1 findings are closed and the shared vectors are independently validated.

## 2. Findings

### RIV1-P1-01 — Idempotent replay does not return the original timestamp

**Evidence**
- `crates/sem-infrastructure/src/identity/runner_api.rs`: redeem response builds `enrolled_at` from `state.ports.clock.now()`, including replay responses.
- The same handler builds `rotated_at` from the current clock, including replay responses.
- `crates/sem-application/src/identity.rs`: idempotency rows retain IDs and key version, but not the original operation timestamp.
- OpenAPI and protocol guide describe identical retries as returning the original result.

**Impact**

A retry after a lost response can return a different `enrolled_at` / `rotated_at` while claiming to replay the original operation. This violates the documented idempotency contract and makes local recovery/audit reconciliation ambiguous.

**Required change**

Persist the original operation timestamp in the idempotency record (or reference the immutable enrollment/rotation fact timestamp) and return that exact value on every replay. Add tests that advance the test clock between first response and replay and assert byte-equivalent semantic result fields.

### RIV1-P1-02 — HTTPS mode is an operator assertion, not an enforced transport boundary

**Evidence**
- `runner_api.rs` defines `ChannelMode::Https` and labels audit transport as `https`, but the Axum router itself does not terminate TLS or verify that the request arrived through a trusted TLS ingress.
- The API can be bound to a normal HTTP listener; the code comment explicitly delegates TLS termination to deployment.

**Impact**

A deployment can set `SEM_RUNNER_CHANNEL_MODE=https` while exposing the plaintext backend directly or allowing clients to bypass the TLS ingress. The audit record can then say `https` without cryptographic evidence of TLS on the client-facing hop.

**Required change**

Define and implement a deployment boundary that cannot be bypassed: bind the backend to a private interface/socket/network, firewall it from untrusted networks, and configure ingress-to-backend authentication or another verifiable trust mechanism. Document the supported topology and provide a deployment test that proves the backend is unreachable directly. Do not describe the mode as transport enforcement unless it is actually enforced.

### RIV1-P1-03 — Lost-key recovery is not coupled to execution isolation evidence

**Evidence**
- The protocol guide says recovery is administrator-controlled and outside the Runner HTTP API.
- The current SEM identity recovery path is an administrative key replacement operation; it does not establish that the old host/process has stopped or has been isolated.
- The wider SEM execution model requires uncertain executions to remain quarantined until independent process/host isolation evidence and ledger reconciliation exist.

**Impact**

Replacing a lost identity key can revoke the old key at the identity layer while a process on the old host remains alive. Identity recovery must not free an execution slot, authorize a second active executor, or imply old process termination.

**Required change**

Keep identity recovery and execution recovery as separate state transitions. Require administrator-authorized recovery plus independently supplied process/host isolation evidence and execution-ledger reconciliation before any execution slot can be released. If evidence is unavailable, retain uncertain/quarantined execution state. Add explicit negative tests proving key recovery alone never releases an execution.

### RIV1-P1-04 — Challenge response DTO comment misstates what SEM signature covers

**Evidence**
- `crates/sem-protocol/src/runner_identity.rs`: `AuthChallengeResult.canonical_transcript` comment says this canonical transcript is covered by `sem_service.signature`.
- `crates/sem-application/src/identity.rs`: SEM signs `challenge_envelope_signed_bytes`, which adds `kind = "challenge"`; the returned `canonical_transcript` is only JCS(`auth_transcript`) without `kind`.
- PR #11 correctly explains that these are two distinct canonical objects.

**Impact**

A client author following the DTO comment could verify the SEM signature against the wrong bytes and either reject valid challenges or implement an unsafe fallback. Rust and C# implementations could diverge.

**Required change**

Correct the DTO comment and name/document both fields precisely. Prefer returning an explicit signed challenge transcript (or a clear transcript type/version) so clients do not reconstruct an undocumented object. Keep the current distinction only if the wire contract unambiguously defines it and both objects have shared test vectors.

### RIV1-P1-06 — One proposed Ed25519 vector had an invalid signature

**Evidence**
- Independent Ed25519 verification of all five proposed PR #12 vector categories found that `sem_challenge_envelope_key_rotation` did not verify against its published SEM public key and exact canonical transcript.
- The other four categories verified against their published test keys and transcript bytes.

**Impact**

The Rust conformance test would fail for this vector, and a C# client could not use it as an interoperable expected value. A fixture containing a false signature must not be used as a protocol oracle.

**Disposition**

Corrected the signature in PR #12 at commit `774413d3561dd14a93514c7f5dabc5bb75da1563`. The corrected signature was independently verified against the exact transcript and fixed TEST-ONLY SEM seed. This finding is **remediated in the proposed fixture**, pending SEM CI and Rust test confirmation; it is not yet a protocol-freeze pass.

**Disposition**

The misleading DTO comment was corrected on the PR #10 branch at commit `1ea052f9c2f742eeb53263876680ee8b745d7088`. The comment now explicitly distinguishes the unsigned-by-itself `canonical_transcript` field from the SEM-signed challenge-envelope transcript. CI for the updated PR #10 head is running; keep this finding open until that CI passes and the change is reviewed with the final wire contract.

### RIV1-P1-05 — SEM Service Identity key provisioning and rotation are not yet operationally specified

**Evidence**
- PR #11 requires a pinned SEM Service Identity public key/key_id provisioned out of band.
- The reviewed implementation exposes key_id/public-key methods internally, but the reviewed protocol artifacts do not define a supported authenticated export/provisioning and key rollover procedure.
- The key is separate from the TLS certificate and D-04 signing key.

**Impact**

A secure client cannot enroll operationally unless administrators can obtain and pin the correct trust material. Ad hoc copying or first-use trust would undermine the trust bootstrap. Unplanned service-key replacement would strand all clients.

**Required change**

Define an authenticated operator workflow for exporting/distributing the public key and key_id, verifying its fingerprint, and rotating trust anchors with overlap/cutover/revocation. No TOFU and no unauthenticated in-band bootstrap.

### RIV1-P2-01 — Challenge issuance has no abuse/rate/retention controls in the reviewed API

**Evidence**
- Every `POST /auth/challenges` creates a database challenge row.
- The reviewed router has no rate-limit middleware or admission control.
- The reviewed code path has no expiry cleanup policy for challenge rows.

**Impact**

An unauthenticated caller who knows/guesses a ComputerId can consume database and signing resources by repeatedly requesting challenges. Expired challenge rows can accumulate indefinitely.

**Required change**

Add per-source and per-Computer rate limits, bounded global admission, request body/concurrency limits, metrics and alerting, plus a retention cleanup job/index strategy. Rate-limit behavior must be documented with stable HTTP/error semantics.

### RIV1-P2-02 — Authority canonicalization and trusted ingress behavior are underspecified

**Evidence**
- The server uses the raw `Host` header value as `authority`.
- The protocol guide says exact Host bytes are signed and ingress must preserve the intended authority.
- There is no reviewed configuration contract for canonical external authority, accepted host allowlist, port normalization, IDNA handling, trailing dot behavior, or trusted-proxy boundary.

**Impact**

Proxy configuration or authority normalization differences can cause cross-platform signature mismatches. A permissive Host boundary also creates routing and origin-confusion risk.

**Required change**

Define an explicit configured canonical public authority (or strict allowlist) and compare incoming Host against it at the trusted ingress boundary. Specify lower-case DNS, IDNA A-labels, IPv6 bracket syntax, default-port treatment, trailing-dot policy, and non-default ports. Include positive and negative vectors. Do not derive trust from arbitrary forwarded headers.

### RIV1-P2-03 — Service Identity key file permissions are not fail-closed

**Evidence**
- `service_key.rs` creates the temporary key file with `create_new` and then calls `write_permission_0600(&handle)`.
- The Unix helper discards `set_permissions` errors.
- Existing key loading does not inspect Unix permission bits.
- The non-Unix helper does not set or validate Windows ACLs.

**Impact**

A service key may be created or loaded with permissions broader than intended while startup succeeds. This contradicts the fail-closed security expectation for the SEM trust root.

**Required change**

On Unix, create with mode 0600 at file creation time using `OpenOptionsExt::mode(0o600)`, verify effective mode and fail closed if unsafe; also verify existing file permissions and protect the parent directory. On Windows, establish and validate an explicit ACL policy for the service identity and key file. Add platform-specific tests.

### RIV1-P2-04 — Rotation idempotency fingerprint omits authority and signature input

**Evidence**
- `rotation_fingerprint` includes request_id, ComputerId, challenge_id, nonce, new public key and new key version.
- It omits the authority used in the signed transcript and the signature bytes.
- The idempotency lookup occurs before challenge/signature verification.

**Impact**

A replay with the same request ID and body fields but a changed authority/signature is treated as an identical successful replay. It does not repeat the key change, but it weakens the stated “same semantic payload” guarantee and makes audit/conformance behavior less precise.

**Required change**

Define exactly which fields form the idempotency fingerprint. Include every security-relevant request field that is part of the accepted operation, including authority and the signature or a stable digest of the complete normalized request. Keep the idempotent replay branch safe and explicitly test altered authority/signature with same request_id.

### RIV1-P2-05 — Append-only audit property is application-level only

**Evidence**
- The current identity audit write path inserts events, but the reviewed artifacts do not establish database-level denial of UPDATE/DELETE for the runtime database role.

**Impact**

An accidental or compromised application path with table write privileges may alter historical identity events.

**Required change**

Use a least-privilege runtime role with INSERT/SELECT only for audit events and/or database triggers rejecting UPDATE/DELETE. Define backup/retention and external audit export for stronger administrator-threat models.

### RIV1-P2-06 — Enrollment code is placed in the HTTP request body without an explicit ingress/logging contract

**Evidence**
- Enrollment code is a bearer-like one-time secret in `POST /enrollments/redeem`.
- The protocol guide says not to log it, but the ingress, reverse proxy, tracing and request-body capture policy is not specified.

**Impact**

A default request-body logger, APM agent, proxy debug trace, or support capture could persist the one-time code.

**Required change**

Document and test body redaction/no-body logging for the enrollment endpoint across SEM, ingress, tracing, and diagnostics. Limit code lifetime and ensure secret-bearing request bodies are never captured in default telemetry.

## 3. Protocol consistency observations

1. The correct verification route in server/OpenAPI is `POST /auth/verifications` (plural). Client task briefs that say `/auth/verify` are wrong and must be corrected.
2. Challenge issuance accepts an envelope `request_id`, but the operation is intentionally non-idempotent. The guide must continue to say that a lost challenge response requires a new challenge; the request_id is correlation only.
3. The challenge response has two canonical objects. The SEM signature covers JCS(base transcript + `kind=challenge`), not the returned `canonical_transcript` string alone.
4. The SEM identity assertion signature covers `assertion_canonical` parsed as the defined assertion transcript plus the SEM assertion domain prefix.
5. The protocol's restricted JCS value domain is viable for current transcript fields, but the implementation and test suite must keep rejecting values outside the declared domain. Do not advertise it as general-purpose full JCS.
6. OpenAPI, JSON Schema, Rust DTOs, protocol guide, and shared crypto vectors must be released as one versioned contract set. A branch URL is not a stable protocol dependency.

## 4. Required closure gates

| Gate | Required evidence | Status |
|---|---|---|
| Wire contract consistency | One canonical endpoint/DTO/error contract; route and schema tests | **Addressed in-repo** (2026-12-04, corrected): the runner-identity 27-code cross-check (Rust `error_codes` ↔ OpenAPI `ProtocolError` ↔ negative fixtures ↔ protocol guide) lives in `scripts/validate_sem_runner_authority.py` (PR #16 branches and above), not in `validate_sem_contracts.py`; the runner-identity additions of `validate_sem_contracts.py` exist only on the PR #12 branch (sibling of the #14–#18 stack). Correction of the earlier "25 error codes" claim: the mechanical 27-code cross-check is the authority validator. C# harness still external |
| Transcript correctness | Correct DTO comments; all signed bytes and signatures verified from shared fixture in Rust and C# | **Addressed (Rust + Node)**: stale `sem_challenge_envelope_key_rotation` signature corrected; PR #12 now ships `crates/sem-protocol/tests/runner_identity_crypto_vectors.rs` (production transcript functions reproduce `domain_prefix || canonical_utf8` byte-exactly, every fixture signature verified, deterministic re-sign from TEST-ONLY seeds, rotation binds `rotation_new_runner` key) and the Node verifier `validate_sem_jcs_vectors.mjs` independently re-checks JCS round trip + Ed25519 for all 5 vectors (commits `9b178f7`, `a43b260`); C# side still external |
| Idempotency | Original timestamps persisted; altered payload/authority/signature tests | **Addressed**: microsecond-normalized timestamps; fingerprint binds authority+signature; concurrent identical retries converge to replay; conflict tests added |
| Transport boundary | Documented and tested non-bypassable TLS ingress/backend topology | **Owner decision (2026-12-04): transport-security implementation deferred until after SEM 2.0** (`AGENTS.md` rule 2, PR #19). In-process TLS/HTTPS in sem-server and fronting-TLS-ingress implementation/rehearsal are out of scope until then; the existing `SEM_RUNNER_CHANNEL_MODE=https` declaration + trusted-ingress token gate (PR #16) remains as-is and must not be described as enforced transport security. Deployment verification: not performed (nothing to verify yet). The authority boundary configured in §5.2 (byte-identical Host) IS implemented and tested |
| Key custody | Unix mode-at-create + existing mode validation; Windows ACL validation | **Unix enforced** (0600 at create, symlink/regular-file/permissions/parent-dir checks, no chmod); **Windows ACL NOT enforced** — documented deployment prerequisite |
| Recovery safety | Identity recovery cannot release execution; independent isolation evidence required | **Addressed as far as SEM-side state allows (R2, PR #15 / IR-02)**: 900s quiescence gate documented as an activity-observation window, explicitly NOT process-isolation proof; audit separates `sem_observed` (SEM-verified facts) from `operator_evidence` (unverified operator references; `process_isolation_established=false`, `accepted_executions_scope=database_wide_unscoped` because no execution binding exists in V1); recovery never writes execution/release tables (tripwire-tested); old key dead immediately; concurrent auth/recovery linearized by row lock (24-way race-tested); failed recovery leaves no partial key update. **RIV1-P1-03 remains OPEN as a P1**: V1 has no independent process/host-isolation evidence source and no execution state machine to hand off to; the future integration point is the SEM execution-control layer (post-2.0 dispatch/WSS scope) |
| Abuse controls | Challenge rate limits, retention cleanup, ingress/body logging redaction | Rate limiting: **deferred to SEM 2.0 by owner decision** (no rate-limit code/migration/quota in V1). Expired-challenge retention **evaluated (2026-12-04, R2)**: V1 keeps expired challenge rows indefinitely; they are unusable (verification fails closed as `CHALLENGE_EXPIRED`/`CHALLENGE_UNKNOWN` — both non-retryable), only `idx_challenge_runner` exists (no `expires_at` index), so this is a capacity concern, not a correctness one; a `expires_at`-indexed sweeper with a grace period is the recorded SEM 2.0 recommendation. No deletion was implemented in V1 because no retention policy was decided and a deletion path would itself need the same care as every other mutation. Logging-redaction contract documented in deployment verification |
| Trust bootstrap | Authenticated service-key distribution and rollover procedure | **Implemented (PR #17, IR-03)**: `sem-server admin identity service-key show` (key_id + public key + SHA-256 fingerprint over raw public-key bytes; never prints the private seed; never generates a missing key), `service-key generate --out` (stages a rotation key, refuses to overwrite), `SEM_SERVICE_KEY_MUST_EXIST=true` fail-closed redeployment; runbook `docs/integration/runner-identity-trust-bootstrap-runbook.md` covers first deploy / redeploy / key loss / no-TOFU distribution / Linux & Windows pinning / rotation. **Rotation remains design-only** (dual trust anchor K1→K2 phases; no server-side multi-key overlap or revocation list in V1); client trust-set implementation belongs to the Runner repositories |
| Audit integrity | Runtime DB role cannot update/delete audit records | **Addressed and hardened (R2, PR #18 / IR-01)**: migration 0005 additionally converges pre-existing/ dirty `sem_app` states to the exact boundary and verifies it in-database (`sem_verify_runtime_role_boundary`): no dangerous attributes, no memberships, no object ownership, no schema CREATE (incl. PUBLIC), audit grants exactly S/I (sem_app ∪ PUBLIC, no grant option, no column grants), business tables exactly SIUD, no default ACLs, `session_replication_role` not pinned (role/db/parameter ACL), protective triggers ALWAYS-enabled (owner-disabled or dropped triggers are restored by the migration), `_sqlx_migrations` readable. Unfixable (cluster-global/cross-role) states fail closed with per-item remediation hints and the migration rolls back entirely (no partial convergence). Startup: `SEM_MIGRATE_ON_START=false` + read-only ledger verification, `SEM_RUNTIME_ROLE_POLICY=restricted` boundary assertion; CLI `admin identity runtime-role verify`. Owner-bypass (DISABLE trigger) limitation unchanged and documented |
| Independent security review | Separate security reviewer sign-off after remediation | **Not performed** — this tracking document is not a sign-off |

## 6. Remediation tracking (2026-12-04)

Verification-session note (2026-12-04, remediation audit pass): a full-repo scan confirmed
the following constraints are enforced and test-covered — enrollment code atomic
single-consume (`UPDATE ... WHERE consumed_at IS NULL AND revoked_at IS NULL` + `FOR UPDATE`),
challenge one-time atomic consume with TTL expiry (`CHALLENGE_EXPIRED` /
`CHALLENGE_ALREADY_USED` tested), rotation fingerprint conflict under
same request_id with altered authority/signature, database transaction wrapping via
`PgIdentityTx`, no key material in `Debug`/logs (only error-context tracing with
error strings, no auth content), migration 0004 grants exactly the 0002 business tables
plus `inbox`/`execution`/`release_log` and restricts `identity_audit_event` to
SELECT/INSERT. Local `cargo fmt --check` / `cargo test --workspace` / `cargo clippy
--workspace --all-targets -- -D warnings` all pass on `fix/identity-audit-append-only`
(real-PostgreSQL backend via `sqlx::test`).

The following stacked Draft PRs were opened after this review:

| Finding | Remediation PR | Current disposition |
|---|---|---|
| RIV1-P1-01 exact replay timestamps | [PR #14](https://github.com/luqizheng/smark-sem/pull/14) | **Fixed**: `IdentityPorts::db_now` truncates to Postgres microsecond resolution; first response == persisted == replay byte-identically. Verified by `redeem_happy_path_and_replay`, `rotation_swaps_keys_atomically`, and concurrent-identical-retry tests |
| RIV1-P1-02 TLS ingress bypass | [PR #16](https://github.com/luqizheng/smark-sem/pull/16) | **Gate implemented and tested** (disabled / 未配置 / 弱令牌 / 缺失 / 错误 / 正确令牌 matrix; constant-time compare; ≥32B enforced at startup and in-gate); deployment network isolation + header stripping remain deployment verification items, explicitly not claimed as verified |
| RIV1-P1-03 lost-key recovery isolation | [PR #15](https://github.com/luqizheng/smark-sem/pull/15) | **Hardened (R2, `e2d04ac`)**: quiescence gate semantics rewritten (activity observation, not isolation proof); audit records `process_isolation_established=false`, `accepted_executions_scope=database_wide_unscoped`, operator references explicitly `unverified_operator_reference`; 7 real-DB tests incl. immediate old-key invalidation, execution-table tripwires, 24-way concurrent auth/recovery race, and rollback on audit-write failure. **Finding stays OPEN (P1)**: no independent isolation evidence source exists in V1; integration target = SEM execution state machine (post-2.0) |
| RIV1-P1-04 challenge DTO comment | PR #10 (1ea052f, propagated) | **Fixed**: DTO comment and protocol guide state that `sem_service.signature` covers the challenge-envelope transcript (`kind=challenge`), not the returned `canonical_transcript` |
| RIV1-P1-06 invalid Ed25519 vector | [PR #12](https://github.com/luqizheng/smark-sem/pull/12) | **Fixed and now mechanically verified**: stale `sem_challenge_envelope_key_rotation` signature recomputed from the TEST-ONLY seed; schema base64 pattern corrected (`{86}==`), fixture placeholders repaired. Remediation gap closed 2026-12-04: the fixture previously had NO consumer — the PROVENANCE claim of a Rust conformance test was documentation-only. Added `crates/sem-protocol/tests/runner_identity_crypto_vectors.rs` (commits `9b178f7`) and independent Node verification in `validate_sem_jcs_vectors.mjs` (commit `a43b260`): all 5 vectors now byte-verified against production transcript functions and Ed25519-verified in CI by two independent implementations |
| RIV1-P1-05 service-key provisioning/rollover | [PR #17](https://github.com/luqizheng/smark-sem/pull/17) | **Tooling implemented (R2, `e8a9f0e`, IR-03)**: `service-key show`/`generate`, `SEM_SERVICE_KEY_MUST_EXIST`, Windows-ACL verification script (`scripts/verify-service-key-acl.ps1`, deployment-prerequisite aid, not runtime enforcement), trust-bootstrap runbook (first deploy / redeploy / key loss / rotation design). Rotation of the trust anchor itself remains design-only (dual trust anchor; client trust sets are Runner-repo scope). Consider this finding reduced but not fully closed: the rollover procedure is not executable end-to-end until client trust sets exist |
| RIV1-P2-01 challenge rate limiting | — | **Deferred to SEM 2.0 by owner decision**; not a V1 release blocker |
| RIV1-P2-02 authority canonicalization / ingress | [PR #16](https://github.com/luqizheng/smark-sem/pull/16) | **Fixed (R2, `c91aa99`, IR-05)**: configured canonical authority (`SEM_RUNNER_PUBLIC_AUTHORITY`) with explicit grammar (lowercase A-label DNS / dotted-decimal IPv4 / RFC 5952 bracketed IPv6, explicit non-default port only, 80/443 rejected, no IDNA beyond A-labels, no trailing dot, no leading-zero ports); Host must be byte-identical on every endpoint (`400 AUTHORITY_MISMATCH`; unconfigured → `503 AUTHORITY_NOT_CONFIGURED` fail-closed; duplicate Host → 400; forwarded headers never read); challenge/verify/rotation transcripts all bind the configured authority (mismatch → 409 PAYLOAD_CONFLICT); grammar pinned in shared fixtures (12 valid / 42 invalid) and cross-checked by `scripts/validate_sem_runner_authority.py` (Rust ↔ OpenAPI ↔ fixtures ↔ protocol guide); 13 real-router integration tests |
| RIV1-P2-03 service key file permissions | [PR #17](https://github.com/luqizheng/smark-sem/pull/17) | **Fixed**: 0600 at creation, existing-mode/symlink/regular-file/parent-dir validation, fail-closed without auto-chmod; Windows ACL limitation declared |
| RIV1-P2-04 rotation idempotency fingerprint | [PR #14](https://github.com/luqizheng/smark-sem/pull/14) | **Fixed**: authority + proof bytes bound; same request_id with different authority → PAYLOAD_CONFLICT (tested) |
| RIV1-P2-05 audit append-only is application-level only | [PR #18](https://github.com/luqizheng/smark-sem/pull/18) | **Fixed and hardened (R2, `b456be5`, IR-01)**: migration 0005 converges dirty/pre-existing `sem_app` (grants, column grants, PUBLIC grants, schema CREATE, trigger states) and verifies the full boundary in-database with fail-closed rollback for cluster-global states; `sem_app` real-password-login test serves redeem→challenge→verify through the converged role; read-only migration-ledger verification (`SEM_MIGRATE_ON_START=false`) and `SEM_RUNTIME_ROLE_POLICY=restricted` startup assertion; 12 + 4 new real-PostgreSQL tests on top of the original 5 |
| RIV1-P2-06 enrollment code in request body / logging contract | [PR #16](https://github.com/luqizheng/smark-sem/pull/16) | Logging-redaction and no-body-logging requirements captured in the deployment verification checklist; protocol shape unchanged in V1 |

These PRs are stacked on the PR #10 implementation branch and remain Draft. A finding is not closed by the mere existence of a fix; closure requires CI evidence, code review, and (for deployment items) real-environment verification. RIV1-P1-02 keeps its deployment-verification dependency. RIV1-P1-03 remains bounded by what SEM can independently observe. RIV1-P1-05 (trust bootstrap runbook) and the rate-limiting scope (SEM 2.0) stay open.

No finding is considered closed solely because a remediation PR exists. Production enablement remains blocked until the P1 deployment/runbook items are verified in a production-like environment and an independent security review is completed.

### 6.1 R2 remediation round — independent-review findings IR-01..IR-05 (2026-12-04)

The second remediation round (`R2`) addressed the five findings of the R2 independent
review request. Dispositions, with the honest status levels — **Code implemented /
Unit+integration tested / CI verified / Independently reviewed / Deployment verified /
Production approved** are different things and must not be conflated:

| Finding | Scope | Branch / PR | HEAD (2026-12-04) | Code | Tests | CI | Independently reviewed | Deployment verified |
|---|---|---|---|---|---|---|---|---|
| IR-01 audit role boundary (upgrade safety) | Migration 0005 convergence + in-DB verification + startup policy + CLI | #18 `fix/identity-audit-append-only` | `b456be5` → R2.1 `fec4ece` | done | 16+4 real-PG tests + original 5 | green (CI + contracts) | **no** | n/a (DB-level) |
| IR-01-R2.1 ledger & PUBLIC effective-privilege hardening | `_sqlx_migrations` full revoke → sem_app SELECT only (table/column/grant option/PUBLIC); business tables enumerated dynamically from pg_class; PUBLIC write-class privileges + grant options + column grants revoked (read-only retained); verification reads effective privileges (sem_app ∪ PUBLIC) via aclexplode instead of `has_table_privilege` | #18 `fix/identity-audit-append-only` | `fec4ece`→`d5b8412` | done; **related deeper findings DEFERRED_BY_VERSION_SCOPE (V2.0)**: B7 per-grantee separate validation of sem_app vs PUBLIC, B12 migration-ledger per-grantee validation, TEMP privilege policy, SECURITY DEFINER governance, continuous privilege-drift protection — open findings, partially mitigated, drift validation NOT claimed complete (design doc §10.4 + PR #18 comment) | scenarios A–E of the R2.1 task: clean-database behavioral ledger checks, dirty pre-existing sem_app (ledger write/grant option/column grants), PUBLIC historical grants verified through an unprivileged third role, real sem_app password login (ledger SELECT ok; INSERT/UPDATE/DELETE/TRUNCATE/GRANT/SET ROLE postgres → 42501 — SET ROLE checks the session user, so only a real login proves it), upgrade from the 0004 baseline preserving business data/audit records/ledger history | green (CI + contracts) | **no** | n/a (DB-level) |
| IR-02 recovery evidence gate semantics | Quiescence wording, evidence attribution, concurrency/atomicity | #15 `fix/runner-key-recovery-evidence-gate` | `e2d04ac` | done | 7 real-PG tests | green | **no** | n/a |
| IR-03 trust bootstrap & service identity key | show/generate CLI, MUST_EXIST, ACL script, runbook | #17 `fix/sem-service-key-file-permissions` | `e8a9f0e` | done (rotation design-only) | 9 infra unit + 13 sem-server unit + 7 process tests; ACL script exercised on real Windows (5 cases) | green | **no** | **no** (runbook not yet exercised in a real deployment) |
| IR-04 HTTPS ingress deployment verification | — | — | — | **deferred to post-SEM-2.0 by owner decision** (`AGENTS.md` rule 2, PR #19) | none (out of scope) | n/a | n/a | **not performed**; must not be claimed |
| IR-05 authority canonicalization | `CanonicalAuthority` grammar + byte-identical Host gate + fixtures + OpenAPI + validator | #16 `fix/runner-https-trusted-ingress-gate` | `c91aa99`+`751e267` | done | 13 real-router tests + grammar unit tests + fixture cross-check | green (CI + contracts) | **no** | n/a (protocol-level) |

Additional R2 records:

- **Challenge Rate Limiting**: deferred to SEM 2.0 by owner decision. **Expired-challenge
  retention**: evaluated — V1 retains expired challenges indefinitely (correctness-safe:
  any use fails closed); recommended SEM 2.0 work is an `expires_at`-indexed sweeper
  behind a grace period.
- **WSS / dispatch**: deferred to SEM 2.0 evaluation (unchanged).
- **PR #12 sibling note**: the crypto-vector branch is NOT contained in the #14–#18
  stack; it merges from `feat/computer-identity-enrollment-v1` and stays a parallel
  branch. A local temporary merge of #18+#12 was used for joint regression only and was
  not pushed.
- **Status discipline**: every item above is at most "CI verified". Nothing on this page
  is "independently reviewed" (that is the next gate) and nothing is "deployment
  verified" or "production approved".

Verification evidence for R2 (local, real PostgreSQL 16 via `sqlx::test`; Docker
`postgres:16` on 127.0.0.1:5432): `cargo fmt --all -- --check`,
`cargo test --workspace` (all green per branch at the recorded HEADs),
`cargo clippy --workspace --all-targets --all-features -- -D warnings`,
`scripts/validate_sem_docs.py`; GitHub Actions on the pushed heads: CI + SEM Protocol
Contract Validation green for #10/#12/#14/#15/#16/#17/#18 (see the branch run history;
#11 contracts green, CI run in progress at the time of writing).

## 5. Recommendation

- Keep PR #10, #11 and #12 Draft.
- Permit local, feature-flagged client prototypes and shared fixture harnesses only.
- Do not enable production enrollment/authentication or unattended execution on this identity contract.
- Fix all P1 findings before protocol freeze. P2 findings must be resolved or explicitly accepted by the project owner with compensating controls before production.
- After remediation, run an independent security review; this document is not a substitute for that review.
