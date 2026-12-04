# Runner Identity HTTP V1 — Security Review & Remediation Plan

- Status: **INITIAL SECURITY DESIGN REVIEW — REMEDIATION REQUIRED**
- Date: 2026-12-04
- Related detailed findings: `RUNNER-IDENTITY-PROTOCOL-REVIEW.md`
- Scope: threat boundaries, key custody, transport, abuse controls, recovery, and audit integrity.
- This is an internal design review, not a penetration test or formal cryptographic certification.

## 1. Assets and trust boundaries

| Asset | Primary threat |
|---|---|
| SEM Service Identity private key | Host compromise, permissive file ACL/mode, backup leakage, silent replacement |
| Runner private key | Local privilege escalation, profile compromise, plaintext persistence, diagnostic leakage |
| Enrollment code | Proxy/body logs, screenshots, clipboard history, replay before expiry |
| Challenge nonce/state | Guess/replay, database exhaustion, cross-purpose use |
| ComputerId / RunnerId / key version | Confusion, stale key acceptance, duplicate active registration |
| Identity audit events | Unauthorized update/delete, privileged tampering |
| Execution slot and live process | Key recovery incorrectly treated as process termination |

Trust boundaries:
1. Administrator workstation → SEM admin interface / enrollment code.
2. Administrator provisioning channel → Runner local trust configuration.
3. Runner → public TLS ingress.
4. TLS ingress → private SEM HTTP backend.
5. SEM application → PostgreSQL.
6. SEM identity recovery → execution control/reconciliation.

## 2. Required security properties

- Service identity is stable across restart and cannot silently regenerate.
- Runner private key is generated locally and never leaves the host.
- Enrollment code is high entropy, short-lived, one-use, hash-only at rest.
- Challenges are purpose-bound, identity-bound, version-bound, short-lived and one-use.
- Every proof is bound to a configured service authority and exact transcript bytes.
- TLS validates the endpoint; pinned SEM Service Identity key validates SEM protocol messages.
- Key rotation is old-key authorized, atomic, monotonic and crash-recoverable.
- Key recovery does not establish process exit, host isolation or execution-slot release.
- AI-PM remains the authority for business permission; identity assertion is not authorization.
- Audit history is append-only for the runtime application role.

## 3. Threat scenarios and controls

### T1 — Service Identity private-key disclosure

Controls required:
- Unix: restrictive mode at creation, verify existing file and parent directory permissions, fail closed on any mismatch.
- Windows: explicit ACL granting access only to the SEM service identity and approved administrators; verify ACL at startup.
- No secret in logs, panic output, debug output, backup exports or support bundles.
- Document encrypted backup and restore. Restore must preserve key_id/public key; loss requires explicit trust-anchor rotation, never silent regeneration.

### T2 — TLS ingress bypass / spoofed authority

Controls required:
- SEM backend must listen only on a private interface, Unix socket, or isolated network.
- Firewall/security group prevents direct client access to backend.
- Ingress authenticates its backend connection and strips untrusted forwarded headers.
- SEM accepts a configured canonical external authority or strict allowlist, not arbitrary Host values.
- Test direct-backend access from an untrusted network and require failure.
- Runner uses HTTPS, certificate/hostname validation, no downgrade, and no cross-origin redirect.

### T3 — Enrollment code leakage or replay

Controls required:
- No request-body logging for enrollment route at ingress, application, APM or tracing.
- Secret redaction tests for all error paths and diagnostics.
- High entropy, short TTL, atomic one-use consume, hash-only storage.
- Rate limit invalid attempts; do not reveal more code-state information than required by the documented operator workflow.

### T4 — Challenge exhaustion

Controls required:
- Rate limits by source, ComputerId and global budget.
- Maximum outstanding challenges per Computer.
- Bounded request size and concurrency.
- TTL-based cleanup with indexed deletion batches.
- Metrics for issuance rate, rejection rate and outstanding challenge count.

### T5 — Replay, race and key-version confusion

Controls required:
- Atomic one-use challenge consumption.
- Runner row/key version lock and consistent transaction order for verify/rotate/recover.
- Idempotency fingerprint binds all accepted security-relevant request fields.
- Original operation timestamp and result are persisted for exact replay.
- Race tests for verify-vs-rotate, rotate-vs-rotate, recovery-vs-authentication.

### T6 — Lost-key recovery while old Runner remains alive

Controls required:
- Recovery requires administrator authorization and fresh one-time recovery authorization.
- Recovery records the old identity as revoked but does not release any execution reservation.
- Execution layer requires independent host/process isolation evidence and ledger reconciliation.
- If old host state is unknown, preserve uncertain/quarantine state and prohibit a second active executor.
- Audit recovery evidence references, operator, reason, affected ComputerId/RunnerId and old/new key versions.

### T7 — Audit tampering

Controls required:
- Runtime database role has INSERT/SELECT only on identity audit table.
- UPDATE/DELETE rejected at DB layer.
- Privileged-admin threat model requires external append-only export or tamper-evident digest chain.
- Audit records never contain enrollment code, private keys, signatures or challenge nonce.

## 4. Required remediation order

1. Fix P1 protocol/idempotency defects and recovery separation.
2. Close transport topology and authority configuration; add bypass tests.
3. Harden SEM Service Identity key file permissions and Windows ACL behavior.
4. Add challenge rate limits, outstanding-challenge limits and cleanup.
5. Harden audit permissions and secret redaction.
6. Complete authenticated service-key provisioning and rollover runbook.
7. Conduct independent security review against the remediated implementation.
8. Only then propose protocol freeze and production enablement.

Remediation status (2026-12-04, updated after the R2 round):

1. **Done in code and tests** (PRs #14/#15; R2 additions `e2d04ac`): replay timestamps, retry convergence, recovery quiescence gate + evidence attribution rewritten as SEM-observed facts vs. unverified operator references; `RIV1-P1-03` remains OPEN as a bounded P1 (no independent isolation evidence source exists in V1; future integration point is the SEM execution state machine, post-2.0 scope).
2. **Owner decision changed the plan (2026-12-04)**: transport-security implementation (in-process TLS/HTTPS, fronting TLS ingress and its deployment rehearsal) is **deferred until after SEM 2.0** (`AGENTS.md` rule 2, PR #19). The existing token gate + declared https mode stays; the authority boundary (`SEM_RUNNER_PUBLIC_AUTHORITY`, byte-identical Host, `AUTHORITY_MISMATCH`/`AUTHORITY_NOT_CONFIGURED`, forwarded headers never read) IS implemented and tested (PR #16, IR-05). Real ingress topology: not built, not verified — must not be claimed.
3. **Unix enforced**; **Windows ACL explicitly not runtime-enforced** — deployment prerequisite with a verification script (`scripts/verify-service-key-acl.ps1`, exercised on real Windows; aid, not enforcement). R2 additions (PR #17, IR-03): `service-key show`/`generate`, `SEM_SERVICE_KEY_MUST_EXIST` fail-closed redeployment, trust-bootstrap runbook; anchor rotation remains design-only.
4. **Deferred to SEM 2.0 by owner decision** (rate limiting). Expired-challenge retention evaluated in R2: V1 retains expired rows (correctness-safe); `expires_at`-indexed sweeper recommended for 2.0.
5. **Hardened (PR #18, IR-01, migration 0005)**: in-database boundary convergence + verification for dirty/pre-existing `sem_app`, fail-closed rollback with remediation hints, protective triggers ALWAYS-restored, read-only migration-ledger startup verification, `SEM_RUNTIME_ROLE_POLICY=restricted`, `admin identity runtime-role verify`; real-login test serves the runner channel as `sem_app`. Redaction contract documented.
6. **Substantially done (PR #17 runbook)**: first deploy / redeploy / key loss / no-TOFU distribution / pinning semantics documented with implemented tooling; dual-trust-anchor rotation is design-only until client trust sets exist (Runner repositories).
7. **Not performed.** This tracking document is not a sign-off.
8. **Not proposed.** Production enablement remains blocked.

See the per-finding tables in `RUNNER-IDENTITY-PROTOCOL-REVIEW.md` §4/§6 and the R2
status-level table (§6.1) — every item there is at most "CI verified"; nothing is
"independently reviewed", "deployment verified" or "production approved".

## 5. Production gate

Production enablement is blocked while any P1 finding remains open. P2 findings require either closure or a documented, owner-approved compensating control. A successful Rust test suite, C# test suite, or CI run does not by itself establish production security.
