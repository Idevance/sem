# D-15 — SEM Ops Write API Design (Draft)

- Status: **FINALIZED (T1 / DEV-TASK-088, evidence-aligned 2026-12-20) — direction & security model APPROVED by Owner 2026-12-20 (central DEV-PLAN-012 §1); implementation authorization remains a separate Owner gate (T2 / DEV-TASK-089)**
- Owner: `cognivance-sem` (SEM provides and owns the ops surface)
- Consumers: browser frontends (first concrete consumer: Idevance `ai-pm-frontend`
  SEM ops console) via the `@cognivance-sem/ops-client` SDK; no Platform backend dependency
- Read-surface baseline: [SEM Ops Read API design](./sem-ops-read-api-design-draft.md) (D-13);
  frontend SDK: [SEM frontend SDK design draft](./sem-sdk-frontend-design-draft.md) (D-14)
- Identity semantics authority: [Runner Enrollment and Cryptographic Identity Draft](./runner-enrollment-and-cryptographic-identity-draft.md)
  (§4.1 status model, §7 revoke + B-same re-enrollment, §9 transactions) and the
  implemented CLI in `apps/sem-server/src/cli.rs`
- Direction baseline (Owner rulings, 2026-12-20, recorded in central
  `Idevance/dev-ai-om` DEV-PLAN-012): (1) build the full SEM ops console —
  runner/computer status pages AND enrollment issuance/revocation pages in the
  first batch; (2) operator authentication rides the Platform IAM chain
  (short-lived JWT minted by the Platform authorization service, validated by SEM).
- Central protocol record: `IVP-SEM-OPS-001` in `Idevance/dev-ai-om/protocol/` (Draft)
- Companion: extends D-13/D-14; does not modify the Runner-facing
  `IVP-SEM-RUNNER-IDENTITY-001` / `IVP-SEM-RUNNER-DATA-001` contracts in any way.

This document proposes the first browser-facing SEM **write** surface plus the
operator identity model. It does not ratify any wire schema, authorize
implementation, or authorize merging any PR. Design acceptance is not
implementation authorization.

## 1. Purpose and scope

Today the only operator channel for enrollment issuance, code revocation,
runner revocation and audit inspection is the local-trusted `admin` CLI
(`sem-server admin …`). The Owner has ruled that the ops console makes these
operations available from the browser so that onboarding a machine does not
require server shell access.

- 范围内 (in scope): operator-authenticated mutations that already exist as CLI
  semantics — issue enrollment (create computer + one-time code, or add a code
  to an existing computer), revoke an unconsumed enrollment code, CAS-revoke a
  runner (enabling B-same re-enrollment); plus read parity for `computer list`
  and per-computer identity audit timelines.
- 范围外 (out of scope): any business Task/Run/Claim/Lease field (authority
  model §5; D-13 §2 rules apply unchanged); Runner-facing wire changes; local
  CLI removal (the CLI stays as the break-glass channel); TLS/HTTPS
  (deferred to SEM 2.0 per repository AGENTS.md rule 2); token *issuance*
  logic inside SEM (SEM only validates; issuance belongs to the Platform IAM).
- 领域对象负责人: SEM owns Computer, Runner identity, enrollment codes and
  identity audit events. The Platform IAM owns operator identity and token
  issuance. SEM never becomes an identity provider for humans.

## 2. Surface overview

Base path `/ops/sem/v1` (same major path as D-13). Read operations accept GET
only; write operations accept POST only; any other method is answered 405
before authentication (D-13 §5 rule extended to the write router).

| Operation | Method & path | Scope | Replaces CLI |
|---|---|---|---|
| Health | `GET /health` | `sem-ops-read` | — (D-13) |
| List runners | `GET /runners` | `sem-ops-read` | — (D-13) |
| Runner detail | `GET /runners/{runner_id}` | `sem-ops-read` | — (D-13) |
| List computers | `GET /computers` | `sem-ops-read` | `admin computer list` |
| Computer audit timeline | `GET /computers/{computer_id}/audit` | `sem-ops-read` | `admin identity audit` |
| Issue enrollment | `POST /enrollments` | `sem-ops-write` | `admin computer create-enrollment` |
| Revoke enrollment code | `POST /enrollments/{enrollment_code_id}/revocation` | `sem-ops-write` | `admin enrollment revoke` |
| Revoke runner (CAS) | `POST /computers/{computer_id}/runners/revocation` | `sem-ops-write` | `admin runner revoke` |

Revocation uses `POST …/revocation` instead of `DELETE` so the entire surface
stays within simple CORS preflight behavior and one method guard per router.

## 3. Operator authentication (Platform IAM chain)

Owner ruling: the chain is Platform IAM, not a SEM-local operator registry.

- **Token shape**: `Authorization: Bearer <JWT>`, short-lived (≤ 10 minutes),
  asymmetrically signed, with `aud = "sem-ops"`.
- **Scopes**: `sem-ops-read` for GET operations, `sem-ops-write` for POST
  operations. Scope, not audience, carries the read/write distinction.
  *Revision note:* D-13 §5 originally named the audience `sem-ops-read`;
  both drafts are still Draft and are aligned here on the single audience
  `sem-ops` so one page token serves the whole console. Least privilege is
  enforced by scope checks per operation.
- **Validation (fail closed)**: SEM validates the asymmetric signature against
  the Platform JWKS (configured `SEM_OPS_JWKS_URL` + `SEM_OPS_ISSUER`, `kid`
  rotation, algorithm allowlist pinned in config — `alg=none` and
  non-allowlisted algorithms rejected), `exp` with ±30 s configurable skew,
  `aud` exact-match, and scope per operation. Missing/foreign audience or
  expired tokens → 401; missing scope → 403. JWKS source unavailable →
  `503` problem type `sem-ops-auth-source-unavailable`; SEM must never fail open.
- **Operator identity**: the JWT `sub` claim is the operator identity. It must
  be non-empty (else 401) and is recorded verbatim as the `operator` field of
  every resulting `identity_audit_event`. SEM does not resolve sub to display
  names; the frontend renders what the Platform gave it.
- **TBD (explicit)**: the mechanism by which `ai-pm-frontend` obtains a
  `aud=sem-ops`, scope-bearing token from the Platform authorization service
  (token exchange / scope request at login) is owned by `Idevance/infra`
  (token-service semantics). This draft deliberately does not guess it; it is
  resolved in the IAM integration task before implementation of this surface.
- **CSRF posture**: no cookies, no ambient credentials, bearer only in the
  `Authorization` header, explicit CORS origin allowlist (no wildcard), POST
  bodies required for writes → cross-site forged requests cannot carry the
  header and are rejected by preflight. No CSRF token is used in V1; this
  reasoning must be revalidated if cookies are ever introduced (not planned).

## 4. Write semantics

All mutations reuse the **same application-service commands as the CLI**
(single authority path; the ops router is a transport, not a second logic
layer). Every successful mutation appends its `identity_audit_event` **inside
the same transaction** as the state change; audit append failure rolls the
mutation back.

### 4.1 Issue enrollment — `POST /enrollments`

Request body:

| Field | Type | Required | Semantics |
|---|---|---|---|
| `display_name` | string | yes iff `computer_id` absent | New computer display name |
| `computer_id` | UUID | no | Issue an **additional** code for an existing computer |
| `ttl_seconds` | integer | no | Default 600; clamp bounds **min 60 / max 3600** (domain constants `ENROLLMENT_TTL_MIN/MAX/DEFAULT_SECONDS`, `crates/sem-domain/src/identity.rs:141-143`); out of bounds → 422 |

- `computer_id` absent → creates a new computer row + code (audit
  `computer.created` + `enrollment.issued`), CLI parity with
  `issue_enrollment` (`crates/sem-application/src/identity.rs:224`).
- `computer_id` present → **NEW operator-facing semantics introduced by this
  design** (T2 implements a dedicated application command; the CLI has no
  such path today — `issue_enrollment` always creates a new computer row).
  Validation order, aligned with the identity domain: computer unknown → 404
  `ComputerUnknown`; computer retired → 409 `ComputerRetired`; computer has
  an **active** runner → 409 `ComputerOccupied` (re-enrollment of an active
  machine requires explicit runner revocation first). A computer whose prior
  runner is revoked (the §7 B-same state) or that was never enrolled is
  eligible. Multiple unconsumed codes for one computer may coexist (e.g. an
  expired-unconsumed code — the 2026-12-20 `dev-windows` alpha incident);
  issuance never silently revokes sibling codes. This closes the known gap:
  the redeem side already accepts a fresh code for a computer with a revoked
  runner (DB constraint `uq_runner_active_per_computer`,
  `migrations/0002_computer_identity.sql:47`; app-layer B-same tests fabricate
  the second code at store level, `crates/sem-application/src/identity.rs:1707`)
  — only the operator-facing issuance command is missing.
- **Response 201** — `code` (the plaintext one-time code) appears **exactly
  once**, here and nowhere else; SEM persists only its SHA-256 hash (existing
  store invariant). The code string embeds the computer id
  (`format_enrollment_code(computer_id, random)`), which redeem validates via
  `CodeComputerMismatch`. Response also carries `computer_id`,
  `enrollment_code_id`, `expires_at`.
- Issuance is intentionally **not** idempotent (each call is a new code by
  design); `Idempotency-Key` support is out of scope for V1.

### 4.2 Revoke enrollment code — `POST /enrollments/{id}/revocation`

Body `{ "reason": string? }`. Mirrors `revoke_enrollment`
(`crates/sem-application/src/identity.rs:290`) — **non-idempotent**:

- Unknown code id → 404 `CodeUnknown`.
- Already revoked → **409 `CodeRevoked`** (the CLI/application returns the
  error, not a no-op success — *revision*: the earlier draft said idempotent
  200; implementation evidence wins).
- Already consumed → 409 `CodeAlreadyConsumed` (also the deterministic loser
  outcome of the `enrollment_revoke` CAS compare).
- Success → audited `enrollment.revoked` with `reason` in `detail`.

### 4.3 Revoke runner (CAS) — `POST /computers/{id}/runners/revocation`

Body `{ "expected_runner_id": UUID, "reason": string }` — `reason` and the
operator identity are required non-empty (empty `reason` → 422; empty `sub`
is already rejected at authentication). Mirrors `revoke_runner`
(`crates/sem-application/src/identity.rs:376`):

- Unknown computer → 404 `ComputerUnknown`; retired computer → 409
  `ComputerRetired`.
- **Generation-scoped replay is idempotent**: if a `runner.revoked` receipt
  already exists for `(computer_id, expected_runner_id)`, the transaction
  returns the original outcome (`replay: true`, original `revocation_event_id`
  and invalidated-code count) with 200 — safe retries after uncertain
  responses converge, no duplicate audit.
- Active runner id ≠ `expected_runner_id` → 409 `RunnerIdMismatch`, zero
  state change (CAS).
- Success revokes the runner + its active key and **all outstanding
  (unconsumed, unrevoked) enrollment codes** in one transaction (§9
  semantics), appending `runner.revoked` (with invalidated-code receipt in
  `detail`) plus per-code `enrollment.revoked` children.

### 4.4 Conflict & idempotency enumeration (finalized)

Provider normative mapping for the ops write surface. "Identity variant" is
`sem_domain::error::IdentityError`; the runner-facing wire codes cited are the
existing reference mapping (`crates/sem-infrastructure/src/identity/runner_api.rs:621+`),
the ops surface re-expresses them as RFC 9457 problem types.

| Operation & condition | Ops status | Problem type | Identity variant (evidence) |
|---|---|---|---|
| Issue: `ttl_seconds` outside 60–3600 | 422 | `InvalidBody` | `TtlOutOfBounds` (`clamp_enrollment_ttl`) |
| Issue: `computer_id` unknown | 404 | `NotFound` | `ComputerUnknown` |
| Issue: computer retired | 409 | `Conflict` | `ComputerRetired` |
| Issue: computer has active runner | 409 | `Conflict` | `ComputerOccupied` (new pre-check command; DB backstop `uq_runner_active_per_computer`) |
| Revoke code: unknown id | 404 | `NotFound` | `CodeUnknown` (`revoke_enrollment:296`) |
| Revoke code: already revoked | 409 | `Conflict` | `CodeRevoked` (`revoke_enrollment:302`) |
| Revoke code: already consumed | 409 | `Conflict` | `CodeAlreadyConsumed` (`revoke_enrollment:305`, CAS loser) |
| Revoke runner: computer unknown | 404 | `NotFound` | `ComputerUnknown` (`revoke_runner:393`) |
| Revoke runner: computer retired | 409 | `Conflict` | `ComputerRetired` (`revoke_runner:396`) |
| Revoke runner: prior receipt for `(computer, expected_runner)` | 200 | — | replay outcome (`audit_find_runner_revoked`, `replay: true`) |
| Revoke runner: active runner ≠ expected | 409 | `Conflict` | `RunnerIdMismatch` (`revoke_runner:440`) |
| Revoke runner: empty `reason` | 422 | `InvalidBody` | `StoreConflict("reason required")` (`revoke_runner:381`) |
| Any mutation: audit append fails | — | 500, mutation rolled back | transaction rule (§4 preamble) |

Idempotency summary: revoke-runner is replay-idempotent (generation-scoped);
revoke-code and issue are **not** idempotent (errors are deterministic and
safe to surface); redeem-side idempotency (`request_id` payload hash) is
untouched by this surface.

## 5. Read additions

- `GET /computers` — SEM-owned identity facts per computer: `computer_id`,
  `display_name`, `state` (active/revoked), current `runner_id`, `key_version`,
  `last_authenticated_at`, unconsumed-code count. Six-dimension runner status
  (D-13 §3) stays on `/runners`; this endpoint answers "which machines exist
  and what are they enrolled as".
- `GET /computers/{id}/audit` — append-only `identity_audit_event` timeline
  (ascending `occurred_at`), keyset cursor (`after` = last `event_id`),
  `limit` default 100 / max 500. `detail` payloads must never contain
  plaintext codes or key material (codes are hashed at rest; audited detail
  carries expiry/metadata only).

## 6. Errors, limits, versioning

- RFC 9457 `application/problem+json` for every non-2xx; problem types:
  `Unauthorized` 401, `Forbidden` 403, `NotFound` 404 (post-authentication
  only, D-13 §7 rule), `Conflict` 409, `InvalidBody` 422, `RateLimited` 429
  with `Retry-After`, `ServerError` 500, `sem-ops-auth-source-unavailable` 503.
- Rate limiting: D-13 per-principal token bucket, plus a stricter per-subject
  issuance cap on `POST /enrollments` (configurable, default 10/hour) → 429.
  SDKs never auto-retry (D-14 rule).
- Versioning: additive-only within `/ops/sem/v1`; any removal/narrowing
  (including scope renames) requires `/ops/sem/v2` (D-13 §6 rule).

## 7. Transport reality (normative honesty)

- Per smark-sem AGENTS.md rule 2 (Owner, 2026-12-04), TLS/HTTPS and fronting
  ingress are **deferred to SEM 2.0**. This surface ships as **internal-http
  plaintext**, intranet-only, like the runner channel. Residual risk is
  recorded, not euphemized: bearer tokens, one-time codes and identity facts
  transit the internal network in cleartext. Deployment must enforce ingress
  restriction (host firewall / internal subnet); any related security finding
  is recorded as "deferred to SEM 2.0", never as implemented/verified.
- SEM serves an explicit CORS origin allowlist (deployment configuration;
  alpha: the `ai-pm-frontend` origin on 10.1.1.20). No redirects, no cookies,
  no wildcard origins (client hardening parity with the runner client).
- SEM is directly browser-reachable on its ops port; no gateway proxy in V1
  (D-13 decision kept: one shape, provider-owned surface).

## 8. Acceptance criteria for a future implementation

1. Read router rejects non-GET with 405 pre-auth; write router rejects
   non-POST with 405 pre-auth.
2. Expired / wrong-audience / bad-signature tokens → 401; missing scope → 403;
   JWKS unavailable → 503 fail-closed; `alg` outside allowlist → 401.
3. Every successful mutation appends exactly one primary
   `identity_audit_event` with `operator = sub` in the same transaction;
   forced audit failure rolls the mutation back (fixture-proven).
4. Plaintext code occurs exactly once in the issue response; no DB column or
   log line ever contains it (schema + log-scan fixture).
5. Issue onto a computer with an active runner → 409, no rows changed.
6. CAS runner revoke with wrong `expected_runner_id` → 409, no rows changed;
   success path reproduces §9 transaction behavior (existing bilateral tests
   stay green).
7. CLI and ops-write over the same command produce identical audit shapes
   (operator field excepted) — parity fixture.
8. All error bodies validate as RFC 9457; 429 carries `Retry-After`.
9. No business Task/Run/Claim/Lease field appears anywhere (schema scan).
10. Conformance fixtures cover normal, adversarial (forged token, wrong
    method, cross-origin) and recovery (JWKS restore) paths.

## 9. Explicit TBDs and limitations

- Platform token issuance for `aud=sem-ops` (mechanism + config) — owned by
  `Idevance/infra`; resolved before implementation, recorded here afterwards.
- JWKS URL / issuer / CORS origins / rate-limit numbers — deployment values.
- No Host-header authority pinning on ops routes in V1 (bearer auth binds the
  trust chain instead); revisit with TLS in SEM 2.0.
- No export/replacement flow for operator tokens; token lifecycle is wholly
  Platform-owned (D-14 transport-only rule).
