# D-13 — SEM Ops Read API Design (Draft)

- Status: **DRAFT / ARCHITECTURE REVIEW — NOT IMPLEMENTATION-AUTHORIZING**
- Owner: `cognivance-sem`
- Consumers: frontend applications (via `@cognivance-sem/ops-client`); no Platform backend dependency. First concrete consumer: Idevance `ai-pm-frontend` SEM ops console (central direction baseline: DEV-PLAN-012 in `Idevance/dev-ai-om`, Owner rulings 2026-12-20)
- Authority baseline: [SEM-AUTHORITY-BOUNDARY-AND-EXECUTION-MESSAGE-MODEL](./SEM-AUTHORITY-BOUNDARY-AND-EXECUTION-MESSAGE-MODEL.md), [CROSS-REPOSITORY-CODE-OWNERSHIP](./CROSS-REPOSITORY-CODE-OWNERSHIP.md)
- Field authority for status dimensions: [runner-enrollment-and-cryptographic-identity-draft §4.1](./runner-enrollment-and-cryptographic-identity-draft.md) (operational status model)
- Wire artifacts: [OpenAPI draft](../protocol/openapi/sem-ops-v1-draft.yaml), [JSON Schema](../protocol/json-schema/sem-ops-v1.schema.yaml)
- Companion: [SEM frontend SDK design draft](./sem-sdk-frontend-design-draft.md); [SEM ops write API design draft](./sem-ops-write-api-design-draft.md) (D-15 — operator-authenticated mutations on this surface)

This document proposes the first browser-facing SEM read surface. It does not
ratify any wire schema, authorize implementation, or authorize merging any PR.

## 1. Purpose and scope

SEM displays Runner infrastructure status in a frontend (dashboard, project
settings runner list). Today no SEM endpoint is browser-reachable; the only
read API is the Platform-signed internal execution GET. This design adds a
read-only **ops** surface served by SEM directly:

| Operation | HTTP operation | Meaning |
|---|---|---|
| `getSemHealth` | `GET /ops/sem/v1/health` | Liveness + component readiness summary |
| `listRunners` | `GET /ops/sem/v1/runners` | Runner status summaries (six dimensions) |
| `getRunner` | `GET /ops/sem/v1/runners/{runner_id}` | One Runner's detail incl. resource snapshot |

V1 scope excludes: any write/mutation (GET only), execution-scoped reads, event
streams/WebSocket, metrics history (ADR-SEM-26 §6 keeps no metrics-history
table), and any aggregation of business state.

## 2. Authority boundary compliance

- The surface exposes **SEM-owned facts only**: Runner connection state,
  liveness, admission posture, capacity and dispatch eligibility
  (CROSS-REPOSITORY-CODE-OWNERSHIP §1.2; authority model §2 table).
- No Claim/Lease/Run/Generation/HIR/Barrier/Task fields may appear in any
  payload (authority model §5). `active_execution_count` counts SEM dispatch
  operations — it is an infrastructure counter, never a Run status list.
- SEM-local execution states must not be named or presented as Task statuses
  (authority model §4); this surface does not expose execution states at all.
- Resource facts are scheduling signals, never process-exit evidence
  (ADR-SEM-26 §7). A `freshness: stale|unknown` snapshot must surface as
  `unknown` values, never as zeros.

## 3. The six status dimensions (never collapse to one boolean)

Per enrollment draft §4.1 and the Runner WSS draft §5.2:

| Dimension | Values | Source |
|---|---|---|
| `transport` | connected / disconnected | `runner_connection` row |
| `liveness` | healthy / suspect / stale | heartbeat freshness judged by SEM receive time |
| `admission` | accepting / draining / disabled / quarantined | SEM admission state |
| `capacity` | available / constrained / unknown | derived from latest resource sample freshness |
| `dispatch_eligibility` | eligible / ineligible + reason | SEM admission predicate (WSS draft §12) |
| `supervisor_state` | healthy / degraded / failed / unknown | Runner heartbeat self-report |

UI display rule (normative): a Runner may be summarized as "online" only when
`transport=connected` **and** `liveness=healthy`; readiness and capacity must
be shown from their own dimensions. The API provides a precomputed
`display_summary` (`online|offline|degraded`) so every consumer derives it
identically; it never implies admission or capacity. A Runner can be online
yet ineligible for dispatch.

## 4. Data sources

- `sem.runner_connection` (connection_id/epoch, timestamps, status/reason,
  supervision mode) — persistence doc §4.
- `runner.heartbeat` payload fields (boot_id, supervisor_state, accepting_work,
  draining, active_execution_count, process_registry_state,
  runner_monotonic_uptime_ms) — runner-sem-v1 schema.
- `runner.resources.report` payload (cpu/memory/workspace volume/execution
  capacity, sample_seq, observed_at) — ADR-SEM-26 §3; freshness window 45s.
- Admission predicate outcome (10-condition predicate, WSS draft §12) stored or
  derived at read time by SEM.

## 5. Authentication and browser exposure

- **Bearer JWT, short-lived, asymmetric signature** (style of ADR-SEM-22),
  audience `sem-ops`. SEM validates signature, audience and expiry per
  request; expired or foreign-audience tokens fail closed.
  *Revision (2026-12-20, still Draft):* the audience was unified from
  `sem-ops-read` to `sem-ops` so one console token serves the read and write
  surfaces; least privilege is enforced by per-operation scope checks, and the
  operator chain is Platform IAM per D-15 §3 (Owner ruling). Issuer and key
  distribution are deployment decisions.
- Token scope must include `sem-ops-read`; the frontend obtains the token from
  its own deployment's authorization service. The embedding application owns
  token lifecycle; the SDK only transports it (see companion SDK doc).
- **CORS**: SEM serves an explicit origin allowlist (deployment configuration);
  no wildcard origins. Preflight allowed for GET with `Authorization`.
- **Read-only guard**: the ops router accepts only GET; any other method is
  405 before authentication. No cache invalidation or mutation side channel.
- Rate limiting: per-principal token bucket; 429 carries `Retry-After`. SDKs
  must not auto-retry.

## 6. Freshness, caching and versioning

- Responses carry server-judged freshness (`fresh|stale|unknown`); stale data
  degrades to `unknown`, never to zero (ADR-SEM-26 §3 stale rule).
- `GET /ops/sem/v1/runners/{runner_id}` MAY return an `ETag`; clients MAY reuse
  it in `If-None-Match`. This surface is unauthenticated-signature (bearer
  only), so the ETag is a plain validator — no signed-ETag semantics from the
  internal API.
- Additive minor changes only; field removals or enum narrowing require a new
  major path segment (`/ops/sem/v2/...`).

## 7. Error contract

RFC 9457 `application/problem+json` for all non-2xx responses:
`Unauthorized` (401), `Forbidden` (403, missing scope), `RateLimited` (429),
`ServerError` (500), plus 404 for an unknown `runner_id` (pre-authentication
404 is not distinguishable from authorization-restricted 404 by design — SEM
answers 404 only for authenticated requests).

## 8. Acceptance criteria for a future implementation

1. All three operations validate against the JSON Schema (draft 2020-12).
2. Every response body validates; enum values are never collapsed (e.g. no
   derived boolean replaces a dimension).
3. GET-only guard rejects non-GET with 405 before auth.
4. Expired/wrong-audience tokens → 401 fail-closed; missing scope → 403.
5. Stale resource data renders `unknown` (asserted by fixture), never zero.
6. CORS allowlist denies non-listed origins; no wildcard.
7. Payloads contain no business fields (schema `additionalProperties: false`
   plus a negative fixture asserting absence of Claim/Lease/Task vocabulary).
