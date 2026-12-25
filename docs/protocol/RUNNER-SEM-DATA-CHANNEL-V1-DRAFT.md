# SEM Runner Data Channel V1 (HTTP)

- Status: **DRAFT — direction approved by owner (2026-12-05); NOT wire-frozen.** Implementation exists on `feat/runner-data-channel-v1` and is gated by independent review (R1 CHANGES_REQUIRED → R2 fixes → re-review); §14 owner items 2/3 remain open. Do not merge on CI alone.
- Version: `1.0-draft`
- Date: 2026-12-05
- Companion to: [Runner Identity & Enrollment HTTP Protocol V1](RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md) (identity channel; unchanged by this draft).
- Supersedes, for the Runner transport decision only: [RUNNER-SEM-WSS-PROTOCOL-DRAFT](RUNNER-SEM-WSS-PROTOCOL-DRAFT.md) §2–§9 semantics migrate onto HTTP; that document remains the source for message semantics not yet restated here.
- Decision record: owner approved **Scheme A — HTTP data channel V1, transport-replaceable** with five binding constraints (§1.1) and one governing principle (§4.1). Decision brief: owner meeting 2026-12-05; brief archived as `RUNNER-DATA-CHANNEL-V1-DECISION-BRIEF.md` (workspace artifact).
- Reuses without modification: the identity channel's HTTP envelope style, `ProtocolErrorEnvelope`, challenge-response proof-of-possession, SEM Service Identity Key signing, canonical authority binding, the `SEM_RUNNER_CHANNEL_MODE` transport gate, and the shared RFC 8785 JCS profile.

## 1. Scope

The data channel adds, on top of the already-implemented identity channel:

- **session issuance** (PoP-authenticated, short-lived data-channel sessions);
- **heartbeats** (application liveness + supervisor admission state);
- **resource reports** (CPU / memory / disk / runner-load snapshots);
- **execution delivery** (pull + long-poll), **delivery receipts**, **execution observations** (`started` / `exited` / `uncertain`), and **release instruction delivery** (also via pull).

It does not change the Platform↔SEM channel (`/internal/sem/v1`) wire contract in V1: `GET /executions/{id}` snapshots keep their current `infrastructure_state` semantics; dispatch state lives in SEM-local delivery/observation tables. `execution.binding_epoch` and `execution.runner_id` — present but always `NULL` since migration 0001 — become populated by this channel.

### 1.1 Owner binding constraints (normative)

| # | Constraint | Consequence here |
|---|---|---|
| C1 | Protocol authority: SEM defines the protocol; both Runners only implement it | All shapes in this document + OpenAPI + JSON Schema + shared vectors; Runners must not add fields |
| C2 | Dispatch is pull-first with long polling | §8 (poll endpoint; no server-push in V1) |
| C3 | Idempotency: `delivery_id` + `binding_epoch`; duplicate starts forbidden | §8.3, §10 (atomic claim; partial-unique single active delivery per Computer) |
| C4 | Facts must distinguish `started` / `exited` / `uncertain` | §8.4 (tagged observation types; exit is a tagged union `code`/`signal`/`unknown`) |
| C5 | Internal HTTP only for the current controlled environment; risk recorded; never claim transport security | §3 (same `internal-http` gate; loud warnings; TLS itself remains deferred by `AGENTS.md` rule 2) |

### 1.2 Non-goals (V1)

No WSS/persistent connection (deferred to SEM 2.0 evaluation), no server-push, no multi-execution-per-Computer slots, no resource quotas/sandboxing, no business Task semantics, no Agent→AI-PM MCP provisioning contracts (Harness MCP identity remains the AI-PM delegated-identity work), no evidence-fetch endpoints.

## 2. Relationship to the identity channel

- A Runner must be enrolled and active (identity channel) before any data-channel call.
- Data-channel sessions are bound to `(computer_id, runner_id, key_version)`; a successful key rotation invalidates every session carrying the old `key_version`.
- Nothing here alters identity endpoints, error semantics, or trust-anchor rules.

## 3. Transport and gate

Identical gate stack as the identity channel (`crates/sem-infrastructure/src/identity/runner_api.rs`):

- `SEM_RUNNER_CHANNEL_MODE=disabled` (default): every data endpoint returns 503 `RUNNER_CHANNEL_DISABLED`.
- `internal-http`: controlled plaintext mode; startup warning + audit `transport` field. **Risk statement (binding): on this mode, session ids, heartbeat payloads, resource samples and prompt bodies travel unencrypted on the network segment. This is acceptable only for the current controlled internal environment and is NOT transport security; deployments must not represent it as such. TLS termination remains deferred by `AGENTS.md` rule 2.**
- `https`: declaration + trusted-ingress token gate only; unverified deployment, per rule 2.
- `SEM_RUNNER_PUBLIC_AUTHORITY`: request `Host` must equal it byte-for-byte (`400 AUTHORITY_MISMATCH`); transcripts/sessions never carry forwarded-host values.

## 4. Governing principles

### 4.1 The uncertainty principle (owner-mandated, applies to every endpoint)

**A heartbeat timeout, a disconnected session, an offline Runner, or a stale resource report must never be interpreted as positive evidence that any Agent/Harness process exited.** Consequences:

- SEM liveness transitions (`healthy → suspect → stale → disconnected`) affect **dispatch eligibility only** (§7); they must not mutate execution state, release reservations, or emit any platform-facing "process exited" fact.
- Re-scheduling work previously bound to an unreachable Runner requires explicit reconciliation (operator or a separately designed recovery contract), never an automatic timer-driven reassignment.
- Only a Runner-reported `exited` observation (or `uncertain` when it cannot prove exit) is process evidence, and `uncertain` is explicitly non-positive.

### 4.2 Remaining invariants

1. Every mutating request is idempotent under its anchor; same anchor + different payload is a conflict.
2. SEM persists before responding (durable acceptance).
3. Duplicate delivery must not start a second Harness process (C3 + §8.3).
4. Stale `binding_epoch` never mutates a newer binding.
5. Runner-reported process facts are infrastructure-only; SEM never parses prompt bodies (prompt is opaque bytes).
6. Session ids are bearer material for the internal channel only: short TTL, key-version-bound, revocable; they are never business authorization and never forwarded to Agents.

## 5. Endpoints (all `POST`, prefix `/internal/runner/v1`)

| Path | Purpose | Auth anchor |
|---|---|---|
| `/data/sessions` | Issue a data-channel session | Fresh PoP challenge with `purpose=data_session` |
| `/data/heartbeats` | Application heartbeat | Session header |
| `/data/resource-reports` | Resource snapshot | Session header |
| `/data/executions/poll` | Claim deliveries + release instructions (long-poll) | Session header |
| `/data/executions/receipts` | Durable delivery receipt | Session header |
| `/data/executions/observations` | `started`/`exited`/`uncertain` facts | Session header |

Session header: `x-sem-runner-session: <session_id>` — exactly one value; missing/duplicate/expired/unknown/revoked → 401 `SESSION_UNKNOWN` / 403 `SESSION_REVOKED` / 410 `SESSION_EXPIRED`.

## 6. Sessions

### 6.1 Issuance

1. Runner requests a challenge exactly as identity §5.1, but `purpose: "data_session"`.
2. Runner verifies the SEM signature and rebuilds the canonical transcript exactly as identity §5.1 (audience stays `sem-runner-channel-v1`; authority binding unchanged).
3. Runner signs the proof transcript (`purpose=data_session`, no `rotation` object) and POSTs to `/data/sessions`:

```json
{
  "message_type": "runner.data.session",
  "schema_version": 1,
  "request_id": "<uuid>",
  "payload": {
    "computer_id": "<uuid>",
    "challenge_id": "<uuid>",
    "nonce": "<echoed base64url nonce>",
    "signature": "<standard-base64 Ed25519 over the data_session proof transcript>"
  }
}
```

4. On success (201; replay of same `request_id`+payload → 200): SEM creates a durable session row and returns:

```json
{
  "session_id": "<uuid>",
  "computer_id": "<uuid>",
  "runner_id": "<uuid>",
  "key_version": 1,
  "issued_at": 1795608000,
  "expires_at": 1795608600,
  "session_canonical": "{...exact JCS...}",
  "sem_service": {"key_id": "sem-identity-…", "signature": "<standard-base64>"}
}
```

`session_canonical` is the JCS of:

```json
{
  "kind": "data_channel_session",
  "audience": "sem-runner-data-session-v1",
  "session_id": "<uuid>",
  "computer_id": "<uuid>",
  "runner_id": "<uuid>",
  "key_version": 1,
  "issued_at": 1795608000,
  "expires_at": 1795608600
}
```

signed under the existing `SEM-RUNNER-ASSERTION-V1\n` domain. The Runner MUST verify it with the pinned SEM key before using the session (same four-step order as identity §5.1). The session transcript value domain is the existing restricted JCS domain.

### 6.2 Session policy (V1 values; deployment-tunable via env, protocol-constant shapes)

| Parameter | V1 value |
|---|---|
| Session TTL | 600 s |
| Challenge TTL | 60 s (unchanged) |
| Proof domain | `SEM-RUNNER-HTTP-AUTH-V1\n` (shared with identity proofs; `purpose` field distinguishes) |
| Challenge purpose | adds `data_session` (migration extends the DB CHECK) |
| Revocation | automatic on key rotation (old `key_version`), on runner revocation, on admin `revoke` CLI; expiry enforced on every use |

A session authorizes infrastructure data-channel operations for its own `(computer_id, runner_id)` only. It is not an access token for any business surface and MUST NOT be forwarded to Agent processes.

## 7. Heartbeats and liveness

`POST /data/heartbeats` payload:

```json
{
  "message_type": "runner.data.heartbeat",
  "schema_version": 1,
  "request_id": "<uuid, transport-only>",
  "payload": {
    "supervisor_state": "healthy | degraded | failed | unknown",
    "accepting_work": true,
    "draining": false,
    "active_execution_count": 0,
    "boot_id": "<uuid or null>",
    "runner_monotonic_uptime_ms": 1234567,
    "host_env": {"ip": "<main IPv4/IPv6>", "os": "Ubuntu 22.04", "os_version": "<kernel/build>", "arch": "x86_64"}
  }
}
```

Response: `200 {"received_at": <unix seconds>, "session_expires_at": <unix seconds>}`.

- SEM stores one replaceable heartbeat row per runner (`received_at` is server clock; runner clocks are never trusted for freshness).
- **`host_env` (additive, 2026-12-23; `IVP-SEM-RUNNER-DATA-001`)**: optional host-environment report; all fields (`ip`, `os`, `os_version`, `arch`) are optional and absent = not collected. SEM stores the strings verbatim without semantic validation; each string, trimmed, is at most 128 characters (longer values → `422 PAYLOAD_INVALID`, nothing persisted). The heartbeat is one replaceable row, so last-write-wins covers `host_env` too: a heartbeat without `host_env` clears the stored values, and per-field absent values are never preserved from the previous beat.
- Liveness is server-derived: `healthy` → `suspect` after `heartbeat_suspect_after_ms` (default 45 s) → `stale` after `heartbeat_stale_after_ms` (default 120 s); session expiry closes the channel independently.
- **§4.1 applies without exception**: stale/missing heartbeats only remove dispatch eligibility; they never create process facts.
- Heartbeats MUST NOT extend session TTL; a session near expiry is refreshed by issuing a new session.

## 8. Execution delivery (pull), receipts, observations, release

### 8.1 Placement into the existing execution row

When Platform submits an execution (`/internal/sem/v1/executions`), SEM may create a `queued` delivery for it (selection policy: §8.5). The claim transaction populates `execution.runner_id` and `execution.binding_epoch` (first bind wins; epoch increments on rebind — V1 rebind requires operator reconciliation, matching the PR #9 single-execution direction).

### 8.2 Poll

`POST /data/executions/poll` payload:

```json
{
  "message_type": "runner.data.execution_poll",
  "schema_version": 1,
  "request_id": "<uuid>",
  "payload": {"wait_ms": 10000}
}
```

- `wait_ms` ∈ [0, 30000] (long poll; 0 = immediate). Server holds the request until work is claimable or the window elapses.
- Response `200`:

```json
{
  "deliveries": [
    {
      "delivery_id": "<uuid>",
      "execution_id": "<uuid>",
      "binding_epoch": 3,
      "harness_profile": "codex",
      "prompt": {"content_type": "text/plain; charset=utf-8", "body": "<opaque>"},
      "correlation_id": "<uuid or null>",
      "created_at": "<RFC3339>"
    }
  ],
  "releases": [
    {"execution_id": "<uuid>", "binding_epoch": 3, "release_id": "<uuid>"}
  ]
}
```

- **Atomic claim:** in one transaction, each returned delivery moves `queued → delivered` (`FOR UPDATE SKIP LOCKED`); the receipt-acknowledged `delivery_id` can never be re-claimed. A repeated poll never returns the same delivery again (C3: no duplicate starts).
- **Release instructions:** when the Platform release endpoint accepts a release for a bound execution, SEM marks the active delivery `release_requested_at` and terminates it as `retracted` (platform release = delivery termination; the `release_log` row + `release_requested_at` carry the tagged fact — the runner never fabricates an observation for a release, and the C3 computer slot frees immediately). The release instruction is still handed exactly once: `release_delivered_at` is set atomically with handout, and the handover predicate matches release-pending deliveries regardless of their terminal state (`release_requested_at IS NOT NULL` distinguishes a release retraction from a pre-claim retraction, which never carries the tag).
- Poll eligibility requires: active session, liveness ≥ healthy (or `suspect` with capacity check), admission `accepting`, and no unresolved conflicting binding (§12 predicate).

### 8.3 Receipt

`POST /data/executions/receipts` payload: `{"delivery_id": "<uuid>"}` →
`200/201 {"delivery_id": "...", "receipt": "accepted | duplicate"}`.

- Receipt means "durably accepted by the Runner supervisor", never "harness started".
- Idempotent: same `delivery_id` replay returns `duplicate`; a receipt for a delivery bound to another runner → 404 `DELIVERY_UNKNOWN` (no existence oracle across runners).

### 8.4 Observations

`POST /data/executions/observations` payload:

```json
{
  "message_type": "runner.data.execution_observation",
  "schema_version": 1,
  "request_id": "<uuid>",
  "payload": {
    "observation_id": "<runner-generated uuid>",
    "delivery_id": "<uuid>",
    "execution_id": "<uuid>",
    "binding_epoch": 3,
    "observation_type": "started | exited | uncertain",
    "observed_at": 1795608000,
    "exit": {"kind": "code", "code": 0},
    "process_identity": {"pid": 4242, "start_ticks": 1844674407370955161},
    "reason": "bounded reason text (uncertain only)"
  }
}
```

Rules (DB CHECK-enforced):

- `started`: `process_identity` required; `exit` forbidden.
- `exited`: `exit` required; `exit.kind` is `code` (numeric `code`) | `signal` (numeric `signal`) | `unknown` (neither field). `signal` is never coerced to a code; `unknown` means containment proven empty but the numeric result was lost.
- `uncertain`: `reason` required; `exit` forbidden; **`uncertain` is non-positive evidence and never terminates a binding by itself** (§4.1).
- Identity checks: `delivery_id` must belong to the session's runner; `execution_id` + `binding_epoch` must match the delivery's binding (`412 STALE_BINDING_EPOCH` otherwise).
- Idempotency: same `observation_id` + same canonical payload → original disposition (`duplicate`); same id + different payload → `409 OBSERVATION_CONFLICT`. Unknown outcome → retry same `observation_id` (persisted by the Runner before first send).
- Storage is append-only; SEM records `received_at` (server clock) alongside `observed_at`.

### 8.5 Selection and the single-computer slot (C3)

- At most one **non-terminal** delivery per Computer: partial unique index on `computer_id` over states `queued | delivered | receipt_accepted`. A second queued delivery for the same Computer is rejected at creation (`409 COMPUTER_SLOT_OCCUPIED` toward the internal platform path; logged, not exposed to runners).
- The Runner reports `active_execution_count` in heartbeats; disagreement with SEM's ledger marks the runner's registry `inconsistent` and suspends dispatch pending reconciliation (never auto-terminates anything).

## 9. Resource reports

`POST /data/resource-reports` payload:

```json
{
  "message_type": "runner.data.resource_report",
  "schema_version": 1,
  "request_id": "<uuid>",
  "payload": {
    "sampled_at": 1795608000,
    "cpu": {"logical_cores": {"value": 8}, "utilization_ratio": {"value": 0.42}},
    "memory": {"total_bytes": {"value": 34359738368}, "available_bytes": {"value": 17179869184}},
    "disks": [{"path": "/", "total_bytes": {"value": 1}, "available_bytes": {"value": 2}}],
    "runner_load": {"agent_process_count": {"value": 0}, "executions_active": {"value": 0}, "executions_uncertain": {"value": 0}}
  }
}
```

- Every metric is `{"value": X}` or `{"unavailable": "<reason>"}` — the shared `Field` semantics both Runners already implement; absent metrics are absent keys, not zeros.
- SEM stores the latest report per runner plus a bounded recent history (retention: deployment policy; V1 default keep-last). **R2: enforced — keep-last-N (default N=1) prunes older rows at insert time, and the endpoint validates Field shapes (`{"value": number}` or `{"unavailable": "<non-empty>"}`, exactly one key) with `400 PAYLOAD_INVALID`; the raw runner JSON is stored verbatim (absent metrics stay absent keys, never null).**
- Freshness affects **dispatch eligibility only** (§4.1). `resource_report_stale` blocks new claims; it never mutates executions.

## 10. Idempotency matrix

| Operation | Anchor | Duplicate behavior |
|---|---|---|
| Session issuance | `request_id` (+ payload hash) | 200 replay of original session row |
| Heartbeat | none (replaceable state) | last-write-wins |
| Resource report | none (replaceable state) | last-write-wins |
| Poll | none (read+atomic claim) | claim cannot repeat for the same `delivery_id` |
| Receipt | `delivery_id` | `duplicate` echo |
| Observation | `observation_id` (+ payload hash) | `duplicate` echo; conflict on payload change |
| Release handout | `release_id` + atomic handout flag | exactly once via `release_delivered_at` |

## 11. Error model

Reuses `ProtocolErrorEnvelope` and HTTP-status discipline (identity §8). New codes (this channel):

| Code | HTTP | Meaning |
|---|---|---|
| `SESSION_UNKNOWN` | 401 | header missing/unknown/malformed |
| `SESSION_EXPIRED` | 410 | session past TTL; issue a new one |
| `SESSION_REVOKED` | 403 | revoked (rotation/runner/admin) |
| `SESSION_CHALLENGE_PURPOSE_MISMATCH` | 400 | challenge not `data_session` |
| `DELIVERY_UNKNOWN` | 404 | delivery unknown to this runner |
| `DELIVERY_ALREADY_TERMINAL` | 409 | delivery no longer accepts receipts/observations of that class |
| `OBSERVATION_CONFLICT` | 409 | same `observation_id`, different payload |
| `OBSERVATION_UNKNOWN` | 404 | observation id unknown (cannot happen on retry of a previously accepted id) |
| `COMPUTER_SLOT_OCCUPIED` | 409 | single-slot invariant refused a second delivery |
| `POLL_WAIT_INVALID` | 400 | `wait_ms` outside [0, 30000] |

Reused codes: `RUNNER_CHANNEL_DISABLED`, `TRUSTED_INGRESS_REQUIRED`, `AUTHORITY_MISMATCH`, `AUTHORITY_NOT_CONFIGURED`, `PAYLOAD_INVALID`, `VERSION_UNSUPPORTED`, `SIGNATURE_INVALID`, `CHALLENGE_*`, `STALE_KEY_VERSION`, `STALE_BINDING_EPOCH`, `COMPUTER_*`, `RUNNER_*`, `INTERNAL_STORAGE_FAILED`. The exhaustive set is cross-checked against OpenAPI + fixtures by the contract validator before merge.

## 12. Dispatch eligibility predicate (V1)

All must hold at claim time: runner `active`; current key not revoked; session valid; liveness `healthy` (or `suspect` with fresh-enough resources); admission `accepting` and not draining; heartbeat + resource reports fresh within configured TTLs; single-computer slot free; no unresolved uncertain observation on the runner's active binding; prompt size within limit (4 MiB, matching the Platform ingress bound).

**Implementation notes (R2, 2026-12-05 — recorded semantics, not wire changes):**

- The whole predicate is re-evaluated **inside the claim transaction**; long-poll iterations revalidate session/runner/key (row-share locking serializes against revocation and rotation), so an expired/revoked/rotated session terminates the long poll with the same error codes as the entry middleware instead of claiming.
- Supervisor gating is fail-closed: `supervisor_state ∈ {failed, unknown}` with `accepting_work = true` does **not** gain dispatch eligibility (degraded does). This is a conservative V1 policy adjacent to the §14.2 owner items, not an owner-confirmed rule.
- TTLs are deployment-tunable env knobs with §14.2-pending defaults: liveness healthy band 45 s, resource freshness 120 s; dispatch requires the healthy band only (suspect-with-capacity and stale bands remain unimplemented, fail-closed).
- The unresolved-uncertain clause is vacuous under the V1 single-slot constraint (a queued delivery for a runner implies no other active binding for that runner); it is implemented as written and becomes operative with any future multi-slot/multi-runner policy. Post-retraction uncertainty is an explicit platform abandonment and does not freeze dispatch (observations are rejected on terminal deliveries, so freezing would leave no resolution path); the final call belongs to the §14.4 reconciliation contract.
- The claim transaction populates `execution.runner_id` / `execution.binding_epoch` (§8.1, first bind wins); a release accepted against a queued (never-claimed) delivery retracts it, so an accepted release can never be overturned by dispatch..

## 13. SEM-local persistence (migration 0006 sketch)

- `runner_data_session(session_id PK, runner_id FK, computer_id, key_version, issued_at, expires_at, last_seen_at, revoked_at, transport)` — revocation on rotation is an UPDATE in the rotation transaction.
- `runner_heartbeat_state(runner_id PK FK, last_beat_at, supervisor_state CHECK, accepting_work, draining, active_execution_count, boot_id, uptime_ms, transport, host_ip, os_name, os_version, arch)` — replaceable. The host-env columns (migration 0011, `IVP-SEM-RUNNER-DATA-001`) are `TEXT NULL`: NULL = not collected, and a beat without `host_env` clears them.
- `runner_resource_report(resource_report_id PK, runner_id FK, sampled_at, received_at, payload JSONB)` — latest-per-runner view + keep-last policy.
- `execution_delivery(delivery_id PK, execution_id FK, runner_id FK, computer_id, binding_epoch, harness_profile, prompt_content_type, prompt_body, correlation_id, state CHECK(queued|delivered|receipt_accepted|retracted|failed), created_at, delivered_at, receipt_accepted_at, release_requested_at, release_delivered_at)` + partial unique `(computer_id) WHERE state IN ('queued','delivered','receipt_accepted')`.
- `execution_observation(observation_id PK, delivery_id FK, execution_id, runner_id, binding_epoch, observation_type CHECK(started|exited|uncertain), observed_at, received_at, exit_kind CHECK(code|signal|unknown), exit_code, exit_signal, process_identity JSONB, reason, payload_hash BYTEA)` + cross-field CHECKs per §8.4.
- `runner.last_authenticated_at` is updated by PoP verification/session issuance only — heartbeats are not authentication.

## 14. Open items before wire-freeze

1. OpenAPI + JSON Schema + shared session-crypto vectors (`runner-data-session-crypto-v1.json`, fixed TEST-ONLY seeds; both Runners consume the same file).
2. Heartbeat suspect/stale defaults (45 s/120 s) and resource freshness TTL — confirm with the owner before implementation freeze.
3. Session revocation CLI surface (`sem-server admin runner revoke-session`) — exact flags.
4. Reconciliation contract for `uncertain` observations and unreachable runners (deliberately out of V1; must exist before any automatic reassignment is considered).
5. Contract validator extension (27+ identity codes ↔ OpenAPI ↔ fixtures mechanical cross-check pattern) extended to this channel.
6. Windows/Linux runner client conformance checklist against the shared fixtures (same pattern as identity §12).

Until these close, this document is **not wire-frozen**. Implementation status as of 2026-12-05 (review R2; see `docs/reviews/SEM_SECURITY_REVIEW.md`):

1. OpenAPI + JSON Schema + shared session-crypto vectors — **implemented** on `feat/runner-data-channel-v1` (migration 0006/0007, six endpoints, vectors, validators passing); independently reviewed as R1 = CHANGES_REQUIRED, R2 fixes pending re-review.
2. Heartbeat/resource freshness defaults (45 s/120 s/120 s) — **implemented as env-tunable knobs with these defaults; still pending owner confirmation** (§14.2 remains open).
3. Session revocation CLI — **implemented** as `sem-server admin runner revoke-session --session-id --operator --reason` (idempotent, audited as `data_session.revoked`); flag shape awaits owner confirmation.
4. Reconciliation contract — **out of V1** as decided; nothing automatic is implemented.
5. Contract validator extension to this channel's error codes — **not done** (recorded debt; existing validators cover identity + protocol guide).
6. Runner conformance checklist (§14.6) — **not applicable yet** (no runner-side data-channel client exists; runner integration work is deliberately sequenced after this review's gate).

Item 1's review gate is the authority for what may merge; CI passing does not close it.
