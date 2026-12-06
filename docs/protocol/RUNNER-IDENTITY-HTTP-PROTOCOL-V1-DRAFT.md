# SEM Runner Identity & Enrollment HTTP Protocol V1

- Status: **DRAFT — implementation contract proposal**
- Version: `1.0-draft`
- Date: 2026-12-04 (revised 2026-12-06, R6: generation-scoped revocation and stale enrollment-code invalidation — §4.4, §8, §10, §12)
- Scope: Linux Runner and Windows Desktop Agent client interoperability with SEM Runner Identity API.
- Server implementation reference: [smark-sem PR #10](https://github.com/luqizheng/smark-sem/pull/10) and the remediation stack on top of it (`fix/runner-identity-*`, `fix/sem-service-key-file-permissions`, `fix/identity-audit-append-only` branches; PRs #14–#18), all Draft.
- Related artifacts on the implementation branch: [OpenAPI draft](https://github.com/luqizheng/smark-sem/blob/feat/computer-identity-enrollment-v1/docs/protocol/openapi/runner-identity-v1-draft.yaml), [JSON Schema](https://github.com/luqizheng/smark-sem/blob/feat/computer-identity-enrollment-v1/docs/protocol/json-schema/runner-identity-v1.schema.yaml), [Rust wire DTOs](https://github.com/luqizheng/smark-sem/blob/feat/computer-identity-enrollment-v1/crates/sem-protocol/src/runner_identity.rs).
- Security status: **not independently security-reviewed; not a production-security certification**.

> This document is the client-facing, cross-platform protocol guide. The OpenAPI/JSON Schema and server implementation are the detailed wire-shape references. If a discrepancy is found, do not silently guess: record it as a protocol defect and reconcile the documents and server together before shipping either client.

## 1. Purpose and boundaries

This protocol establishes a SEM-managed infrastructure identity for one installed Runner:

- SEM issues an immutable `ComputerId`.
- An administrator creates a one-time enrollment code for that Computer.
- A Runner generates and retains its own Ed25519 private key, then registers its public key.
- The Runner proves possession of that private key through a signed challenge.
- The SEM Service Identity Key authenticates challenge envelopes and short-lived identity assertions.
- A registered Runner can rotate its key by proving possession of the current key.
- SEM can administratively revoke a Runner registration. A revoked registration can never authenticate again; the Computer then has no active Runner and can receive a new one-time enrollment code, producing a new RunnerId under the same ComputerId (§4.4).

**A successful identity authentication is not business authorization.** It does not authorize a Task, Project, Run, execution, process launch, command, workspace, Git operation, or MCP call. AI-PM remains the business authority. This V1 protocol does not define dispatch, execution messages, heartbeats, process lifecycle, resource telemetry, result submission, or persistent WSS.

### 1.1 Terms

| Term | Meaning |
|---|---|
| SEM Service | SEM server and its Runner Identity HTTP API |
| Computer | SEM-issued infrastructure identity; stable across Runner key rotations |
| ComputerId | Immutable UUID assigned by SEM |
| Runner | One active software agent registration bound to a Computer |
| RunnerId | SEM-issued UUID for that registration |
| Revoked Runner | A Runner registration whose SEM status is `revoked`; it can never authenticate again and is permanently distinct from any later registration on the same Computer |
| Runner key | Ed25519 keypair generated and held by the Runner installation |
| Service Identity Key | SEM-owned Ed25519 keypair used to sign challenge envelopes and identity assertions; distinct from D-04 response signing key |
| Enrollment code | One-time secret `ComputerId.RandomCode`, shown to the administrator once |
| Authority | The SEM-configured canonical authority (host and optional port) bound into signed transcripts; each request's `Host` header must equal it byte-for-byte (§3.1.1, §5.2) |

V1 allows **one active Runner registration per Computer**. A ComputerId does not change during key rotation, and it also survives revocation + re-enrollment (§4.4): each re-enrollment creates a new RunnerId under the same ComputerId.

## 2. Protocol constants

| Item | V1 value |
|---|---|
| API prefix | `/internal/runner/v1` |
| HTTP method | POST for every endpoint |
| Content type | `application/json; charset=utf-8` |
| Envelope schema_version | integer `1` |
| Ed25519 public key | 32 raw bytes |
| Ed25519 signature | 64 raw bytes |
| Enrollment random component | 32 CSPRNG bytes (256 bits) |
| Challenge nonce | 32 CSPRNG bytes |
| Challenge lifetime | 60 seconds |
| Identity assertion lifetime | 300 seconds |
| Runner metadata limit | 4096 serialized UTF-8 bytes |
| Runner proof domain | UTF-8 bytes `SEM-RUNNER-HTTP-AUTH-V1\n` |
| SEM signature domain | UTF-8 bytes `SEM-RUNNER-ASSERTION-V1\n` |
| Runner proof audience | `sem-runner-channel-v1` |
| Identity assertion audience | `sem-identity-assertion-v1` |
| Canonical JSON | RFC 8785 JSON Canonicalization Scheme (JCS), restricted value domain described in §7 |

All UUIDs are serialized in canonical hyphenated textual form. Timestamps in signed transcripts are unsigned Unix seconds. Do not use local time or floating-point timestamps.

## 3. Transport and trust bootstrap

### 3.1 HTTPS is mandatory for real enrollment and operation

The SEM server V1 does not terminate TLS itself. Production deployments must expose this API through a TLS-terminating ingress/reverse proxy. The proxy-to-SEM hop must be isolated and protected so clients cannot bypass the TLS ingress and reach the plaintext backend.

- Runner clients MUST use HTTPS.
- Runner clients MUST validate the server certificate chain and hostname.
- Certificate validation bypass, trust-all mode, and silent downgrade to HTTP are forbidden.
- Do not follow redirects to another origin. Treat cross-origin redirects as a hard error.
- Do not send an enrollment code over plaintext HTTP.
- `internal-http` is a controlled development/test mode only; it is not a production option.
- SEM's `disabled` mode is the default and returns 503 until explicitly enabled.

#### 3.1.1 Authority boundary (implemented in V1)

SEM does not trust the raw `Host` header. The operator configures one canonical
authority (`SEM_RUNNER_PUBLIC_AUTHORITY`, for example `sem.example.net:8443`); every
signed transcript binds that configured value, and the HTTP `Host` header of each
request must equal it byte-for-byte:

- Missing, duplicate or mismatching `Host` -> `400 AUTHORITY_MISMATCH` before any
  business logic runs.
- Channel enabled but no canonical authority configured -> `503 AUTHORITY_NOT_CONFIGURED`
  (fail-closed).
- Forwarded-host headers (`X-Forwarded-Host`, `Forwarded`, ...) are never read; an ingress
  may forward them but SEM ignores them.
- SEM performs no normalization of either the configured value or the header; see §5.2
  for the accepted canonical grammar.

Status note (2026-12-04): the TLS/ingress deployment work this section presupposes is
**deferred until after SEM 2.0** by owner decision (`AGENTS.md` rule 2, PR #19). The
requirements above remain the deployment contract; until that work exists, the
`SEM_RUNNER_CHANNEL_MODE=https` mode is a declaration plus a trusted-ingress token gate,
and its deployment verification has **not** been performed.

### 3.2 Trusting the SEM Service Identity Key

The SEM Service Identity Key is not the TLS certificate key and is not the D-04 `SEM_SIGNING_KEY_B64` key. It is a separate long-lived Ed25519 identity key.

Before accepting a challenge envelope or identity assertion, the Runner MUST already trust the expected SEM Service Identity public key and key ID through an authenticated provisioning channel (for example, administrator-controlled configuration or a trusted deployment manifest). A key returned by the same unauthenticated response is not a trust anchor.

- Pin the expected `key_id` and public key (or a securely managed trust set).
- Verify the Ed25519 signature using the pinned key.
- Reject unknown key IDs, malformed keys, invalid signatures, and unexpected service identity changes.
- Do not automatically trust a new key merely because the endpoint presents it.
- Service Identity Key rotation/recovery is not a self-service Runner protocol in this V1 contract; it requires a separately defined trusted operator procedure.

TLS authenticates the network endpoint; the pinned SEM Service Identity Key authenticates SEM's signed protocol messages. Both checks are required.

Implemented SEM-side tooling (operator runbook:
`docs/integration/runner-identity-trust-bootstrap-runbook.md`):

- `sem-server admin identity service-key show` exports `key_id`, the public key and its
  SHA-256 fingerprint (computed over the raw 32-byte public key). It never prints the
  private key and never generates a missing key file.
- `sem-server admin identity service-key generate --out <path>` stages a rotation key at
  a fresh path and refuses to touch an existing file.
- `SEM_SERVICE_KEY_MUST_EXIST=true` makes redeployment or production start fail closed
  when the key file is missing, instead of silently creating a new SEM identity that
  every pinned Runner would reject.
- The procedure that moves every Runner from one pinned key to the next is a
  dual-trust-anchor design (trust-set update on clients, then switch, then revoke); it
  is **not implemented V1 code** — the runbook marks each phase implemented or
  design-only, and there is no multi-key overlap or revocation list on the server.

## 4. Enrollment lifecycle

### 4.1 Administrator creates a Computer and one-time code

An SEM administrator runs the local SEM admin command:

```text
sem-server admin computer create-enrollment --display-name <name> --operator <operator-id>
```

SEM returns:
- `computer_id`: the new immutable ComputerId;
- `enrollment_code_id`: administrative record identifier (not used by Runner);
- `enrollment_code`: `<computer_id>.<random>`;
- `expires_at`: expiration timestamp.

The code's random component is 32 CSPRNG bytes encoded as base64url without padding (43 characters). The complete code is a one-time secret. It is displayed once, has a default 600-second lifetime (server policy bounds it to 60–3600 seconds), and may be revoked by an administrator. SEM stores only a SHA-256 verifier of the random component.

The administrator securely transfers the enrollment code and SEM Service Identity trust configuration to the target machine/operator. Never put the code in source control, telemetry, ordinary logs, crash reports, or support tickets.

### 4.2 Runner generates its keypair locally

Before redeeming the code, the Runner:
1. Generates a fresh Ed25519 keypair using the operating system's cryptographically secure random source.
2. Persists the private key in a host-protected location (see §11).
3. Exposes only the 32-byte raw public key to the enrollment request.
4. Ensures the private key is never uploaded, logged, included in diagnostics, or shared with SEM.

Do not derive the key from ComputerId, hostname, MAC address, disk serial, a password, or the enrollment code.

### 4.3 Redeem endpoint

`POST {SEM_ORIGIN}/internal/runner/v1/enrollments/redeem`

Request envelope:

```json
{
  "message_type": "runner.enrollment.redeem",
  "schema_version": 1,
  "request_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0001",
  "payload": {
    "computer_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002",
    "enrollment_code": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    "public_key": "qLOjAUKnuTCGyLp8X6MHQksLKoUqyseKuferQOnMb3o=",
    "algorithm": "ed25519",
    "runner_metadata": {
      "runner_version": "0.1.0",
      "os": "linux"
    }
  }
}
```

Rules:
- `request_id` is a newly generated UUID and MUST be persisted until the enrollment outcome is known.
- `computer_id` MUST equal the ComputerId prefix inside `enrollment_code`.
- `public_key` is standard Base64 (RFC 4648) of exactly 32 raw Ed25519 public-key bytes. Clients SHOULD emit padded standard Base64.
- `algorithm` is exactly `ed25519`.
- `runner_metadata` is optional; when present it is non-sensitive metadata only and its serialized UTF-8 representation MUST be no larger than 4096 bytes.
- The Runner MUST persist the same `request_id` and exact semantic payload for retries. Do not generate a new request ID just because a request timed out.

Success response:
- HTTP 201: first successful enrollment.
- HTTP 200: replay of the same successful request (same request_id and same payload).

```json
{
  "request_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0001",
  "computer_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002",
  "runner_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0003",
  "key_version": 1,
  "enrolled_at": "2026-12-04T00:00:00Z",
  "replay": false
}
```

On success, persist `computer_id`, `runner_id`, `key_version`, the private key, and the SEM trust configuration as one recoverable local registration record. Do not persist the enrollment code after success; erase in-memory copies as soon as practical.

**Unknown outcome:** if the connection fails after the request may have reached SEM, retry with the same `request_id` and identical payload. A different payload with the same request ID is a conflict. Do not attempt to solve an unknown outcome by generating another key or requesting a second Computer code.

### 4.4 Re-enrollment after revocation (design, 2026-12-06 — issuance command not yet implemented)

A Runner registration can be invalidated administratively on the SEM host (`sem-server admin runner revoke`; mandatory ComputerId, exact `--expected-runner-id`, operator and reason; append-only audit receipt). The exact RunnerId is mandatory and generation-scoped: a retry for an already-revoked RunnerId replays that Runner's receipt even if a newer RunnerId is now active; it must never revoke whichever Runner is currently active. The revoke transaction also invalidates all outstanding enrollment codes for the Computer before releasing the active-Runner slot. Revocation is SEM-local: it is not an HTTP endpoint, and no anonymous re-enrollment exists. From the revocation commit onward, the revoked registration can never authenticate again — challenge issuance and proof verification fail closed with `404 RUNNER_UNKNOWN` / `409 RUNNER_NOT_ACTIVE` — and this does not depend on any replacement registration ever happening.

After a revocation commits, SEM may issue a **fresh one-time enrollment code for the existing ComputerId** using the design-only `enrollment issue --computer-id` administrative variant (lifecycle design proposal §5.4.1; not yet implemented). The `runner revoke` transaction must first invalidate every outstanding, unconsumed enrollment code for that Computer, so a code issued before the revocation — including one left unconsumed after a failed `COMPUTER_ALREADY_HAS_RUNNER` attempt — can never become a stale credential for a later registration. The fresh code is issued only after revocation commits, under a transaction that locks and re-checks the Computer row and confirms there is no active Runner. Redeeming it uses the unchanged §4.3 endpoint and rules and produces a **new RunnerId** at `key_version 1` under the same ComputerId. The old RunnerId is never reused or reactivated; the old registration's audit history is preserved and linked to the new registration in the append-only identity audit.

Client rules:

- A client must never treat revocation, replacement, or re-enrollment as something it can perform or detect by itself. If a persisted, previously-working identity receives `404 RUNNER_UNKNOWN`, `409 RUNNER_NOT_ACTIVE`, or `409 COMPUTER_RETIRED` on the authentication path, it must fail closed into an operator-visible blocked state, preserve all local key material, and not attempt automatic re-enrollment or key regeneration (§9).
- Redeeming while the Computer still has an active registration fails with `409 COMPUTER_ALREADY_HAS_RUNNER`; the failed attempt commits nothing and does **not** consume the code. However, when that active registration is later revoked, all pre-existing unconsumed codes for the Computer are revoked in the same transaction. A fresh re-enrollment code must then be issued after revocation; an old failed-attempt code is not eligible for reuse. The Runner must receive the newly issued code and create a new enrollment request with a new request_id and fresh keypair.
- The new registration starts with no execution rights of any kind; it inherits nothing from the revoked registration.

Revocation does not terminate processes, does not terminate tasks, and does not prove host isolation; those remain execution-layer and operator concerns (lifecycle design proposal §5.5/§5.6). Revocation and re-enrollment are two separate transactions with an operator-mediated gap between them — they are never one atomic operation.

## 5. Challenge and proof-of-possession authentication

### 5.1 Request a challenge

`POST {SEM_ORIGIN}/internal/runner/v1/auth/challenges`

Request:

```json
{
  "message_type": "runner.auth.challenge",
  "schema_version": 1,
  "request_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0010",
  "payload": {
    "computer_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002",
    "purpose": "authenticate"
  }
}
```

`purpose` is exactly `authenticate` or `key_rotation`.

Response:

```json
{
  "envelope": {
    "challenge_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0011",
    "purpose": "authenticate",
    "computer_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002",
    "runner_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0003",
    "key_version": 1,
    "nonce": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    "issued_at": 1795608000,
    "expires_at": 1795608060
  },
  "canonical_transcript": "{...exact JCS string...}",
  "sem_service": {
    "key_id": "sem-identity-example",
    "signature": "<standard-base64-ed25519-signature>"
  }
}
```

The response has two related but distinct canonical objects; clients must not conflate them:

- `canonical_transcript` is the JCS encoding of the Runner proof base transcript from §5.3 (the common fields, without a `kind` property and without a `rotation` object).
- The SEM Service Identity signature covers a separate challenge-envelope transcript: the same base fields plus `"kind": "challenge"`.

The SEM-signed challenge transcript is therefore:

```json
{
  "kind": "challenge",
  "audience": "sem-runner-channel-v1",
  "authority": "sem.example.net",
  "purpose": "authenticate",
  "computer_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002",
  "runner_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0003",
  "key_version": 1,
  "challenge_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0011",
  "nonce": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
  "issued_at": 1795608000,
  "expires_at": 1795608060
}
```

The SEM signature input is `UTF8("SEM-RUNNER-ASSERTION-V1\\n") || UTF8(JCS(challenge_envelope_transcript))`.

The Runner MUST:
1. Check the expected SEM `key_id` and verify the signature over the challenge-envelope transcript using the pinned SEM Service Identity public key.
2. Independently reconstruct the base transcript from the envelope and the pinned configured authority; JCS-canonicalize it and compare it byte-for-byte with `canonical_transcript`.
3. Independently add `"kind": "challenge"`, JCS-canonicalize the resulting challenge-envelope transcript, and verify the SEM signature over the exact domain-prefixed bytes.
4. Reject if either canonical representation differs, if any envelope field is unexpected, if the purpose differs, or if the challenge is expired/not yet valid beyond the allowed clock-skew policy.
5. Only after successful verification, use the challenge for the requested operation.

Challenge lifetime is 60 seconds. The nonce is 32 random bytes encoded base64url without padding. Each challenge can be consumed once.

### 5.2 Authority binding

`authority` is the SEM-configured canonical authority bound into every transcript, including a non-default port if present, excluding scheme and path (for example `sem.example.net` or `sem.example.net:8443`). The Runner MUST construct transcripts with exactly the authority it pinned locally, and the operator MUST pin the same value on the SEM side (`SEM_RUNNER_PUBLIC_AUTHORITY`). SEM rejects any request whose `Host` header is not byte-identical to its configured authority (`400 AUTHORITY_MISMATCH`), so a correctly pinned client can only produce transcripts the server accepts.

Do not lowercase, strip a port, add a scheme, or apply any other normalization — on either side. The configured value must already be canonical; SEM rejects non-canonical configuration at startup. The accepted canonical grammar is:

- a lowercase A-label DNS name (labels of `a`-`z`, `0`-`9`, `-`; no leading/trailing hyphen; at most 63 bytes per label and 253 bytes total; no trailing dot), or a dotted-decimal IPv4 address (no leading zeros; a host that is all digits or digit-dotted MUST be a valid IPv4 address), or a bracketed RFC 5952 IPv6 address (no zone id, no IPv4-embedded forms);
- optionally followed by `:port` with a decimal port in 1..65535 without leading zeros; ports 80 and 443 are rejected — an authority either carries an explicit non-default port or none at all.

Cross-origin confusion resistance follows from byte-identical matching: `Sem.Example.Net`, `sem.example.net:443`, `sem.example.net.`, `sem.example.net:8080/` and every forwarded-host variant fail. The canonical forms and their negative cases are pinned in the shared conformance fixtures (`tests/protocol/fixtures/runner-identity-v1-fixtures.json`, `authority` block).

### 5.3 Runner proof transcript

For `purpose=authenticate`, the transcript is the following JSON object (all fields required):

```json
{
  "audience": "sem-runner-channel-v1",
  "authority": "sem.example.net",
  "purpose": "authenticate",
  "computer_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002",
  "runner_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0003",
  "key_version": 1,
  "challenge_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0011",
  "nonce": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
  "issued_at": 1795608000,
  "expires_at": 1795608060
}
```

The signature input bytes are:

```text
UTF8("SEM-RUNNER-HTTP-AUTH-V1\n") || UTF8(JCS(transcript))
```

Sign those exact bytes using the currently active Runner Ed25519 private key. The signature is 64 raw bytes encoded as standard Base64 (clients SHOULD emit padded standard Base64).

### 5.4 Submit proof

`POST {SEM_ORIGIN}/internal/runner/v1/auth/verifications`

```json
{
  "message_type": "runner.auth.verify",
  "schema_version": 1,
  "request_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0012",
  "payload": {
    "challenge_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0011",
    "nonce": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    "signature": "<standard-base64-ed25519-signature>"
  }
}
```

The verification request itself is not an idempotent operation. A challenge is single-use; after an unknown outcome, request a new challenge and create a fresh proof. Never retry a consumed challenge expecting it to authenticate again.

Success response:

```json
{
  "computer_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002",
  "runner_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0003",
  "key_version": 1,
  "authenticated_at": "2026-12-04T00:00:00Z",
  "assertion_canonical": "{...exact JCS identity assertion...}",
  "sem_service": {
    "key_id": "sem-identity-example",
    "signature": "<standard-base64-ed25519-signature>"
  }
}
```

The signed assertion transcript is:

```json
{
  "kind": "identity_assertion",
  "audience": "sem-identity-assertion-v1",
  "assertion_id": "<uuid>",
  "computer_id": "<uuid>",
  "runner_id": "<uuid>",
  "key_version": 1,
  "authenticated_at": 1795608000,
  "expires_at": 1795608300
}
```

The SEM signature input is:

```text
UTF8("SEM-RUNNER-ASSERTION-V1\n") || UTF8(JCS(assertion_transcript))
```

The Runner MUST verify the SEM signature, expected audience, identity tuple and expiry. The assertion lifetime is 300 seconds. It is an identity statement only; do not treat it as an access token, bearer credential, execution grant, or authorization to call AI-PM APIs. Do not forward it to arbitrary processes.

> **Verify response extension (§6b):** when a SEM service key rotation notice is open, the verify response additionally carries `sem_key_rotation` (the per-Runner signed notice). Old clients ignore it; clients that implement §6b must verify it exactly as specified there before staging any new SEM public key. Its presence never changes the meaning of the authentication result itself.

## 6. Online Runner key rotation (Runner-initiated)

Key rotation preserves ComputerId and RunnerId. It replaces the active Runner public key and increments key_version exactly by one. The old key is revoked immediately after the transaction commits; there is no overlap period.

Runner-initiated rotation is authorized by TWO independent factors: the old private key's signature over the rotation transcript (verified against the currently stored public key), and a one-time rotation credential issued by SEM (`runner.key.rotation_request`). The credential reuses the enrollment-code mechanism (256-bit CSPRNG random component, SHA-256-only storage, single conditional consumption, TTL) but lives in dedicated storage and is structurally unusable for first enrollment. The public-key switch happens only in the `/keys/rotations` transaction; there is no second switch mechanism.

The full Runner-initiated flow:

1. Generate the replacement key locally (§6.1).
2. Obtain a `key_rotation` challenge (§6.2) and verify SEM's signature on it.
3. `POST /keys/rotation-requests` with the old-key-signed rotation transcript (§6.4). SEM verifies the signature, cross-checks runner_id/current_key_version against its locked state, and returns the one-time credential — shown ONCE.
4. Obtain a fresh `key_rotation` challenge (the first one remains unconsumed but a new one is required for the switch submission).
5. `POST /keys/rotations` with the same request_id, the new public key, a fresh old-key signature, and the credential (§6.5). SEM verifies the signature first (primary authorization), then the credential binding (additional authorization), then performs the atomic switch.
6. On confirmed success, promote the pending private key locally (§6.5).

### 6.1 Generate the replacement key

Generate a fresh Ed25519 keypair locally and persist the new private key in a protected pending-key slot. Do not overwrite/delete the current private key yet. The current key is needed to authorize the rotation.

### 6.2 Obtain a key_rotation challenge

Use §5.1 with `purpose=key_rotation`. Verify the SEM challenge signature exactly as described there.

### 6.3 Rotation transcript

The base transcript fields are identical to §5.3, except `purpose` is `key_rotation`. Add a `rotation` object:

```json
{
  "request_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0020",
  "new_public_key": "<standard-base64-32-byte-public-key>",
  "new_key_version": 2
}
```

The full transcript therefore contains all base fields plus:

```json
{
  "rotation": {
    "request_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0020",
    "new_public_key": "<standard-base64-32-byte-public-key>",
    "new_key_version": 2
  }
}
```

The top-level HTTP envelope `request_id` MUST equal the transcript's `rotation.request_id`. `new_key_version` MUST equal the current version + 1. Sign the complete transcript with the **current/old** private key using the Runner proof domain prefix.

### 6.4 Request the one-time rotation credential

`POST {SEM_ORIGIN}/internal/runner/v1/keys/rotation-requests`

```json
{
  "message_type": "runner.key.rotation_request",
  "schema_version": 1,
  "request_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0020",
  "payload": {
    "computer_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002",
    "challenge_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0021",
    "nonce": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    "runner_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0003",
    "current_key_version": 1,
    "new_public_key": "<standard-base64-32-byte-public-key>",
    "new_key_version": 2,
    "signature": "<old-key-signature>"
  }
}
```

`runner_id` and `current_key_version` are echo fields: the signature transcript already binds them through the challenge envelope, and SEM cross-checks the echoes against its locked state. The envelope `request_id` MUST equal the transcript's `rotation.request_id`; it is also the idempotency anchor and the credential's binding anchor.

Success is HTTP 201 with `rotation_credential` (`<request_id>.<base64url-32B>`), `expires_at` (10 minutes), and `superseded=false`. Re-requesting with the same `request_id` and identical payload returns HTTP 200 with a NEW credential and `superseded=true`; the previous live credential for that request is invalidated (`ROTATION_CREDENTIAL_SUPERSEDED` if later presented). The plaintext credential is shown once; store it with the pending key until the switch commits. If the credential expires (10 minutes) or is lost, re-request with the same `request_id`.

This endpoint never switches a key and never consumes the challenge.

### 6.5 Submit rotation

`POST {SEM_ORIGIN}/internal/runner/v1/keys/rotations`

```json
{
  "message_type": "runner.key.rotation",
  "schema_version": 1,
  "request_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0020",
  "payload": {
    "computer_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002",
    "challenge_id": "0197aaaa-bbbb-7ccc-8ddd-eeeeffff0021",
    "nonce": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    "new_public_key": "<standard-base64-32-byte-public-key>",
    "new_key_version": 2,
    "signature": "<old-key-signature>",
    "rotation_credential": "<request_id>.<base64url-32B>"
  }
}
```

The payload MUST carry the credential issued for this exact `request_id` with the same `new_public_key` and `new_key_version`. SEM order of verification: challenge/nonce, old-key signature (primary authorization, HTTP 401 on failure), then credential binding/one-time/TTL (HTTP 400/409/410 per code), then the atomic switch.

Success is HTTP 201; an identical idempotent replay is HTTP 200. The response contains `request_id`, `computer_id`, `runner_id`, `key_version`, `rotated_at`, and `replay`.

After confirmed success, atomically promote the pending private key to active local key and record the new key_version. Retain the previous key only as long as needed for safe local crash recovery, then securely retire it according to platform capabilities.

**Unknown outcome:** retry the exact same rotation request with the same request_id and identical payload (the same credential is part of that payload). Do not create a second rotation request while the first outcome is unknown. The server supports idempotent recovery for the same request ID and payload. If the response was lost after commit, the old key is already invalid for new challenges; the same request retry is the recovery path.

Concurrent rotation from the same old key version is serialized by SEM. A stale contender receives HTTP 412 `STALE_KEY_VERSION`.

## 6b. SEM Service Key rotation (SEM-initiated)

SEM's service identity key (the Runner-pinned trust anchor) can be rotated without re-enrolling Runners and without changing any ComputerId/RunnerId. SEM signs the rotation notice with the OLD private key; a Runner only ever stages a new SEM public key that the old trusted key has authorized. There is no push channel in V1 (WSS is not implemented; execution/data channels are out of scope), so delivery reuses the existing Runner-to-SEM HTTP channel: an open notice is **pulled** by the Runner inside its next `auth/verifications` response.

Lifecycle:

1. **Stage.** `sem-server admin identity service-key generate --out <staged>` writes a new key file (already implemented; never overwrites an existing identity).
2. **Announce.** `sem-server admin identity service-key-rotation announce --staged-key <staged> --operator <name>` records the notice (`notice_id`, old/new `key_id`, new public key, monotonic `service_key_version`, TTL; one open notice at a time). The server keeps signing everything with the old key; the old key file must not be removed or renamed at this stage.
3. **Deliver (pull).** For each authenticated Runner, SEM instantiates a per-Runner notice — the transcript binds `kind=sem_key_rotation_notice`, `notice_id`, `computer_id`, `runner_id`, old/new `key_id`, `new_public_key`, `service_key_version`, a per-Runner one-time `nonce`, `issued_at`, `expires_at` — signs it with the old SEM key (`SEM-RUNNER-ASSERTION-V1` domain) and includes it as `sem_key_rotation` in the verify response (absent/null when no notice is open). Re-delivery repeats the byte-identical signed notice. SEM audits first delivery as "sent"; pull delivery cannot prove receipt, and that distinction is recorded honestly in the audit detail.
4. **Accept.** The Runner MUST verify: pinned old key_id equality, the Ed25519 signature over the rebuilt transcript, `computer_id`/`runner_id` binding, `service_key_version` strictly greater than any stored/pending version (rollback protection), and `expires_at`. Only then may it atomically persist the new key as PENDING trust (never as active), mark the notice consumed locally, and send a signed ack.
5. **Ack.** `POST /keys/sem-rotation-acks` (`runner.sem_key_rotation.ack`): the Runner signs an `sem_key_rotation_ack` transcript (`SEM-RUNNER-HTTP-AUTH-V1` domain; binds notice, identity, key ids, version, nonce echo, canonical authority) with its CURRENT active private key. SEM verifies against the Runner's stored active public key and records the ack idempotently per (notice, runner). Acks are per-Runner; one Runner's ack never counts for another.
6. **Switch.** After the status command shows every active Runner ACKED (states are `NOT_DELIVERED` / `DELIVERED` / `ACKED` — the first two are explicitly NOT done), restart sem-server with `SEM_SERVICE_KEY_PATH` pointed at the staged file. Runners promote pending to active only when they observe a signature that verifies under the new key (challenge envelopes carry the signer `key_id`); they never promote on receipt alone.
7. **Close.** `identity service-key-rotation close` archives the notice (audited). After close, delivery stops and acks are rejected with `SEM_ROTATION_CLOSED`.

Security boundaries:

- A notice is only trusted after old-key signature verification; a new key never self-certifies (no TOFO/TOFU).
- `service_key_version` is strictly monotonic; stale or replayed notices from earlier rotations are rejected by version.
- An Runner that never receives/accepts the notice stays explicitly pending on the SEM side (`NOT_DELIVERED`/`DELIVERED`); switching the server before every active Runner has acked locks such Runners out (fail-closed, operator-visible), which the status command exists to prevent.
- If SEM restarts on the new key before a Runner accepted, that Runner rejects all newly signed SEM traffic while keeping its pinned key and pending material; recovery is operator-mediated (re-announce a fresh notice with a higher version), never automatic.

## 7. Canonicalization and cryptographic encoding

### 7.1 JCS requirements

Use RFC 8785 JCS, not ordinary JSON serialization, dictionary insertion order, pretty-printed JSON, or language-default formatting.

The current SEM implementation intentionally restricts transcript values to:
- ASCII strings;
- unsigned integer values no greater than `2^53 - 1`;
- booleans only if a future transcript explicitly introduces them (none are used in current V1 signed transcripts);
- no floating-point numbers, nulls, arrays, or arbitrary nested values except the defined `rotation` object.

Object property names are ASCII, so UTF-16 code-unit ordering is equivalent to ASCII byte ordering for this restricted set. JSON escaping must follow JCS exactly. The signed payload is the UTF-8 encoding of the compact canonical JSON string, with no trailing newline.

Implementers MUST NOT assume that serializing the sample JSON with a normal JSON library automatically produces JCS. Use a verified RFC 8785 implementation or implement the restricted profile with cross-language test vectors.

### 7.2 Base64 profiles

| Value | Encoding |
|---|---|
| Enrollment random component | base64url, no padding |
| Challenge nonce | base64url, no padding |
| Public key in JSON | standard Base64, 32 bytes; padded output recommended |
| Ed25519 signature in JSON | standard Base64, 64 bytes; padded output recommended |

Never confuse base64url and standard Base64. Reject decoded values with incorrect byte lengths. Do not normalize or re-encode a signed transcript after signing.

### 7.3 Domain separation

- Runner proof signatures: `SEM-RUNNER-HTTP-AUTH-V1\n`.
- SEM challenge-envelope and identity-assertion signatures: `SEM-RUNNER-ASSERTION-V1\n`.

The prefixes are literal UTF-8 bytes including the final LF byte. Do not include quotes or a CRLF. A signature from one domain MUST NOT be accepted in the other domain.

## 8. Errors, retries and idempotency

All protocol errors use the SEM `ProtocolErrorEnvelope` shape:

```json
{
  "message_id": null,
  "in_reply_to": null,
  "error": {
    "code": "CODE_ALREADY_CONSUMED",
    "class": "conflict",
    "retryable": false,
    "retry_after_ms": null,
    "detail": "enrollment code already consumed",
    "execution_id": null,
    "expected_sequence": null,
    "binding_epoch": null
  }
}
```

Clients MUST branch on HTTP status and `error.code`, not human-readable `detail`. Treat unknown error codes as non-retryable unless a future protocol revision explicitly defines otherwise.

| HTTP | Example codes | Client behavior |
|---|---|---|
| 200 | idempotent replay | Treat as success; verify returned identity matches persisted request |
| 201 | enrollment/rotation committed | Persist result atomically |
| 400 | `PAYLOAD_INVALID`, `VERSION_UNSUPPORTED`, `CODE_MALFORMED`, `KEY_INVALID`, `ALGORITHM_UNSUPPORTED`, `METADATA_TOO_LARGE`, `CHALLENGE_PURPOSE_MISMATCH`, `AUTHORITY_MISMATCH` | Fix request; do not retry unchanged |
| 401 | `SIGNATURE_INVALID` | Stop; investigate key, transcript, authority or clock; do not loop |
| 403 | `TRUSTED_INGRESS_REQUIRED` (also 503 for some gate modes) | Back off; the trusted-ingress gate is fail-closed |
| 404 | `CODE_UNKNOWN`, `COMPUTER_UNKNOWN`, `RUNNER_UNKNOWN`, `CHALLENGE_UNKNOWN` | Stop and require operator reconciliation |
| 409 | `CODE_REVOKED`, `CODE_ALREADY_CONSUMED`, `COMPUTER_ALREADY_HAS_RUNNER`, `COMPUTER_RETIRED`, `RUNNER_NOT_ACTIVE`, `PAYLOAD_CONFLICT`, `CHALLENGE_ALREADY_USED` | Do not retry with a new identity automatically |
| 410 | `CODE_EXPIRED`, `CHALLENGE_EXPIRED` | Enrollment requires a newly issued code; auth requires a fresh challenge |
| 412 | `STALE_KEY_VERSION` | Reload current registration state and require controlled reconciliation |
| 400 | `ROTATION_CREDENTIAL_INVALID` | The credential is unknown, malformed, or not bound to this request/payload; do not retry unchanged |
| 410 | `ROTATION_CREDENTIAL_EXPIRED` | Re-request a credential with the same request_id (§6.4) |
| 409 | `ROTATION_CREDENTIAL_CONSUMED` | The credential was already consumed; treat the rotation outcome as unknown and reconcile with the same request_id |
| 409 | `ROTATION_CREDENTIAL_SUPERSEDED` | A re-issued credential replaced this one; use the newest credential for the request |
| 404 | `SEM_ROTATION_UNKNOWN` | Notice unknown or never delivered to this Runner; do not guess |
| 410 | `SEM_ROTATION_EXPIRED` | Notice expired; await a fresh notice with a higher service_key_version |
| 409 | `SEM_ROTATION_CLOSED` | Notice closed by the operator; no further acks are accepted |
| 503 | `RUNNER_CHANNEL_DISABLED`, `AUTHORITY_NOT_CONFIGURED` | Back off; fail-closed channel/authority gate; do not downgrade to HTTP |
| 500 | `INTERNAL_STORAGE_FAILED` | Treat outcome as potentially unknown for mutating requests; retry only with same idempotency anchor where defined |

The exhaustive set is the 27 runner-channel codes in the Rust `error_codes` module; the
contract validator (`scripts/validate_sem_runner_authority.py`) cross-checks it against
the OpenAPI `ProtocolError` list, the negative fixtures and this document, so the four
artifacts cannot drift apart silently.

Idempotency rules:
- Enrollment redeem: same `request_id` + same semantic payload returns original outcome; same ID + different payload is `409 PAYLOAD_CONFLICT`.
- Enrollment redeem failure with `COMPUTER_ALREADY_HAS_RUNNER` is a deterministic constraint failure: nothing commits and the code is not consumed. A later revocation invalidates all then-outstanding codes for that Computer; re-enrollment requires a fresh code issued after revocation and a new enrollment request ID/keypair. The failed old request is not repurposed.
- Key rotation: same `request_id` + same semantic payload (including the same `rotation_credential`) returns original outcome; same ID + different payload is `409 PAYLOAD_CONFLICT`.
- Rotation credential request: same `request_id` + same payload re-issues a fresh credential and supersedes the previous live one (`superseded=true`); the superseded credential is permanently unusable.
- Challenge issuance: no client idempotency guarantee; request a new challenge if response is lost.
- Proof verification: challenge is single-use; on unknown outcome request a new challenge.
- Never retry a mutation using a new request ID merely because the response timed out.

## 9. Local Runner state and restart behavior

A Runner installation must durably maintain at least:
- SEM origin and expected SEM Service Identity trust material;
- ComputerId and RunnerId;
- active key version;
- active private key;
- any pending key and rotation request ID/payload needed to resolve an in-flight rotation;
- enrollment request ID/payload until its outcome is resolved;
- non-secret protocol/client version metadata.

The local registration record must be updated atomically. A crash must not leave the Runner believing a new key is active before SEM commits it, or discard the old key before the rotation outcome is known.

Do not store enrollment codes after successful redemption. Do not store challenge nonces longer than required to complete the one operation. Do not store identity assertions as long-lived credentials.

On startup, the Runner should load its local identity and perform challenge-response authentication before declaring itself authenticated to any future SEM execution channel. V1 does not define the execution channel itself.

A registration that SEM reports as not active — `404 RUNNER_UNKNOWN` or `409 RUNNER_NOT_ACTIVE` for the persisted identity on the authentication path, or `409 COMPUTER_RETIRED` — must move the client into a fail-closed blocked state: stop identity-dependent operation, preserve all local key material (never self-destruct, never regenerate), surface an operator-visible status, and require operator intervention. Do not attempt automatic re-enrollment, automatic identity reset, or key regeneration in response; re-enrollment after revocation is always operator-mediated (§4.4). Transport failures and disconnects never imply revocation; only the server-reported codes above do.

## 10. Security invariants

Both Linux and Windows implementations MUST preserve all of the following:

1. Runner private keys are generated locally and never leave the host.
2. SEM Service Identity trust is provisioned independently; never trust a key first learned from the response it is meant to authenticate.
3. TLS certificate validation is mandatory; no insecure fallback or cross-origin redirect.
4. Enrollment codes and signatures are never logged.
5. Every signed transcript includes the SEM-configured canonical authority and all challenge identity/version/time fields; the request `Host` header must match that authority byte-for-byte or the request is rejected before any business logic.
6. A challenge is used once and expires after 60 seconds.
7. Proofs are signed only by the active key version.
8. A successful identity assertion is not an authorization token.
9. Key rotation is authorized by the old key and increments the key version by exactly one.
10. ComputerId and RunnerId remain stable across key rotation.
11. Unknown outcomes are reconciled using the same idempotency anchor; do not create replacement identities speculatively.
12. Loss or compromise of a private key is never repaired anonymously or automatically. The sole supported V1 identity-loss path is administrator-controlled SEM-side revocation followed by re-enrollment with a newly issued one-time code for the same ComputerId (§4.4). The pre-R6 `recover-key` command is deprecated and is not a supported V1 identity-loss path. Recommended: remove/disable it from the SEM CLI/application surface before `runner revoke` is enabled; this removal remains subject to owner decision in the lifecycle design's IDL-OD-08. If retained, it must receive a separate idempotency/locking design and independent review and must not be presented as a V1 fallback. The Runner never self-repairs, self-revokes, or re-enrolls on its own initiative, and no Runner-facing recovery/revocation HTTP endpoint exists.
13. Identity recovery does not prove a previously running process has terminated or been isolated. The Runner must not infer execution release from identity/key recovery.
14. Runner-initiated key rotation requires BOTH the old-key signature and a valid one-time rotation credential; the credential cannot be used for first enrollment, for another Runner, or twice.
15. A new SEM service public key is trusted only after the OLD pinned SEM key signed its rotation notice; it is staged as pending and promoted only on a signature that verifies under the new key. Never trust a key merely because it was received.
16. SEM rotation notices are per-Runner (bound to computer_id, runner_id and a per-Runner nonce), single-consumption on the client, and protected against rollback by the strictly monotonic service_key_version.
17. A Runner that has not acked the open notice is explicitly in the not-updated state on the SEM side; SEM switching its signing key before all active Runners acked is an operator error the status command is required to expose.

## 11. Platform implementation guidance

### 11.1 Linux Runner (Rust)

- Use a maintained Ed25519 implementation and a verified RFC 8785 JCS implementation/profile.
- Persist private-key material in a file readable only by the Runner service account (normally mode `0600`), or an approved OS secret store.
- Create files with restrictive permissions at creation time; do not create broadly and chmod later.
- Use atomic replacement and fsync discipline for registration/key-state updates.
- Ensure service logs, tracing, panic output and diagnostics redact enrollment codes, private key bytes, signatures and nonces where applicable.
- Use a TLS client with certificate and hostname verification enabled by default.

### 11.2 Windows Desktop Agent (C#)

- Use a maintained Ed25519 implementation with test vectors shared with the Rust client.
- Protect private keys using Windows DPAPI or an appropriately ACL-restricted per-user/per-machine secret store. Do not store private keys in plaintext JSON beside ordinary settings.
- The Desktop Agent starts in the logged-in user's session and may run from the system tray, but its UI lifecycle does not alter this protocol's ComputerId/RunnerId identity semantics.
- Ensure key rotation survives process restart and Windows update/reboot without losing the old key before SEM confirms the switch.
- Use .NET HTTPS defaults with certificate validation enabled; never install a permissive validation callback.

### 11.3 Automatic and manual supervision modes

Automatic/manual supervision mode is a Runner execution policy, not an identity property. Switching modes MUST NOT:
- create a new ComputerId;
- create a new RunnerId;
- rotate the identity key automatically;
- change SEM identity authentication semantics.

## 12. Cross-platform conformance and acceptance

Linux and Windows clients must share the same protocol conformance suite. At minimum:

### Wire and lifecycle
- [ ] Both clients serialize all four request envelopes exactly as specified.
- [ ] Both clients parse success and error responses without relying on field order.
- [ ] Both clients reject unknown schema versions and malformed UUID/base64/key/signature lengths.
- [ ] Both clients successfully enroll with a real SEM instance and persist the returned IDs.
- [ ] Both clients authenticate after process restart using the persisted key.
- [ ] Both clients reject wrong ComputerId, wrong RunnerId, wrong key version, wrong purpose, expired challenge and replayed challenge.
- [ ] Both clients rotate key K1→K2, restart, and authenticate using K2; K1 is rejected.
- [ ] Both clients resolve lost enrollment/rotation responses using the same request ID and exact payload.
- [ ] Both clients preserve registration identity when switching automatic/manual supervision modes.
- [ ] After SEM-side revocation, both clients fail closed on authentication attempts (`RUNNER_UNKNOWN`/`RUNNER_NOT_ACTIVE`), preserve local key material, surface an operator-visible blocked state, and do not auto re-enroll (§4.4, §9).
- [ ] Both clients complete a revocation → invalidation of all pre-existing unconsumed codes → fresh post-revocation code → redeem cycle on the same ComputerId and end with a new RunnerId at `key_version 1`; the old RunnerId can no longer authenticate; stale pre-revocation codes cannot enroll; no execution state changes anywhere in the cycle.
- [ ] SEM CLI revoke requires the exact expected RunnerId; a lost-output retry after a later re-enrollment replays the original receipt and cannot revoke the newer RunnerId.

### Cryptography and canonicalization
- [ ] Shared fixture proves byte-identical JCS output in Rust and C#.
- [ ] Shared fixture proves byte-identical Runner proof signed bytes.
- [ ] Shared fixture proves SEM challenge-envelope signature verification.
- [ ] Shared fixture proves SEM identity-assertion signature verification.
- [ ] Negative fixtures cover altered authority, nonce, purpose, identity IDs, key version, timestamps, rotation request ID and new public key. Server side is done: the shared fixture `authority` block pins the canonical grammar (valid/invalid vectors) and the authority/ingress gates have negative-path integration tests (`runner_identity_authority.rs`); client-side conformance stays open until the clients consume the same fixtures.
- [ ] Both clients reject unknown SEM key IDs and invalid SEM signatures.
- [ ] Both clients reject invalid TLS certificates and cross-origin redirects.

### Operational security
- [ ] Secrets do not appear in logs, crash reports, command-line arguments or telemetry.
- [ ] Private key permissions/protection are verified on Linux and Windows.
- [ ] Local state writes are crash-safe and rotation is recoverable after interruption.
- [ ] No client treats an identity assertion as a business authorization grant.
- [ ] No client treats key recovery or network disconnect as proof of process exit.

**Crypto vectors are now proposed in SEM PR #12**: [Runner Identity V1 crypto fixture](https://github.com/luqizheng/smark-sem/blob/feat/runner-identity-cross-language-vectors/tests/protocol/fixtures/runner-identity-crypto-v1.json) and [provenance](https://github.com/luqizheng/smark-sem/blob/feat/runner-identity-cross-language-vectors/tests/protocol/fixtures/PROVENANCE-runner-identity-crypto-v1.md). They cover Runner authenticate, Runner key rotation, SEM challenge envelopes for both purposes, and SEM identity assertions, with fixed TEST-ONLY seeds, public keys, exact canonical UTF-8 strings, domain prefixes and real Ed25519 signatures. PR #12 is stacked on PR #10 and remains Draft/pending CI; treat the fixture as the shared implementation target, but do not mark protocol freeze complete until the stacked change is validated and incorporated into the agreed SEM baseline. Both clients must consume the same checked-in fixture. Do not independently generate expected values in each client.

## 13. Explicitly out of scope

This protocol does not define:
- persistent WSS or other long-lived execution transport;
- dispatch, execution slot reservation, binding epochs or delivery IDs;
- process launch, supervision, termination, exit evidence or resource telemetry;
- task context, Task/Run state, MCP credentials or business authorization;
- Runner loss/recovery workflow that proves host/process isolation;
- remote SEM administrator authentication;
- SEM Service Identity Key rotation wire protocol;
- multi-Runner-per-Computer registration.

These require separate contracts. Do not extend this identity API with ad hoc execution endpoints.

## 14. Formal review status

The protocol has undergone an initial repository-level consistency and security design review. The review artifacts are:

- [Protocol review and findings](review/RUNNER-IDENTITY-PROTOCOL-REVIEW.md)
- [Security review and remediation plan](review/RUNNER-IDENTITY-SECURITY-REVIEW.md)
- [Cross-platform conformance test plan](review/RUNNER-IDENTITY-CONFORMANCE-TEST-PLAN.md)

**Review decision: not approved for protocol freeze.** P1 findings include exact replay timestamps, TLS ingress bypass controls, process/host isolation evidence for execution recovery (which identity revocation does not provide), and authenticated SEM Service Identity key provisioning. The misleading Rust DTO comment was corrected in PR #10 commit `1ea052f9c2f742eeb53263876680ee8b745d7088`; CI for that updated branch is pending. P2 findings include challenge abuse/retention controls, canonical authority policy, service-key file permissions/ACLs, complete rotation idempotency fingerprinting, audit immutability, and enrollment-body secret redaction.

The initial review also found one invalid proposed signature in the PR #12 key-rotation challenge vector. The fixture signature was corrected in PR #12 commit `774413d3561dd14a93514c7f5dabc5bb75da1563` and independently verified against its fixed TEST-ONLY key and canonical transcript. SEM CI and Rust conformance test confirmation are still required.

Linux and Windows may build local feature-flagged prototypes and fixture harnesses. They must not treat this draft as frozen, enable production enrollment/authentication, or infer execution authorization from identity assertions. Protocol freeze requires closure of all P1 findings, disposition of P2 findings, cross-platform conformance, and independent security sign-off.

## 15. Open items before V1 is frozen

1. Validate and incorporate the deterministic cross-language cryptographic vectors proposed in [SEM PR #12](https://github.com/luqizheng/smark-sem/pull/12). (Note: PR #12 is a sibling branch; it is not contained in the #14-#18 remediation stack.)
2. RESOLVED (2026-12-04): canonical Host authority is a configured, byte-identical boundary (§3.1.1, §5.2); SEM applies no normalization and no ingress rule is involved. Transport/TLS deployment itself is deferred until after SEM 2.0 (owner decision, `AGENTS.md` rule 2).
3. Challenge issuance rate limiting: deferred to SEM 2.0 (owner decision; no rate-limit code, migration or quota in V1). Expired-challenge retention: V1 keeps expired rows indefinitely; they are already unusable (any use fails closed as `CHALLENGE_EXPIRED`/`CHALLENGE_UNKNOWN`), so cleanup is a capacity concern, not a correctness one — recommend an `expires_at`-indexed sweeper with a grace period for SEM 2.0.
4. Independent security review findings and remediation are tracked in PR #13 (`docs/protocol/review/`); the R2 remediation stack (PRs #14-#18) addresses IR-01..IR-05 as recorded there. Remaining open P1s must not be declared closed by implementers.
5. RESOLVED (2026-12-04): `sem-server admin identity service-key show` exports `key_id`/public key/SHA-256 fingerprint; first-deploy, redeploy and rotation-design procedures are documented in `docs/integration/runner-identity-trust-bootstrap-runbook.md`; `SEM_SERVICE_KEY_MUST_EXIST=true` guards redeployments.
6. Reconcile this document with the final OpenAPI/JSON Schema after protocol review; kept in lockstep by `scripts/validate_sem_runner_authority.py` (Rust codes <-> OpenAPI <-> fixtures <-> this guide).

Until these items are closed, this remains a draft integration contract. Runner implementations may build behind a feature flag, but must not enable unattended production enrollment/authentication based solely on this draft.
