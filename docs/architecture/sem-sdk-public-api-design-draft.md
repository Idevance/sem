# D-12 — SEM Rust SDK Public API Design (Draft)

- Status: **DRAFT / ARCHITECTURE REVIEW — NOT IMPLEMENTATION-AUTHORIZING**
- Owner: `cognivance-sem`
- Consumer: `ai-pm`
- Protocol baseline reviewed: SEM PR #5 head `813a0657c05c9a15c4d05103c3cd5b468fc487fb` (Draft, not ratified; contract CI #502 passed; includes the current D-04 WSS evidence and ACK contract). Platform HTTP/OpenAPI operations used by this SDK remain unchanged from the PR #3 signed-response baseline.
- Consumer source baseline: Cognivance `master` manifests/lockfile; Cognivance PR #9 design-doc head `ecfc6eaaa7a76fe52282946615f1182d629fdd4a` (Draft only, not runtime source)
- Companion: [SEM SDK source compatibility audit](./sem-sdk-source-compatibility-audit.md)
- Protocol source: [Platform–SEM execution message protocol](https://github.com/luqizheng/smark-sem/blob/docs/sem-d05-lifecycle-crash-consistency/docs/protocol/PLATFORM-SEM-EXECUTION-MESSAGE-PROTOCOL-DRAFT.md)
- OpenAPI source: [Platform–SEM OpenAPI draft](https://github.com/luqizheng/smark-sem/blob/docs/sem-d05-lifecycle-crash-consistency/docs/protocol/openapi/platform-sem-v1-draft.yaml)

This document proposes the first public SDK surface. It does not ratify D-04, freeze wire schemas, authorize implementation, or authorize merging PR #1/#3/#4/#9.

## 1. V1 scope

The SDK is the supported Rust client for Cognivance → SEM. It exposes only the Platform-owned operations currently defined by the D-04 OpenAPI draft:

| SDK operation | HTTP operation | Meaning |
|---|---|---|
| `submit_execution` | `POST /internal/sem/v1/executions` | Durably submit an opaque execution request |
| `get_execution` | `GET /internal/sem/v1/executions/{execution_id}` | Read/reconcile SEM infrastructure state |
| `request_release` | `POST /internal/sem/v1/executions/{execution_id}/release` | Persist a binding-fenced release intent |

No V1 SDK API may:
- create or mutate Cognivance Task/Run/Requirement/Approval state;
- read/write Cognivance Outbox or PostgreSQL;
- schedule durable retries or decide business retry eligibility;
- select or control a Runner directly;
- launch/stop a Harness process directly;
- host the SEM→Cognivance callback endpoint or own Cognivance Inbox transactions;
- redeem Harness delegated MCP credentials (that is a separate Runner Broker ↔ Cognivance contract).

The SDK sends the opaque prompt as supplied. It must not parse or reinterpret prompt content.

## 2. Package and crate placement

Proposed names:
- workspace crate: `sem-sdk`;
- published Cargo package: `cognivance-sem-sdk`;
- canonical protocol model crate: existing `sem-protocol`.

Target dependency direction:

```text
sem-server ─────┐
                ├──> sem-protocol
sem-sdk ────────┘

ai-pm pm-infrastructure ──> cognivance-sem-sdk
ai-pm pm-application     ──> Cognivance-owned SEM port (no SEM HTTP types)
ai-pm worker             ──> Cognivance Outbox use case/scheduler
```

The SDK may depend on `sem-protocol`, HTTP/TLS, serialization and cryptographic support. It must not depend on `sem-server`, `sem-infrastructure`, SEM database adapters, or Cognivance crates. The server and SDK must not maintain duplicate wire models.

The published package name, workspace crate name and package ownership remain proposed until the workspace integration PR and release pipeline are reviewed.

## 3. Proposed public API shape

Illustrative Rust API (names and exact field types remain subject to the canonical schemas):

```rust
pub struct SemClient { /* private transport and protocol state */ }

pub struct SemClientConfig {
    pub base_url: Url,
    pub transport_security: TransportSecurityConfig,
    pub request_signer: Arc<dyn HttpMessageSigner>,
    pub response_verifier: Arc<dyn HttpMessageVerifier>,
    pub peer_key_resolver: Arc<dyn PeerKeyResolver>,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
}

impl SemClient {
    pub fn new(config: SemClientConfig) -> Result<Self, SemSdkConfigError>;

    pub async fn submit_execution(
        &self,
        request: SubmitExecutionRequest,
    ) -> Result<ExecutionAcceptance, SemSdkError>;

    pub async fn get_execution(
        &self,
        request: GetExecutionRequest,
    ) -> Result<ExecutionRead, SemSdkError>;

    pub async fn request_release(
        &self,
        request: ReleaseExecutionRequest,
    ) -> Result<ReleaseAcceptance, SemSdkError>;
}
```

The public API must be async but must not create, own, or shut down a Tokio runtime. The embedding application owns runtime lifecycle. The SDK must not spawn background workers.

### 3.1 Submit request

The request type carries the canonical D-04 fields:
- caller-supplied stable `request_id` / idempotency key;
- caller-supplied `message_id`;
- `correlation_id` where available;
- `execution_id`;
- opaque prompt content type and body;
- Harness profile;
- infrastructure-only Runner requirements, including capabilities and supervision mode.

The SDK must serialize the canonical envelope and set the `Idempotency-Key` and `X-SEM-Message-Id` headers to the exact corresponding envelope values. It must reject local header/envelope disagreement rather than send it.

The SDK must not generate a new request_id after an ambiguous result. A retry by Cognivance must preserve the exact request identity and semantic body.

### 3.2 Read/reconciliation request

The public method takes a typed request so the caller supplies both required protocol identities instead of the SDK inventing them:

```rust
pub struct GetExecutionRequest {
    pub execution_id: ExecutionId,
    pub message_id: MessageId,
    pub request_id: RequestId,
    pub condition: Option<ExecutionReadCondition>,
}
```

`message_id` and `request_id` are generated by the Cognivance Outbox/use-case caller for this read operation. The SDK maps them to `X-SEM-Message-Id` and `Idempotency-Key` and verifies that the signed `X-SEM-Request-Id` response correlation equals `request_id`. A conditional retry/reconciliation must preserve the request identity and exact `If-None-Match` value for that operation.

`get_execution` returns only SEM infrastructure state and associated infrastructure identifiers/observations defined by the canonical snapshot schema. It never returns an Cognivance Task status or business outcome.

The GET request carries caller-generated `message_id` and `request_id` (the `Idempotency-Key`) just like other Platform→SEM operations. The signed response correlation header `X-SEM-Request-Id` MUST echo `request_id`, never `message_id`.

The optional read condition represents the HTTP `If-None-Match` validator. The result must distinguish:
- `Modified(snapshot, etag)` for HTTP 200;
- `NotModified { etag }` for HTTP 304.

The current OpenAPI draft requires an ETag response header on both 200 and 304. The 200 snapshot response signature covers the exact ETag after `X-SEM-Request-Id` and before `Content-Type`. The 304 response signature covers the exact ETag and the originating `If-None-Match` request header. Both responses are also bound to the exact originating method, authority, path and request Content-Digest.

The SDK MUST verify the complete response signature and request-context association before exposing the snapshot or ETag. It MUST NOT cache an ETag or use it in a subsequent `If-None-Match` request before verification. ETag values are opaque and must be preserved exactly; do not normalize or reconstruct them.

A 404 means the execution identifier is unknown to SEM; it must not be silently translated into an empty/queued execution. The current OpenAPI draft defines a signed structured 404 for an authenticated request context. The D-04 candidate now separates authenticated signed application errors from unsigned pre-authentication 401/early-413 responses; see the D-04 bilateral addendum §18. The SDK must never treat an unsigned pre-authentication body or correlation value as authenticated protocol evidence.

### 3.3 Release request

The release request carries:
- `execution_id`;
- caller-supplied stable `request_id` / idempotency key and `message_id`;
- `release_id`;
- `expected_binding_epoch`;
- the protocol-defined stop policy.

A stale binding epoch (HTTP 412 in the current OpenAPI draft) is a typed fencing conflict, not a transient retry. The SDK must never retry it with a modified epoch. Cognivance must reconcile current infrastructure state and make a new business decision before issuing a new request.

The SDK must ensure the path execution_id and body execution_id are identical.

## 4. Identity and signing

The Platform↔SEM protocol uses service-owned Ed25519 HTTP Message Signatures (RFC 9421) and Content-Digest (RFC 9530), independent of TLS and Runner identity.

The SDK must:
- sign every request using the Cognivance service signing identity;
- verify every authenticated SEM response before exposing its status/body as trusted;
- recognize the explicitly unsigned pre-authentication response class, expose it only as `UnverifiedPreAuthentication`, and never trust its body or correlation values;
- cover exactly the components frozen by the D-04 bilateral profile;
- enforce created/expires/nonce and key-id policy;
- reject unknown, expired, revoked or mismatched peer keys;
- fail closed on missing or invalid signatures/digests;
- never offer `insecure`, `verify=false`, unsigned fallback or production signature bypass.

The API should accept signer/verifier/key-resolver abstractions so the consumer can bind keys to its existing secret-management mechanism. Whether the production implementation uses a built-in Ed25519 provider or a consumer-supplied provider must be decided after D-04 closes. Do not expose raw private-key bytes in Debug output, errors, logs or serialized config.

TLS server identity validation is additional to HTTP message signing:
- support enterprise CA trust;
- support explicitly provisioned self-signed certificate/public-key pins;
- validate hostname/identity and certificate validity;
- prove CA trust and explicit pin matching separately;
- no downgrade from HTTPS to HTTP after a TLS failure.

The current Cognivance reqwest/native-tls dependency is a compatibility candidate, not evidence that pinning is already implemented. The chosen transport implementation must pass the TLS acceptance suite before API ratification.

## 5. Error contract

The public error model must preserve uncertainty and protocol meaning. Proposed categories:

| Error | Meaning | Caller action |
|---|---|---|
| `Configuration` | Invalid local URL, trust or signer configuration | Fix configuration; do not send |
| `Authentication` | A verified, authenticated protocol response reports a request/key authentication failure (where applicable) | Security/configuration investigation |
| `UnverifiedPreAuthentication` | Unsigned 401/early 413 or another response received before a trustworthy signed response context exists | Preserve status and transport trust metadata; do not trust body/correlation or treat it as a signed definitive outcome; reconcile mutating operations with the same idempotency identity |
| `Protocol` | Invalid schema, unsupported version, invalid response/signature | Fail closed; investigate compatibility |
| `Validation` | Request violates a protocol invariant | Correct request; do not retry unchanged |
| `IdempotencyConflict` | Same idempotency key reused with different semantic body | Stop; reconcile caller state |
| `FencingConflict` | Expected binding epoch is stale | Reconcile; never blindly retry |
| `NotFound` | Execution unknown to SEM | Reconcile with Cognivance business record |
| `RateLimited` | Authenticated signed 429 with valid Retry-After | Honor bounded Retry-After; preserve request identity |
| `TransientService` | Authenticated signed retryable 5xx/service outcome | Caller-owned retry policy may retry same operation |
| `Transport` | Connection failed before request transmission is known | Preserve transport stage where known |
| `OutcomeUnknown` | Request may have reached SEM, but no authenticated definitive response was received | Reconcile using same request identity; never create a new attempt automatically |

The SDK must distinguish a definitive rejection from an ambiguous outcome. It must not collapse timeout, connection reset after write, malformed response or invalid response signature into a definitive failure.

## 6. Retry and idempotency

Default SDK behavior: **no automatic operation retry**. This keeps durable scheduling, backoff, attempt accounting and reconciliation with the Cognivance Outbox worker.

An optional bounded per-call retry helper may be considered later, but only if:
- the response/error is explicitly classified safe to retry;
- the same message_id, request_id/idempotency key and exact semantic body are reused;
- no new execution_id or business attempt is generated;
- retry count/deadline is bounded and caller-controlled;
- ambiguous outcomes are returned to the caller for reconciliation rather than hidden.

For authenticated 429, preserve and validate Retry-After. For authenticated 5xx, follow the signed protocol retryability classification. Unsigned pre-authentication responses (401/early 413) are surfaced as UnverifiedPreAuthentication, not trusted as signed protocol outcomes; mutating calls must retain the same idempotency identity and reconcile before any new operation. Never retry 412 fencing conflicts, 409 idempotency conflicts, authentication failures, schema failures or other definitive signed protocol rejections.

## 7. Callback boundary

The SDK does not expose a callback server or callback database adapter.

SEM owns:
- canonical SEM event types and schemas;
- event production, durable event identity and at-least-once delivery;
- protocol fixtures for SEM-produced events.

Cognivance owns:
- callback route and service authentication;
- signature/freshness/replay verification on ingress;
- mapping execution_id to the exact Cognivance Run/attempt;
- durable Inbox deduplication and per-execution sequence cursor;
- atomic Inbox + infrastructure Run observation + cursor transaction;
- ACK only after commit, and its retry/dead-letter policy.

The SDK may re-export transport-neutral event models from `sem-protocol` if that does not couple Cognivance to SEM server implementation. Sharing signature-verification code is not assumed; decide only after D-04 closes and the two sides prove identical verification semantics.

## 8. Versioning and distribution

Proposed:
- SDK package major version maps to Platform–SEM API major version.
- SDK minor versions may add backward-compatible methods/types only when the wire contract permits them.
- Breaking wire or public API changes require a major version.
- Cognivance pins an exact SDK version in Cargo.toml/Cargo.lock; no floating branch dependency.
- Internal Kellnr is the leading V1 distribution candidate because Cognivance already consumes internal Rust packages there. SEM CI publish/read access, immutable version policy, credentials and rollback must be verified before selecting it.
- Every SDK release must publish versioned protocol/schema compatibility metadata and run bilateral consumer compilation/contract tests.
- No public crates.io publication is required for the internal-only V1 deployment.

## 9. Acceptance criteria before API ratification

1. Canonical D-04 OpenAPI and JSON Schemas are ratified and the three methods map one-to-one to them.
2. Request/header/envelope identity equality is tested.
3. RFC 9421 request signing and signed-response verification interoperate across independent implementations.
4. RFC 9530 digest calculation and covered-component canonicalization are tested.
5. Replay nonce store semantics and key rotation/revocation are closed bilaterally.
6. Enterprise CA and explicit pinning both pass positive, negative, expiry and hostname tests.
7. Invalid/missing signatures and TLS trust failures fail closed.
8. Ambiguous timeout is distinguishable from definitive rejection.
9. Idempotent replay returns the same durable disposition; changed body conflicts.
10. 412 stale epoch is typed and never automatically retried.
11. 200/304 conditional reads verify signed ETag and request-context binding; tampered ETag/If-None-Match reject; authenticated 404 is a signed structured response.
12. Every authenticated application error (400/404/409/412/422/429/500) is signature-verified and bound to the originating request context; 401/early 413 are treated as unverified pre-authentication responses with no trusted correlation IDs.
13. No automatic durable retry, Outbox access, DB access, Task transition or callback server exists in SDK.
14. Cognivance compiles against the published immutable SDK version in bilateral CI.
15. SEM CI verifies public API compatibility and package publication provenance.
16. SDK docs include supported Rust/MSRV, runtime, TLS, registry and upgrade policy.

## 10. Blocking open decisions

- D-04 exact request/response/event schema and signature profile ratification, deterministic signed error vectors for all authenticated response classes, freshness/replay policy and live middleware proof.
- Final signer/verifier/key-resolver interfaces and crypto implementation ownership.
- Whether reqwest 0.12/native-tls can meet explicit pinning requirements safely.
- SEM CI access to internal Kellnr and immutable publish permissions.
- Exact SDK and protocol crate/package names.
- Exact public Rust type names, constructors, builder/config ergonomics and error source chain.
- Cognivance application port and infrastructure adapter placement, confirmed against current source.
- Bilateral CI mechanism and compatibility support window.

**Disposition: proposed public API contract is now detailed enough for bilateral review, but remains Draft / Changes Required until the blockers and acceptance criteria close. No SDK implementation is authorized by this document.**


## 11. Normative blockers — review clarification (2026-11-25)

The following are hard blockers to API ratification, not optional post-ratification implementation polish:

1. **D-04 HTTP authentication and signed responses:** freeze request and response covered components for every operation, response correlation fields, key identifiers and trust lookup, created/expires/nonce validation, replay retention, key rotation/overlap/revocation, and callback ACK signing. The independent D-04 review still marks P0-01/P0-05 open. TLS is not a substitute because restricted-internal HTTP is a supported transport.
2. **Conditional GET 304:** the candidate contract now requires ETag on both 200 and 304; 200 signs ETag, and 304 signs ETag plus the originating `If-None-Match` request header. Positive/negative vectors exist. Remaining blocker is ratification and live HTTP/client-cache behavior proof, not an unspecified ETag field.
3. **Transport proof:** Tokio 1 + reqwest 0.12/native-tls remains a candidate. No integrated SEM workspace dependency resolution or certificate/public-key pin proof has run. Enterprise CA, explicit pin match, hostname mismatch, expiry, rotation and fail-closed tests are separate acceptance cases.
4. **Distribution proof:** Kellnr is only a candidate. No SEM CI publish/read permission, immutable publication, credential handling or rollback proof exists.
5. **Consumer proof:** no published immutable SDK has been consumed by Cognivance; no bilateral compile or fixture test exists.

## 12. SDK-to-wire traceability matrix (draft mapping)

This matrix maps the proposed API to the current D-04 candidate. It is intentionally marked provisional: acceptance-case identifiers must be reconciled against the final D-04 matrix before ratification.

| SDK method | OpenAPI operation | Request / response model | Required headers / identity | Status and typed outcome | D-04 evidence required |
|---|---|---|---|---|---|
| `submit_execution` | `submitExecutionRequest` — `POST /internal/sem/v1/executions` | `ExecutionRequestedEnvelope` → `ExecutionAcceptanceEnvelope` | `Signature`, `Signature-Input`, `Content-Digest`, `Idempotency-Key == request_id`, `X-SEM-Message-Id == message_id`; authenticated responses use `X-SEM-Request-Id == Idempotency-Key` | 202 accepted/duplicate; authenticated signed 400 validation, 409 idempotency conflict, 422 invariant, 429 rate limit, 500 service failure; unsigned pre-auth 401/early 413 → `UnverifiedPreAuthentication`; ambiguous transport/signature result → `OutcomeUnknown` | D-04 request signature/digest/replay; request identity equality; signed error coverage/correlation; unsigned pre-auth no-ID behavior; same-key duplicate; changed-body conflict; signed 429 Retry-After |
| `get_execution` | `getExecutionInfrastructureState` — `GET /internal/sem/v1/executions/{execution_id}` | 200 `ExecutionSnapshotEnvelope`; 304 no body; 404 structured error | Request: `X-SEM-Message-Id == message_id`, `Idempotency-Key == request_id`, optional `If-None-Match`; authenticated response: `X-SEM-Request-Id == Idempotency-Key`, signed `ETag` on 200/304 | 200 → `Modified(snapshot, etag)`; 304 → `NotModified { etag }`; authenticated signed 404 → `NotFound`; unsigned pre-auth 401 → `UnverifiedPreAuthentication`; signed 500 or unverified transport failure remains typed distinctly | Signed GET response; ETag/If-None-Match binding; 304 empty-body proof; request-context replay negatives; H72–H76 and H86–H88; pre-auth H79/H80/H88; signed Platform/callback 404 vectors |
| `request_release` | `requestExecutionRelease` — `POST /internal/sem/v1/executions/{execution_id}/release` | `ExecutionReleaseRequestedEnvelope` → `ReleaseAcceptanceEnvelope` | `Signature`, `Signature-Input`, `Content-Digest`, `Idempotency-Key == request_id`, `X-SEM-Message-Id == message_id`; path `execution_id` must equal body; authenticated response `X-SEM-Request-Id == Idempotency-Key` | 202 accepted/duplicate; signed 400 validation, 404 unknown execution, 409 idempotency conflict, 412 fencing conflict, 422 invariant, 500 service failure; unsigned pre-auth 401/early 413 → `UnverifiedPreAuthentication`; ambiguous result → `OutcomeUnknown` | Signed request/response; path/body identity; same-key duplicate; changed-body conflict; signed 404/412; pre-auth H79/H80; stale binding_epoch non-retryable |

### 12.1 Cross-cutting rules

- All authenticated responses, including error responses and 304, must have a precisely defined verification/correlation contract before a typed response is exposed as trusted.
- The table's header names reflect the current OpenAPI draft. Candidate signed components and response-header names are specified in D-04; ratification and live middleware proof remain open.
- SDK default remains **no automatic retry**. Cognivance owns durable retry scheduling. A future per-call helper must be explicitly invoked and bounded; no hidden retry may mask an ambiguous result.
- The D-04 acceptance matrix currently includes H78–H88 for authenticated/pre-authentication error boundaries and signed 404 vectors. The SDK-specific mapping must be reconciled to the final case IDs after D-04 ratification; do not treat Draft IDs as normative.
- The SDK API, package version and implementation remain Draft / NOT RATIFIED until all blockers and bilateral consumer tests pass.


## 13. Review snapshot refresh — 2026-11-25

This document was rechecked against:
- SEM PR #3 protocol/response-contract head: `d4b31a0f8d1c344f858870fd9afbeb4e2b42f362` (CI #411 passed).
- Cognivance PR #9 callback/Inbox contract head: `ecfc6eaaa7a76fe52282946615f1182d629fdd4a`.
- SEM PR #4 SDK document branch before this update: `a51edf41b853e281e7b5214287692f6fea5b930c`.

The D-04 candidate now specifies authenticated signed application errors and unsigned pre-authentication 401/early-413 responses. The SDK error taxonomy and traceability table were updated to include `UnverifiedPreAuthentication`, direction-specific signed correlation, signed application 404/409/412/429/500, and the no-downgrade rule when response signing fails.

This remains a design-only cross-reference refresh. The updated SDK document branch itself is not a consumer build, D-04 is not ratified, and no SDK implementation or TLS pinning proof exists.


## 14. Signed 404 and pre-authentication fixture refresh — 2026-11-25

The current D-04 protocol candidate now includes deterministic signed 404 vectors for both Platform GET and SEM callback directions, plus unsigned 401/early-413 fixtures. Python and Node independently verify the 404 response signatures, request-context binding and correlation headers, and structurally reject pre-auth error bodies containing protocol IDs. See D04-H86..H88.

The SDK contract must preserve this distinction: authenticated 404 is a trusted signed NotFound result; unsigned pre-authentication 401/413 is UnverifiedPreAuthentication, not a signed protocol disposition. The live HTTP middleware, nonce replay and transport association gates remain open.


## 15. Latest D-04 fixture evidence — 2026-11-25

The current D-04 branch has signed 404 response vectors for both Platform GET and SEM callback directions and unsigned pre-authentication 401/early-413 fixtures. CI run #411 passed the OpenAPI, schema, crypto-vector, payload-fixture and independent Node JCS/Ed25519 checks. The SDK traceability table and error taxonomy now reflect these cases.

This is still fixture/contract evidence only. The SDK remains unimplemented; live HTTP request-context association, durable nonce replay, response signer behavior, TLS pinning, integrated workspace build, Kellnr publication and Cognivance consumer compilation remain open.


## 16. GET request identity cross-audit — 2026-11-25

A signature-level review found that the original illustrative get_execution method accepted only execution_id and an optional read condition, while the D-04 GET operation requires caller-generated message_id and request_id for request signing, replay protection and response correlation. The public API now takes GetExecutionRequest containing execution_id, message_id, request_id and the optional conditional-read value. The SDK maps these to X-SEM-Message-Id, Idempotency-Key and If-None-Match, and verifies X-SEM-Request-Id against the exact request_id.

This is a public API proposal correction only. It does not close D-04 HTTP signing/replay, response verification, TLS pinning, integrated workspace resolution, Kellnr publication or bilateral consumer compilation.
