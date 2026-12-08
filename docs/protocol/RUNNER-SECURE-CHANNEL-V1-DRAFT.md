# Runner Secure Channel V1 — Protocol Draft

- Status: **DRAFT — not wire-frozen; not approved for implementation**
- Date: 2026-12-04
- Related architecture: [Runner Secure Channel V1 Design](../architecture/runner-secure-channel-v1-design.md)
- Threat model: [Runner Secure Channel V1 Threat Model](../architecture/runner-secure-channel-v1-threat-model.md)

## 1. Protocol goals

Provide a mutually authenticated, confidential, integrity-protected, replay-resistant SEM ↔ Runner channel over TCP without requiring HTTPS certificates.

The protocol preserves Ed25519 as the existing identity proof key. It introduces independent ephemeral X25519 key agreement and derived session traffic keys. The exact handshake profile and cryptographic library remain open pending SC-01 review.

## 2. Endpoint roles

- **SEM**: TCP listener and identity authority.
- **Runner**: outbound TCP client; identified by ComputerId, RunnerId, Ed25519 key ID/version.
- One TCP connection carries one authenticated session generation.
- A reconnect creates a new handshake and new session keys.

## 3. Required handshake properties

The final handshake MUST:

1. Authenticate the SEM identity against a pre-established trust anchor.
2. Authenticate the Runner using its currently active Ed25519 identity key.
3. Bind the transcript to SEM audience/service identity, endpoint authority, ComputerId, RunnerId, both key IDs/versions, both ephemeral public keys, both nonces, protocol version, and negotiated cipher suite.
4. Provide forward secrecy against later compromise of long-term Ed25519 identity keys, to the extent guaranteed by the selected reviewed handshake.
5. Reject unknown/revoked keys, stale versions, unsupported suites, malformed messages, and transcript mismatch.
6. Never fall back to plaintext or a weaker protocol.
7. Produce independent SEM→Runner and Runner→SEM traffic keys and nonce state.
8. Establish a unique session/connection generation for downstream fencing.

## 4. Handshake profile (candidate; intentionally incomplete)

Noise is the preferred protocol-family candidate for evaluation. No Noise pattern is selected in this draft. The final profile must explicitly specify:

- exact pattern and role mapping;
- exact static/ephemeral key usage;
- how Ed25519 identity signatures bind the complete handshake transcript;
- domain-separation labels and exact signed bytes;
- identity key lookup and revocation timing;
- authenticated protocol/suite negotiation;
- key schedule and directional traffic key labels;
- handshake state machine and failure behavior.

Do not implement a hand-built combination of Noise, signatures, HKDF, and AEAD until a cryptographic reviewer approves the exact composition. Do not convert Ed25519 keys to X25519 by default.

## 5. TCP framing (requirements; byte layout open)

TCP is a stream. V1 MUST use an explicit, bounded, length-delimited frame format.

The frozen framing contract must define:

- magic/preamble and protocol version;
- frame type and flags;
- encoded length and byte order;
- maximum frame length;
- handshake versus encrypted-record frame types;
- rejection behavior for truncated, oversized, unknown, or trailing bytes;
- whether multiple frames may be coalesced in one TCP read and how parsers handle it.

Length must be validated before allocation. Frame parsing must be incremental and identical in Rust and C#.

## 6. Encrypted record layer (requirements; byte layout open)

Each record must bind its header as AEAD associated data. Header fields must include enough information to enforce protocol version, session generation, direction, and per-direction sequence number.

Requirements:

- independent traffic keys and nonce spaces per direction;
- unique nonce for every record under a given key;
- monotonically increasing sequence number;
- reject duplicate, stale, out-of-order, or cross-session records;
- authenticate before delivering payload to business handlers;
- strict payload/frame limits;
- rekey or terminate before cryptographic usage limits;
- no secret-bearing diagnostic errors.

Exact AEAD algorithm, nonce derivation, sequence width, rekey thresholds, and record encoding remain open.

## 7. Identity key rotation and active sessions

Runner identity rotation is performed by the existing SEM identity authority and must use its approved proof/authorization rules. The Secure Channel does not define a second rotation endpoint.

Required behavior to freeze:

- which key version authenticates a new handshake;
- how an active session is terminated or reauthenticated when its identity key is revoked;
- maximum revocation propagation delay;
- behavior when rotation commits but its response is lost;
- stale session fencing and reconnect behavior.

Session traffic-key rekeying is independent of Ed25519 identity rotation.

## 8. Bootstrap and trust anchors

> **Historical pre-R3/R4 baseline:** open transport-selection statements below are superseded by §§13.2 and 14.1. The current proposal is an administrator-delivered signed bundle followed by pinned-key authenticated challenge-response redeem.

A Runner must not accept an arbitrary SEM public key received from the same unauthenticated TCP connection it is attempting to authenticate.

V1 requires a trusted SEM identity fingerprint distribution/verification step, such as a local CLI display and administrator confirmation or a signed deployment bundle. Exact UX, provisioning, renewal, and recovery are open.

Enrollment credentials must be scoped, short-lived, single-use where applicable, and never logged. If any existing HTTP enrollment route is retained without TLS, SC-01 must prove that its payloads do not expose reusable credentials or permit MITM substitution. Otherwise enrollment must occur through a trusted local bootstrap or the authenticated channel.

## 9. Session lifecycle

- A successful handshake creates a fresh volatile session.
- SEM binds the session to ComputerId, RunnerId, identity key version, and a unique session generation.
- On TCP close, handshake failure, process restart, or authentication failure, the session is invalidated.
- Reconnection always performs a fresh handshake.
- No business message is processed before the session is fully authenticated.
- No session key is persisted to disk.
- A session must be invalidated when its identity key is revoked, subject to a bounded and tested propagation contract.

## 10. Error behavior

The protocol must expose stable, non-secret error classes for diagnostics, while avoiding oracle-like details that help attackers. Authentication failures close the connection. Malformed frames are rejected before expensive processing where possible. Repeated failures trigger bounded rate limiting and telemetry.

## 11. Wire-freeze checklist

The protocol is not frozen until all items have normative values and cross-language vectors:

- handshake pattern and exact transcript;
- identity key and service trust-anchor formats;
- domain separation and canonical serialization;
- protocol version negotiation;
- cipher suite negotiation;
- KDF labels and directional key schedule;
- AEAD and nonce construction;
- frame header and maximum sizes;
- sequence/replay rules;
- rekey and session lifetime limits;
- handshake and idle timeouts;
- rate/concurrency limits;
- active-session revocation semantics;
- Rust/C# deterministic test vectors and negative mutation corpus.


## 12. Per-Runner SEM identity and bilateral rotation requirements

### 12.1 Identity pair binding

SEM MUST maintain a distinct SEM identity key pair for each enrolled Runner relationship. It MUST NOT use one shared SEM private key for all Runner connections. The authenticated identity tuple is:

- ComputerId;
- RunnerId;
- SEM per-Runner key ID and key version;
- Runner key ID and key version;
- protocol version and negotiated suite.

The tuple MUST be bound into the authenticated handshake transcript. SEM MUST reject a SEM key record that is not bound to the presented ComputerId/RunnerId. Runner MUST reject an SEM identity key that is not the one provisioned/pinned for its own relationship. SEM key material for one Runner MUST NOT authenticate another Runner.

SEM per-Runner private keys remain exclusively under SEM control; Runner private keys remain exclusively on their respective Runner hosts. Only public keys may be provisioned/exchanged. Per-Runner SEM private keys require durable protected storage and explicit backup/recovery behavior; process restart MUST NOT silently create a replacement identity.

### 12.2 Rotation of either identity key

For both SEM-key rotation and Runner-key rotation, the protocol MUST require all of the following before activation:

1. A signature by the currently trusted old private key authorizing the exact new public key, key ID/version, target ComputerId/RunnerId, request ID, and freshness context.
2. A proof-of-possession signature by the new private key over a domain-separated statement bound to the same rotation context.
3. Verification of binding, expected next version, freshness, replay/idempotency, and applicable authorization policy.
4. Atomic activation with explicit overlap and revocation semantics; no silent rollback to an older key version.

Encrypting a public key with the peer's public key is not a substitute for these checks. Public keys do not need confidentiality; their authenticity and correct identity binding are mandatory.

The existing first Enrollment path is explicitly exempt from this post-enrollment rotation protocol. It must securely establish and pin the initial SEM per-Runner public key and bind the initial Runner public key to that relationship. No unauthenticated TCP-provided SEM key may be trusted as the first trust anchor.

### 12.3 Session-key separation

Per-Runner long-lived identity keys are not X25519 ephemeral keys or AEAD traffic keys. Each TCP handshake creates fresh ephemeral key material and fresh directional traffic keys. Rotating an identity key and rekeying an established session are separate state transitions.


## 13. SC-01-R3 normative bootstrap and identity hierarchy proposal

### 13.1 Identity hierarchy

For SC-01, the D-04 SEM deployment service identity is the issuer/trust root. Each Runner relationship has a separate subordinate SEM channel identity key pair. A per-Runner binding statement MUST be signed by the D-04 service identity and MUST include:

- issuer/service identity ID and intended SEM audience;
- subject ComputerId and RunnerId;
- per-Runner SEM public key, key ID, key version and key purpose;
- validity interval and status/activation metadata;
- protocol/profile identifier and unique binding identifier.

The Runner MUST validate the issuer signature using the service-root public key whose fingerprint was trusted through administrator-delivered provisioning. It MUST then pin the exact per-Runner SEM key and subject tuple. A per-Runner key MUST NOT authenticate any other Runner. The service-root key MUST NOT be used as a fallback channel signer. D-04 requires a separately reviewed amendment defining this issuer/subordinate relationship and canonical binding encoding before protocol freeze.

### 13.2 First-enrollment provisioning bundle

V1 selects an administrator-delivered signed provisioning bundle as its only first-contact trust path. TOFU and trust-on-first-use over TCP are forbidden.

The bundle MUST bind:
- protocol/profile identifier and bundle/request ID;
- D-04 service identity issuer ID and trusted root fingerprint;
- signed per-Runner SEM public-key binding statement;
- exact ComputerId and RunnerId;
- exact Runner public-key fingerprint (Runner private key generated locally);
- SEM audience and endpoint authority;
- one-time enrollment authorization, issue time and expiry;
- per-Runner SEM key ID/version.

Enrollment sequence:

1. An authenticated SEM administrator creates a one-time enrollment intent for the exact ComputerId/RunnerId. SEM allocates the per-Runner SEM key pair and durable relationship record.
2. Runner generates its Ed25519 key pair locally and emits an enrollment request with public key, fresh request ID, target identifiers and a signature proving possession of the private key.
3. The authenticated administration path imports the request. SEM verifies PoP and binds the exact Runner public-key fingerprint to the pending intent.
4. SEM issues the signed provisioning bundle. The one-time authorization is scoped to this relationship and Runner-key fingerprint.
5. An administrator transfers the bundle and trusted service-root fingerprint to the Runner using a trusted administrative channel (e.g. authenticated configuration management or controlled deployment artifact delivery). The TCP channel MUST NOT be used to establish this trust.
6. Runner validates issuer signature, root fingerprint, audience, endpoint, identifiers, Runner-key fingerprint, expiry and per-Runner SEM binding before sending enrollment authorization. Runner proves possession during redemption.
7. SEM atomically consumes the authorization and confirms the exact identity relationship. Runner pins the per-Runner SEM public key. A subsequent TCP handshake authenticates only the pinned identity tuple.

The bundle is integrity-protected and signed; public keys need not be confidential. The one-time authorization MUST be short-lived, single-use, relationship- and Runner-key-bound, redacted from logs, rate-limited, and stored server-side as a verifier/hash where feasible. A bundle replay after redemption/cancellation MUST fail. A stolen bundle MUST NOT authorize a different Runner key.

### 13.3 Failure and recovery

Invalid issuer/root, signature, audience, endpoint, identifier, Runner-key fingerprint, expiry, consumed authorization, or Runner PoP MUST abort without activating identity state. An administrator may cancel and reissue an unredeemed bundle; cancellation invalidates its authorization.

Loss of a Runner private key before redemption requires cancellation and a new locally generated identity/request. Loss after enrollment MUST use a separately authorized, auditable lost-key recovery process; it MUST NOT silently repeat first enrollment. Loss of a SEM per-Runner private key requires protected restore with fingerprint verification or explicit administrative revocation and re-provisioning. SEM MUST NOT regenerate a different key under the same key ID/version.

### 13.4 Rotation contract and compatibility

Existing HTTP V1 rotation wire DTOs and semantics remain unchanged. A separately versioned identity-lifecycle contract MUST carry:
- old-key authorization over the exact new public key, new key ID/version, relationship, request ID and freshness context;
- new-key proof-of-possession over a domain-separated statement containing the same context;
- authorization and PoP for both Runner-key and SEM per-Runner-key rotation.

SEM-key rotation requires authenticated administrative authorization; a Runner session alone cannot authorize replacement of SEM's identity. State transitions are pending → both proofs verified → bounded overlap (if explicitly enabled) → active → old key revoked. Only one next-version transition may be pending. Activation MUST use atomic version fencing and durable idempotency. Same request ID and same request digest returns the recorded result; same ID with different content is rejected. Stale versions, replay, skipped versions and rollback MUST fail closed. A lost response MUST NOT create a second transition.

### 13.5 Active-session revocation and fencing

Proposed V1 target: no more than five seconds from durable revocation commit to termination/fencing of every session authenticated with that key. This is a target requiring owner approval and proof by tests, not a current guarantee.

Every session is bound to identity key versions and a monotonically increasing session generation. Command admission MUST check that the generation and identity versions remain current. Revocation durably increments the authoritative generation, emits a revocation event, and closes active sessions. A bounded revalidation/lease mechanism MUST cover lost/delayed events. Work not yet admitted is rejected; already admitted work follows existing execution ownership/fencing rules and MUST NOT be duplicated by reconnect. Reconnect always performs a fresh handshake using current authority state. The five-second bound MUST be tested under restart, partition, dropped event, reconnect, and command-admission races.


## 14. SC-01-R4 normative proposal — secure enrollment redemption and revocation lease

### 14.1 Enrollment authorization is never sent as a bearer value

V1 redemption MUST use the per-Runner SEM public key authenticated by the administrator-delivered provisioning bundle. The Runner MUST NOT send the raw one-time authorization secret over TCP/HTTP, even when the route is on a private network.

The proposed bootstrap challenge-response is:

1. Runner sends a hello containing bundle/request IDs, ComputerId/RunnerId, Runner public-key fingerprint, profile ID and a fresh client nonce. No authorization secret is sent.
2. SEM returns a fresh server nonce, unique challenge ID, expiry and exact relationship/key/audience/endpoint tuple, signed by the pinned per-Runner SEM identity key.
3. Runner verifies the SEM signature and every binding before disclosing any proof.
4. Runner sends an Ed25519 PoP signature over the canonical challenge transcript plus an HMAC-SHA-256 proof using a proof key derived from the 256-bit-or-greater one-time authorization secret via HKDF-SHA-256 with bundle-specific salt and domain-separated info. The raw secret and proof key are never sent.
5. SEM verifies both proofs and atomically consumes the authorization and challenge ID with the enrollment transition. Replays and concurrent duplicate redemption fail closed.
6. SEM returns a non-secret signed result bound to the request, challenge and resulting key versions.

The exchange is bootstrap-only and provides no confidentiality for application records. It MUST NOT carry task payloads, reusable credentials or other secrets. A transparent relay can forward but cannot alter the authenticated transcript or enroll a different Runner. Network denial remains possible. After enrollment, sensitive traffic requires the separately reviewed Secure Channel.

The following MUST be independently reviewed before implementation: canonical transcript encoding; domain-separation labels; HKDF salt/info; HMAC and Ed25519 input bytes; nonce/challenge sizes and expiry; durable atomic replay/consume behavior; rate limits; and cross-language positive/negative vectors. This proposal does not freeze those bytes or authorize implementation.

### 14.2 Session-authority lease

The proposed revocation SLO is ≤5 seconds from durable revocation commit to session closure/fencing and denial of new command admission. Every session requires an SEM-issued lease bound to ComputerId/RunnerId, identity key IDs/versions and session generation. Lease validity MUST be at most five seconds and measured with a monotonic clock. Every command admission checks lease expiry and current generation; expiry, uncertainty, partition, or stale generation fails closed. Revocation increments the durable generation before acknowledgement and stops renewal; event fan-out is an optimization, while bounded lease expiry enforces the ceiling. Reconnect requires fresh authentication and a lease for the current generation.

This SLO does not promise forced termination of arbitrary processes or reversal of side effects from commands admitted before revocation. In-flight work remains governed by execution ownership/fencing and MUST NOT be duplicated by reconnect. The implementation must specify and test cancellation/drain/finish behavior separately. If the existing execution model cannot safely fence in-flight work, protocol freeze is blocked.

The five-second target remains proposed until explicitly approved by the owner and demonstrated by tests under partition, dropped events, process pause/restart, renewal races, reconnect and command-admission races.

### 14.3 Supersession

This §14 supersedes the pre-R3/R4 open bootstrap-transport statements in §§8 and earlier bootstrap notes. The administrator-delivered provisioning bundle remains the trust path; this section defines the proposed redeem exchange. D-04 issuer/subordinate hierarchy amendment remains a separate protocol-freeze prerequisite. R2 sequencing notes are historical snapshots only.
