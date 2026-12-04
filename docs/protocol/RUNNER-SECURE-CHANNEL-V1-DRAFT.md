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
