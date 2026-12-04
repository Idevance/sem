# Runner Secure Channel V1 — Architecture Design (Draft)

- Status: **DRAFT — SC-01 architecture proposal; not approved for implementation**
- Date: 2026-12-04
- Branch: `docs/runner-secure-channel-v1-design`
- Scope: SEM ↔ Windows/Linux Runner communication without requiring customer-managed HTTPS certificates.
- Owner decisions recorded: SC-01-Q1=A (independent TCP Secure Channel); SC-01-Q2=A (retain Ed25519 identity keys and add independent session key material).

## 1. Executive summary

Add an authenticated, encrypted, bidirectional TCP channel between SEM and Runner. The channel is an application-layer security protocol and does not require an HTTPS certificate, public DNS name, or public CA.

This proposal does **not** replace Runner Identity, enrollment, Computer Identity, execution fencing, or the existing business message contract. Ed25519 remains the long-lived identity/signature algorithm. Fresh X25519 ephemeral key material is used for session key agreement; directional traffic keys are derived for authenticated encryption. Long-lived identity keys and ephemeral/session keys have separate purposes and lifecycles.

The cryptographic handshake, transcript binding, framing, key schedule, replay rules, and recovery behavior must be frozen only after independent cryptographic and cross-language library review. This document deliberately does not invent a new primitive or claim that a proposed Noise composition is already safe.

## 2. Confirmed decisions

| ID | Decision | Consequence |
|---|---|---|
| SC-01-Q1 | Independent TCP Secure Channel | SEM exposes a separately configured TCP listener; Runner initiates an outbound TCP connection. No HTTP/TLS certificate is a deployment prerequisite. |
| SC-01-Q2 | Retain Ed25519 and add independent session key material | Existing Ed25519 keys continue to identify/sign for their existing purpose. They are not reused as X25519 keys or AEAD keys. |
| SC-01-D3 | V1 is bidirectional | Both directions are authenticated and encrypted after successful handshake. |
| SC-01-D4 | Fail closed | No plaintext fallback, protocol downgrade, or unauthenticated business-message processing. |
| SC-01-D5 | Preserve existing identity authority | SEM remains authoritative for Computer/Runner identity, key version, enrollment, revocation, and audit. |

## 3. Existing baseline and compatibility constraints

The repository's D-04 Cryptographic Profile Decision establishes Ed25519 for service/Runner identity proofs, JCS for the existing Runner WSS transcript, and distinct key ownership/purpose. It also states that TLS server authentication is independently mandatory for the WSS design and that the current HTTP profile provides no confidentiality. The repository PLAN.md currently defers WSS persistent transport and its runtime infrastructure to SEM 2.0.

SC-01 therefore proposes a **new transport option and security boundary**, not an implicit reinterpretation of the old WSS decision. Before implementation, the owner must explicitly amend/supersede the applicable D-04/roadmap statements: TCP channel security is not WSS, and the new no-certificate requirement changes the prior assumption that Runner transport confidentiality is deferred.

Known identity work in the PR stack includes Computer Identity/enrollment, Runner Identity HTTP protocol, cross-language crypto vectors, and follow-up security fixes. These are to be reused after their current merged/unmerged state and final approved contract are verified. Do not assume that an open Draft PR is an approved or merged baseline.

Compatibility requirements:

- Preserve ComputerId, RunnerId, key IDs, key versions, enrollment state, revocation state, and audit authority.
- Do not create a second Runner identity registry.
- Do not silently change existing HTTP identity endpoints or their semantics.
- Do not change execution lifecycle, single-execution policy, fencing, outbox/inbox semantics, or process-exit evidence as a side effect of transport work.
- Existing HTTP enrollment/bootstrap may remain separate from the TCP channel only if its credentials are not exposed over an untrusted plaintext network. The precise bootstrap path is an open design item.
- Windows and Linux use one normative wire protocol and the same deterministic positive/negative test corpus.

## 4. Logical architecture

```text
SEM
 ├─ Identity Authority
 │   ├─ Computer / Runner registry
 │   ├─ Ed25519 public keys + key versions
 │   ├─ enrollment / rotation / revocation
 │   └─ audit
 ├─ Secure Channel Endpoint (TCP)
 │   ├─ bounded frame decoder
 │   ├─ handshake state machine
 │   ├─ identity/transcript verifier
 │   ├─ session key schedule
 │   ├─ AEAD record layer
 │   └─ replay / sequence enforcement
 └─ Existing Runner business protocol
     ├─ task dispatch / control
     ├─ heartbeat / execution status
     └─ result / evidence

Runner (Windows or Linux)
 ├─ local Ed25519 identity private key
 ├─ independent ephemeral X25519 key material
 ├─ authenticated TCP client
 ├─ directional session keys (memory only)
 └─ existing Runner supervisor / execution protocol
```

The Secure Channel terminates before application business handlers. No business payload is decoded, persisted, scheduled, or acted upon until channel authentication and record authentication succeed.

## 5. Cryptographic design constraints

### 5.1 Identity versus session keys

- Ed25519 remains the identity proof/signature key type.
- Ed25519 private keys never leave their owning host.
- Do not reinterpret Ed25519 key bytes as X25519 keys.
- Do not use an Ed25519 public key directly as an X25519 DH public key.
- X25519 ephemeral key pairs are generated using a cryptographically secure random source for each handshake.
- Session traffic keys are derived from the authenticated key agreement using a reviewed KDF (HKDF-SHA-256 is the current candidate).
- Use independent directional keys and nonce spaces for SEM→Runner and Runner→SEM.
- Session keys are never persisted or reused across independent handshakes.

### 5.2 Handshake candidate

Noise is the preferred protocol-family candidate for evaluation because it specifies authenticated key agreement patterns and transport cipher states. It is **not yet selected/frozen**.

The implementation review must establish a supported way to bind the existing Ed25519 identities to the handshake transcript. A safe candidate is to sign a domain-separated, canonical transcript containing both ephemeral contributions, both identity references, both nonces, protocol/version negotiation, endpoint/service identity, and the intended Runner/Computer identity. The exact Noise pattern, signature placement, transcript bytes, and ordering must be specified by the protocol review; do not improvise this composition in code.

Do not use an Ed25519-to-X25519 conversion as a shortcut unless a dedicated cryptographic review explicitly approves it and its cross-language behavior is fully specified.

### 5.3 Record protection

After the handshake:

- Encrypt every application record with an approved AEAD (ChaCha20-Poly1305 is a candidate; AES-256-GCM may be evaluated for platform acceleration).
- Authenticate the record header as AEAD associated data.
- Use monotonically increasing per-direction sequence numbers and a nonce construction proven safe for the selected AEAD.
- Reject duplicate, skipped/out-of-window, malformed, oversized, or unauthenticated records according to the frozen protocol.
- Rekey or close before any algorithm-specific key/nonce usage limit.
- Never reuse a nonce with the same key.

### 5.4 Algorithm selection gate

No final algorithm suite is approved by this document. SC-02 must compare maintained Rust and C# implementations, protocol interoperability, security review status, platform support, dependency maintenance, licensing, FIPS/customer constraints if applicable, and testability. No custom cryptographic primitive or ad hoc key schedule is permitted.

## 6. TCP transport and framing

- Runner initiates outbound TCP connections to the configured SEM endpoint.
- The TCP listener is independent of the existing HTTP listener.
- TCP is a byte stream: V1 must define explicit length-delimited framing; never assume one read equals one message.
- Apply strict maximum frame size before allocation and before cryptographic parsing.
- Apply handshake timeout, idle timeout, per-IP/per-identity connection limits, and bounded concurrent handshakes.
- Define keepalive/heartbeat separately from transport liveness.
- Connection loss invalidates the in-memory session. Reconnect performs a fresh authenticated handshake; do not resume old traffic keys by default.
- TCP reachability does not establish identity. Every connection must complete the full authenticated handshake before business traffic.
- Listener binding, firewall guidance, port selection, IPv4/IPv6 behavior, proxy limitations, and deployment defaults remain to be specified.

## 7. Identity binding and trust bootstrap

> **Historical pre-R3/R4 baseline:** open bootstrap questions in this section are superseded by §§16.2 and 17.1. The current proposal is the administrator-delivered signed bundle plus pinned-key challenge-response redeem.

The authenticated transcript must bind at minimum:

- protocol name and major/minor version;
- SEM service identity and intended SEM audience;
- ComputerId and RunnerId;
- active Runner identity key ID/version;
- SEM identity key ID/version;
- both handshake nonces and ephemeral public keys;
- negotiated cipher suite and feature set;
- connection/session identifier or its derivation context.

First-contact trust cannot be TOFU over an unauthenticated network. A customer must obtain/verify the SEM identity public-key fingerprint through a trusted channel (for example, local console/CLI or an administrator-provided deployment bundle). Runner enrollment must bind the Runner to the verified SEM identity. The exact bootstrap and rotation procedure is an SC-01 open item.

## 8. Key rotation and revocation

- Runner Ed25519 identity rotation remains governed by the existing Runner Identity lifecycle and its proof/approval rules.
- A newly authenticated identity key is not automatically a session key.
- A key-version change invalidates sessions authenticated under the revoked key according to a defined revocation propagation contract.
- Session rekeying is separate from identity-key rotation and must not mutate the Runner identity registry.
- SEM service identity rotation must be supported with explicit trust-anchor update/overlap/revocation behavior.
- Recovery after loss of the Runner identity private key remains an administrative recovery flow; a TCP session alone cannot authorize replacement when the old key is unavailable.

## 9. Failure and downgrade behavior

Fail closed for unknown/revoked identity keys, invalid signatures, transcript mismatch, wrong audience/endpoint, unsupported protocol version, unsupported cipher suite, nonce/sequence violations, AEAD failure, oversized frames, timeout, and malformed records.

There is no plaintext fallback. There is no automatic fallback to the existing HTTP channel for sensitive commands after a Secure Channel failure. Operational health reporting may use a separately documented non-sensitive mechanism, but must not carry credentials, task payloads, or authority-bearing commands.

## 10. Observability and audit

Log security-relevant metadata only: connection/session ID, ComputerId, RunnerId, key IDs/versions, protocol version, selected suite, handshake outcome/reason code, peer network address, timestamps, and disconnect reason. Never log private keys, session keys, raw secret tokens, decrypted payloads, or reusable authentication proofs. Avoid logging full handshake payloads unless explicitly sanitized and approved.

Audit events should cover identity-key activation/revocation, service trust-anchor changes, authentication failure classes, and administrative recovery. High-volume routine record traffic should not create unbounded audit writes.

## 11. Open decisions before protocol freeze

1. Exact Noise pattern or alternative reviewed protocol and exact Ed25519 transcript-binding construction.
2. Exact Rust and C# libraries/versions and evidence of maintenance/security posture.
3. Exact AEAD suite, HKDF labels, nonce construction, record header, framing, and rekey limits.
4. SEM service identity bootstrap, fingerprint distribution, and service-key rotation.
5. Whether existing enrollment HTTP endpoint can be safely retained in all deployment topologies or must be moved behind the authenticated channel/one-time local bootstrap.
6. Connection authorization for multiple Runner processes per Computer and interaction with Computer-level single-execution.
7. TCP listener defaults, network exposure, proxy/firewall behavior, rate limits, and denial-of-service controls.
8. How revocation reaches already-established sessions and the maximum allowed propagation delay.
9. Whether a separately signed/encrypted administrative diagnostic channel is needed.
10. Formal relationship to D-04 and the SEM 2.0 transport deferral decision.

## 12. Non-goals

- Replacing Ed25519 identity keys with RSA.
- Sending Runner private keys to SEM.
- Building a custom cryptographic protocol from primitives.
- Introducing HTTPS certificate management as a deployment prerequisite.
- Implementing WSS as part of this TCP proposal.
- Changing task semantics, execution lifecycle, runner scheduling, or artifact transfer semantics.
- Claiming protection against endpoint compromise, malicious administrators, traffic analysis, traffic blocking, or a compromised SEM/Runner host.

## 13. Implementation gate

SC-01 is complete only when the threat model, wire protocol, algorithm/library decision, trust bootstrap, compatibility plan, and acceptance corpus have been reviewed independently and the owner explicitly authorizes SC-02. This draft alone does not authorize runtime implementation, migration, PR merge, or a production security claim.


## 14. Per-Runner SEM identity and bilateral key rotation (owner-confirmed decision)

The owner has confirmed that SEM maintains a distinct SEM identity key pair for every enrolled Runner. This is not one global SEM private key shared across all Runner relationships.

| Relationship | SEM private key | Runner private key | Public keys held by peer |
|---|---|---|---|
| Runner A | SEM-A private key, stored only under SEM control | Runner-A private key, stored only on Runner A | SEM stores Runner-A public key; Runner A pins SEM-A public key |
| Runner B | SEM-B private key, stored only under SEM control | Runner-B private key, stored only on Runner B | SEM stores Runner-B public key; Runner B pins SEM-B public key |

Normative constraints:

- Each SEM↔Runner relationship has its own SEM identity key ID/version and Runner identity key ID/version. SEM must enforce an immutable binding between the SEM key record and the intended ComputerId/RunnerId; a key belonging to Runner A must never authenticate Runner B.
- SEM private keys remain on SEM infrastructure and are never sent to a Runner. Runner private keys remain on their respective Runner hosts and are never sent to SEM. Only public keys are exchanged or provisioned.
- SEM must not reuse the same private key material across Runner relationships. Compromise, rotation, or revocation for one Runner must not require rotating another Runner's SEM identity key.
- SEM-side per-Runner private keys require protected persistent storage, access control, backup/recovery policy, key-version metadata, and audit. SEM restart must not silently regenerate a different identity key. The storage mechanism (OS keystore, HSM, or protected secret store) remains an implementation decision.
- Runner stores/pins only its corresponding SEM public key(s), with key ID/version and trust state. It must reject an unexpected SEM key or identity binding.
- A channel handshake must authenticate the exact pair (ComputerId, RunnerId, SEM key ID/version, Runner key ID/version) and bind that pair to the transcript. A valid SEM-A proof cannot be replayed as SEM-B.

### 14.1 Bilateral identity-key rotation

Rotation of either party's long-lived identity key is distinct from ephemeral X25519 session establishment and AEAD session-key rekeying.

For either direction, the required authorization pattern is:

1. The currently trusted/active old identity key signs a domain-separated rotation statement authorizing the exact new public key, new key ID/version, target Runner binding, request ID, and freshness context.
2. The new private key signs a separate proof-of-possession statement over the same rotation context. Verifying only the old-key authorization is insufficient: it does not prove that the requester controls the new private key.
3. The receiving side verifies both proofs, identity binding, expected next version, freshness/replay constraints, and authorization policy before changing the active key.
4. Activation is atomic and idempotent. The prior key may remain accepted only for a narrowly defined overlap/recovery period; stale versions cannot silently roll back the active version.
5. Revocation/activation must invalidate or terminate sessions authenticated with the revoked identity within a specified, tested bound.

The existing Runner rotation implementation must be independently checked for new-key possession proof. The current main-branch code review observed old-key authorization but did not establish that a new-key proof is present; do not assume it exists. SC-02 must close this gap if confirmed.

### 14.2 First enrollment is a separate bootstrap path

The owner explicitly requires that the first enrollment not use this post-enrollment bilateral rotation protocol. Existing Enrollment remains the bootstrap authority, but SC-01 must specify exactly how the initial per-Runner SEM public key is authenticated and delivered/pinned, and how the initial Runner public key is bound to that SEM key record. The bootstrap must not trust a public key merely because it arrived over the same unauthenticated TCP connection. Any enrollment credential sent over an untrusted network must be protected by a separately trusted mechanism.


## 15. SC-01-R2 main-branch baseline audit (2026-12-04; HISTORICAL SNAPSHOT — NOT CURRENT SEQUENCING)

This section records a source-level comparison against the current main baseline reviewed for SC-01-R2. It is an audit observation, not an assertion that the implementation has been changed.

### 15.1 Existing SEM identity signer is global, not per-Runner

The current main implementation does not yet satisfy the owner-confirmed per-Runner SEM identity decision:

- `apps/sem-server/src/main.rs` loads one `ServiceIdentityKey` from the single configured service-key path and constructs one `ServiceKeySignerAdapter`.
- That signer is injected once into the shared `IdentityPorts` used by the Runner API.
- `crates/sem-application/src/identity.rs` uses that same `ports.signer` to sign both challenge envelopes and identity assertions. The resulting `key_id` is the same signer key ID, independent of Runner relationship.
- The existing key-file persistence/permission model protects this one SEM service identity; it is not a per-Runner key registry.

Therefore, per-Runner SEM identities are a new architecture requirement, not a configuration switch already supported by main. The implementation design must replace the single fixed signer dependency with a signer/key resolver scoped to the authenticated ComputerId/RunnerId relationship (or an equivalently safe abstraction). The lookup must be fail-closed and must not permit fallback to a global signer. Per-Runner key creation, durable protected storage, recovery, key IDs/versions, rotation, revocation, and audit must be specified together.

### 15.2 Existing Runner rotation has old-key authorization but no new-key PoP

The current main protocol DTO `KeyRotationPayload` contains one `signature` field. Application `RotateCommand` also carries one signature. `rotate_key` verifies that signature with the currently active Runner public key over a transcript containing the requested new public key and version, then atomically replaces the active key. The inspected path does not verify a second signature made by the proposed new private key.

This is an observed protocol gap relative to the SC-01-R2 owner decision. It must be fixed in a separately scoped protocol/implementation change before claiming bilateral old-key authorization plus new-key possession proof. The same two-proof rule must apply to SEM-side rotation. Do not silently retrofit the new proof into the existing HTTP V1 contract without versioning and cross-language compatibility review.

### 15.3 Existing first-enrollment bootstrap does not establish per-Runner SEM keys

The current enrollment redeem flow binds the Runner public key using the one-time enrollment code. SEM challenge envelopes and identity assertions are then signed by the single global SEM service identity. The reviewed code does not generate, persist, or deliver a distinct SEM public key for each Runner during enrollment.

The SC-01 design must define a trusted first-enrollment mechanism that provisions and pins the correct per-Runner SEM public key without relying on the later bilateral rotation protocol and without trusting a key first presented over unauthenticated TCP. The design must explicitly identify the trust anchor, operator action or authenticated delivery channel, binding to ComputerId/RunnerId, failure/recovery path, and how the enrollment credential itself is protected. This remains an open bootstrap design gate.

### 15.4 Branch synchronization is intentionally deferred

The repository's current PR-convergence report explicitly places PR #20 outside the SEM V1.0 merge queue and directs that it remain unchanged until the V1.0 foundation PRs are merged into main; only then should PR #20 be rebased and independently reviewed. The PR #10–#19 foundation stack remains unmerged at this audit point. Accordingly, SC-01-R2 performs the source/design audit now but does not rewrite the branch history or force-update the PR head. Rebase is deferred until the documented prerequisite is met.


## 16. SC-01-R3 design addendum — bootstrap, identity hierarchy, lifecycle (2026-12-04)

This addendum records the owner's approval to use an administrator-delivered, trusted provisioning bundle as the V1 first-enrollment trust path. It refines the proposal; it does not authorize implementation or override the SEM 2.0 roadmap deferral.

### 16.1 Trust hierarchy: D-04 service identity and per-Runner SEM identities

The existing D-04 SEM service identity remains the SEM deployment-level trust root / issuer identity. SC-01 per-Runner SEM identity keys are distinct subordinate channel identities, not competing independent roots and not replacements for the D-04 service identity.

- The D-04 service identity private key remains under SEM control and signs a domain-separated per-Runner identity certificate/binding statement.
- Each per-Runner SEM key pair is independently generated and stored; its private key is used only for that Runner relationship and never shared with another Runner.
- The signed binding statement contains the SEM deployment/service identity, audience, ComputerId, RunnerId, per-Runner SEM key ID/version, public key, validity/activation metadata, and protocol identity purpose.
- The Runner validates the binding statement using the D-04 service public key whose fingerprint was independently trusted through the administrator delivery process. It then pins the exact per-Runner SEM public key and binding tuple.
- The SEM deployment-level service identity is not used as a fallback channel signer. Missing, invalid, expired, revoked, or mismatched per-Runner records fail closed.
- D-04 must be amended by a separately reviewed decision record before wire freeze to define this issuer/subordinate identity hierarchy and its certificate/binding encoding. Until then, this is the SC-01 proposed reconciliation, not a claim that D-04 already specifies it.

### 16.2 First Enrollment V1 — administrator-delivered provisioning bundle

The first-enrollment flow is separate from bilateral post-enrollment rotation. V1 selects a trusted administrator-delivered provisioning bundle; unauthenticated TCP first-contact trust and TOFU are prohibited.

1. **Create enrollment intent.** An authenticated SEM administrator creates a one-time enrollment intent for the exact ComputerId and RunnerId. SEM allocates the per-Runner SEM identity key pair and immutable relationship record before the Runner is allowed to connect.
2. **Generate Runner identity locally.** The Runner host generates its Ed25519 identity key pair locally. The private key never leaves that host. The Runner CLI emits an enrollment request containing ComputerId, RunnerId, Runner public key, a fresh request identifier, and a proof signed by the new Runner private key.
3. **Bind the request.** The administrator submits/imports that request through the authenticated SEM administration path. SEM validates the proof-of-possession and binds the exact Runner public-key fingerprint to the pending enrollment intent. The intent cannot be retargeted to another ComputerId or RunnerId.
4. **Issue the bundle.** SEM produces a signed provisioning bundle containing: protocol/profile identifier; SEM deployment/service identity identifier and D-04 service-root public-key fingerprint; signed per-Runner SEM public-key binding statement; exact ComputerId and RunnerId; Runner public-key fingerprint; intended SEM audience and endpoint authority; per-Runner SEM key ID/version; one-time enrollment authorization; creation/expiry; and a unique bundle/request ID. The one-time authorization is scoped to this exact relationship and Runner public-key fingerprint.
5. **Deliver and verify out of band.** The administrator transfers the bundle to the Runner using a trusted administrative channel (for example, authenticated configuration management, a controlled deployment artifact channel, or removable media under the customer's custody). The trust anchor for validating the bundle must itself be installed or fingerprint-verified through that trusted administrative channel. The TCP connection is not the delivery channel.
6. **Redeem and pin.** Before sending enrollment authorization, the Runner validates the service-root signature, validity, audience, endpoint, ComputerId/RunnerId, Runner public-key fingerprint, and per-Runner SEM key binding. It proves possession of its Runner private key in the redeem exchange. SEM atomically consumes the one-time authorization and confirms the exact relationship. The Runner pins the per-Runner SEM public key and binding metadata only after successful validation.
7. **Establish Secure Channel.** The first TCP handshake authenticates the pinned per-Runner SEM key and the enrolled Runner key. It does not accept a replacement SEM key from the network and does not use the rotation protocol to establish initial trust.

The provisioning bundle is integrity-protected and signed, not treated as secret merely because it contains public keys. The one-time enrollment authorization is secret: it must be short-lived, single-use, scoped to the exact relationship and Runner public-key fingerprint, stored server-side only as a verifier/hash where feasible, redacted from logs, rate-limited, and invalidated on expiry, cancellation, or successful redemption. A stolen bundle must not permit enrollment with a different Runner key. Replaying the same bundle must be idempotently rejected after consumption.

### 16.3 Failure, replacement, and recovery

- Invalid signature, wrong service root, wrong audience/endpoint, wrong ComputerId/RunnerId, Runner public-key fingerprint mismatch, expired/consumed authorization, or failed Runner proof-of-possession aborts enrollment without changing active identity state.
- If bundle delivery fails before redemption, an administrator may cancel and reissue a new bundle; the previous authorization is invalidated.
- If the Runner loses its private key before redemption, the administrator cancels the pending intent and creates a new enrollment request and bundle.
- If an already enrolled Runner loses its private key, first-enrollment is not silently repeated. Use the separately authorized administrative lost-key recovery process, which revokes the old Runner key/session and issues a replacement only after an auditable human authorization.
- If SEM loses a per-Runner private key, it must not silently generate a different key under the same key ID/version. Restore from protected backup or enter an explicit administrative recovery/re-enrollment process that revokes the prior identity and re-provisions the Runner through a newly trusted bundle.
- A restored key must be checked against its recorded public-key fingerprint, key ID/version, relationship binding, and audit metadata before activation.

### 16.4 Per-Runner SEM key lifecycle invariants

The storage technology remains an implementation choice, but the following operational contract is normative:

- Generate each per-Runner SEM key pair with a CSPRNG and unique key material; key generation and activation are separately audited.
- Enforce storage access isolation by ComputerId/RunnerId. A process or operator authorized for one relationship must not implicitly gain access to all other private keys.
- Encrypt/protect private keys at rest using a supported OS keystore, HSM, or protected secret store; never store private-key bytes in ordinary application tables or logs.
- Backups must preserve confidentiality and integrity, be access-controlled and auditable, and be restore-tested. Backup material must not be delivered to Runners.
- Persist key ID, version, public-key fingerprint, relationship binding, status, creation/activation/revocation timestamps, and audit references durably.
- SEM restart must load the same active identity or fail closed; it must never regenerate a replacement identity automatically.
- No global service signer fallback is permitted for a missing per-Runner key record.

### 16.5 Rotation and compatibility state contract

Identity-key rotation is a versioned identity-lifecycle operation, not a Secure Channel session rekey.

- Existing HTTP V1 Runner rotation DTO/endpoint semantics remain unchanged. A new versioned contract is required for old-key authorization plus new-key proof-of-possession; no implicit optional field or silent wire-contract mutation is permitted.
- The same two-proof rule applies to SEM per-Runner key rotation. SEM rotation is initiated only by an authenticated, audited administrative authority; possession of a Runner channel session alone is not sufficient to authorize changing the SEM trust identity.
- A rotation request binds the relationship, old key ID/version, exact new public key and fingerprint, next key ID/version, request ID, issue/expiry context, and both signatures over domain-separated canonical statements.
- States are explicit: pending → authorized-and-PoP-verified → scheduled/overlap → active → old-key-revoked. Only one next-version transition may be pending for a relationship at a time.
- Activation uses compare-and-swap/version fencing and an idempotency key. A retry with the same request ID and identical body returns the recorded outcome; same request ID with different content is rejected. A lost response must not create a second activation.
- Overlap is opt-in, time-bounded, and purpose-limited to migration/recovery. The old key cannot authorize a second next-version rotation once the new version is active. Expired overlap cannot be extended by a stale request.
- Stale versions, concurrent conflicting rotations, replayed proofs, skipped versions, and rollback attempts fail closed.
- Revocation/activation events are durably committed before acknowledgement and propagated to every active session owner.

### 16.6 Active-session revocation and execution fencing

The protocol must not leave revocation timing undefined. Proposed V1 acceptance target: **no more than 5 seconds** from durable revocation commit to termination/fencing of every session authenticated with that key. This is a design target requiring owner approval and load/race testing, not a measured guarantee.

- SEM's identity authority is the source of truth. Every session is bound to ComputerId, RunnerId, key IDs/versions, and a monotonically increasing session generation.
- Revocation increments the authoritative identity/session generation and emits a durable revocation event.
- Every command admission checks that its session generation and identity versions are still current; a stale session cannot begin new work.
- The active session owner must receive revocation and close the channel. If event delivery is delayed or lost, a bounded revalidation/lease mechanism must enforce the five-second ceiling.
- In-flight command handling must define a linearization point: work not yet admitted is rejected; already admitted work is fenced according to existing execution ownership rules and cannot be duplicated by a reconnect.
- A reconnect always performs a fresh handshake and obtains the current generation. Old sessions cannot resume or regain authority.
- The five-second bound must be tested under process restart, network partition, concurrent reconnect, command admission race, and revocation fan-out. If the architecture cannot meet the bound, the owner must explicitly choose a different bound before protocol freeze.

### 16.7 R3 disposition and roadmap boundary

R3-01 through R3-05 are now addressed as normative design proposals in this addendum and the corresponding protocol, threat-model, and acceptance addenda. They remain subject to independent review; no claim of implementation or verification is made. R3-06 historical sequencing notes are retained as dated R2 observations and corrected by the R3 synchronization record.

The current repository rule still defers transport-security implementation until after SEM 2.0. This addendum does not amend that rule or authorize SC-02. A roadmap amendment requires an explicit owner decision and corresponding updates to the governing `AGENTS.md` and `plan.md` records.

## 17. SC-01-R4-FIX — enrollment redemption and revocation contract (2026-12-04)

This addendum supersedes any earlier statement in §§7, 8, and 14.2 that first-enrollment transport selection remains open. The selected V1 bootstrap remains the administrator-delivered signed provisioning bundle. This addendum closes the transport question for redeeming that bundle; it does not select or freeze the later full Secure Channel handshake.

### 17.1 Redeem transport: pinned-key authenticated challenge-response

The Runner MUST NOT transmit the one-time enrollment authorization as a bearer value, in plaintext or inside an unauthenticated HTTP request. V1 redemption uses a narrowly scoped bootstrap challenge-response over TCP, authenticated by the exact per-Runner SEM public key already pinned from the trusted provisioning bundle.

1. The Runner opens a TCP connection to the bundle's exact endpoint authority and sends a bootstrap hello containing the protocol/profile identifier, bundle ID, request ID, exact ComputerId/RunnerId, Runner public-key fingerprint, and a fresh CSPRNG client nonce. It sends no enrollment authorization secret.
2. SEM resolves the exact pending relationship and replies with a challenge containing the same binding tuple, a fresh CSPRNG server nonce, challenge ID, expiry, and the SEM per-Runner key ID/version. SEM signs a domain-separated canonical challenge transcript with that per-Runner SEM identity key.
3. Runner verifies the SEM signature against the pinned per-Runner SEM public key and checks every binding field, endpoint/audience, nonce, expiry, and bundle/request ID. It MUST abort on mismatch and MUST NOT disclose an authorization proof before this verification.
4. Runner derives a one-time proof key from the high-entropy authorization secret using HKDF-SHA-256 with a bundle-specific salt and a fixed, domain-separated protocol label. Runner then sends (a) an Ed25519 signature proving possession of the enrolled Runner private key over the complete canonical challenge transcript and (b) an HMAC-SHA-256 proof over that same transcript using the derived proof key. The authorization secret and derived proof key are never transmitted.
5. SEM verifies the Runner signature, HMAC proof, pending authorization, exact relationship/key binding, challenge freshness and unused status. It atomically consumes the one-time authorization and challenge ID with the enrollment state transition. Concurrent or repeated redemption cannot create a second enrollment.
6. SEM returns a non-secret signed result bound to the request/challenge and resulting identity versions. Runner verifies it before recording the enrollment as complete.

The server stores only the verifier material required to validate the HMAC proof (derived proof key), protected as an enrollment secret; it MUST NOT store or log the raw authorization secret. The authorization secret MUST be generated with at least 256 bits of CSPRNG entropy, short-lived, single-use, relationship- and Runner-key-bound, and rate-limited. The HMAC proof is challenge-bound and is not a reusable bearer credential. Challenge IDs and authorization consumption require durable atomic replay protection.

This bootstrap exchange provides SEM authentication and enrollment authorization integrity; it does NOT provide confidentiality for arbitrary application data and MUST carry no task payloads or reusable secrets. The signed bundle and pinned SEM key prevent an active network attacker from substituting SEM. A transparent relay can at most forward the exact authenticated exchange; it cannot change the relationship, key, audience, endpoint, or authorization context. Network blocking remains a denial-of-service risk. After redemption, all sensitive business traffic MUST use the separately reviewed Secure Channel; there is no plaintext fallback.

This challenge-response construction is a proposed protocol contract, not an invitation to invent ad hoc cryptography in code. Before implementation, the canonical encoding, domain-separation labels, HKDF inputs, HMAC input, signature input, nonce sizes, challenge expiry, atomic-consumption semantics, and Rust/C# test vectors MUST be independently reviewed and frozen. If that review rejects this construction, the alternative MUST preserve the same invariants: no bearer authorization transmission, prior SEM authentication from the trusted bundle, Runner PoP, audience/relationship binding, and atomic replay-resistant consumption.

### 17.2 Revocation lease and bounded session fencing

The proposed five-second target is narrowed to a measurable session-authority SLO: from durable revocation commit, every session using the revoked key MUST be unable to admit a new command and MUST be closed or fenced within five seconds. This is not a promise to forcibly terminate arbitrary operating-system processes or undo external side effects from work already admitted.

- A session is valid only while holding an authority lease issued by SEM for its exact ComputerId/RunnerId, key IDs/versions, and session generation. A lease's maximum validity MUST be no greater than five seconds; implementations may use a shorter interval.
- Lease expiry is evaluated using a monotonic clock. Wall-clock rollback, process pause, reconnect, or a network partition MUST NOT extend an already issued lease.
- Before admitting each new command, Runner and SEM command-admission paths MUST verify that the session lease is unexpired and that its identity versions/generation are current. Expired or unverifiable authority is fail-closed: reject new command admission and close/fence the session.
- Revocation durably increments the authoritative generation before acknowledgement and prevents further lease renewal for the revoked generation. Event fan-out accelerates closure but is not the correctness mechanism; lease expiry is the bounded fallback when events are delayed or lost.
- A reconnect MUST perform a fresh handshake and obtain a lease for the current generation. A stale session cannot renew itself or resume authority.
- Commands already admitted before revocation follow the existing execution-ownership and fencing contract. This five-second session SLO does not assert process kill or cancellation of arbitrary side effects. The implementation must separately prove that reconnect cannot duplicate an admitted command and must define whether/how an in-flight command is cancelled, drained, or allowed to finish. If existing execution ownership cannot fence that work safely, protocol freeze is blocked until the execution contract is amended.
- Tests MUST measure the revocation-commit-to-command-admission-denial bound under partition, lost event, process pause/restart, concurrent reconnect, lease renewal race, and command admission race.

The five-second SLO remains **proposed and requires explicit owner approval**. It MUST NOT be described as achieved until implementation tests demonstrate the bound on supported SEM/Runner deployments.

### 17.3 Historical text and decision boundaries

Earlier bootstrap descriptions in §§7, 8, and 14.2 are pre-R3/R4 design history wherever they say the first-contact transport is undecided; §16.2 and this §17.1 are the current selected proposal. Earlier sequencing observations in §15.4 remain historical snapshots, not current branch instructions. The D-04 issuer/subordinate hierarchy still requires a separate reviewed D-04 decision amendment before protocol freeze.

No wire profile, algorithm suite, full channel handshake, implementation, migration, or roadmap change is authorized by this addendum.
