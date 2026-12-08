# Runner Secure Channel V1 — Acceptance Criteria

- Status: **DRAFT — SC-01 acceptance proposal**
- Date: 2026-12-04

## A. SC-01 design acceptance

- [ ] Architecture preserves existing Computer/Runner identity authority and Ed25519 identity keys.
- [ ] Independent TCP transport is specified; HTTPS certificate deployment is not a prerequisite.
- [ ] Threat model covers passive and active network attackers, bootstrap substitution, replay, downgrade, resource exhaustion, revocation, and endpoint limitations.
- [ ] Exact handshake construction is selected from a reviewed protocol/library; no custom cryptographic composition is assumed safe.
- [ ] SEM trust-anchor bootstrap and service-key rotation are specified.
- [ ] Ed25519 identity keys, X25519 ephemeral keys, and AEAD session keys have distinct purposes and storage lifecycles.
- [ ] TCP framing, AEAD record header, nonce discipline, sequence/replay behavior, rekey, and limits are normative.
- [ ] Active-session revocation and execution fencing interaction are specified.
- [ ] Rust and C# library compatibility is evidenced.
- [ ] Owner explicitly authorizes SC-02 after independent review.

## B. Runtime security acceptance (future SC-02+)

- [ ] SEM authenticates only an enrolled Runner with the active, non-revoked Ed25519 key.
- [ ] Runner authenticates the intended SEM using a trusted SEM identity anchor.
- [ ] Wrong audience, endpoint, ComputerId, RunnerId, key ID/version, ephemeral key, nonce, protocol version, or suite causes handshake failure.
- [ ] Captured TCP traffic does not disclose business payloads or reusable credentials.
- [ ] Handshake and record tampering is detected.
- [ ] Replayed handshakes and records are rejected.
- [ ] No plaintext fallback or downgrade path exists.
- [ ] Session keys are unique per handshake and not persisted.
- [ ] Directional keys/nonces are independent and nonce uniqueness is proven.
- [ ] Old/revoked identity cannot create a new session.
- [ ] Revocation of an active session meets the frozen propagation bound.
- [ ] Oversized/malformed frames are rejected before unbounded allocation.
- [ ] Fuzzing and connection-flood tests remain resource bounded.
- [ ] Rust/Linux and C#/Windows implementations pass the same positive and negative protocol corpus.
- [ ] Restart/reconnect always creates a fresh authenticated session.
- [ ] No secret, private key, session key, reusable proof, or decrypted payload appears in logs.
- [ ] Existing execution lifecycle, fencing, outbox/inbox, and process-exit evidence invariants remain intact.

## C. Independent security review

- [ ] Reviewer independently checks the exact source/specification, not only the implementer's summary.
- [ ] All Critical/High findings are closed or explicitly accepted by the owner with documented residual risk.
- [ ] No open issue permits identity substitution, plaintext downgrade, nonce reuse, replay, or unauthorized business-message processing.
- [ ] Reviewer reports the exact document commit SHA and scope reviewed.
- [ ] Implementation authorization is a separate owner decision.


## D. Per-Runner SEM identity and bilateral rotation acceptance

- [ ] SEM has a distinct SEM identity key pair for every enrolled Runner relationship; no SEM private key is shared across Runner relationships.
- [ ] SEM key records are immutably scoped to ComputerId/RunnerId and include key ID/version.
- [ ] SEM-A key cannot authenticate Runner B; cross-Runner key substitution and lookup tests fail closed.
- [ ] Runner stores/pins only its corresponding SEM public key identity; SEM and Runner private keys never leave their owning host.
- [ ] SEM per-Runner private keys survive restart/restore without silent regeneration and have a documented protected storage/recovery policy.
- [ ] Compromise/rotation/revocation of one Runner's SEM key does not affect other Runner relationships.
- [ ] Both SEM-key and Runner-key rotation require old-key authorization and new-key proof-of-possession.
- [ ] Rotation binds the exact new public key, key ID/version, ComputerId/RunnerId, request ID, and freshness context.
- [ ] Rotation is atomic, idempotent, replay-resistant, and rejects stale-version rollback.
- [ ] Revoked identity keys invalidate active sessions within the specified bound.
- [ ] First Enrollment remains a separate bootstrap path and securely pins the initial per-Runner SEM public key; it does not use the post-enrollment rotation protocol.
- [ ] Existing Runner rotation implementation is checked for new-key proof-of-possession; any gap is tracked for SC-02.


## E. R2 main-baseline audit gates

- [ ] Replace the current single global SEM Runner signer with a fail-closed per-Runner signer/key resolver; no global fallback is permitted.
- [ ] Persist and protect each per-Runner SEM private key independently, with restart/recovery and revocation semantics.
- [ ] Specify first-enrollment provisioning and pinning of the correct per-Runner SEM public key using a trusted bootstrap anchor, separate from post-enrollment rotation.
- [ ] Version the Runner rotation contract and require both old-key authorization and new-key proof-of-possession; verify the same for SEM-key rotation.
- [ ] Add cross-Runner substitution, missing-new-PoP, invalid-new-PoP, replay, concurrency, and recovery negative tests.
- [x] PR #20 was synchronized to the then-current main baseline before R3; the old R2 rebase prerequisite is a historical checklist item, not a current outstanding gate.


## F. SC-01-R3 trust bootstrap and identity hierarchy gates

- [ ] D-04 service identity is explicitly defined as the SEM deployment trust root/issuer for subordinate per-Runner channel identities; no competing implicit trust root remains.
- [ ] A separately reviewed D-04 amendment defines the issuer/subordinate identity relationship, binding statement format, canonical signed bytes, validity and revocation semantics.
- [ ] Every per-Runner SEM binding is signed by the D-04 service identity and binds issuer, audience, exact ComputerId/RunnerId, SEM public key, key ID/version, purpose, validity and unique binding ID.
- [ ] V1 first enrollment uses an administrator-delivered signed provisioning bundle; no unauthenticated TCP TOFU is permitted.
- [ ] Runner Ed25519 private key is generated locally and never included in the enrollment request or provisioning bundle.
- [ ] Bundle binds the exact Runner public-key fingerprint, ComputerId/RunnerId, SEM audience/endpoint, per-Runner SEM public key binding, service-root fingerprint, unique request/bundle ID, expiry and one-time authorization.
- [ ] Runner verifies the service-root fingerprint through a trusted administrator delivery path and validates the entire bundle before sending enrollment authorization.
- [ ] One-time authorization is short-lived, single-use, relationship- and Runner-key-bound, redacted from logs, rate-limited, and stored server-side as a verifier/hash where feasible.
- [ ] Enrollment redemption proves possession of the Runner private key and atomically consumes the authorization.
- [ ] Wrong issuer/root, signature, audience, endpoint, ComputerId/RunnerId, Runner-key fingerprint, expiry, replay, cancellation or PoP causes fail-closed rejection without activating identity state.
- [ ] Bundle cancellation/reissue, Runner private-key loss before and after enrollment, SEM key loss, protected restore and explicit re-provisioning are specified and audited.
- [ ] SEM never silently regenerates a per-Runner identity under an existing key ID/version and never falls back to a global channel signer.

## G. SC-01-R3 rotation, revocation and compatibility gates

- [ ] Existing HTTP V1 rotation DTOs and semantics remain unchanged.
- [ ] New Runner rotation contract is separately versioned and requires old-key authorization plus new-key PoP.
- [ ] SEM per-Runner key rotation requires old-key authorization, new-key PoP, and authenticated administrative authorization.
- [ ] Rotation binds exact relationship, old/new key IDs and versions, new public key/fingerprint, request ID and freshness context.
- [ ] Rotation state machine, bounded overlap, atomic version fencing, durable idempotency, lost-response retry, concurrency, replay and rollback behavior are normative.
- [ ] SEM per-Runner key generation, access isolation, protected at-rest storage, backup confidentiality, restore validation, audit and fail-closed disaster recovery are specified.
- [ ] Proposed active-session revocation target is explicitly approved by owner; current proposal target is ≤5 seconds from durable revocation commit to session termination/fencing.
- [ ] Session generation is checked at command admission; delayed/lost revocation notifications are covered by bounded revalidation/lease.
- [ ] Revocation races with in-flight commands and reconnects preserve existing Computer-level single-execution and execution fencing.
- [ ] Rust/Linux and C#/Windows share positive/negative vectors for provisioning bundle validation, Runner PoP, both rotation directions, idempotent retry, concurrent rotation, revocation fan-out and stale-session command rejection.
- [ ] The five-second revocation target is demonstrated under restart, network partition, dropped event, reconnect and command-admission race tests before it is claimed as achieved.

## H. Repository sequencing and roadmap gates

- [ ] R2-04 sequencing text remains clearly marked as a historical observation; current branch state is recorded as synchronized to main at `28b645b3f1f47459eae667c55cb0d18189230f10` (ahead 1 / behind 0 at R3 start).
- [ ] R3 design changes remain documentation-only and independently reviewed against an exact commit SHA.
- [ ] Current `AGENTS.md` transport-security deferral and `plan.md` SEM 2.0 evaluation-only status remain in force unless the owner explicitly approves a roadmap amendment.
- [ ] No SC-02 implementation, SEM 1.x/V1.0 merge, or production-security claim is inferred from this proposal or passing CI.

## I. SC-01-R4 enrollment redemption and revocation gates

- [ ] Redeem never transmits the raw one-time authorization secret or any reusable bearer credential.
- [ ] Runner authenticates the SEM challenge using the exact per-Runner SEM public key pinned from the administrator-delivered signed bundle before sending proof.
- [ ] Challenge binds bundle/request IDs, profile, ComputerId/RunnerId, Runner public-key fingerprint, audience, endpoint, SEM key ID/version, fresh client/server nonces, challenge ID and expiry.
- [ ] Runner Ed25519 PoP and HMAC authorization proof cover the same canonical, domain-separated challenge transcript.
- [ ] Authorization secret has at least 256 bits of CSPRNG entropy; derived proof key uses reviewed HKDF-SHA-256 salt/info; raw secret and proof key never cross the wire.
- [ ] SEM protects verifier material, atomically consumes authorization and challenge ID, and rejects replay/concurrent duplicate redemption.
- [ ] Bootstrap exchange carries no task payloads or application secrets; no plaintext fallback exists for sensitive business traffic.
- [ ] MITM substitution, passive capture, transparent relay, replay, race, expiry, malformed frame and rate-limit tests are specified.
- [ ] Canonical encoding, domain separation, HKDF/HMAC/signature inputs and Rust/C# vectors receive independent cryptographic review before implementation.
- [ ] Every active session holds an SEM-issued authority lease bound to the exact relationship, key versions and session generation.
- [ ] Lease maximum is no greater than five seconds, uses monotonic expiry, and fails closed on expiry, uncertainty or partition.
- [ ] Every command admission checks lease expiry and authoritative generation; revocation prevents renewal and stale reconnect.
- [ ] Five-second SLO is explicitly approved by the owner and measured from durable revocation commit to session closure/fencing and new-command denial.
- [ ] In-flight work semantics are separately specified against existing execution ownership/fencing; reconnect cannot duplicate admitted work; no forced-process-termination claim is made.
- [ ] Pre-R3/R4 open-bootstrap text and R2 sequencing notes are marked as superseded/historical; D-04 amendment remains a separate freeze gate.

