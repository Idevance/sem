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
- [ ] Complete the documented V1.0 foundation PR merge prerequisite before rebasing PR #20; then re-audit the complete diff and CI at the new HEAD.
