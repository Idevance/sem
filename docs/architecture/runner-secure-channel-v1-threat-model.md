# Runner Secure Channel V1 — Threat Model (Draft)

- Status: **DRAFT — SC-01 review input**
- Date: 2026-12-04
- Scope: Independent TCP SEM ↔ Runner channel without HTTPS certificates.

## 1. Assets

1. SEM service identity private key and trust-anchor state.
2. Runner Ed25519 identity private key and key-version state.
3. Ephemeral X25519 private values and derived directional session keys.
4. Enrollment tokens, recovery authorization, and administrative credentials.
5. ComputerId/RunnerId bindings and execution authorization.
6. Task/control payloads, execution status, results, and evidence.
7. Replay/sequence state, connection/session generations, and audit records.

## 2. Security objectives

- Mutual authentication: Runner authenticates the intended SEM; SEM authenticates the enrolled Runner and its Computer binding.
- Confidentiality and integrity for all business records after handshake.
- Transcript binding to prevent identity, endpoint, audience, protocol, and algorithm negotiation substitution.
- Replay resistance and ordered per-direction record processing.
- Forward secrecy, subject to selected handshake pattern and ephemeral-key handling.
- Fail-closed behavior on all authentication, framing, sequence, and cryptographic errors.
- Key separation between identity signing, ephemeral agreement, and traffic encryption.
- Cross-language interoperability with identical security semantics on Linux and Windows.

## 3. Adversary capabilities

Assume an attacker can observe, record, delay, reorder, duplicate, inject, modify, and drop TCP traffic; connect to exposed listener ports; send malformed/oversized frames; cause reconnect storms; and attempt protocol downgrade or identity substitution.

Do not assume the network is private merely because a customer describes it as an internal LAN. Private-network placement reduces exposure but does not replace cryptographic authentication/confidentiality.

## 4. Threats and required controls

| Threat | Required control | Required test |
|---|---|---|
| Passive traffic capture | AEAD encryption after authenticated handshake | Captured application records reveal no plaintext or reusable secrets |
| Active MITM | SEM trust-anchor verification plus Runner Ed25519 proof bound to transcript | Substitute SEM key / Runner key; handshake fails |
| First-contact key substitution | Out-of-band fingerprint verification; no unauthenticated TOFU | Wrong bootstrap fingerprint rejected |
| Runner identity spoofing | Verify active Ed25519 key, key ID/version, ComputerId and RunnerId binding | Wrong identity/key version rejected |
| SEM impersonation | Verify SEM identity and intended audience | Wrong SEM identity/audience rejected |
| Handshake downgrade | Authenticate protocol and suite negotiation in transcript | Mutated version/suite rejected |
| Replay handshake | Fresh nonces, ephemeral keys, one-time challenge where applicable, transcript binding | Replay old handshake rejected |
| Replay record | Per-direction sequence number and AEAD nonce discipline | Duplicate/old record rejected |
| Record tampering | AEAD tag and authenticated header | Flip header/ciphertext/tag; record rejected |
| Cross-session injection | Session-specific traffic keys and connection/session binding | Record from another session rejected |
| Key compromise | Ephemeral DH, short-lived session keys, rekey/close limits, revocation | Verify new session keys after reconnect; revoked identity cannot establish new session |
| Resource exhaustion | Frame limits, handshake timeout, rate/concurrency limits, bounded buffers | Fuzz and load tests remain bounded |
| Parser differential | One normative framing/encoding and cross-language vectors | Rust/C# differential corpus |
| Log leakage | Structured allowlist; no secrets or plaintext payloads | Automated log scan |
| Crash/restart confusion | Sessions are volatile; fresh handshake after restart | Restart both sides; old session records rejected |
| Revocation race | Defined session invalidation/propagation contract | Revoke during active session and verify bounded termination |
| Key rotation race | Version fencing and atomic identity state transition | Concurrent rotation and stale proof tests |

## 5. Explicit limitations

The channel cannot protect against:

- compromise of SEM or Runner host OS/process/memory;
- theft of an unlocked identity private key;
- malicious administrators authorized to replace trust anchors;
- traffic analysis (peer addresses, timing, volume);
- denial of service by network blocking or resource saturation beyond mitigations;
- insecure first-contact fingerprint distribution;
- malicious or vulnerable cryptographic libraries.

These limitations must be stated in deployment documentation.

## 6. High-risk unresolved areas

1. Correctly binding existing Ed25519 identities into the selected authenticated key exchange without unsafe key conversion.
2. First-contact SEM trust bootstrap and service identity rotation.
3. Revoking an identity while a long-lived TCP session is active.
4. Session generation/fencing interaction with SEM execution ownership and reconnect races.
5. Rust/C# implementation differences in byte encoding, signature input, AEAD nonce construction, and error handling.
6. Whether enrollment/rotation endpoints remain reachable over unauthenticated HTTP and what sensitive data they carry.
7. Denial-of-service exposure of a publicly reachable TCP listener.

## 7. Review questions

Independent reviewers must answer:

- Is the selected handshake composition a recognized, reviewed protocol construction?
- Does the transcript bind both identities, both ephemeral keys, audience, endpoint, protocol version, and suite?
- Is the first SEM trust anchor authenticated out of band?
- Are Ed25519 and X25519 keys fully separated?
- Are directional key derivation and nonce uniqueness formally specified?
- Are record ordering, replay, rekey, reconnect, and revocation behavior complete?
- Can an attacker force plaintext or weaker-suite fallback? (Required answer: no.)
- Are the chosen Rust and C# libraries maintained and independently interoperable?
- Does the protocol preserve existing execution fencing and audit invariants?


## 8. Per-Runner SEM identity and rotation threats

The owner decision is one distinct SEM identity key pair per enrolled Runner relationship. A single SEM private key shared by all Runner relationships is out of scope.

| Threat | Required control | Required test |
|---|---|---|
| SEM key for Runner A used to impersonate SEM to Runner B | Per-Runner key IDs/versions and immutable ComputerId/RunnerId binding in the authenticated transcript | Substitute A's SEM key into B's connection; reject |
| Cross-Runner key confusion | Lookup and authorization are scoped to the exact enrolled Runner relationship | Attempt cross-Runner key lookup and replay; reject |
| One SEM per-Runner key compromise spreads to all Runners | No private-key material reuse across Runner relationships; isolated access policy and rotation | Rotate/revoke A; B's key and channel remain unchanged |
| SEM restart loses or regenerates a per-Runner identity | Protected persistent key storage and explicit recovery/restore procedure | Restart/restore SEM and verify the same pinned key identity |
| Unauthorized SEM key replacement | Old SEM key authorizes exact new key and new SEM key proves possession | Test missing/invalid old signature and missing/invalid new-key PoP |
| Unauthorized Runner key replacement | Old Runner key authorizes exact new key and new Runner key proves possession | Test missing/invalid old signature and missing/invalid new-key PoP |
| Stale or replayed rotation | Freshness, expected-next-version check, idempotency, atomic activation | Replay request; concurrent requests; stale version rollback attempt |
| First-enrollment MITM | Existing enrollment bootstrap must authenticate initial SEM public key out of band/trusted path | Replace initial SEM public key; enrollment must fail |

Do not equate encryption of a public key with authentication of that key. Public keys are not secrets. Trust comes from the authenticated bootstrap or from the old-key authorization plus new-key proof-of-possession, all bound to the intended Runner relationship.


## 9. R2 baseline findings against current main (HISTORICAL SNAPSHOT — NOT CURRENT SEQUENCING)

| Finding | Evidence in current main | Security/design consequence | Required disposition |
|---|---|---|---|
| R2-01: SEM identity is global | One `ServiceIdentityKey` is loaded from one path and one `ServiceKeySignerAdapter` is injected into shared Runner `IdentityPorts`; challenge/assertion signing uses that signer | Current code cannot enforce one SEM identity key pair per Runner; a global-key compromise has cross-Runner blast radius | Design and implement a per-Runner signer resolver and isolated durable key records; no global fallback |
| R2-02: Runner rotation lacks new-key PoP | Rotation DTO/command expose one signature; application verifies old active key's signature over new public key/version only | The server accepts an old-key-authorized public key without proving the requester possesses its private key | Version the rotation contract and require old-key authorization plus new-key PoP; add negative tests |
| R2-03: Per-Runner SEM bootstrap is unspecified in existing enrollment | Enrollment binds Runner public key, while SEM challenge/assertion signatures use global service key; no per-Runner SEM public key is generated/pinned in the inspected path | First connection could be vulnerable to key substitution if it trusts an unauthenticated TCP-provided key | Specify and independently review an authenticated first-enrollment trust anchor and delivery/pinning flow before protocol freeze |
| R2-04: Rebase prerequisite not met | Current PR-convergence report keeps #20 outside V1.0 queue until foundation PRs merge; #10–#19 remain open at audit time | Rebasing now would contradict the repository's documented merge sequencing and create avoidable churn | Keep branch history untouched; rebase only after foundation stack is merged |

These are source/design findings, not implementation changes. R2-01 through R2-03 remain open review blockers.


## 10. SC-01-R3 threat-model addendum (2026-12-04)

### 10.1 Trust hierarchy and provisioning-bundle threats

The D-04 SEM deployment service identity is the trust root/issuer. A per-Runner SEM channel identity is a subordinate identity signed/bound by that root and scoped to exactly one ComputerId/RunnerId. The Runner pins the per-Runner public key only after validating the signed binding statement and trusted administrative delivery.

| Threat | Required control | Required test |
|---|---|---|
| Provisioning bundle substituted in transit | Bundle signature under the D-04 service identity plus independently trusted service-root fingerprint | Modify bundle fields/signature; Runner rejects |
| Wrong service root installed | Fingerprint verified through trusted admin channel; no network TOFU | Replace root key; Runner rejects |
| Bundle issued for another Runner | Signed binding includes exact ComputerId, RunnerId and Runner public-key fingerprint | Swap Runner IDs/public key; reject |
| Bundle stolen before redemption | Short-lived, single-use authorization bound to exact Runner key fingerprint and relationship; Runner PoP | Redeem with different key; reject |
| Bundle replay after redemption/cancellation | Durable one-time consumption/cancellation state and request ID | Replay consumed/cancelled bundle; reject |
| Enrollment relay / MITM | Runner validates SEM trust binding before sending authorization; authorization alone cannot register a different key; Runner signs challenge | MITM substitutes SEM key or Runner key; reject |
| Enrollment secret leakage | Redaction, no secret logging, verifier/hash storage where feasible, expiry and rate limits | Log scan and expired/replayed-token tests |
| SEM service-root key compromise | Explicit issuer-key rotation, scoped subordinate bindings, audited re-provisioning | Revoke root and verify subordinate trust invalidation |
| Per-Runner key loss / accidental regeneration | Protected backup/restore; no silent regeneration under same key ID/version | Delete active key; service fails closed until restore/recovery |

### 10.2 Rotation, recovery, and revocation threats

| Threat | Required control | Required test |
|---|---|---|
| Existing HTTP V1 rotation compatibility break | Separate versioned rotation contract; existing DTO remains unchanged | V1 compatibility regression and V2 vector tests |
| SEM-key rotation by unauthorized Runner | Authenticated administrative authorization plus old-key authorization and new-key PoP | Runner-only request cannot rotate SEM identity |
| Lost rotation response causes duplicate activation | Durable idempotency record keyed by request ID and exact request digest | Retry same request after simulated lost response |
| Conflicting concurrent rotations | One pending next-version transition; CAS/version fencing | Race two valid next-version requests; one wins |
| Revoked key continues to issue commands | Session-generation check on command admission and bounded revocation propagation | Revoke while idle and during command admission |
| Revocation event lost/delayed | Durable event plus bounded revalidation/lease | Drop event bus delivery; session fenced within target bound |
| Reconnect revives stale authority | Fresh handshake checks authoritative key/session generation | Reconnect using stale version/generation; reject |
| Backup restore substitutes a different key | Validate restored public-key fingerprint, key ID/version, and relationship | Restore wrong key blob; fail closed |

### 10.3 Revocation bound

The proposal's target is at most five seconds from durable revocation commit to termination/fencing of every session authenticated with the revoked key. This is a proposed acceptance threshold, not a proven property. It must be demonstrated under process restart, network partition, lost revocation notification, concurrent reconnect, and in-flight command races. If the architecture cannot meet it, the owner must approve a different bound before protocol freeze.

### 10.4 Historical R2 sequencing correction

Threat Model §9's R2-04 records the branch state observed during the R2 audit and remains historical. It must not be read as current state. After the V1.0 foundation PRs were completed, PR #20 was synchronized onto current main at commit `28b645b3f1f47459eae667c55cb0d18189230f10`; current comparison at R3 review was ahead 1 / behind 0. The R2 observation is preserved for audit history, not current sequencing guidance.

## 11. SC-01-R4 threat-model addendum (2026-12-04)

### 11.1 Enrollment redemption threats

The R3 administrator-delivered bundle establishes the trust anchor before TCP contact. The R4 proposal additionally prevents the one-time enrollment authorization from being sent as a reusable bearer credential.

| Threat | Required control | Required test |
|---|---|---|
| Passive capture of enrollment authorization | Authorization secret never transmitted; challenge-bound HMAC proof only | Capture exchange and prove no raw secret or reusable bearer value appears |
| SEM substitution during redemption | SEM signs fresh challenge with the exact per-Runner key pinned from trusted bundle | Substitute SEM key, key version, endpoint, or audience; Runner aborts before proof |
| Runner-key substitution | Runner Ed25519 PoP signs the complete challenge binding tuple | Change Runner key/fingerprint/ComputerId/RunnerId; reject |
| HMAC proof replay | Fresh client/server nonces, unique challenge ID, durable one-time atomic consumption | Replay captured proof or race duplicate redemption; reject |
| Offline guessing from captured proof | Authorization secret has at least 256 bits CSPRNG entropy; HMAC key derived with domain-separated HKDF | Verify no low-entropy code path; security review of derivation |
| Active MITM/relay | Signed SEM challenge and Runner PoP bind endpoint, audience and relationship; relay cannot alter transcript | MITM modification/substitution fails; transparent relay cannot enroll a different key |
| Enrollment endpoint abuse | Strict frame/size/time limits, rate limits, pending-intent checks, bounded concurrency | Fuzz and load tests remain bounded |
| Secret leakage through logs/storage | Raw secret never stored/logged; derived verifier protected; allowlist logging | Automated log scan and storage review |

The challenge-response exchange does not provide confidentiality for application traffic. It is restricted to bootstrap messages and must not carry task data, reusable credentials, or secrets other than the one-time proof's cryptographic output. Denial of service and traffic analysis remain possible.

### 11.2 Revocation lease threats

| Threat | Required control | Required test |
|---|---|---|
| Revocation event dropped | Authority lease maximum ≤5 seconds; event is an optimization, not sole enforcement | Drop all event delivery and measure admission denial |
| Network partition | Monotonic lease expiry; fail-closed on expiry | Partition Runner and SEM at worst point in lease interval |
| Wall-clock rollback or process pause | Monotonic deadline and expiry re-check before every command admission | Clock rollback, suspend/resume and process pause tests |
| Stale reconnect/lease renewal | Current key version and session generation checked by authority | Reconnect and renewal with revoked generation rejected |
| In-flight execution duplicated | Existing execution ownership/fencing remains authoritative; no reconnect duplicate | Revoke during admission/dispatch and race reconnect |
| Overclaim of revocation | SLO explicitly covers session closure/fencing and new-command denial, not forced process termination | Verify docs, telemetry and tests use the same measured boundary |

The five-second target is proposed and requires owner approval. It does not imply that arbitrary already-running processes or external side effects can be rolled back. If execution ownership cannot safely fence in-flight work, that is a protocol-freeze blocker.

### 11.3 Supersession and historical observations

The R4 bootstrap proposal in the design and protocol draft supersedes pre-R3/R4 statements that redemption transport is undecided. Threat Model §9 and Design §15.4 record historical R2 observations only; their sequencing statements are not current branch instructions. The D-04 issuer/subordinate amendment remains a separate protocol-freeze blocker.
