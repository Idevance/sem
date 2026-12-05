# Cross-repository Runner Identity G1 review (2026-12-05)

## Review scope and fixed targets

This is a read-only source review of the following already-pushed branches. It does not modify any implementation branch and is not a complete penetration test or deployment acceptance.

| Repository | Branch | Reviewed HEAD | Base |
|---|---|---|---|
| smark-sem | `feat/runner-data-channel-v1` | `22a363a923d971adcde70854ae37a0d2041ed050` | `docs/runner-data-channel-v1` @ `d7301648cf0ff621d102daae4af7c7acd8e23063` |
| smark-linux-runner | `feat/linux-sem-identity-v1` | `b451c2917594c4ca392b00a31b418f0892215d9c` | `refactor/agent-launcher-v1` @ `b991613a6b384794777bb3907483caf045b80313` |
| smark-window-runner | `feat/windows-sem-identity-v1` | `cc25a81` (short SHA supplied in the handoff) | `feat/windows-runner-rewrite-01` @ `a7f6697a6e7b136464d25b0bd78801b240511771` |

## CI evidence

- Windows Runner run [47531386373](https://github.com/luqizheng/smark-window-runner/actions/runs/47531386373): `build-and-test-windows-x64` completed successfully; Release x64 build, Release x64 tests and default-platform tests passed.
- SEM Data Channel run [47464703267](https://github.com/luqizheng/smark-sem/actions/runs/47464703267): Rust job completed successfully; format, test and Clippy steps passed.
- SEM contract validation run [47489321364](https://github.com/luqizheng/smark-sem/actions/runs/47489321364): `validate-contracts` completed successfully, including OpenAPI, JSON Schema, fixture and identity contract checks.
- Linux Runner run [47463234212](https://github.com/luqizheng/smark-linux-runner/actions/runs/47463234212): Linux job completed successfully; format, Clippy and tests passed.

CI success establishes the tested build/test result only. It does not establish live SEM interoperability, transport security, deployment readiness, or protocol freeze.

## Positive cross-repository evidence

The identity crypto fixture is byte-identical across the three repositories. Git reports the same blob SHA for the SEM, Linux and Windows copies:

`9e5c93eb541371166ab4e8f8d1008898602142e6`

The shared fixture covers Runner authentication, Runner key rotation, SEM challenge-envelope signatures and SEM identity assertions. This is strong evidence that all three implementations consume the same published test vectors rather than independently generated expected values.

The Windows integration document correctly distinguishes automated fixture verification, mock-verified enroll/authenticate/rotate flows, and still-pending live SEM interoperability.

## Findings

### G1-P1-01 — SEM Data Channel dispatch/session/release race conditions remain unresolved

**Status: OPEN; already recorded by the independent SEM source review R1.**

Existing review PR [smark-sem #25](https://github.com/luqizheng/smark-sem/pull/25) records three P1 findings against the exact SEM implementation HEAD `22a363a923d971adcde70854ae37a0d2041ed050`:

1. Dispatch eligibility predicate is incomplete.
2. Session/key-rotation state is not revalidated during a long-poll claim.
3. A release can be accepted while a queued delivery can still be claimed.

These are blocking because they concern authorization freshness and execution ownership at the dispatch boundary. They must be fixed and independently re-reviewed before the Data Channel is treated as an approved integration contract.

### G1-P1-02 — Linux and Windows accept different SEM origin shapes

**Status: OPEN; overlaps known debt WIN-ID-05.**

Evidence:

- Linux `src/sem_identity/config.rs` extracts the authority by splitting at `/`, `?` or `#` (around lines 149–157), but does not reject a suffix/path.
- Linux `src/sem_identity/client.rs` constructs request URLs by direct concatenation, `format!("{}{}", self.origin(), path)` (around line 176).
- Windows `SemConfig.cs` rejects query/fragment and non-root path suffixes (around lines 261–275), but still accepts a single trailing `/`.
- Windows `SemIdentityClient.cs` builds requests with `new Uri(_origin, path)` (around line 774), whose path resolution differs from Linux string concatenation.

Consequently, the same configured origin can be accepted by both clients yet produce different request paths, and a path-bearing origin can be accepted by Linux even though the client contract describes an origin rather than a base URL.

**Required correction:** define one exact origin grammar in the SEM protocol and shared positive/negative fixtures. Both clients must reject every path, query and fragment (including a trailing slash if the contract says origin-only), then construct endpoint URLs using equivalent semantics. Add parity tests proving both clients accept/reject the same cases and produce the same endpoint path.

### G1-P2-01 — HTTPS acceptance differs between Linux and Windows while transport upgrade is deferred

**Status: OPEN; owner/policy alignment required.**

Evidence:

- Linux `SemIdentityClient::new` only gates `http://` on `allow_insecure_transport`; an `https://` origin is not rejected and is passed to the default Reqwest client.
- Windows `SemIdentityClient` explicitly rejects `https://` and states that HTTPS transport is deferred until after SEM 2.0 (around lines 90–95).
- Current smark-sem `AGENTS.md` says HTTPS/TLS implementation and ingress work are deferred until after SEM 2.0.

This is a platform behavior mismatch and makes the effective supported transport policy unclear. The current SEM protocol draft's `https` mode is a declaration/trusted-ingress gate, not evidence that a complete TLS deployment has been implemented and accepted.

**Required correction:** until the owner explicitly changes the governing transport decision, both clients should fail closed on HTTPS and accept only the documented controlled internal-HTTP mode with explicit opt-in. If HTTPS support is intentionally enabled for Linux, the decision, trust/ingress contract, test matrix and Windows parity must be reviewed together first.

### G1-P2-02 — Data Channel draft's pre-freeze gate text is stale relative to the implementation branch

**Status: OPEN; documentation synchronization.**

The Data Channel draft §14 and its closing paragraph still say that OpenAPI, JSON Schema, session vectors, validator extension and runner conformance checklist are pre-implementation/pre-freeze items and that no implementation is authorized until they close. The implementation branch already contains migration 0006/0007, API implementation, OpenAPI, JSON Schema, session vectors and integration tests.

The document should distinguish:
- items completed by the implementation branch;
- items independently reviewed and accepted;
- remaining owner decisions (heartbeat/resource freshness policy, revocation CLI);
- remaining implementation/review gates (eligibility predicate, long-poll fencing, release race, reconciliation).

Do not silently mark these items complete merely because artifacts exist or CI passes.

## Existing review findings to carry forward

The existing SEM R1 report also records three P2 findings:
- session issuance split-transaction retry failure;
- Resource Report Field semantics/retention gaps;
- incomplete Observation DB CHECK coverage.

It also leaves owner decisions for protocol §14.2 (heartbeat/resource freshness) and §14.3 (session revocation CLI). These remain open until the R1 reviewer records evidence-based acceptance.

## Explicitly not claimed / not yet verified

- No real deployed SEM enrollment/authentication/key-rotation interoperability test (G2/G3).
- No live data-channel test from either Runner.
- No Windows Desktop Agent wiring.
- No Runner data-channel client implementation.
- No transport-security or production-readiness claim.
- The reported `JournalFailure_DoesNotAffectExecutionFacts` Core.Tests race on Windows is reported as reproducible on unchanged baseline `a7f6697`; it is not attributed to this identity branch.

## Review disposition

**CHANGES_REQUIRED — G1 identity implementation is promising and shared-vector parity is demonstrated, but cross-platform origin/transport behavior must be aligned. SEM Data Channel remains blocked by the open P1 findings in review #25.**

Do not merge implementation PRs, declare wire freeze, begin Desktop Agent wiring, or claim G2/G3 completion on the basis of these CI results. Re-review the exact new heads after fixes.
