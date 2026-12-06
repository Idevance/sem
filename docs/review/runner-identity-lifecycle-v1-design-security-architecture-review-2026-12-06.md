# Runner Identity Lifecycle V1 Design — Adversarial Security & Architecture Review

- Review date: 2026-12-06
- Target: smark-sem PR #31, design head `10587cbb9fb92258e8194673c18965fdf34d4367`
- Related platform baselines: Linux `7d90146a6a59dfe15725462db3d51c875b648891`; Windows `adc5174b4fe42fb3c7c63629fae1ea6aec9af507`
- Review type: source-backed design review by the assisting reviewer; **not** an independent human security assessment, penetration test, or production-security certification.
- Decision: **CHANGES_REQUIRED** before the proposal can be approved for implementation.

## 1. Executive summary

The proposal correctly separates planned online rotation from SEM-host-local lost-key recovery, keeps identity recovery separate from execution recovery, preserves the Runner/external-Agent boundary, and explicitly keeps R3-X-01 open.

However, the lost-key recovery design assumes that an operator can reconcile a possibly committed `recover-key` operation to the exact locally prepared replacement key after the command response is lost. The current SEM implementation does not provide a sufficiently strong idempotency/correlation mechanism or a supported authoritative fingerprint read-back for that purpose.

This is a **P1 design blocker**. The local adoption invariant in §5.3 is sound as a requirement, but the described recovery procedure cannot currently prove that the pending local private key corresponds to the active SEM public key in the ambiguous-outcome case.

R3-X-01 remains a separate P1 implementation defect and is not closed by this review.

## 2. Findings

### F-01 — Recovery commit cannot be safely correlated/replayed after an ambiguous operator outcome

- Severity: **P1**
- Affected proposal sections: §4.3, §5.3, §6, §7, §8.3, §10, IDL-OD-02
- Existing implementation evidence:
  - `crates/sem-application/src/identity.rs::recover_key` accepts ComputerId, public key, operator, reason and evidence references. It has no stable recovery operation/request ID or idempotency record.
  - It increments the current key version and atomically replaces the active public key on each successful invocation.
  - Its `RUNNER_KEY_RECOVERED` audit detail records reason, from/to key versions, RunnerId, quiescence observations and evidence references, but does **not** record a fingerprint/hash of the new public key or a caller-supplied operation ID.
  - `apps/sem-server/src/cli.rs` prints RunnerId and new key_version; it does not print the activated public-key fingerprint. The current `identity audit` path is not documented as a read-back interface that binds a recovery event to the pending local public key.
- Failure scenario:
  1. Runner durably stores replacement private key K2 and exposes K2's public key to the operator.
  2. Operator invokes `recover-key`; SEM commits K2 at version v+1 and revokes K1.
  3. The CLI output/terminal session is lost before the operator can record success.
  4. The operator cannot safely retry the same command: a second successful invocation is a new state transition and increments the key version again; if it supplies another key, it can revoke K2 before the Runner adopts it.
  5. The current audit/read-back material does not bind the recovery event to K2's fingerprint. A version number alone is not a cryptographic identity match.
- Required design correction:
  - Define a stable operator recovery operation ID before the first mutation.
  - Make repeated invocation with the same operation ID and same ComputerId/public-key fingerprint return the original outcome without performing another rotation; same operation ID with a different fingerprint must fail closed.
  - Persist the operation ID, source/target key versions and SHA-256 fingerprint of the new public key in the append-only recovery audit detail. Ensure the idempotency decision is serialized for the Computer/Runner and tested under concurrent/repeated invocation.
  - Provide a supported read-only reconciliation path that returns the committed operation ID, target version and active public-key fingerprint, without exposing private material.
  - Runner adoption must require exact match of ComputerId, RunnerId, target key_version and public-key fingerprint. Until verified, remain blocked and preserve the protected pending key.
- Scope note: this may be implementable using the existing audit JSONB and transaction/locking boundary, but the current code has no demonstrated idempotency query/uniqueness guarantee. Whether a schema change is needed must be established by design; do not assume it is unnecessary.

### F-02 — Recovery-adoption failure tests are not sufficiently specified for the missing correlation/idempotency contract

- Severity: **P2**
- Affected proposal sections: §7, §10
- The matrix covers response loss, local persistence failure and restart, but does not test duplicate operator invocation after a lost response, same operation ID/different key conflict, concurrent duplicate recovery, or read-back fingerprint mismatch.
- Required correction: add deterministic SEM transaction tests and CLI/operator workflow tests for all four cases, plus Linux/Windows adoption tests proving that a version-only match is insufficient.

### F-03 — R3-X-01 remains an independent release blocker

- Severity: **P1 (pre-existing; explicitly out of scope for this design review)**
- Both Runner feature branches currently rebuild a rotation request using a fresh challenge while reusing request_id, and clear pending rotation state on PAYLOAD_CONFLICT.
- The design correctly records the minimal repair in §9. Keep it separate: exact original rotation payload replay, preserving pending key material on unknown/conflicting outcome, restart/fault-injection coverage, and independent review are still required.
- This finding is not a new discovery in this design review and must not be counted as closed or downgraded by F-01.

## 3. Positive controls confirmed

- Online planned rotation and lost-key operator recovery remain separate authorization paths.
- The proposal does not repurpose initial enrollment or introduce an anonymous recovery endpoint.
- The 900-second gate is accurately described as a no-successful-authentication observation, not proof of process exit or host isolation.
- Identity recovery is explicitly prevented from releasing execution slots or changing execution state.
- Linux and Windows feature branch facts are distinguished from mainline integration state.
- Windows DPAPI CurrentUser and the Desktop Agent's existing SingleInstanceGuard are correctly represented.
- Linux cross-process identity-directory single-writer coordination is correctly identified as a topology-dependent requirement.
- TLS remains deferred; no premature transport-security implementation is proposed.
- Runner remains an executor/supervisor of mature external Agent tools, not an Agent reasoning/planning implementation.

## 4. Required disposition

Before approval of the design proposal:

1. Resolve F-01 with an explicit recovery operation identity, idempotent retry semantics and authoritative fingerprint read-back, or document an alternative that provides equivalent proof without re-running the mutation.
2. Extend §7 and §10 for F-02.
3. Keep R3-X-01 open and track its code correction independently.
4. Re-run review against the updated design and relevant SEM implementation evidence.

## 5. Review boundary

This review inspected the proposal and relevant current SEM recovery application/CLI/protocol sources, plus the two Runner identity feature branches and platform-specific governance. It did not execute SEM/Runner code, run PostgreSQL integration tests, perform cryptographic verification, inspect a production deployment, or validate host isolation. It is a design-level source review only.

**Final review result: CHANGES_REQUIRED. Do not approve implementation or merge PR #31 on the strength of this review.**
