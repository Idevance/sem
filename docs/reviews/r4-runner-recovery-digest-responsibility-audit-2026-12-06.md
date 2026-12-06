# Architecture Review R4 — Recovery Digest Responsibility Audit

- Reviewer: independent architecture review (R4), read-only
- Date: 2026-12-06
- Subject: whether a Runner must independently compute and verify the complete Recovery Canonicalization Digest (PR #33 scope)
- Verdict: **APPROVED_WITH_SIMPLIFICATION** (Option B — SEM-only Digest computation)
- Status: delivered for Owner decision. No implementation was changed by this review.

## 0. Baseline verification

| Item | Required | Verified actual | Method |
|---|---|---|---|
| SEM PR #33 HEAD | `893e714eb6c03b5a8242c340a611847a51fab828` | matches | GitHub API `gh pr view 33` (OPEN, Draft, 6 commits, head branch `design/runner-recovery-canonicalization-2026-12-06`) |
| PR #33 base | `6fbae889970f007ca270853cf655cadc9ccf58df` on `design/runner-identity-lifecycle-2026-12-06` | matches | same |
| Linux Runner review branch | identify | `feat/linux-sem-identity-r2` @ `7d90146a6a59dfe15725462db3d51c875b648891` | local checkout = fetched `origin` tip (fetch 2026-12-06 02:22 local, after last remote push 2026-12-05 15:22 UTC) |
| Windows Runner review branch | identify | `feat/windows-sem-identity-r2` @ `adc5174b4fe42fb3c7c63629fae1ea6aec9af507` | same (last push 2026-12-05 15:50 UTC) |
| Runner PRs for these branches | — | none exist (no open or closed PR references either identity branch) | `gh pr list --state all` |
| Merge bases | — | Linux: `b991613a…` (= PR #14 head), Windows: `a7f6697a…` (= PR #6 head); both match design §3.1 exactly | `git merge-base` |

**Constraint deviation, disclosed:** the configured fine-grained PAT has contents-read only on `smark-sem`; `git clone` of both runner repos returns HTTP 403 and the branches/commits API returns 403. Fresh clones were therefore impossible; the local checkouts were used strictly read-only (working trees clean; local HEAD ≡ fetched origin tip; branch listing via `git ls-remote`). No repository was modified by the review; `smark-sem` was reviewed from a fresh clone at `893e714`. (Note recorded at review time: the local `smark-sem` working copy sat on the same branch name at a different tip, `2943964`; the remote PR branch was later confirmed force-pushed `2943964..893e714`, i.e. the local branch held pre-rebase commits. The review baseline is and remains the GitHub PR head `893e714`.)

**Docs reviewed in full:** `docs/protocol/runner-identity-recovery-canonicalization-v1.md` (504 lines, new in #33) and `docs/architecture/runner-identity-renewal-and-recovery-v1-design-proposal.md` (514 lines; §5.4/§5.5 revised by #33's 94-insertion diff).

## 1. Implementation-vs-proposal ground truth (verified in source)

Nothing in this lifecycle is implemented beyond SEM's current `recover-key`. The canonicalization spec itself states this (`…canonicalization-v1.md:504`: "no implementation exists"), and source inspection confirms:

| Capability | SEM @893e714 | Linux Runner @7d90146 | Windows Runner @adc5174 |
|---|---|---|---|
| `recover-key` admin command | **Existing** — `crates/sem-application/src/identity.rs:930`, CLI `apps/sem-server/src/cli.rs:330` | — | — |
| Operation ID / expected-runner-id / expected-source-key-version inputs | **Absent** (`RecoverKeyCommand`, `identity.rs:115-128`, has only computer_id, public key, operator, reason, 2 evidence refs) | — | — |
| Digest / canonicalization code | **Absent** (no `recovery_operation_id`, no `canonicalization`, no `recovery-status` anywhere in `crates/`/`apps/`) | **Absent** | **Absent** |
| Recovery journal / adoption flow | — | **Absent** (store has only `identity.json`, `enroll-pending.json`, `rotation-pending.json`, `store.rs:37-39`; "recovery" mentions are comments pointing to the SEM admin procedure, `store.rs:18`, `client.rs:516`) | **Absent** (`identity.dpapi`, `enroll-pending.dpapi`, `rotation-pending.dpapi`, `IdentityStore.cs:107-108`; Desktop Agent not wired to the identity client) |
| Recovery canonicalization vectors | **Absent** — `tests/protocol/fixtures/` exists but holds only transcript/JCS crypto fixtures (`runner-identity-crypto-v1.json` etc.); no `runner-recovery-canonicalization-v1.json` / manifest / PROVENANCE | absent | absent |
| Canonical-encoding code that *does* exist on runners | — | `src/sem_identity/canonical.rs` = RFC 8785 JCS **transcript** canonicalizer (challenge signing), byte-mirror of SEM `sem-protocol/src/canonical.rs` | `CanonicalJson.cs` = same JCS mirror |

The existing JCS transcript canonicalization is a genuine cross-platform protocol (SEM signs, Runner verifies). **The recovery digest is not**: it is authored *and* consumed exclusively inside SEM's local admin surface (§3 analysis below).

## 2. Deliverable A — Actual lifecycle sequence (proposed end-state, per PR #33 + base proposal)

```mermaid
sequenceDiagram
    participant R as Runner host (Linux/Windows)
    participant O as Operator
    participant S as SEM host (admin CLI + identity DB)

    rect rgb(235,245,255)
    note over R: Phase 1 — RecoveryPrepared (design §5.4 step 1, §6)
    R->>R: generate replacement Ed25519 keypair [KEYGEN-1, Runner]
    R->>R: fingerprint = SHA-256(pubkey) [FP-1, Runner]
    R->>R: recovery_operation_id = random UUID [ID-1, Runner]
    R->>R: durably persist PROTECTED JOURNAL = {op_id, private key, computer_id, expected_runner_id, expected_source_key_version, fingerprint}
    note over R: Journal holds 6 of 10 digest fields.
    end

    R->>O: convey op_id + public key + expected_runner_id + expected_source_key_version (controlled local procedure, undefined contract)

    O->>S: sem-server admin runner recover-key --computer-id --recovery-operation-id --expected-runner-id --expected-source-key-version --public-key-file --operator --reason --process-isolation-evidence-ref --ledger-reconciliation-ref
    note over S: fields 7–10 (operator, reason, both evidence refs) come into existence HERE, operator-typed

    S->>S: compare expected_runner_id / expected_source_key_version vs locked active row (fail closed)
    S->>S: DIGEST-1 [SEM]: SHA-256 over canonical 10-field stream (spec §9) — the only Digest calculation in the protocol
    S->>S: idempotent lookup by (computer_id, op_id) → replay (same digest) / conflict (different digest) / new
    S->>S: gates: Computer active + active Runner + 900s quiescence
    S->>S: one TX: revoke old key → insert new → set version → append audit receipt {all digest inputs + digest + canonicalization_version} (uniqueness guard)
    S-->>O: recovery result (or replayed historical receipt)
    O->>O: SEM-side read-back: identity recovery-status → NOT_COMMITTED / COMMITTED_NOT_CURRENT / MATCHED_ACTIVE (REPEATABLE READ, C.4)

    O->>R: convey result. Defined conveyance set (design §10): MATCHED_ACTIVE + computer_id + runner_id + key_version + fingerprint + op_id
    note over R: GAP R4-01: spec §12.1 requires Runner-side full Digest (DIGEST-2) — needs fields 7–10, which are not in the journal and not in the defined conveyance set. No data path exists.

    rect rgb(255,245,235)
    note over R: Phase 2 — adoption gate (design §5.4/§5.5 adoption rule)
    R->>R: verify op_id, computer_id, expected_runner_id, expected_source_key_version, fingerprint ≡ journal; require MATCHED_ACTIVE
    R->>R: adopt: promote journaled private key to active, record key_version; retain journal until durable
    note over R: DIGEST-2 (Runner-side full digest) is NOT used by any adoption rule in the design.
    end
```

**Every Digest calculation:** `DIGEST-1` (SEM, authoritative, persisted). `DIGEST-2` (Runner-side) exists only in spec §12.1's role table and §5.5's cross-platform vector paragraph — **no procedure in the design ever calls for it**, and it cannot be computed at journal-creation time because fields 7–10 do not exist yet.

**Lost-response path:** re-run the exact same command/operation ID → SEM returns the historical receipt (idempotent replay, resolved *before* lifecycle/quiescence gates); read-back decides adoption. Deterministic; requires no Runner-side digest.

## 3. Deliverable A′ — Ten-field availability audit

| # | Field | Origin | In Runner journal at prep time | Defined path to Runner | Runner-side hash justified? |
|---|---|---|---|---|---|
| 1 | `canonicalization_version` | SEM protocol constant | no | via receipt (post-hoc) | no — versioning is SEM's decision |
| 2 | `computer_id` | SEM-created, Runner-known | **yes** | journal | no — compared directly |
| 3 | `recovery_operation_id` | **Runner-generated** | **yes** | journal | no — compared directly |
| 4 | `expected_runner_id` | Runner-known | **yes** | journal | no — compared directly |
| 5 | `expected_source_key_version` | Runner-known | **yes** | journal | no — compared directly |
| 6 | `public_key_fingerprint` | **Runner-computed** from its own key | **yes** | journal | no — compared directly |
| 7 | `operator` | **operator-typed at SEM CLI** (`cli.rs:338`) | **no** | **undefined** | no |
| 8 | `reason` | **operator-typed at SEM CLI** (`cli.rs:339`) | **no** | **undefined** | no |
| 9 | `process_isolation_evidence_ref` | **operator-typed at SEM CLI** (`cli.rs:340`) | **no** | **undefined** | no |
| 10 | `ledger_reconciliation_ref` | **operator-typed at SEM CLI** (`cli.rs:341`) | **no** | **undefined** | no |

Answers to the five questions: (1) The Runner never receives fields 7–10 through any defined mechanism — the only conceivable channel is post-hoc copying of the receipt/read-back output, whose **defined** conveyance contract (design §10, lines 456/458) carries only `MATCHED_ACTIVE` + identifiers/version/fingerprint. (2) If at all, post-adoption, not at decision time. (3) **No authentication binds any conveyed value to the actual SEM operation** — SHA-256 is unkeyed; whoever can alter the conveyed fields can recompute a consistent digest. (4) Not persisted locally in any defined format. (5) No — the four operator fields drive zero Runner decisions. (6) The data path is **incomplete and ambiguous**: spec §12.1 assigns Runners "computes the digest for its protected recovery journal and local verification", which is *temporally impossible* at journal creation (fields 7–10 don't exist) and *undefined* at verification time.

## 4. Deliverable B — Responsibility matrix

| Operation | SEM | Linux Runner | Windows Runner |
|---|---|---|---|
| Generate recovery ID | Proposed (validate + uniqueness guard) | Proposed (design §5.4 step 1) | Proposed |
| Generate key pair | Unnecessary (receives public key only) | Proposed | Proposed |
| Calculate fingerprint | Proposed (record; MATCHED_ACTIVE compare) | Proposed (over replacement public key) | Proposed |
| Calculate full Recovery Digest | **Proposed — authoritative** (existing: absent) | **Undefined data path → should be Unnecessary** | **Undefined data path → should be Unnecessary** |
| Persist authoritative receipt | Proposed (audit event + digest + version + uniqueness guard + migration) | Proposed (local journal, non-authoritative — existing: absent) | Proposed (DPAPI journal — existing: absent) |
| Verify receipt | Proposed (replay/conflict by digest compare) | Proposed (verify `MATCHED_ACTIVE` + identity fields — **not** digest) | Proposed (same) |
| Verify identity fields | Proposed (expected runner id / source version vs locked row) | Proposed (journal vs conveyed result) | Proposed (same) |
| Adopt new key | Unnecessary (key switch commits server-side) | Proposed | Proposed |

## 5. Deliverable C — Findings

**R4-01 · P1 (architecture, spec) — Runner-side Digest computation has no complete data path; unimplementable as specified.**

- Repo/file: `smark-sem` `docs/protocol/runner-identity-recovery-canonicalization-v1.md:237-243` (§12.1 role table) vs `docs/architecture/runner-identity-renewal-and-recovery-v1-design-proposal.md:207` (journal = 6/10 fields), `:306`, `:351-353`, `:456`, `:458` (adoption without digest); SEM CLI evidence `apps/sem-server/src/cli.rs:338-341`.
- Actual: §12.1 requires both Runners to "compute the digest"; fields 7–10 originate at operator CLI time and have no defined path to the Runner (§3 above).
- Expected: a conformance subject must be able to obtain every digest input.
- Impact: any Runner implementation would have to invent an unstandardized field-conveyance channel — precisely the "dialect" the spec forbids (§1.3); or verify only receipt-internal consistency, which is not a defined requirement either.
- Minimal correction: re-scope §12.1/§12 to a single V1 conformance subject (SEM); mark Runner digest roles "not adopted in V1".

**R4-02 · P2 (normative contradiction inside PR #33).**

- Spec §12.1 + design §5.5 vector paragraph (`design-proposal.md:327`) mandate three implementations, pinned Runner vector copies, hard-fail CI. The design's own adoption rules (`:306`, `:351-353`) and test matrix (`:456`, `:458`) define Runner verification **without** the digest.
- Impact: two documents in one PR assign incompatible responsibilities; whichever is implemented makes the other wrong. The vector governance (§12.2/§12.3) has no Runner-side consumer to protect.
- Minimal correction: align on field-comparison adoption; keep Canonicalization V1 as the **SEM-internal** normative encoding; defer §12.2/§12.3 Runner pin mechanics until a second digest implementation actually exists.

**R4-03 · P2 (security framing — over-claim risk).**

- Nowhere does the PR state that **Digest equality provides no receipt authenticity, no authorization, and no replay protection by itself**. SHA-256 is public and unkeyed: a party able to alter the operator-conveyed result can recompute a fully self-consistent digest. Runner-side digest verification would add *zero* authenticity over the direct field comparison it would accompany.
- Impact: reviewers/operators may treat "digest verified" as SEM authentication — a mechanism mislabeled as a security guarantee it does not deliver (the same class of over-claim AGENTS rule 2 warns against).
- Minimal correction: add an explicit security-properties paragraph: receipt **authenticity** = operational trust in the SEM-host-local read-back channel; **authorization** = SEM host admin access + Computer-active/Runner-active/quiescence gates; **replay protection** = `(computer_id, recovery_operation_id)` uniqueness + digest compare (SEM-side); **runner identity verification** = expected-field compare + adoption-only-of-locally-persisted-key. Note (non-normative) that if a future automated Runner-facing channel is ever approved, the *only* mechanism that adds genuine receipt authenticity is an SEM service-key signature (the `ServiceKeySigner` used for challenges already exists) — not a digest, and out of V1 scope per design §8.3.

**R4-04 · P3 (cost without consumer).**

- Under the current spec, V1 requires a byte-exact C# encoding implementation (throwing UTF-8 encoder, explicit big-endian, direct character-check UUID validation, Cc rejection), pinned vector copies, sync PRs, and dual-repo hard-fail CI — while the Windows Desktop Agent is not even wired to the identity client (`design-proposal.md:99`, verified absent), and the Linux branch isn't reconciled with main.
- Impact: permanent cross-platform maintenance for a function with no Runner-side caller.
- Minimal correction: same as R4-01/R4-02.

**R4-05 · P3 (verified record, confirms the design's own F-01 problem statement — no new correction needed).**

- Current `recover_key` (`identity.rs:115-135`, audit JSON `:1028-1062`) has no operation ID, no fingerprint, no digest in command/outcome/audit; `RecoverOutcome` lacks the fingerprint, so today there is no machine-checkable correspondence between SEM's result and the Runner's replacement key, and re-running the command performs a second key-version transition. This is exactly the P1 the F-01 correction addresses; recorded here as independently verified.

**Sound elements retained under simplification:** the SEM-side digest design itself is well-engineered and *needed* — domain separation, version registry + fail-closed unknown-version behavior, replay-before-gates ordering, lock-recheck race closure, uniqueness-guard container hardening (C.1), REPEATABLE READ read-back (C.4). None of that depends on Runner-side computation.

## 6. Deliverable D — Architecture recommendation: Option B (SEM-only Digest)

**Why it is the smallest correct design.** Every consumer of the Digest lives inside one process boundary on one host: the admin CLI computes it, the audit receipt persists it, the replay/conflict logic compares it, the read-back displays it. A byte-exact *cross-platform* protocol is only required when two independent implementations must produce identical bytes — true for the transcript JCS (SEM signs, Runner verifies), **false** for the recovery digest. Option B keeps all ten fields, the encoding, versioning, and vectors as an SEM-internal normative spec, and deletes the two Runner implementations plus the cross-repository pin governance.

**Security properties — preserved vs. lost.**

| Property | Mechanism under Option B | Lost by dropping Runner-side digest? |
|---|---|---|
| Digest equality / idempotency | SEM compares stored digest on same op-ID replay | No — entirely SEM-side |
| Conflict detection | SEM returns conflict on same ID + different digest; unique index as final guard | No |
| Data integrity of the result | Runner compares op_id / computer_id / expected_runner_id / expected_source_key_version / fingerprint byte-wise against its journal — a *stronger* check for the fields that matter than hashing them | No |
| Receipt authenticity | Provided by SEM-host-local execution of the read-back + operator procedure — **the same anchor Option A relies on**; digest never provided it | No |
| Operation authorization | SEM host admin + Computer-active + Runner-active + 900s quiescence | No |
| Replay protection | Op-ID uniqueness per Computer + SEM-side digest compare + Runner exact-replay discipline | No |
| Runner identity verification | Expected runner-id/source-version fail-closed compare (design §5.4 step 2) | No |
| Private-key ownership/protection | Runner-generated key, DPAPI/file-permission protected journal, adopt-only-local-key invariant (§5.3) | No |
| Domain separation | Retained in the spec; guards SEM's own receipt comparisons | No |

Nothing removed without replacement: the one property digest *could* never deliver (authenticity) is identified in R4-03, and its future replacement path (service-key signature, only if a Runner-facing channel is approved) is named.

**Responsibilities retained/removed.** Runners **retain**: key generation, protected journal (op ID, key, IDs, source version, fingerprint), exact-retry discipline, adoption gate (`MATCHED_ACTIVE` + field match), blocked-state fail-closed. Runners **shed**: the canonicalization implementation, Runner-side vector pins/sync PRs, and any need to receive fields 7–10. SEM **retains** everything digest-related, and may still include the digest string in the read-back output as an opaque audit anchor.

**Should Canonicalization V1 remain a shared cross-platform protocol?** Not in V1. It should remain *the* normative byte-level definition — but re-labeled an SEM-internal protocol with one conformance subject, structured so the §12.2/§12.3 vector-pin machinery activates the day a genuine second consumer appears (e.g., a future automated adoption channel). The existing transcript/JCS fixture regime on both runners is unaffected and stays as-is.

Option C was considered and rejected as *larger* than B: the smallest meaningful Runner-side integrity structure is exactly the five-field journal comparison the design already specifies (no new structure needed); anything cryptographic that adds real value is a signature scheme, which is a bigger change than B, not smaller.

## 7. Deliverable E — PR #33 impact

- **Architectural revision needed:** **Yes**, docs-only (no code exists to change): re-scope spec §12.1/§12 conformance subjects to SEM; delete/defer §12.3 Runner pin-sync; align design §5.5 vector paragraph and §10 cross-platform row; add the R4-03 security-properties paragraph; reword IDL-OD-07.
- **IDL-OD-07:** **Remains OPEN**, and its content changes: the Owner is now deciding *"approve Canonicalization V1 as SEM-internal normative encoding"* — not the cross-platform three-repository regime currently worded at `design-proposal.md:485`.
- **Generate vectors now?** **No.** Keep the existing gate (spec §14.7: after independent review + owner decision). Under Option B the vector suite's first scope is SEM's own conformance; cross-repo pins only when a second consumer exists.
- **Runner conformance fixtures needed?** **Not for the recovery digest in V1.** The existing runner-identity-crypto/JCS fixtures and their pinned-copy pattern remain required and unchanged.
- **Existing approval validity:** R3 (2026-12-06, APPROVED_WITH_NON_BLOCKING_NOTES @ `893e714`) assessed byte-level encoding correctness and internal consistency — its approval **remains valid for that scope**. R4 challenges the *responsibility assignment*, which R3's scope did not adjudicate; the documents' own status lines ("no implementation approval", "Draft only") are consistent with keeping the PR open under revision.

## 8. Final verdict

**APPROVED_WITH_SIMPLIFICATION** — the recovery-lifecycle architecture (operation ID, protected journal, idempotent SEM transaction, authoritative read-back, `MATCHED_ACTIVE`-gated adoption) is sound and is the correct minimal design **once the unnecessary Runner-side responsibility — independent computation of the complete ten-field Recovery Canonicalization Digest and its cross-platform vector governance — is removed**. The full cross-platform Digest architecture (Option A) is not justified: it is unimplementable as specified (no data path for four of ten fields, temporally impossible at journal creation), adds no security property that the specified field-comparison adoption gate lacks, and permanently taxes two runner codebases whose identity clients are not yet even integrated.

No changes were implemented by this review; this report is delivered for Owner decision on the Option B re-scoping of PR #33 and IDL-OD-07.
