# Runner Data Channel session-crypto vector provenance

- Profile: `SEM-RUNNER-DATA-SESSION-CRYPTO-V1`
- Fixture: `tests/protocol/fixtures/runner-data-session-crypto-v1.json`
- Generator: deterministic Python `cryptography` Ed25519 implementation, cross-checked by the Rust conformance test in `crates/sem-protocol` (same pattern as `runner-identity-crypto-v1.json`).
- Canonical JSON: compact UTF-8 JSON with lexicographically sorted ASCII keys, matching the SEM restricted-domain RFC 8785 canonicalizer; signed input is the `SEM-RUNNER-ASSERTION-V1\n` domain prefix followed by the canonical bytes.
- Coverage: one `data_channel_session` transcript (kind/audience/identity tuple/key_version/issued/expires) exactly as specified in `RUNNER-SEM-DATA-CHANNEL-V1-DRAFT.md` section 6.1.
- The seed is fixed TEST-ONLY material; never reuse it in any deployed system.
- Both platform clients and independent implementations must consume this same fixture rather than generating language-specific expected values.
