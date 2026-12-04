# Runner Identity V1 crypto-vector provenance

- Profile: `SEM-RUNNER-IDENTITY-HTTP-CRYPTO-V1`
- Fixture: `tests/protocol/fixtures/runner-identity-crypto-v1.json`
- Generator: deterministic Python `cryptography` Ed25519 implementation, independently cross-checked by the Rust `ed25519-dalek` test in `sem-protocol`.
- Canonical JSON: compact UTF-8 JSON with lexicographically sorted ASCII keys, matching the SEM restricted-domain RFC 8785 canonicalizer.
- Coverage: Runner authenticate proof, Runner key-rotation proof, SEM-signed challenge envelopes for both purposes, and SEM-signed identity assertion.
- Seeds and identifiers are fixed TEST-ONLY material. They are public test vectors, not secrets; never reuse them in any deployed system.
- The Rust test reconstructs transcript bytes through the production SEM transcript functions, compares exact domain-prefixed bytes against the fixture, and verifies each fixed signature against its public key.
- Linux/Rust and Windows/C# implementations must consume this same fixture rather than generating language-specific expected values.

The vector file intentionally includes canonical UTF-8 strings and signatures rather than relying on JSON object serialization in each client. Client conformance must compare the resulting canonical bytes exactly, then verify the supplied Ed25519 signatures.
