# Fixture provenance

- `crypto-vectors-v1.json` copied verbatim from smark-sem branch
  `docs/d05-linux-proof-contract` (PR #5) at head
  `d816eeb1ea338c58e430a79038a751487481f0a2`,
  path `tests/protocol/fixtures/crypto-vectors-v1.json`.
- Upstream provenance: profile `D04-SEC-01-draft-test-vectors-v1`,
  deterministic Ed25519 test seeds, validated by
  `validate_sem_crypto_vectors.py` and independently by
  `validate_sem_jcs_vectors.mjs` (contract CI green at that SHA).
- These copies exist so the SDK signing tests are self-contained. The
  canonical copy remains in the smark-sem protocol tree; if the D-04 profile
  changes, both copies must be refreshed in the same change that updates the
  signing implementation.
- All private seeds are deterministic TEST-ONLY material and must never be
  used in any deployed environment.
