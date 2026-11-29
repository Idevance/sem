# Fixture provenance

- `payload-fixtures-v1.json` copied verbatim from smark-sem branch
  `docs/d05-linux-proof-contract` (PR #5) at head
  `d816eeb1ea338c58e430a79038a751487481f0a2`,
  path `tests/protocol/fixtures/payload-fixtures-v1.json`.
- Upstream provenance: deterministic-only protocol fixtures validated by
  `validate_sem_payload_fixtures.py` (contract CI green at that SHA).
- These copies exist so the SDK model tests are self-contained. The canonical
  copy remains in the smark-sem protocol tree; if the protocol changes, both
  copies must be refreshed in the same change that updates the models.
