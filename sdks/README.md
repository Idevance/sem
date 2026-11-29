# SEM SDKs

Draft SDK packages for consuming SEM. **Nothing here is ratified**: the
protocol baseline (PR #5) and the D-12 SDK design (PR #4) are still under
architectural review, so every package below is a skeleton that compiles,
passes its tests and CI, and is expected to change with the protocol.

| Package | Consumer | Direction | Status |
|---|---|---|---|
| `sdks/rust/crates/cognivance-sem-sdk` (published as `cognivance-sem-sdk`) | Cognivance platform backend (`pm-infrastructure` adapter over the `pm-application` port) | Platform → SEM, server-to-server, RFC 9421/9530 Ed25519 signed | Draft skeleton |
| `sdks/rust/crates/sem-protocol` | both Rust packages | canonical wire models (single source; never duplicated in the SDK) | Draft skeleton |
| `sdks/typescript/ops-client` (`@cognivance-sem/ops-client`) | browser frontends (first: Cognivance `ai-frontend`) | Frontend → SEM **ops read API** (direct), bearer JWT, GET-only | Draft skeleton |

Design documents:

- Rust SDK: D-12 — `docs/architecture/sem-sdk-public-api-design-draft.md` on
  PR #4 (`docs/sem-sdk-consumer-contract`, head `68464b5`), plus its
  reintegration plan and source-compatibility audit on the same branch.
- Ops read API: D-13 — `docs/architecture/sem-ops-read-api-design-draft.md`.
- Frontend SDK: D-14 — `docs/architecture/sem-sdk-frontend-design-draft.md`.
- **Consumer integration**: [docs/integration/sem-sdks-integration-guide.md](../docs/integration/sem-sdks-integration-guide.md)
  (dependency pins, client construction, error handling, display rules).
- **Publishing**: `scripts/publish-internal.sh` → Kellnr (crates) /
  Verdaccio (npm) / internal docker registry (guarded: no server image yet);
  public-publishing roadmap in [plan.md](../plan.md).

## Build and test

```bash
# Rust workspace (no database required)
cd sdks/rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# TypeScript ops client (Node >= 18, pnpm)
cd sdks/typescript/ops-client
pnpm install
pnpm typecheck && pnpm build && pnpm test

# Contract artifacts
npx @redocly/cli@1.27.1 lint docs/protocol/openapi/sem-ops-v1-draft.yaml --extends=spec
python scripts/validate_sem_ops_schema.py
```

CI runs all of the above (`.github/workflows/sdks.yml`): Rust on stable and
MSRV 1.85, TypeScript on Node 22, plus the contract lint/validation.

## Fixture provenance

The Rust packages carry copies of the deterministic protocol/crypto fixtures
from smark-sem PR #5 (head `d816eeb`); see
`crates/sem-protocol/tests/fixtures/PROVENANCE.md` and
`crates/sem-sdk/tests/fixtures/PROVENANCE.md`. The canonical copies remain in
the protocol tree; refresh both sides in the same change when the protocol
moves. All seeds in those fixtures are TEST-ONLY deterministic material.

## Known skeleton limitations

- The signing profile follows the D-04 draft vectors (`D04-SEC-01-…`); the
  profile itself is not ratified and may change.
- The GET-request signature profile with `If-None-Match` is a documented
  skeleton assumption (not yet vector-pinned); the response-304 profile is
  vector-verified.
- TLS pin enforcement is declared (`TransportSecurity::Https { pins }`) but
  its implementation proof is a D-12 open item; the skeleton only models the
  configuration.
- Distribution (private registry, exact-version pinning) is not set up yet;
  Cognivance must consume via a pinned source/path reference until then.
- **MSRV 1.85 pinning lives in `sdks/rust/Cargo.lock`**: current transitive
  releases of `url`/`idna`/`uuid`/`wiremock` require newer rustc (1.86–1.89),
  so the lockfile pins `url 2.5.4`, `idna 1.0.3`, `idna_adapter 1.1.0`
  (keeps the icu 1.x chain, icu 2.x needs 1.88), `uuid 1.12.1` and
  `wiremock 0.6.3`. A plain `cargo update` will break the 1.85 job — re-pin
  in the same change that raises MSRV deliberately.

## Scope boundaries (enforced by tests/review, not by convention)

- The SDKs contain no Cognivance domain models, SQL, business transitions, retry
  policies or callback servers.
- The ops read surface never exposes Claim/Lease/Run/Generation/HIR/Task
  semantics, and never collapses the six Runner status dimensions into a
  single boolean (see D-13 §3).
- `sem-protocol` in `sdks/rust` is the SDK-facing wire-model crate; when
  PR #1 (server skeleton) lands, its `crates/sem-protocol` must converge to
  this one (move or path reference), keeping a single canonical model source.
