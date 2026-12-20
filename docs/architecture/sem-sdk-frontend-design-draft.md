# D-14 — SEM Frontend SDK Design (Draft)

- Status: **DRAFT / ARCHITECTURE REVIEW — NOT IMPLEMENTATION-AUTHORIZING**
- Owner: `cognivance-sem` (cognivance-sem provides and owns the SDK)
- Consumer: browser frontends (first consumer: Idevance `ai-pm-frontend` SEM ops console; the former `ai-frontend` reference predates the 1.0-alpha frontend consolidation); Node ≥ 18 supported for tooling/tests
- Surface baseline: [SEM Ops Read API design](./sem-ops-read-api-design-draft.md) (D-13); [OpenAPI draft](../protocol/openapi/sem-ops-v1-draft.yaml); write-surface companion: [SEM ops write API design draft](./sem-ops-write-api-design-draft.md) (D-15 — its operations extend this SDK; the transport-only hard requirements below are unchanged)
- Rust sibling: D-12 — *SEM Rust SDK Public API Design (Draft)* on PR #4
  (`docs/architecture/sem-sdk-public-api-design-draft.md` at
  `docs/sem-sdk-consumer-contract`, head `68464b5`) covers the Platform→SEM
  signed client; this document is the **new non-Rust consumer clause** that
  D-12's "V1 consumer is Rust" statement deferred.

This document proposes the first frontend SDK. It does not ratify wire schemas,
authorize implementation, or authorize merging any PR.

## 1. Package

- npm scope/package: **`@cognivance-sem/ops-client`**
- Location in this repository: `sdks/typescript/ops-client/`
- Distribution: private registry first (same topology as the Rust SDK's
  Kellnr candidate); no public npm publishing is required for V1.

## 2. Hard requirements

1. **Zero runtime dependencies.** Uses the platform `fetch` (browsers and
   Node ≥ 18). No polyfills, no axios, no framework bindings.
2. **ESM + type declarations.** `exports` map with `types`; tree-shakeable.
3. **Transport-only.** The SDK must not:
   - obtain, store, refresh or interpret tokens (the embedding application
     injects a `TokenProvider`);
   - retry any request automatically (429/5xx surface as typed errors);
   - derive or display business semantics — no Run/Task/Claim/Lease concepts
     exist in its types;
   - collapse status dimensions (the `display_summary` field is SEM-derived;
     the SDK must not compute additional verdicts);
   - cache responses (caching belongs to the embedding application; the SDK
     exposes the `ETag` value but does not manage conditional revalidation).
4. **Typed errors, never thrown strings.** All failures map to
   `SemOpsError` subclasses with the HTTP status and parsed problem body.

## 3. API surface (mirrors D-13 exactly)

```ts
class SemOpsClient {
  constructor(config: SemOpsClientConfig);
  getHealth(): Promise<SemHealth>;
  listRunners(params?: { transportState?; limit? }): Promise<RunnerSummary[]>;
  getRunner(runnerId: string): Promise<RunnerDetail>;
}

interface SemOpsClientConfig {
  baseUrl: string;                      // e.g. https://sem.internal.example
  tokenProvider: () => string | Promise<string>;
  fetch?: typeof fetch;                 // injectable for tests/SSR
  maxResponseBytes?: number;            // default 1 MiB
  requestTimeoutMs?: number;            // default 10_000
}
```

`SemHealth`, `RunnerSummary`, `RunnerDetail` and every enum
(`TransportState`, `LivenessState`, `AdmissionState`, `CapacityState`,
`DispatchEligibility`, `SupervisorState`, `DisplaySummary`,
`ProcessRegistryState`) mirror the JSON Schema field-for-field, including
`null`-ability for stale/unknown values.

## 4. Error taxonomy

| Error | Raised when |
|---|---|
| `SemOpsConfigError` | empty baseUrl, non-GET-usable config |
| `SemOpsAuthError` | 401 (bad/expired/wrong-audience token) |
| `SemOpsForbiddenError` | 403 (missing `sem-ops-read` scope) |
| `SemOpsNotFoundError` | 404 (unknown runner_id) |
| `SemOpsRateLimitedError` | 429 (carries `retryAfterSeconds` if present) |
| `SemOpsServerError` | 5xx |
| `SemOpsNetworkError` | fetch rejection (offline, DNS, abort by timeout) |
| `SemOpsProtocolError` | 2xx body fails schema-shape checks (missing required fields) |

All API errors extend `SemOpsApiError` which carries `status`,
`problemType`, `problemTitle`, `problemDetail` (parsed from the
`application/problem+json` body; non-JSON bodies degrade to raw text).

## 5. Consumption seam (Cognivance frontend, informational)

- `VITE_SEM_OPS_BASE` (or equivalent) holds the SEM ops base URL; it must not
  reuse the Platform `/api` base because auth audiences differ.
- The frontend passes its own authorization service's token via
  `tokenProvider`; token storage/refresh stays in application code
  (ai-frontend `api/base/token-storage` pattern), never inside the SDK.
- Details (which page, which token service) are the consumer repository's
  decision and out of scope here.

## 6. Acceptance criteria for the skeleton

1. `tsc --noEmit` and vitest pass with zero runtime deps in
   `dependencies` (devDependencies unrestricted).
2. Unit tests cover: success paths for all three operations; bearer header
   injection (tokenProvider sync and async); 401/403/404/429/500 mapping;
   problem+json parsing; non-JSON error body degradation; timeout →
   `SemOpsNetworkError`; oversized body truncation guard.
3. `pnpm build` emits `dist/` with `index.js`, `index.d.ts` and the exports map.
4. No `sem-ops` type references any business vocabulary (grep gate in CI).
