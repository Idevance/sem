/**
 * `@cognivance-sem/ops-client` — read-only client for the SEM Ops Read API
 * (D-13/D-14 drafts).
 *
 * Transport-only by design: the SDK never obtains/stores/refreshes tokens
 * (the embedding application injects a `tokenProvider`), never retries,
 * never caches responses, never derives business semantics, and never
 * collapses status dimensions. All failures are typed
 * (`SemOpsError` subclasses); there are no thrown strings.
 */
import { SemOpsConfigError } from './error.js';
import { SemOpsClientImpl } from './client-impl.js';
import type {
  RunnerDetail,
  RunnerSummary,
  SemHealth,
} from './types.js';

/** Supplies the current bearer token for the `sem-ops-read` audience. */
export type TokenProvider = () => string | Promise<string>;

export interface SemOpsClientConfig {
  /** Base URL, e.g. `https://sem.internal.example`. No path suffix. */
  baseUrl: string;
  /** Called per request; the embedding application owns token lifecycle. */
  tokenProvider: TokenProvider;
  /** Injectable fetch for tests/SSR. Defaults to globalThis.fetch. */
  fetch?: typeof fetch;
  /** Hard cap on accepted response body characters. Default 1 MiB. */
  maxResponseBytes?: number;
  /** Client-side timeout in milliseconds. Default 10_000. */
  requestTimeoutMs?: number;
}

export interface ListRunnersParams {
  transportState?: 'connected' | 'disconnected';
  limit?: number;
}

export interface SemOpsClient {
  /** `GET /ops/sem/v1/health` */
  getHealth(): Promise<SemHealth>;
  /** `GET /ops/sem/v1/runners` */
  listRunners(params?: ListRunnersParams): Promise<RunnerSummary[]>;
  /** `GET /ops/sem/v1/runners/{runnerId}` */
  getRunner(runnerId: string): Promise<RunnerDetail>;
}

export function createSemOpsClient(config: SemOpsClientConfig): SemOpsClient {
  const base = parseBaseUrl(config.baseUrl);
  const maxResponseBytes = config.maxResponseBytes ?? 1024 * 1024;
  const requestTimeoutMs = config.requestTimeoutMs ?? 10_000;
  const fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
  return new SemOpsClientImpl(base, config.tokenProvider, fetchImpl, maxResponseBytes, requestTimeoutMs);
}

function parseBaseUrl(raw: string): string {
  if (!raw || raw.trim() === '') {
    throw new SemOpsConfigError('baseUrl must be a non-empty string');
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new SemOpsConfigError(`baseUrl is not a valid URL: ${raw}`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new SemOpsConfigError(`baseUrl protocol must be http(s): ${raw}`);
  }
  if (url.pathname && url.pathname !== '/') {
    throw new SemOpsConfigError(`baseUrl must not carry a path suffix: ${raw}`);
  }
  return url.origin;
}

export * from './types.js';
export * from './error.js';
