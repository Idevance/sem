/**
 * `@cognivance-sem/ops-client` — client for the SEM Ops API, read + write
 * surfaces (protocol IVP-SEM-OPS-001 Approved v0.2.0; D-13/D-14/D-15).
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
  AuditTimeline,
  ComputerList,
  IssueEnrollmentRequest,
  IssueEnrollmentResult,
  RevocationResult,
  RunnerDetail,
  RunnerRevocationRequest,
  RunnerRevocationResult,
  RunnerSummary,
  SemHealth,
} from './types.js';

export type {
  AuditEvent,
  AuditTimeline,
  ComputerList,
  ComputerSummary,
  DispatchEligibility,
  IssueEnrollmentRequest,
  IssueEnrollmentResult,
  Problem,
  ResourceSnapshot,
  RevocationResult,
  RunnerDetail,
  RunnerRevocationRequest,
  RunnerRevocationResult,
  RunnerStatusDimensions,
  RunnerSummary,
  SemHealth,
} from './types.js';

export {
  SemOpsAuthError,
  SemOpsConflictError,
  SemOpsError,
  SemOpsForbiddenError,
  SemOpsNetworkError,
  SemOpsNotFoundError,
  SemOpsProtocolError,
  SemOpsRateLimitedError,
  SemOpsValidationError,
  SemOpsServerError,
  SemOpsConfigError,
} from './error.js';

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

export interface ListComputersParams {
  limit?: number;
}

export interface SemOpsClient {
  /** `GET /ops/sem/v1/health` */
  getHealth(): Promise<SemHealth>;
  /** `GET /ops/sem/v1/runners` */
  listRunners(params?: ListRunnersParams): Promise<RunnerSummary[]>;
  /** `GET /ops/sem/v1/runners/{runnerId}` */
  getRunner(runnerId: string): Promise<RunnerDetail>;
  /** `GET /ops/sem/v1/computers` */
  listComputers(params?: ListComputersParams): Promise<ComputerList>;
  /** `GET /ops/sem/v1/computers/{computerId}/audit` */
  getComputerAudit(computerId: string, params?: { limit?: number; after?: string }): Promise<AuditTimeline>;
  /** `POST /ops/sem/v1/enrollments` — result.code is a one-time plaintext
   * code; render once (protocol §5.4), never persist or log. */
  issueEnrollment(request: IssueEnrollmentRequest): Promise<IssueEnrollmentResult>;
  /** `POST /ops/sem/v1/enrollments/{codeId}/revocation` — non-idempotent. */
  revokeEnrollmentCode(codeId: string, reason?: string): Promise<RevocationResult>;
  /** `POST /ops/sem/v1/computers/{computerId}/runners/revocation` — CAS;
   * replay=true means generation-scoped idempotent replay. */
  revokeRunner(computerId: string, request: RunnerRevocationRequest): Promise<RunnerRevocationResult>;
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
