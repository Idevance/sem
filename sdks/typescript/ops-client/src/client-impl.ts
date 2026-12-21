/**
 * Implementation. Bearer injection; problem+json error mapping; no retries;
 * fail-closed body shape checks on 2xx. Write methods (D-15) validate
 * arguments client-side where the OpenAPI schema is decisive, and never
 * retry or cache.
 */
import type { ListComputersParams, ListRunnersParams } from './index.js';
import {
  SemOpsAuthError,
  SemOpsConflictError,
  SemOpsForbiddenError,
  SemOpsNetworkError,
  SemOpsNotFoundError,
  SemOpsProtocolError,
  SemOpsRateLimitedError,
  SemOpsValidationError,
  SemOpsServerError,
} from './error.js';
import type {
  AuditTimeline,
  ComputerList,
  IssueEnrollmentRequest,
  IssueEnrollmentResult,
  Problem,
  RevocationResult,
  RunnerDetail,
  RunnerRevocationRequest,
  RunnerRevocationResult,
  RunnerSummary,
  SemHealth,
} from './types.js';

// API 路径前缀由装配方注入（直连 SEM = `/ops/sem/v1`；经网关绑定 =
// `/v1/sem/ops`），端点为相对片段。
const HEALTH_FRAGMENT = '/health';
const RUNNERS_FRAGMENT = '/runners';
const COMPUTERS_FRAGMENT = '/computers';
const ENROLLMENTS_FRAGMENT = '/enrollments';

export class SemOpsClientImpl {
  constructor(
    private readonly baseUrl: string,
    private readonly apiBasePath: string,
    private readonly tokenProvider: () => string | Promise<string>,
    private readonly fetchImpl: typeof fetch,
    private readonly maxResponseBytes: number,
    private readonly requestTimeoutMs: number,
  ) {}

  private apiPath(fragment: string): string {
    // 仅前缀+端点片段；fetch 调用点统一再拼 baseUrl（避免双前缀）。
    return this.apiBasePath + fragment;
  }

  async getHealth(): Promise<SemHealth> {
    const body = await this.getJson<SemHealth>(this.apiPath(HEALTH_FRAGMENT));
    assertObject(body, 'health');
    assertEnum(body.status, ['alive', 'degraded'], 'health.status');
    assertArray(body.components, 'health.components');
    return body as SemHealth;
  }

  async listRunners(params?: ListRunnersParams): Promise<RunnerSummary[]> {
    const query = new URLSearchParams();
    if (params?.transportState) query.set('transport_state', params.transportState);
    if (params?.limit !== undefined) query.set('limit', String(params.limit));
    const qs = query.toString();
    const body = await this.getJson<{ runners: RunnerSummary[] }>(
      this.apiPath(RUNNERS_FRAGMENT) + (qs ? `?${qs}` : ''),
    );
    assertObject(body, 'runners response');
    assertArray(body.runners, 'runners');
    return body.runners;
  }

  async getRunner(runnerId: string): Promise<RunnerDetail> {
    if (!runnerId || runnerId.includes('/')) {
      throw new SemOpsProtocolError(`invalid runner_id: ${runnerId}`);
    }
    return await this.getJson<RunnerDetail>(this.apiPath(`${RUNNERS_FRAGMENT}/${encodeURIComponent(runnerId)}`));
  }

  /** `GET /ops/sem/v1/computers` */
  async listComputers(params?: ListComputersParams): Promise<ComputerList> {
    const query = new URLSearchParams();
    if (params?.limit !== undefined) query.set('limit', String(params.limit));
    const qs = query.toString();
    const body = await this.getJson<ComputerList>(this.apiPath(COMPUTERS_FRAGMENT) + (qs ? `?${qs}` : ''));
    assertObject(body, 'computers response');
    assertArray(body.computers, 'computers');
    return body;
  }

  /** `GET /ops/sem/v1/computers/{computer_id}/audit` */
  async getComputerAudit(
    computerId: string,
    params?: { limit?: number; after?: string },
  ): Promise<AuditTimeline> {
    assertUuid(computerId, 'computer_id');
    const query = new URLSearchParams();
    if (params?.limit !== undefined) query.set('limit', String(params.limit));
    if (params?.after !== undefined) query.set('after', params.after);
    const qs = query.toString();
    return await this.getJson<AuditTimeline>(
      this.apiPath(`${COMPUTERS_FRAGMENT}/${encodeURIComponent(computerId)}/audit`) + (qs ? `?${qs}` : ''),
    );
  }

  /** `POST /ops/sem/v1/enrollments` — the plaintext one-time `code` in the
   * result appears exactly once; the SDK does not log or persist it. */
  async issueEnrollment(request: IssueEnrollmentRequest): Promise<IssueEnrollmentResult> {
    if (request.computer_id === undefined && (request.display_name ?? '').trim() === '') {
      throw new SemOpsProtocolError('display_name is required when computer_id is absent');
    }
    if (
      request.ttl_seconds !== undefined &&
      (request.ttl_seconds < 60 || request.ttl_seconds > 3600)
    ) {
      throw new SemOpsProtocolError('ttl_seconds must be within 60..=3600');
    }
    return await this.postJson<IssueEnrollmentResult>(this.apiPath(ENROLLMENTS_FRAGMENT), request, 201);
  }

  /** `POST /ops/sem/v1/enrollments/{id}/revocation` — non-idempotent
   * (already-revoked is 409, per D-15 §4.2). */
  async revokeEnrollmentCode(codeId: string, reason?: string): Promise<RevocationResult> {
    assertUuid(codeId, 'enrollment_code_id');
    return await this.postJson<RevocationResult>(
      this.apiPath(`${ENROLLMENTS_FRAGMENT}/${encodeURIComponent(codeId)}/revocation`),
      { reason },
    );
  }

  /** `POST /ops/sem/v1/computers/{computer_id}/runners/revocation` — CAS;
   * generation-scoped replay is idempotent (replay=true), per D-15 §4.3. */
  async revokeRunner(
    computerId: string,
    request: RunnerRevocationRequest,
  ): Promise<RunnerRevocationResult> {
    assertUuid(computerId, 'computer_id');
    assertUuid(request.expected_runner_id, 'expected_runner_id');
    if ((request.reason ?? '').trim() === '') {
      throw new SemOpsProtocolError('reason is required and must not be empty');
    }
    return await this.postJson<RunnerRevocationResult>(
      this.apiPath(`${COMPUTERS_FRAGMENT}/${encodeURIComponent(computerId)}/runners/revocation`),
      request,
    );
  }

  private async postJson<T>(
    path: string,
    bodyValue: unknown,
    expectedStatus = 200,
  ): Promise<T> {
    const token = await this.tokenProvider();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.requestTimeoutMs);
    let response: Response;
    try {
      response = await this.fetchImpl(this.baseUrl + path, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(bodyValue ?? {}),
        signal: controller.signal,
      });
    } catch (error) {
      clearTimeout(timer);
      throw new SemOpsNetworkError(error);
    }
    clearTimeout(timer);

    if (!response.ok) {
      throw await this.mapError(response);
    }
    if (response.status !== expectedStatus) {
      throw new SemOpsProtocolError(`expected HTTP ${expectedStatus}, got ${response.status}`);
    }

    const raw = await response.text();
    if (raw.length > this.maxResponseBytes) {
      throw new SemOpsProtocolError(`response exceeds maxResponseBytes (${this.maxResponseBytes})`);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new SemOpsProtocolError(`2xx response body is not JSON: ${raw.slice(0, 200)}`);
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new SemOpsProtocolError('2xx response body must be a JSON object');
    }
    return parsed as T;
  }

  private async getJson<T>(path: string): Promise<T> {
    const token = await this.tokenProvider();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.requestTimeoutMs);
    let response: Response;
    try {
      response = await this.fetchImpl(this.baseUrl + path, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });
    } catch (error) {
      clearTimeout(timer);
      throw new SemOpsNetworkError(error);
    }
    clearTimeout(timer);

    if (!response.ok) {
      throw await this.mapError(response);
    }

    const raw = await response.text();
    if (raw.length > this.maxResponseBytes) {
      throw new SemOpsProtocolError(`response exceeds maxResponseBytes (${this.maxResponseBytes})`);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new SemOpsProtocolError(`2xx response body is not JSON: ${raw.slice(0, 200)}`);
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new SemOpsProtocolError('2xx response body must be a JSON object');
    }
    return parsed as T;
  }

  private async mapError(response: Response): Promise<never> {
    const status = response.status;
    let rawBody = '';
    let problem: Problem | null = null;
    try {
      rawBody = await response.text();
      const parsed: unknown = JSON.parse(rawBody);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const candidate = parsed as Partial<Problem>;
        if (typeof candidate.type === 'string' && typeof candidate.status === 'number') {
          problem = {
            type: candidate.type,
            title: typeof candidate.title === 'string' ? candidate.title : '',
            status: candidate.status,
            detail: typeof candidate.detail === 'string' ? candidate.detail : undefined,
            instance: typeof candidate.instance === 'string' ? candidate.instance : undefined,
          };
        }
      }
    } catch {
      // Non-JSON body: degrade to raw text.
    }

    const retryAfter = response.headers.get('Retry-After');
    const retryAfterSeconds = retryAfter !== null && /^\d+$/.test(retryAfter) ? Number(retryAfter) : null;

    if (status === 401) throw new SemOpsAuthError(problem, rawBody);
    if (status === 403) throw new SemOpsForbiddenError(problem, rawBody);
    if (status === 404) throw new SemOpsNotFoundError(problem, rawBody);
    if (status === 409) throw new SemOpsConflictError(problem, rawBody);
    if (status === 422) throw new SemOpsValidationError(problem, rawBody);
    if (status === 429) throw new SemOpsRateLimitedError(retryAfterSeconds, problem, rawBody);
    if (status >= 500) throw new SemOpsServerError(status, problem, rawBody);
    throw new SemOpsServerError(status, problem, rawBody);
  }
}

function assertObject(value: unknown, what: string): void {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new SemOpsProtocolError(`${what} must be a JSON object`);
  }
}

function assertArray(value: unknown, what: string): void {
  if (!Array.isArray(value)) {
    throw new SemOpsProtocolError(`${what} must be a JSON array`);
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function assertUuid(value: string, what: string): void {
  if (!UUID_RE.test(value)) {
    throw new SemOpsProtocolError(`${what} must be a UUID`);
  }
}

function assertEnum(value: unknown, allowed: readonly string[], what: string): void {
  if (typeof value !== 'string' || !allowed.includes(value)) {
    throw new SemOpsProtocolError(`${what} must be one of ${allowed.join('|')}`);
  }
}
