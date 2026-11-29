/**
 * Implementation. GET-only; bearer injection; problem+json error mapping;
 * no retries; fail-closed body shape checks on 2xx.
 */
import type { ListRunnersParams } from './index.js';
import {
  SemOpsAuthError,
  SemOpsForbiddenError,
  SemOpsNetworkError,
  SemOpsNotFoundError,
  SemOpsProtocolError,
  SemOpsRateLimitedError,
  SemOpsServerError,
} from './error.js';
import type {
  Problem,
  RunnerDetail,
  RunnerSummary,
  SemHealth,
} from './types.js';

const HEALTH_PATH = '/ops/sem/v1/health';
const RUNNERS_PATH = '/ops/sem/v1/runners';

export class SemOpsClientImpl {
  constructor(
    private readonly baseUrl: string,
    private readonly tokenProvider: () => string | Promise<string>,
    private readonly fetchImpl: typeof fetch,
    private readonly maxResponseBytes: number,
    private readonly requestTimeoutMs: number,
  ) {}

  async getHealth(): Promise<SemHealth> {
    const body = await this.getJson<SemHealth>(HEALTH_PATH);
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
      RUNNERS_PATH + (qs ? `?${qs}` : ''),
    );
    assertObject(body, 'runners response');
    assertArray(body.runners, 'runners');
    return body.runners;
  }

  async getRunner(runnerId: string): Promise<RunnerDetail> {
    if (!runnerId || runnerId.includes('/')) {
      throw new SemOpsProtocolError(`invalid runner_id: ${runnerId}`);
    }
    return await this.getJson<RunnerDetail>(`${RUNNERS_PATH}/${encodeURIComponent(runnerId)}`);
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

function assertEnum(value: unknown, allowed: readonly string[], what: string): void {
  if (typeof value !== 'string' || !allowed.includes(value)) {
    throw new SemOpsProtocolError(`${what} must be one of ${allowed.join('|')}`);
  }
}
