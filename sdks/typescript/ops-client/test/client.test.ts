import { describe, expect, it } from 'vitest';
import { createSemOpsClient } from '../src/index';
import {
  SemOpsAuthError,
  SemOpsConfigError,
  SemOpsForbiddenError,
  SemOpsNetworkError,
  SemOpsNotFoundError,
  SemOpsProtocolError,
  SemOpsRateLimitedError,
  SemOpsServerError,
} from '../src/error';
import type { RunnerDetail, RunnerSummary, SemHealth } from '../src/types';

const BASE = 'https://sem.internal.example';

function jsonResponse(status: number, body: string, headers?: Record<string, string>): Response {
  return new Response(body, {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

const validHealth: SemHealth = {
  status: 'alive',
  components: [{ component: 'runner_gateway', readiness: 'ready' }],
  observed_at: '2026-11-29T00:00:00Z',
};

const validRunner: RunnerSummary = {
  runner_id: '55555555-5555-4555-8555-555555555555',
  device_id: null,
  connection_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  connection_epoch: 1,
  supervision_mode: 'unattended',
  connected_at: '2026-11-29T00:00:00Z',
  last_seen_at: '2026-11-29T00:00:05Z',
  capabilities: ['linux'],
  transport: 'connected',
  liveness: 'healthy',
  admission: 'accepting',
  capacity: 'available',
  dispatch_eligibility: { eligible: true },
  supervisor_state: 'healthy',
  display_summary: 'online',
};

function fetchOk(body: unknown): typeof fetch {
  return (async () => jsonResponse(200, JSON.stringify(body))) as unknown as typeof fetch;
}

describe('config', () => {
  it('rejects an empty baseUrl', () => {
    expect(() => createSemOpsClient({ baseUrl: '', tokenProvider: () => 't' })).toThrow(
      SemOpsConfigError,
    );
  });

  it('rejects a path suffix on baseUrl', () => {
    expect(() =>
      createSemOpsClient({ baseUrl: `${BASE}/api`, tokenProvider: () => 't' }),
    ).toThrow(SemOpsConfigError);
  });

  it('rejects a non-http protocol', () => {
    expect(() =>
      createSemOpsClient({ baseUrl: 'ftp://sem.internal.example', tokenProvider: () => 't' }),
    ).toThrow(SemOpsConfigError);
  });
});

describe('getHealth', () => {
  it('returns the parsed health body', async () => {
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch: fetchOk(validHealth) });
    const health = await client.getHealth();
    expect(health.status).toBe('alive');
  });

  it('rejects a schema-invalid 2xx body (fail closed)', async () => {
    const client = createSemOpsClient({
      baseUrl: BASE,
      tokenProvider: () => 't',
      fetch: fetchOk({ status: 'banana', components: [] }),
    });
    await expect(client.getHealth()).rejects.toBeInstanceOf(SemOpsProtocolError);
  });
});

describe('bearer injection', () => {
  it('attaches the sync token as Authorization header', async () => {
    let captured: Record<string, string> = {};
    const fetchImpl = (async (_url: string | URL, init?: RequestInit) => {
      captured = (init?.headers ?? {}) as Record<string, string>;
      return jsonResponse(200, JSON.stringify(validHealth));
    }) as unknown as typeof fetch;
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 'tok-1', fetch: fetchImpl });
    await client.getHealth();
    expect(captured['Authorization']).toBe('Bearer tok-1');
  });

  it('resolves an async token provider', async () => {
    let captured: Record<string, string> = {};
    const fetchImpl = (async (_url: string | URL, init?: RequestInit) => {
      captured = (init?.headers ?? {}) as Record<string, string>;
      return jsonResponse(200, JSON.stringify(validHealth));
    }) as unknown as typeof fetch;
    const client = createSemOpsClient({
      baseUrl: BASE,
      tokenProvider: async () => 'tok-async',
      fetch: fetchImpl,
    });
    await client.getHealth();
    expect(captured['Authorization']).toBe('Bearer tok-async');
  });
});

describe('error mapping', () => {
  it('maps 401 to SemOpsAuthError and parses problem+json', async () => {
    const problem = { type: 'https://sem.example/problems/auth', title: 'unauthorized', status: 401 };
    const client = createSemOpsClient({
      baseUrl: BASE,
      tokenProvider: () => 't',
      fetch: (async () => jsonResponse(401, JSON.stringify(problem))) as unknown as typeof fetch,
    });
    const error = await client.getHealth().catch((e) => e);
    expect(error).toBeInstanceOf(SemOpsAuthError);
    expect((error as SemOpsAuthError).problem?.title).toBe('unauthorized');
    expect((error as SemOpsAuthError).status).toBe(401);
  });

  it('maps 403 to SemOpsForbiddenError', async () => {
    const client = createSemOpsClient({
      baseUrl: BASE,
      tokenProvider: () => 't',
      fetch: (async () => jsonResponse(403, '{"type":"x","title":"forbidden","status":403}')) as unknown as typeof fetch,
    });
    await expect(client.getHealth()).rejects.toBeInstanceOf(SemOpsForbiddenError);
  });

  it('maps 404 to SemOpsNotFoundError', async () => {
    const client = createSemOpsClient({
      baseUrl: BASE,
      tokenProvider: () => 't',
      fetch: (async () => jsonResponse(404, '{"type":"x","title":"nf","status":404}')) as unknown as typeof fetch,
    });
    await expect(client.getRunner('55555555-5555-4555-8555-555555555555')).rejects.toBeInstanceOf(
      SemOpsNotFoundError,
    );
  });

  it('maps 429 to SemOpsRateLimitedError with Retry-After', async () => {
    const client = createSemOpsClient({
      baseUrl: BASE,
      tokenProvider: () => 't',
      fetch: (async () =>
        jsonResponse(429, '{"type":"x","title":"rl","status":429}', {
          'Retry-After': '7',
        })) as unknown as typeof fetch,
    });
    const error = (await client.getHealth().catch((e) => e)) as SemOpsRateLimitedError;
    expect(error).toBeInstanceOf(SemOpsRateLimitedError);
    expect(error.retryAfterSeconds).toBe(7);
  });

  it('maps 500 to SemOpsServerError', async () => {
    const client = createSemOpsClient({
      baseUrl: BASE,
      tokenProvider: () => 't',
      fetch: (async () => jsonResponse(500, 'boom')) as unknown as typeof fetch,
    });
    const error = (await client.getHealth().catch((e) => e)) as SemOpsServerError;
    expect(error).toBeInstanceOf(SemOpsServerError);
    // Non-JSON body degrades to raw text.
    expect(error.problem).toBeNull();
    expect(error.rawBody).toBe('boom');
  });

  it('maps fetch rejection to SemOpsNetworkError', async () => {
    const client = createSemOpsClient({
      baseUrl: BASE,
      tokenProvider: () => 't',
      fetch: (async () => {
        throw new Error('offline');
      }) as unknown as typeof fetch,
    });
    await expect(client.getHealth()).rejects.toBeInstanceOf(SemOpsNetworkError);
  });
});

describe('listRunners / getRunner', () => {
  it('passes transport_state and limit as query params', async () => {
    let capturedUrl = '';
    const fetchImpl = (async (url: string | URL) => {
      capturedUrl = String(url);
      return jsonResponse(200, JSON.stringify({ runners: [validRunner] }));
    }) as unknown as typeof fetch;
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch: fetchImpl });
    const runners = await client.listRunners({ transportState: 'connected', limit: 10 });
    expect(runners).toHaveLength(1);
    expect(capturedUrl).toBe(`${BASE}/ops/sem/v1/runners?transport_state=connected&limit=10`);
  });

  it('returns the runner detail for getRunner', async () => {
    const detail: RunnerDetail = {
      ...validRunner,
      resource_snapshot: {
        freshness: 'fresh',
        observed_at: '2026-11-29T00:00:10Z',
        boot_id: 'boot-01',
        sample_seq: 3,
        cpu: { logical_cores: 8, utilization_ratio: 0.2 },
        memory: { total_bytes: 100, available_bytes: 50 },
        workspace_volume: { volume_id: 'vol', total_bytes: 10, available_bytes: 5 },
        execution_capacity: { max_concurrent: 2, active: 1, accepting: true },
      },
      active_execution_count: 1,
      process_registry_state: 'consistent',
    };
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch: fetchOk(detail) });
    const runner = await client.getRunner('55555555-5555-4555-8555-555555555555');
    expect(runner.resource_snapshot.freshness).toBe('fresh');
    expect(runner.display_summary).toBe('online');
  });

  it('rejects runner ids containing slashes', async () => {
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch: fetchOk({}) });
    await expect(client.getRunner('a/b')).rejects.toBeInstanceOf(SemOpsProtocolError);
  });
});
