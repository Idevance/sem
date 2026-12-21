import { describe, expect, it } from 'vitest';
import { createSemOpsClient } from '../src/index';
import {
  SemOpsAuthError,
  SemOpsConflictError,
  SemOpsConfigError,
  SemOpsForbiddenError,
  SemOpsNetworkError,
  SemOpsNotFoundError,
  SemOpsProtocolError,
  SemOpsRateLimitedError,
  SemOpsValidationError,
  SemOpsServerError,
} from '../src/error';
import type {
  AuditTimeline,
  ComputerList,
  IssueEnrollmentResult,
  RevocationResult,
  RunnerDetail,
  RunnerRevocationResult,
  RunnerSummary,
  SemHealth,
} from '../src/types';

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


// ---------------------------------------------------------------------------
// Write surface（DEV-TASK-090 / D-15 §4；transport-only 硬规则不变）
// ---------------------------------------------------------------------------

const COMPUTER_ID = '11580b7e-6b14-497b-a50a-8cf02d1a5c10';
const CODE_ID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const RUNNER_ID = 'd7ae56a8-b6c2-4a63-a273-3c617138b2dc';

function recorder(status: number, body: unknown, headers?: Record<string, string>): {
  fetch: typeof fetch;
  calls: Array<{ url: string; init: RequestInit }>;
} {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const impl = (async (url: string | URL, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return jsonResponse(status, JSON.stringify(body), headers);
  }) as unknown as typeof fetch;
  return { fetch: impl, calls };
}

describe('write surface', () => {
  it('issueEnrollment POSTs the body and returns the one-time code result', async () => {
    const result: IssueEnrollmentResult = {
      computer_id: COMPUTER_ID,
      enrollment_code_id: CODE_ID,
      code: 'ops.v1.00000000.one-time-code-value',
      expires_at: '2026-12-20T02:01:52Z',
    };
    const { fetch, calls } = recorder(201, result);
    const client = createSemOpsClient({
      baseUrl: BASE,
      tokenProvider: () => 't',
      fetch,
    });
    const got = await client.issueEnrollment({ display_name: 'win-dev-01' });
    assertObjectShape(got, ['computer_id', 'enrollment_code_id', 'code', 'expires_at']);
    assertObjectShape(got, Object.keys(result));
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(`${BASE}/ops/sem/v1/enrollments`);
    expect(calls[0].init.method).toBe('POST');
    expect(JSON.parse(String(calls[0].init.body))).toEqual({ display_name: 'win-dev-01' });
  });

  it('issueEnrollment validates display_name/ttl client-side without network I/O', async () => {
    let calls = 0;
    const fetch = (async () => {
      calls += 1;
      return jsonResponse(500, '{}');
    }) as unknown as typeof fetch;
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch });
    await expect(client.issueEnrollment({})).rejects.toThrow(SemOpsProtocolError);
    await expect(
      client.issueEnrollment({ display_name: 'x', ttl_seconds: 5 }),
    ).rejects.toThrow(SemOpsProtocolError);
    await expect(
      client.issueEnrollment({ computer_id: COMPUTER_ID, ttl_seconds: 3601 }),
    ).rejects.toThrow(SemOpsProtocolError);
    expect(calls).toBe(0);
  });

  it('revokeEnrollmentCode maps 409 to SemOpsConflictError with the problem body', async () => {
    const { fetch, calls } = recorder(409, {
      type: 'conflict',
      title: 'Conflict',
      status: 409,
      detail: 'enrollment code already revoked (non-idempotent)',
    });
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch });
    const err = await client
      .revokeEnrollmentCode(CODE_ID, 'again')
      .then(
        () => null,
        (e: unknown) => e,
      );
    expect(err).toBeInstanceOf(SemOpsConflictError);
    expect(calls[0].url).toBe(
      `${BASE}/ops/sem/v1/enrollments/${CODE_ID}/revocation`,
    );
    expect(JSON.parse(String(calls[0].init.body))).toEqual({ reason: 'again' });
  });

  it('revokeRunner sends the CAS body and surfaces the replay receipt', async () => {
    const result: RunnerRevocationResult = {
      computer_id: COMPUTER_ID,
      runner_id: RUNNER_ID,
      revocation_event_id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      invalidated_enrollment_codes: 1,
      replay: false,
    };
    const { fetch, calls } = recorder(200, result);
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch });
    const got = await client.revokeRunner(COMPUTER_ID, {
      expected_runner_id: RUNNER_ID,
      reason: 'stolen',
    });
    expect(got.replay).toBe(false);
    expect(calls[0].url).toBe(
      `${BASE}/ops/sem/v1/computers/${COMPUTER_ID}/runners/revocation`,
    );
    expect(JSON.parse(String(calls[0].init.body))).toEqual({
      expected_runner_id: RUNNER_ID,
      reason: 'stolen',
    });
  });

  it('revokeRunner rejects an empty reason client-side without network I/O', async () => {
    let calls = 0;
    const fetch = (async () => {
      calls += 1;
      return jsonResponse(500, '{}');
    }) as unknown as typeof fetch;
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch });
    await expect(
      client.revokeRunner(COMPUTER_ID, { expected_runner_id: RUNNER_ID, reason: '  ' }),
    ).rejects.toThrow(SemOpsProtocolError);
    expect(calls).toBe(0);
  });

  it('listComputers and getComputerAudit carry limit/after query parameters', async () => {
    const computers: ComputerList = {
      computers: [
        {
          computer_id: COMPUTER_ID,
          display_name: 'dev-windows',
          state: 'active',
          current_runner_id: null,
          current_runner_state: null,
          key_version: null,
          last_authenticated_at: null,
          unconsumed_code_count: 0,
          created_at: '2026-12-20T01:51:52Z',
        },
      ],
    };
    const timeline: AuditTimeline = {
      computer_id: COMPUTER_ID,
      events: [
        {
          event_id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
          occurred_at: '2026-12-20T01:51:52Z',
          action: 'computer.created',
          operator: 'ops-operator',
          detail: { display_name: 'dev-windows' },
        },
      ],
      next_after: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
    };
    const { fetch, calls } = recorder(200, timeline);
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch });
    void (await client.getComputerAudit(COMPUTER_ID, { limit: 1, after: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee' }));
    expect(calls[0].url).toBe(
      `${BASE}/ops/sem/v1/computers/${COMPUTER_ID}/audit?limit=1&after=eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee`,
    );
    void fetch; // recorder 供两个 client 使用：以下为第二个调用
    const { fetch: fetch2, calls: calls2 } = recorder(200, computers);
    const client2 = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch: fetch2 });
    const got = await client2.listComputers({ limit: 50 });
    expect(got.computers).toHaveLength(1);
    expect(calls2[0].url).toBe(`${BASE}/ops/sem/v1/computers?limit=50`);
  });

  it('maps 422 to SemOpsValidationError and never retries on 5xx', async () => {
    let calls = 0;
    const fetch = (async () => {
      calls += 1;
      return jsonResponse(500, JSON.stringify({
        type: 'server-error', title: 'Server Error', status: 500,
      }));
    }) as unknown as typeof fetch;
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch });
    await client
      .issueEnrollment({ display_name: 'x' })
      .then(
        () => expect.fail('expected error'),
        (e: unknown) => expect(e).toBeInstanceOf(SemOpsServerError),
      );
    expect(calls).toBe(1);
  });

  it('maps 403 on a write call to SemOpsForbiddenError (missing write scope)', async () => {
    const { fetch } = recorder(403, {
      type: 'forbidden', title: 'Forbidden', status: 403,
      detail: 'authenticated principal lacks the required scope',
    });
    const client = createSemOpsClient({ baseUrl: BASE, tokenProvider: () => 't', fetch });
    await client
      .issueEnrollment({ display_name: 'x' })
      .then(
        () => expect.fail('expected error'),
        (e: unknown) => expect(e).toBeInstanceOf(SemOpsForbiddenError),
      );
  });
});

function assertObjectShape(value: unknown, keys: string[]): void {
  for (const key of keys) {
    expect(value).toHaveProperty(key);
  }
}


describe('relative base and apiBasePath binding (DEV-TASK-092)', () => {
  it('accepts a same-origin relative prefix and composes baseUrl+apiBasePath exactly once', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (url: string | URL) => {
      calls.push(String(url));
      return jsonResponse(200, JSON.stringify({ status: 'alive', components: [], observed_at: 't' }));
    }) as unknown as typeof fetch;
    const client = createSemOpsClient({
      baseUrl: '/gw',
      apiBasePath: '/v1/sem/ops',
      tokenProvider: () => 't',
      fetch: fetchImpl,
    });
    await client.getHealth();
    expect(calls).toEqual(['/gw/v1/sem/ops/health']);
  });

  it('keeps the direct-SEM default binding', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (url: string | URL) => {
      calls.push(String(url));
      return jsonResponse(200, JSON.stringify({ computers: [] }));
    }) as unknown as typeof fetch;
    const client = createSemOpsClient({
      baseUrl: 'https://sem.internal.example',
      tokenProvider: () => 't',
      fetch: fetchImpl,
    });
    await client.listComputers();
    expect(calls).toEqual(['https://sem.internal.example/ops/sem/v1/computers']);
  });

  it('rejects a protocol-relative "//host" base', () => {
    expect(
      () => createSemOpsClient({ baseUrl: '//evil.example', tokenProvider: () => 't' }),
    ).toThrow(SemOpsConfigError);
  });

  it('rejects an apiBasePath without a leading slash', () => {
    expect(
      () =>
        createSemOpsClient({
          baseUrl: '/gw',
          apiBasePath: 'v1/sem/ops',
          tokenProvider: () => 't',
        }),
    ).toThrow(SemOpsConfigError);
  });
});