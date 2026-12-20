/**
 * Typed error taxonomy (D-14 §4). The SDK never retries; every failure is
 * surfaced as one of these classes and the embedding application decides
 * what happens next.
 */
import type { Problem } from './types.js';

/** Base class of every error this SDK raises. */
export abstract class SemOpsError extends Error {
  abstract readonly kind: string;
}

/**
 * Any API error with an HTTP status. `problem` is parsed from the
 * `application/problem+json` body; non-JSON bodies degrade to `rawBody`.
 */
export abstract class SemOpsApiError extends SemOpsError {
  abstract readonly status: number;
  abstract readonly problem: Problem | null;
  abstract readonly rawBody: string;
}

/** Invalid client configuration (empty baseUrl etc.). Raised at construction. */
export class SemOpsConfigError extends SemOpsError {
  readonly kind = 'config';
  constructor(message: string) {
    super(message);
    this.name = 'SemOpsConfigError';
  }
}

/** 401: missing, malformed, expired or wrong-audience bearer token. */
export class SemOpsAuthError extends SemOpsApiError {
  readonly kind = 'auth';
  readonly status = 401;
  constructor(public readonly problem: Problem | null, public readonly rawBody: string) {
    super(problem?.title ?? 'unauthorized');
    this.name = 'SemOpsAuthError';
  }
}

/** 403: authenticated but the token lacks the `sem-ops-read` scope. */
export class SemOpsForbiddenError extends SemOpsApiError {
  readonly kind = 'forbidden';
  readonly status = 403;
  constructor(public readonly problem: Problem | null, public readonly rawBody: string) {
    super(problem?.title ?? 'forbidden');
    this.name = 'SemOpsForbiddenError';
  }
}

/** 404: the runner_id is unknown to SEM (only returned for authenticated requests). */
export class SemOpsNotFoundError extends SemOpsApiError {
  readonly kind = 'not_found';
  readonly status = 404;
  constructor(public readonly problem: Problem | null, public readonly rawBody: string) {
    super(problem?.title ?? 'not found');
    this.name = 'SemOpsNotFoundError';
  }
}

/** 409: deterministic state conflict (consumed/revoked code, occupied computer, CAS mismatch). */
export class SemOpsConflictError extends SemOpsApiError {
  readonly kind = 'conflict';
  readonly status = 409;
  constructor(public readonly problem: Problem | null, public readonly rawBody: string) {
    super(problem?.title ?? 'conflict');
    this.name = 'SemOpsConflictError';
  }
}

/** 422: request body failed server-side validation (e.g. ttl out of bounds). */
export class SemOpsValidationError extends SemOpsApiError {
  readonly kind = 'validation';
  readonly status = 422;
  constructor(public readonly problem: Problem | null, public readonly rawBody: string) {
    super(problem?.title ?? 'invalid body');
    this.name = 'SemOpsValidationError';
  }
}

/** 429: rate limited. The SDK does not honor Retry-After on the caller's behalf. */
export class SemOpsRateLimitedError extends SemOpsApiError {
  readonly kind = 'rate_limited';
  readonly status = 429;
  constructor(
    public readonly retryAfterSeconds: number | null,
    public readonly problem: Problem | null,
    public readonly rawBody: string,
  ) {
    super(problem?.title ?? 'rate limited');
    this.name = 'SemOpsRateLimitedError';
  }
}

/** 5xx: transient server failure. */
export class SemOpsServerError extends SemOpsApiError {
  readonly kind = 'server';
  constructor(
    public readonly status: number,
    public readonly problem: Problem | null,
    public readonly rawBody: string,
  ) {
    super(problem?.title ?? `server error ${status}`);
    this.name = 'SemOpsServerError';
  }
}

/** fetch rejection: offline, DNS failure, CORS block, or client-side timeout. */
export class SemOpsNetworkError extends SemOpsError {
  readonly kind = 'network';
  constructor(public readonly causeOfFailure: unknown) {
    super('network failure');
    this.name = 'SemOpsNetworkError';
  }
}

/**
 * A 2xx response whose body does not match the expected response shape.
 * Fail-closed: the SDK never returns partially-parsed data.
 */
export class SemOpsProtocolError extends SemOpsError {
  readonly kind = 'protocol';
  constructor(message: string) {
    super(message);
    this.name = 'SemOpsProtocolError';
  }
}
