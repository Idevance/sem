/**
 * Wire types for the SEM Ops API (read + write; protocol IVP-SEM-OPS-001
 * Approved v0.2.0).
 *
 * Field-for-field mirror of
 * `docs/protocol/json-schema/sem-ops-v1.schema.yaml` (draft.2).
 *
 * Hard rules carried from the design docs:
 * - SEM exposes infrastructure facts only: no Claim/Lease/Run/Generation/
 *   HIR/Task business semantics exist in these types, and none may be added.
 * - The six status dimensions are independent; `display_summary` is the only
 *   SEM-derived convenience value (online requires transport=connected AND
 *   liveness=healthy) and must never imply admission or capacity.
 * - Stale or missing resource data surfaces as `unknown`/null, never zero.
 */

/** Current WSS transport state of the Runner connection. */
export type TransportState = 'connected' | 'disconnected';

/**
 * Heartbeat freshness as judged by SEM server receive time; never
 * Runner-asserted.
 */
export type LivenessState = 'healthy' | 'suspect' | 'stale';

/** Admission/dispatch posture; orthogonal to transport and liveness. */
export type AdmissionState =
  | 'accepting'
  | 'draining'
  | 'disabled'
  | 'quarantined'
  | 'unknown';

/**
 * Derived from the latest resource snapshot; `unknown` when no fresh sample
 * exists.
 */
export type CapacityState = 'available' | 'constrained' | 'unknown';

/** Supervisor self-report; `unknown` when no fresh heartbeat exists. */
export type SupervisorState = 'healthy' | 'degraded' | 'failed' | 'unknown';

/**
 * SEM-derived convenience value for list rows. `online` requires
 * transport=connected AND liveness=healthy; it never implies admission or
 * capacity. A Runner can be online yet ineligible for dispatch.
 */
export type DisplaySummary = 'online' | 'offline' | 'degraded';

/** SEM admission predicate result (WSS draft §12). */
export interface DispatchEligibility {
  eligible: boolean;
  /** Names the failed predicate when ineligible. */
  reason?: string;
}

/** RFC 9457 problem detail; no business semantics. */
export interface Problem {
  type: string;
  title: string;
  status: number;
  detail?: string;
  instance?: string;
}

/** Liveness + component readiness summary (`GET /ops/sem/v1/health`). */
export interface SemHealth {
  status: 'alive' | 'degraded';
  components: Array<{
    component:
      | 'runner_gateway'
      | 'session'
      | 'dispatch'
      | 'process'
      | 'persistence'
      | 'ops_api';
    readiness: 'ready' | 'not_ready' | 'unknown';
    detail?: string;
  }>;
  observed_at: string;
}

/** Identity and connection facts (enrollment draft §4.1 field authority). */
export interface RunnerIdentityAndConnection {
  runner_id: string;
  /** Platform device identity when known to SEM; never a business object. */
  device_id?: string | null;
  /** Null while disconnected. */
  connection_id?: string | null;
  /** V1: ordinal of the active data session by issue time; 0 when never connected. */
  connection_epoch: number;
  /** Null in V1 (no supervision-mode source on the HTTP data channel yet). */
  supervision_mode: 'unattended' | 'supervised' | null;
  /** Null while disconnected. */
  connected_at?: string | null;
  last_seen_at: string;
  capabilities: string[];
}

/** The six independent status dimensions plus the derived summary. */
export interface RunnerStatusDimensions {
  transport: TransportState;
  liveness: LivenessState;
  admission: AdmissionState;
  capacity: CapacityState;
  dispatch_eligibility: DispatchEligibility;
  supervisor_state: SupervisorState;
  display_summary: DisplaySummary;
}

/** `GET /ops/sem/v1/runners` item. */
export type RunnerSummary = RunnerIdentityAndConnection & RunnerStatusDimensions;

export interface ResourceSnapshot {
  freshness: 'fresh' | 'stale' | 'unknown';
  observed_at?: string | null;
  boot_id?: string | null;
  sample_seq?: number | null;
  /** V1 payload is free-form JSON; structured fields are reserved. */
  cpu?: {
    logical_cores?: number | null;
    utilization_ratio?: number | null;
  } | null;
  memory?: {
    total_bytes?: number | null;
    available_bytes?: number | null;
  };
  workspace_volume?: {
    volume_id?: string | null;
    total_bytes?: number | null;
    available_bytes?: number | null;
    reserved_bytes?: number | null;
  };
  execution_capacity?: {
    max_concurrent?: number | null;
    active?: number | null;
    accepting?: boolean | null;
  };
}

/** Runner-side process registry consistency (heartbeat self-report). */
export type ProcessRegistryState =
  | 'consistent'
  | 'inconsistent'
  | 'recovering'
  | 'unknown';

/** `GET /ops/sem/v1/runners/{runner_id}`. */
export type RunnerDetail = RunnerSummary & {
  resource_snapshot: ResourceSnapshot;
  /** Count of SEM dispatch operations; null when no heartbeat exists. */
  active_execution_count: number | null;
  process_registry_state: ProcessRegistryState;
};

// ---------------------------------------------------------------------------
// Write surface (D-15; conflict/idempotency semantics = D-15 §4.4)
// ---------------------------------------------------------------------------

/** `GET /ops/sem/v1/computers` item: SEM-owned identity facts per machine. */
export interface ComputerSummary {
  computer_id: string;
  display_name: string;
  state: 'active' | 'retired';
  /** null when never enrolled. */
  current_runner_id?: string | null;
  /** null when never enrolled. */
  current_runner_state?: 'active' | 'revoked' | null;
  /** Active key version of the current runner; null when none. */
  key_version?: number | null;
  last_authenticated_at?: string | null;
  unconsumed_code_count: number;
  created_at: string;
}

/** `GET /ops/sem/v1/computers` response. */
export interface ComputerList {
  computers: ComputerSummary[];
}

/** One append-only identity audit event; detail is metadata only (no secrets). */
export interface AuditEvent {
  event_id: string;
  occurred_at: string;
  /** computer.created | enrollment.issued | enrollment.redeemed | runner.enrolled | enrollment.revoked | runner.revoked | data_session.* */
  action: string;
  computer_id?: string | null;
  runner_id?: string | null;
  enrollment_code_id?: string | null;
  key_version?: number | null;
  operator?: string;
  detail?: Record<string, unknown>;
}

/** `GET /ops/sem/v1/computers/{computer_id}/audit` response (ascending). */
export interface AuditTimeline {
  computer_id: string;
  events: AuditEvent[];
  /** Pass as `after` for the next page; null when exhausted. */
  next_after?: string | null;
}

/** `POST /ops/sem/v1/enrollments` request. `display_name` is required when
 * `computer_id` is absent; `ttl_seconds` clamps to 60–3600 (default 600). */
export interface IssueEnrollmentRequest {
  display_name?: string;
  computer_id?: string;
  ttl_seconds?: number;
}

/** `POST /ops/sem/v1/enrollments` 201 response.
 *
 * PROTOCOL §5.4: `code` is a PLAINTEXT ONE-TIME CODE. It appears exactly once
 * in this response and nowhere else; SEM persists only its SHA-256 hash. The
 * embedding application must render it once (with expiry and a save
 * confirmation), deliver it over a trusted channel, and never persist or log
 * it. */
export interface IssueEnrollmentResult {
  computer_id: string;
  enrollment_code_id: string;
  code: string;
  expires_at: string;
}

/** `POST /ops/sem/v1/enrollments/{id}/revocation` request body. */
export interface RevokeReason {
  reason?: string;
}

/** `POST /ops/sem/v1/enrollments/{id}/revocation` 200 response. */
export interface RevocationResult {
  enrollment_code_id: string;
  revoked_at: string;
  /** JWT `sub` of the revoking operator; recorded verbatim in the audit event. */
  operator: string;
}

/** `POST /ops/sem/v1/computers/{computer_id}/runners/revocation` request. */
export interface RunnerRevocationRequest {
  expected_runner_id: string;
  reason: string;
}

/** `POST /ops/sem/v1/computers/{computer_id}/runners/revocation` 200 response.
 *
 * `replay=true` means a prior receipt for (computer_id, expected_runner_id)
 * was returned generation-scoped; no new audit was written. Safe to retry. */
export interface RunnerRevocationResult {
  computer_id: string;
  runner_id: string;
  revocation_event_id: string;
  invalidated_enrollment_codes: number;
  replay: boolean;
}
