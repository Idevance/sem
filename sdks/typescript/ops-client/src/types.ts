/**
 * Wire types for the SEM Ops Read API (D-13 draft).
 *
 * Field-for-field mirror of
 * `docs/protocol/json-schema/sem-ops-v1.schema.yaml` (draft, not ratified).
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
export type AdmissionState = 'accepting' | 'draining' | 'disabled' | 'quarantined';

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
  connection_epoch: number;
  supervision_mode: 'unattended' | 'supervised';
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
  cpu?: {
    logical_cores: number;
    utilization_ratio?: number | null;
  };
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
  /** Count of SEM dispatch operations; never a Run status list. */
  active_execution_count: number;
  process_registry_state: ProcessRegistryState;
};
