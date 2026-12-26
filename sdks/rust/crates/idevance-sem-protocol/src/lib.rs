//! Canonical wire-level models for the Platform–SEM execution message
//! protocol (DRAFT baseline: smark-sem PR #5 head `d816eeb`, six-event
//! union with tagged `expected_binding`).
//!
//! Status: **DRAFT — the protocol is not ratified.** Models may change while
//! the baseline PRs are in review. Consumers must pin an exact version once
//! distribution starts (see `sem-sdk`).
//!
//! Normative sources (at the pinned SHA):
//! - `docs/protocol/json-schema/platform-sem-v1.schema.yaml`
//! - `docs/protocol/openapi/platform-sem-v1-draft.yaml`
//! - `tests/protocol/fixtures/payload-fixtures-v1.json` (copied under
//!   `tests/fixtures/` with round-trip coverage)
//!
//! Modeling rules:
//! - Plain serde derive, snake_case field names, no aliases.
//! - `deny_unknown_fields` everywhere the schema says
//!   `additionalProperties: false` (which is everywhere): unknown wire
//!   fields are protocol violations, not forward compatibility.
//! - Request/response shapes live here once; `sem-sdk` re-exports them and
//!   must never maintain duplicates.
//! - SEM→Platform callback event payloads are typed for Platform-side
//!   logging/inspection completeness. The SDK never sends and never accepts
//!   these shapes on Platform→SEM request paths.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const HTTP_API_VERSION: &str = "v1";
pub const SCHEMA_VERSION_V1: u16 = 1;

pub const MESSAGE_TYPE_EXECUTION_REQUESTED: &str = "execution.requested";
pub const MESSAGE_TYPE_EXECUTION_RELEASE_REQUESTED: &str = "execution.release_requested";

// ---------------------------------------------------------------------------
// Platform → SEM request envelopes
// ---------------------------------------------------------------------------

/// Envelope shared by both Platform→SEM operations
/// (`BaseRequestEnvelope` in the schema). `message_type` is typed per
/// operation by the payload-specific envelope aliases below.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformRequestEnvelope<P> {
    pub message_id: Uuid,
    pub request_id: Uuid,
    pub schema_version: u16,
    pub message_type: String,
    pub occurred_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<Uuid>,
    pub payload: P,
}

/// `execution.requested` payload (`ExecutionRequest` in the schema).
/// The prompt body is opaque: SEM must not parse or reinterpret it, and this
/// SDK must transmit it exactly as supplied.
///
/// `bootstrap` / `credential` are additive optional members (PLATFORM-001
/// 0.3 §3.1 + D27-10): absent members reproduce the legacy wire shape
/// byte-for-byte. `bootstrap` carries the task-bootstrap reference for the
/// launched Harness; `credential` carries the harness device credential that
/// SEM vault-seals at acceptance and issues as a one-time setup ticket at
/// claim time (never relayed in the dispatch payload itself).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequest {
    pub execution_id: Uuid,
    pub prompt: Prompt,
    pub harness_profile: String,
    pub runner_requirements: RunnerRequirements,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<ExecutionBootstrap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<ExecutionCredential>,
}

/// Closed bootstrap vocabulary v1 (PLATFORM-001 0.3 §3.1; D27-3): single
/// value. Unknown profiles are rejected by SEM acceptance (400, fail-closed).
pub const BOOTSTRAP_INSTRUCTION_PROFILE_V1: &str = "opencode-cli-bootstrap-v1";

/// Task-bootstrap reference object (0.3 §3.1; closed set — extensions
/// require a protocol revision). `bootstrap_reference` v1 equals
/// `execution_id` (D27-2) and is opaque to SEM/Runner; `launch_metadata` v1
/// must be the empty object `{}` (allowlist is empty; new fields enter only
/// via protocol revision with per-field definitions).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionBootstrap {
    pub bootstrap_reference: String,
    pub instruction_profile: String,
    pub launch_metadata: BTreeMap<String, String>,
}

/// Harness device credential supplied with the execution submission
/// (D27-10; minimal adaptation of the DEV-TASK-135 setup-ticket precedent).
/// SEM encrypts `value` at rest (AES-256-GCM vault) and seals it into a
/// one-time `(runner, execution)`-bound setup ticket issued at claim time.
/// The plaintext must never be logged or echoed (TB-013).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionCredential {
    /// v1 vocabulary: single value `cpk_api_key` (135 credential family).
    pub kind: ExecutionCredentialKind,
    /// Credential value (≤ 8 KiB, 135 `InstallCredential` precedent).
    pub value: String,
    pub key_id: String,
    /// MCP registration echoed by the setup-ticket redeem response
    /// (135 `McpRegistration` same-shape precedent; `url` = the MCP surface
    /// the harness connects to — the redeem base URL is a separate,
    /// protocol-fixed SEM endpoint and is deliberately not modeled here,
    /// D27-10 dual-URL rule).
    pub mcp_registration: ExecutionMcpRegistration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionCredentialKind {
    CpkApiKey,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionMcpRegistration {
    pub server_name: String,
    pub url: String,
    pub header_name: String,
    pub transport: ExecutionMcpTransport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMcpTransport {
    Http,
    Sse,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prompt {
    pub content_type: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerRequirements {
    pub capabilities: Vec<String>,
    pub supervision_mode: SupervisionMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisionMode {
    Unattended,
    Supervised,
}

/// `execution.release_requested` payload. Strict oneOf: the unbound form
/// must not carry `stop_policy`; the bound form must carry the exact
/// `binding_epoch` fence plus a well-formed stop policy. The legacy flat
/// `expected_binding_epoch` field is schema-rejected and therefore not
/// modeled at all.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExecutionReleaseRequest {
    Unbound(UnboundReleaseRequest),
    Bound(BoundReleaseRequest),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnboundReleaseRequest {
    pub execution_id: Uuid,
    pub release_id: Uuid,
    pub expected_binding: ExpectedBindingUnbound,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundReleaseRequest {
    pub execution_id: Uuid,
    pub release_id: Uuid,
    pub expected_binding: ExpectedBindingBound,
    pub stop_policy: StopPolicy,
}

/// Wire shape `{"state": "unbound"}`. A dedicated unit marker keeps the
/// invalid state unrepresentable: no constructor can fabricate an epoch for
/// the unbound case.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExpectedBindingUnbound;

impl Serialize for ExpectedBindingUnbound {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("state", "unbound")?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for ExpectedBindingUnbound {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            state: WireState,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum WireState {
            Unbound,
            #[serde(other)]
            Other,
        }
        let wire = Wire::deserialize(deserializer)?;
        match wire.state {
            WireState::Unbound => Ok(ExpectedBindingUnbound),
            WireState::Other => Err(serde::de::Error::custom(
                "expected_binding.state must be exactly \"unbound\" for the unbound form",
            )),
        }
    }
}

/// Wire shape `{"state": "bound", "binding_epoch": N}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ExpectedBindingBound {
    Bound { binding_epoch: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopPolicy {
    pub mode: StopPolicyMode,
    pub grace_period_seconds: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopPolicyMode {
    GracefulThenForce,
    Force,
}

// ---------------------------------------------------------------------------
// Platform ← SEM responses
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Acceptance {
    Accepted,
    Duplicate,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionAcceptanceEnvelope {
    pub message_id: Uuid,
    pub request_id: Uuid,
    pub execution_id: Uuid,
    pub acceptance: Acceptance,
    pub accepted_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseDisposition {
    BoundReleaseAccepted,
    UnboundReleaseFenced,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAcceptanceEnvelope {
    pub message_id: Uuid,
    pub request_id: Uuid,
    pub execution_id: Uuid,
    pub release_id: Uuid,
    pub acceptance: Acceptance,
    /// A duplicate acceptance echoes the original disposition; an ambiguous
    /// linearization is a signed uncertain-class error, never a guessed
    /// disposition.
    pub release_disposition: ReleaseDisposition,
    pub accepted_at: DateTime<Utc>,
}

/// Infrastructure snapshot returned by the internal GET. SEM-local states
/// only; never an AI-PM Task status. `binding_epoch`/`runner_id` are omitted
/// when `infrastructure_state` is `released_unbound` — no such facts exist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSnapshotEnvelope {
    pub execution_id: Uuid,
    pub infrastructure_state: InfrastructureState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_id: Option<Uuid>,
    pub observed_at: DateTime<Utc>,
    pub version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InfrastructureState {
    Accepted,
    Queued,
    Reserved,
    Bound,
    Delivering,
    DeliveryReceived,
    Starting,
    Running,
    /// Process exited as observed (DEV-TASK-162): terminal lifecycle state;
    /// the exit fact itself lives in the observation record, never re-derived
    /// from this value. Business completion stays AI-PM-owned.
    Exited,
    ReleaseRequested,
    Stopping,
    Released,
    ReleasedUnbound,
    DeliveryFailed,
    StartFailed,
    InfrastructureUncertain,
    CleanupFailed,
}

// ---------------------------------------------------------------------------
// SEM → Platform callback events (Platform-side logging/inspection only)
// ---------------------------------------------------------------------------

/// Seven-way discriminated union tag of SEM→Platform infrastructure events.
/// The SDK re-exports these types for Platform-side completeness; it never
/// sends and never accepts them on Platform→SEM request paths, and handling
/// the tombstone event is an AI-PM consumer obligation, not SDK behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemEventType {
    #[serde(rename = "execution.binding_established")]
    ExecutionBindingEstablished,
    #[serde(rename = "execution.delivery_status")]
    ExecutionDeliveryStatus,
    #[serde(rename = "harness.process_observed")]
    HarnessProcessObserved,
    #[serde(rename = "execution.release_status")]
    ExecutionReleaseStatus,
    #[serde(rename = "execution.infrastructure_uncertain")]
    ExecutionInfrastructureUncertain,
    #[serde(rename = "execution.unbound_release_applied")]
    ExecutionUnboundReleaseApplied,
    #[serde(rename = "execution.host_isolation_resolution_applied")]
    ExecutionHostIsolationResolutionApplied,
}

/// `EventBase` envelope with the typed payload union nested under the
/// `payload` key (as in the schema), discriminated by `event_type`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemInfrastructureEventEnvelope {
    pub event_id: Uuid,
    pub event_type: SemEventType,
    pub schema_version: u16,
    pub occurred_at: DateTime<Utc>,
    pub execution_id: Uuid,
    pub execution_event_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<Uuid>,
    pub payload: SemEventPayload,
}

/// Payload union tagged by `event_type` on the wire (`event_type` is the
/// envelope field; the payload object itself is untagged).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SemEventPayload {
    BindingEstablished(BindingEstablishedPayload),
    DeliveryStatus(DeliveryStatusPayload),
    ProcessObserved(ProcessObservedPayload),
    ReleaseStatus(ReleaseStatusPayload),
    InfrastructureUncertain(InfrastructureUncertainPayload),
    UnboundReleaseApplied(UnboundReleaseAppliedPayload),
    HostIsolationResolutionApplied(HostIsolationResolutionAppliedPayload),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingEstablishedPayload {
    pub binding_epoch: u64,
    pub runner: BindingRunnerIdentity,
    pub delivery_id: Uuid,
    pub reserved_capacity: ReservedCapacity,
    pub established_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingRunnerIdentity {
    pub runner_id: Uuid,
    pub runner_key_version: u32,
    pub boot_id: String,
    pub supervisor_instance_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservedCapacity {
    pub cpu_millicores: u64,
    pub memory_bytes: u64,
    pub workspace_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryStatusPayload {
    pub delivery_id: Uuid,
    pub binding_epoch: u64,
    pub runner_id: Uuid,
    pub runner_key_version: u32,
    pub boot_id: String,
    pub supervisor_instance_id: Uuid,
    pub delivery_state: DeliveryState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_receipt_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Queued,
    Sent,
    DurablyReceived,
    DeliveryFailed,
    DeliveryUncertain,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessObservedPayload {
    pub binding_epoch: u64,
    pub runner_id: Uuid,
    pub runner_key_version: u32,
    pub boot_id: String,
    pub supervisor_instance_id: Uuid,
    pub launch_id: Uuid,
    pub containment_id: String,
    pub observation: ProcessObservation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_identity: Option<ProcessIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_evidence: Option<ExitEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessObservation {
    Starting,
    Started,
    StartFailed,
    Exited,
    ExitStatusUnknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub process_start_identity: String,
    pub cgroup_path: String,
    pub systemd_invocation_id: String,
}

/// Process-exit evidence. The wire contract allows exactly one of
/// `exit_code` (natural exit) or `exit_signal` (signalled exit), never both,
/// and neither for `exit_status_unknown`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitEvidence {
    pub evidence_id: Uuid,
    pub cgroup_populated: u32,
    pub systemd_invocation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_signal: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseStatusPayload {
    pub release_id: Uuid,
    pub binding_epoch: u64,
    pub runner_id: Uuid,
    pub runner_key_version: u32,
    pub boot_id: String,
    pub supervisor_instance_id: Uuid,
    pub release_state: ReleaseState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_fence_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_exit_evidence_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseState {
    Requested,
    StopFenced,
    TerminationRequested,
    ProcessExited,
    Released,
    CleanupFailed,
    ReleaseUncertain,
    StaleRejected,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InfrastructureUncertainPayload {
    pub binding_epoch: u64,
    pub uncertainty_code: UncertaintyCode,
    pub uncertainty_scope: UncertaintyScope,
    pub runner_id: Uuid,
    pub runner_key_version: u32,
    pub boot_id: String,
    pub supervisor_instance_id: Uuid,
    pub since: DateTime<Utc>,
    pub reconciliation_required: bool,
    pub reservation_retained: bool,
    pub operator_action_required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UncertaintyCode {
    WssDisconnected,
    HeartbeatStale,
    SupervisorUnavailable,
    DeliveryAckUnknown,
    ProcessStateUnknown,
    HostUnreachable,
    JournalGap,
    EvidenceConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UncertaintyScope {
    Delivery,
    Process,
    Release,
    RunnerHost,
    EventStream,
}

/// Sixth SEM→Platform event: permanent dispatch-fence tombstone for an
/// execution that was released before any Runner binding existed. It
/// intentionally carries no runner/binding/process facts because none exist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnboundReleaseAppliedPayload {
    pub release_id: Uuid,
    pub dispatch_fence_id: Uuid,
    pub disposition: UnboundReleaseDisposition,
    pub applied_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnboundReleaseDisposition {
    #[serde(rename = "released_unbound")]
    ReleasedUnbound,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIsolationResolutionAppliedPayload {
    pub resolution_id: Uuid,
    pub disposition: HostIsolationDisposition,
    pub runner_id: Uuid,
    pub runner_key_version: u32,
    pub boot_id: String,
    pub supervisor_instance_id: Uuid,
    pub binding_epoch: u64,
    pub launch_id: Uuid,
    pub containment_id: String,
    pub resolved_at: DateTime<Utc>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostIsolationDisposition {
    HostPhysicallyIsolated,
    InspectionInconclusive,
}

// ---------------------------------------------------------------------------
// Signed error envelope (all authenticated non-2xx responses)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolErrorEnvelope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<Uuid>,
    pub error: ProtocolError,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolError {
    pub code: String,
    pub class: ProtocolErrorClass,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sequence: Option<u64>,
    /// Only the 409 `BINDING_ALREADY_ESTABLISHED` error may carry it: the
    /// actual current epoch that won the dispatch/release sequencer against
    /// an unbound release. Epoch 0 is never a legal placeholder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_epoch: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolErrorClass {
    Auth,
    Protocol,
    Conflict,
    Admission,
    Transient,
    Uncertain,
    Compatibility,
}
