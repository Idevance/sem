# D-04 Bilateral Protocol Acceptance Matrix (Draft)

- Version: Draft 0.2
- Status: Review only; not normative and not implementation-authorizing.
- Scope: Platform↔SEM HTTP/HTTPS and Runner↔SEM authenticated WSS.
- Machine-readable artifacts:
  - [Platform–SEM OpenAPI 3.1](./openapi/platform-sem-v1-draft.yaml)
  - [Platform–SEM JSON Schema](./json-schema/platform-sem-v1.schema.yaml)
  - [Runner–SEM WSS JSON Schema](./json-schema/runner-sem-v1.schema.yaml)
  - [Runner–SEM handshake JSON Schema](./json-schema/runner-sem-handshake-v1.schema.yaml)
- Cryptographic decision: [D-04 Cryptographic Profile Decision](./D04-CRYPTOGRAPHIC-PROFILE-DECISION.md)
- Narrative contracts:
  - [Platform–SEM execution protocol](./PLATFORM-SEM-EXECUTION-MESSAGE-PROTOCOL-DRAFT.md)
  - [Runner–SEM WSS protocol](./RUNNER-SEM-WSS-PROTOCOL-DRAFT.md)

## 1. Contract-wide invariants

1. HTTP and HTTPS select transport only; schemas and application semantics are identical.
2. Platform↔SEM uses private-network HTTP or HTTPS. HTTPS validates enterprise CA or explicitly pinned self-signed trust; verification bypass is forbidden. HTTP has no confidentiality and still requires request authentication, integrity, replay defense and idempotency.
3. Runner↔SEM uses outbound authenticated WSS. Runner proves possession of its enrolled key; TLS server authentication is a separate check.
4. AI-PM owns business state and authorization. SEM owns infrastructure execution/delivery/binding/reservation state. Runner Supervisor owns local process lifecycle evidence.
5. Prompt and delegated bootstrap material are opaque to SEM. No Task status, approval or acceptance is inferred from infrastructure messages.
6. Delivery is at least once. Every durable operation has stable identity, duplicate semantics and reconciliation behavior.
7. Transport message sequence and durable Runner journal event sequence are distinct cursors.

## 2. Platform↔SEM HTTP contract cases

| ID | Scenario | Expected result |
|---|---|---|
| D04-H01 | Valid execution.requested with new request_id | 202 only after SEM inbox/request is durable; no claim of Runner binding or Harness start |
| D04-H02 | Same request_id and identical canonical body | Return original acceptance result; no second execution record |
| D04-H03 | Same request_id with different canonical body | 409 conflict; no mutation |
| D04-H04 | Header message ID differs from envelope message_id | Reject as invalid envelope |
| D04-H05 | Idempotency-Key differs from envelope request_id | Reject as invalid envelope |
| D04-H06 | Missing required schema_version/message_type/payload | Reject before durable side effect |
| D04-H07 | Unknown required message type or unsupported major schema version | Fail closed with structured compatibility error |
| D04-H08 | Unknown optional field under compatible schema policy | Apply the explicitly selected unknown-field policy; never silently reinterpret |
| D04-H09 | Oversized prompt body | Reject with payload-too-large response; no partial record |
| D04-H10 | Prompt contains apparent Task status or approval instruction | SEM treats bytes as opaque; no business-state inference |
| D04-H11 | Valid release with current expected_binding_epoch | Persist release intent before forwarding; return 202 |
| D04-H12 | Release with stale expected_binding_epoch | 412; newer binding/process remains untouched |
| D04-H13 | Duplicate release_id/request_id with identical body | Return original release acceptance; no second stop operation |
| D04-H14 | Reused release idempotency key with changed stop policy | 409 conflict |
| D04-H15 | GET reconciliation after lost acceptance response | Return current infrastructure snapshot or 404; never Task status |
| D04-H16 | SEM event delivered twice to AI-PM | AI-PM returns accepted/duplicate disposition and applies event once |
| D04-H17 | Same event_id with changed canonical body | 409 conflict and security audit |
| D04-H18 | SEM event attempts to set Task=completed | Reject/ignore as invalid contract; SEM has no such authority |
| D04-H19 | SEM event sequence gap within execution_id | Persist no unsafe advancement; request/retry replay or reconcile |
| D04-H20 | HTTP deployment with valid request authentication | Accept only on approved private network; no claim of confidentiality |
| D04-H21 | HTTP request has invalid/stale timestamp or replayed nonce | Reject and audit |
| D04-H22 | HTTPS uses enterprise CA or explicitly pinned self-signed certificate | Accept only after full trust and hostname/identity validation |
| D04-H23 | HTTPS certificate is untrusted, expired, hostname-mismatched or pin-mismatched | Fail closed |
| D04-H24 | Production client attempts verify=false / insecure downgrade | Configuration/startup rejected |
| D04-H25 | Transient 5xx/429 response | Bounded retry using the same request_id and message identity; honor Retry-After where present |


## 2.1 Approved cryptographic profile acceptance cases

The algorithm-family decision is recorded in [D-04 Cryptographic Profile Decision](./D04-CRYPTOGRAPHIC-PROFILE-DECISION.md). These 13 cryptographic cases extended the previous 67-case matrix to 80 cases. The strict-payload/callback cases add 12 cases, for 92. The executable crypto-vector cases add 12, for 104 total. They are required additions to the HTTP/WSS test suites; their executable fixture IDs must be preserved in CI.

| ID | Scenario | Expected result |
|---|---|---|
| D04-H26 | Valid Ed25519 RFC 9421 request with matching RFC 9530 Content-Digest | Signature and digest verify before request parsing or persistence |
| D04-H27 | Request body changes after signature creation | Digest/signature verification fails; no durable mutation |
| D04-H28 | HTTP method, authority, path or query changes | Signature verification fails |
| D04-H29 | Signature-Input has unknown/revoked keyid or unsupported algorithm | Fail closed; no unsigned fallback |
| D04-H30 | Signature created/expires violates configured freshness policy | Reject and audit |
| D04-H31 | Same nonce is replayed under the same keyid | Reject atomically; first accepted operation remains idempotent |
| D04-H32 | Valid signed HTTP response is altered in transit | Platform rejects response and does not trust its acknowledgement |
| D04-W35 | Valid Ed25519 signature over the exact domain-separated RFC 8785 JCS transcript | WSS authentication may proceed after TLS validation |
| D04-W36 | Any signed transcript field changes, including endpoint authority or audience | Signature verification fails; no session |
| D04-W37 | Same challenge_id is presented more than once | Replay rejected; no second session |
| D04-W38 | Runner key is rotated with an explicitly configured overlap window | Only keys in the active/overlap set authenticate |
| D04-W39 | Runner key is revoked | Authentication rejected even if the signature is otherwise valid |
| D04-W40 | TLS hostname/chain/pin validation fails while Runner proof is valid | Connection rejected before application authentication |

### 2.2 Executable cryptographic vector cases

The deterministic TEST-ONLY vectors live in [crypto-vectors-v1.json](../../tests/protocol/fixtures/crypto-vectors-v1.json). The verifier script checks the expected digest, RFC 9421 signature base, Ed25519 signature, RFC 8785 transcript serialization, WSS domain separation, deterministic key derivation and negative mutations. The fixture private seeds MUST never be used outside tests.

| ID | Scenario | Expected result |
|---|---|---|
| D04-H41 | Verify the fixed HTTP request Content-Digest and Ed25519 signature-base vector | Exact digest, canonical base and signature verify |
| D04-H42 | Change the body while retaining the original Content-Digest | Digest mismatch; reject before persistence |
| D04-H43 | Change HTTP method or authority | Signature verification fails |
| D04-H44 | Change path or Content-Type | Signature verification fails |
| D04-H45 | Change Idempotency-Key or Content-Digest | Signature verification fails |
| D04-H46 | Verify the official RFC 9421 Appendix B.2.6 Ed25519 signature-base vector in Python and Node | Both independent verifiers accept the published signature and reproduce it from the TEST-ONLY key |
| D04-W51 | Serialize and verify the fixed WSS JCS transcript independently in Python and Node | Canonical bytes and Ed25519 signature are byte-identical in both implementations |
| D04-W46 | Verify the fixed WSS transcript after RFC 8785 JCS serialization and domain separation | Exact transcript signature verifies |
| D04-W47 | Change runner_id, audience or endpoint authority | Signature verification fails |
| D04-W48 | Change challenge_id or protocol version | Signature verification fails |
| D04-W49 | Remove the domain-separation prefix | Signature verification fails |
| D04-W50 | Derive public key and signature again from the TEST-ONLY seed | Derived key and deterministic signature exactly match fixture |

### 2.3 Executable payload-schema fixture coverage

[Payload fixtures](../../tests/protocol/fixtures/payload-fixtures-v1.json) and [their validator](../../scripts/validate_sem_payload_fixtures.py) cover every current strict payload branch. The suite now contains 32 valid examples (20 Runner WSS messages covering 19 message types, 3 Platform requests — execution request, bound release and unbound release — and 9 SEM infrastructure events covering all seven event types plus exited and unknown-exit process observations) plus 3 structured protocol-error examples. For each payload example it asserts rejection of an unknown top-level field, an unknown payload field and an empty payload missing required fields: 96 baseline negative mutations. Dedicated validator cases add tagged-release, sixth-event, host-isolation-resolution, conditional-error, release-acceptance, ACK-alias and direction-confusion assertions (see §2.5). These are distinct from the scenario-level acceptance requirements below.

| Fixture group | Positive examples | Negative mutations | Coverage |
|---|---:|---:|---|
| Runner WSS application messages | 20 (19 types) | 60 + journal/ACK specials | Every post-handshake message type, including signal-terminated process exit |
| Platform HTTP requests | 3 | 9 + tagged-release specials | Execution request, bound release, unbound release |
| SEM infrastructure events | 9 | 27 + tombstone/resolution-leak specials | All seven event types plus exited and unknown-exit process observations |
| Structured protocol errors | 3 | 7 conditional cases (validator-constructed + fixtures) | BINDING_ALREADY_ESTABLISHED conditional contract (§2.5 D04-F14..F23) |

### 2.5 Tagged release, sixth event, ACK-alias and direction-confusion validator cases

Enforced by [validate_sem_payload_fixtures.py](../../scripts/validate_sem_payload_fixtures.py) and [validate_sem_contracts.py](../../scripts/validate_sem_contracts.py) on every CI run:

| ID | Scenario | Expected result |
|---|---|---|
| D04-F01 | Release request uses legacy untagged `expected_binding_epoch` | Schema rejects; tagged `expected_binding` is the only accepted form |
| D04-F02 | `expected_binding={state:unbound}` carries `binding_epoch` | Schema rejects; strict oneOf forbids the combination |
| D04-F03 | `expected_binding={state:bound}` lacks `binding_epoch` or uses epoch 0 | Schema rejects |
| D04-F04 | Unbound release request carries a Runner identity field | Schema rejects; no Runner identity may be fabricated |
| D04-F05 | `execution.unbound_release_applied` payload carries binding_epoch, runner_id, boot_id, stop_fence_id, process_exit_evidence_id, launch_id or containment_id | Schema rejects; the tombstone proves dispatch fencing only |
| D04-F06 | Sixth event missing `dispatch_fence_id` or with a disposition other than `released_unbound` | Schema rejects |
| D04-F07 | Release acceptance response omits `release_disposition` or uses an unknown value | Schema rejects; outcome discriminator is mandatory |
| D04-F08 | ACK echoes WSS `message_sequence` or Runner `journal_id` | Schema rejects; the ACK echoes `execution_event_sequence` only |
| D04-F09 | Runner WSS frame validated against the SEM callback schema (any message type) | Schema rejects; wrong event direction |
| D04-F10 | SEM infrastructure event validated against the Runner WSS schema (any event type) | Schema rejects; wrong event direction |
| D04-F11 | Unbound release request carries `stop_policy` (R2-01) | Schema rejects; the unbound branch forbids stop semantics |
| D04-F12 | Bound release request lacks `stop_policy` (R2-01) | Schema rejects; the bound branch requires it |
| D04-F13 | `expected_binding` carries an unknown member, or the release request carries a Runner/process field (R2-01) | Schema rejects; both branches are additionalProperties:false |
| D04-F14 | `BINDING_ALREADY_ESTABLISHED` with `binding_epoch=1` (R2-02) | Schema accepts; class pinned `conflict`, `retryable=false` |
| D04-F15 | `BINDING_ALREADY_ESTABLISHED` with `binding_epoch>1` (R2-02) | Schema accepts |
| D04-F16 | Ordinary error (e.g. `EVENT_SEQUENCE_GAP`) without `binding_epoch` (R2-02) | Schema accepts; no epoch may be fabricated |
| D04-F17 | `BINDING_ALREADY_ESTABLISHED` missing `binding_epoch` (R2-02) | Schema rejects |
| D04-F18 | `BINDING_ALREADY_ESTABLISHED` missing `execution_id` (R2-02) | Schema rejects |
| D04-F19 | `BINDING_ALREADY_ESTABLISHED` with `binding_epoch=0` (R2-02) | Schema rejects; zero is never a placeholder |
| D04-F20 | `BINDING_ALREADY_ESTABLISHED` with `class` other than `conflict` (R2-02) | Schema rejects |
| D04-F21 | `BINDING_ALREADY_ESTABLISHED` with `retryable=true` (R2-02) | Schema rejects |
| D04-F22 | Non-BINDING error carrying `binding_epoch` (R2-02) | Schema rejects; epoch is exclusive to BINDING_ALREADY_ESTABLISHED |
| D04-F23 | Non-BINDING error carrying `binding_epoch=0` (R2-02) | Schema rejects |
| D04-F24 | Host-isolation resolution event missing `resolution_id`/`binding_epoch`, non-D-03 disposition value, epoch 0, empty `boot_id`, or carrying process-exit/stop-fence/capacity fields (R2-05) | Schema rejects; see §4.6 for scenario-level cases |
| D04-F25 | Host-isolation resolution event missing `launch_id`, `containment_id` or `reason` (D07-F01..F03), or with an empty `reason`/`containment_id`; requiredness applies to every disposition including `inspection_inconclusive` (R2-P1) | Schema rejects; a complete event (any disposition) validates structurally, which never authorizes rebind |

## 3. Runner↔SEM WSS contract cases

| ID | Scenario | Expected result |
|---|---|---|
| D04-W01 | Unknown, revoked or superseded Runner key | Authentication rejected |
| D04-W02 | Expired, replayed or wrong-audience challenge proof | Authentication rejected |
| D04-W31 | Challenge/proof transcript has a changed field, wrong domain prefix or non-canonical JSON | Ed25519 verification fails; no session is created |
| D04-W32 | Runner submits a second proof for the same challenge_id | Single-use challenge rejects replay |
| D04-W33 | Runner selects a protocol version not offered in challenge | Authentication/negotiation rejected; no downgrade |
| D04-W34 | server_nonce/client_nonce has wrong length or malformed base64url | Schema/authentication rejects before session establishment |
| D04-W03 | Valid key proof but invalid TLS server identity | Connection rejected before application authentication |
| D04-W04 | Second session authenticates for same Runner | Atomic session-generation winner; old session fenced |
| D04-W05 | Message runner_id/connection_id/session_generation mismatches authenticated session | Reject and audit |
| D04-W06 | Same message_id and identical canonical content | Original disposition returned; no duplicate side effect |
| D04-W07 | Same message_id with changed content | Protocol conflict; quarantine according to security policy |
| D04-W08 | message_sequence gap within a connection generation | Trigger transport replay/reconciliation; do not apply unsafe ordering |
| D04-W09 | Durable event_sequence gap within runner_id+journal_id | Trigger durable journal replay/reconciliation |
| D04-W10 | Reconnect creates new connection_id/session_generation | Transport sequence resets; durable journal cursor continues |
| D04-W11 | Duplicate execution.deliver | Same durable receipt; no duplicate Harness launch |
| D04-W12 | Delivery ACK sent before local durable journal commit | Test fails; ACK must follow durable write |
| D04-W13 | WSS disconnect before delivery ACK | Execution becomes uncertain; no blind reassignment |
| D04-W14 | WSS disconnect after delivery ACK but before started event | Reconcile; receipt is not process-start proof |
| D04-W15 | heartbeat fresh but Supervisor degraded | Runner ineligible |
| D04-W16 | WebSocket ping/pong succeeds but application heartbeat stale | Runner ineligible |
| D04-W17 | Resource report from previous boot/session | Ignore for admission |
| D04-W18 | Missing resource dimensions | Treat as unknown, not zero or unlimited |
| D04-W19 | Two schedulers reserve the last capacity concurrently | Atomic reservation allows only capacity-safe winner |
| D04-W20 | Duplicate release command with same release_id and binding_epoch | Idempotent local stop/release operation |
| D04-W21 | Stale release epoch | Reject; newer binding unaffected |
| D04-W22 | Stop request ACK but cgroup populated=1 | No process-exited event and no capacity release |
| D04-W23 | systemd invocation identity mismatch | Reject exit evidence; remain uncertain |
| D04-W24 | cgroup populated=0 but systemd start/restart job pending | No exit proof |
| D04-W25 | Harness exits and numeric exit status is lost during Supervisor crash | Report unknown status only if exact containment-empty evidence is proven |
| D04-W26 | Harness process attempts to access host systemd/Docker control socket | Deny; quarantine if containment integrity is uncertain |
| D04-W27 | Runner disk full prevents durable event journal write | Do not ACK or discard event; mark degraded/non-accepting and retain uncertainty |
| D04-W28 | Runner event replay after reconnect | Preserve original event_id, journal_id and event_sequence; deduplicate idempotently |
| D04-W29 | Prompt or delegated bootstrap bytes appear in protocol.error/log output | Test fails; secret/body redaction required |
| D04-W30 | Runner is draining or quarantined | No new delivery; existing execution supervision continues |


## 3.1 Strict payload and cross-repository callback cases

| ID | Scenario | Expected result |
|---|---|---|
| D04-W41 | Each post-handshake WSS message_type is matched to exactly one strict payload branch and one direction | Contract validator fails on missing/duplicate/unlisted branches |
| D04-W42 | Any WSS state-changing payload contains an undeclared field | Schema validation rejects it |
| D04-W43 | harness.started lacks exact process identity or systemd invocation ID | Reject; no started observation is accepted |
| D04-W44 | harness.process_exited lacks cgroup populated=0 and exact invocation/evidence identity | Reject; execution remains uncertain |
| D04-W45 | execution.release_applied reports stop_fenced only | SEM must not infer process exit or release capacity unless separate exit evidence is present |
| D04-W46 | execution.release_applied reports process_stopped or already_exited without process_exit_evidence_id | Reject; a positive stop/exit disposition must reference exact durable exit evidence |
| D04-W47 | execution.release_applied reports stop_fenced, stale_rejected or local_uncertain with process_exit_evidence_id | Reject; these dispositions must not masquerade as positive process-exit proof |
| D04-W48 | process_stopped/already_exited release_applied references a different execution, binding or later/missing Runner process-exit journal event | Reject/quarantine; no release completion or capacity release until the exact earlier process-exit evidence is linked |
| D04-W49 | stop_fenced is reported while a Harness invocation exists, a start/restart job is pending, or exact no-start proof is unavailable | Reject/mark local_uncertain; retain reservation/quarantine; a fence commit alone is not an effective no-start ACK |
| D04-H33 | Each SEM event_type maps to exactly one strict payload schema | Contract validator fails on missing/duplicate event branch |
| D04-H34 | SEM infrastructure event contains TaskStatus, approval or acceptance decision fields | Reject as authority-boundary violation |
| D04-H35 | Duplicate event_id with identical canonical body reaches AI-PM Inbox | One durable event observation; duplicate ACK |
| D04-H36 | Same event_id with different body reaches AI-PM Inbox | 409 conflict; no second application |
| D04-H37 | execution_event_sequence has a gap for execution_id | Do not advance cursor; request replay/reconciliation |
| D04-H38 | AI-PM generic /api/v1/events endpoint receives SEM infrastructure event | Reject or remain outside SEM contract; it is not the SEM Inbox |
| D04-H39 | SEM callback ACK is returned before AI-PM Inbox+observation transaction commits | Test fails; ACK must follow durable commit |
| D04-H48 | Any Runner WSS frame is submitted to the SEM→AI-PM callback schema (or any SEM event to the Runner WSS schema) | Direction-confusion rejection in both directions, enforced per fixture by the payload validator (D04-F09/F10); the two frame families share no schema surface |
| D04-H49 | ACK or event conflates the three sequence namespaces: Runner journal `event_sequence` (`runner_id+journal_id`), WSS connection-scoped `message_sequence`, AI-PM per-execution `execution_event_sequence` | Rejected; each namespace stays in its own schema. Positive and negative fixtures exist for all three; ACK echoing `message_sequence` or `journal_id` is a negative case (D04-F08) |
| D04-H50 | Duplicate `event_id` reaches the callback with identical canonical body vs changed body | Identical body → one durable application + duplicate ACK; changed body → 409 IDEMPOTENCY_CONFLICT; both covered by fixtures and AI-PM INBOX-02/03/06 |
| D04-H51 | Duplicate `execution_event_sequence` within one execution under a different event_id | 409 EVENT_SEQUENCE_CONFLICT; unique `(execution_id, execution_event_sequence)` index backstops; AI-PM INBOX-05/27 cover it concurrently |
| D04-H107 | Event implies an illegal cross-event state transition (e.g. `execution.unbound_release_applied` after any binding, `execution.binding_established` after a `released_unbound` tombstone, a stale-epoch event overwriting a newer binding) | Semantic validation rejects or quarantines; JSON Schema validity alone is not acceptance; AI-PM projection cases INBOX-52/53/54, BIND-03..07/13, UNBOUND-03/04 are normative for this |

## 4. Cross-protocol consistency cases

| ID | Scenario | Expected result |
|---|---|---|
| D04-X01 | HTTP release arrives while systemd start operation is unresolved | SEM/Runner persist release fence; no effective stop ACK until launch is resolved/fenced |
| D04-X02 | AI-PM authorization_generation changes while SEM binding_epoch is unchanged | AI-PM rejects stale Harness MCP grant; SEM binding remains independently scoped |
| D04-X03 | SEM rebinds execution while old Runner may still be alive | Old binding/process must be positively fenced before competing Harness launch |
| D04-X04 | Harness process exits with code 0 | Infrastructure observation only; AI-PM independently decides Run outcome and Task state |
| D04-X05 | Task reaches Submitted/Reviewing while Harness process remains active | AI-PM may issue release based on its business policy; release does not mean Task completed |
| D04-X06 | SEM restarts after accepting request but before delivery | Recover durable inbox/outbox/reservation/binding state; same execution identity retained |
| D04-X07 | AI-PM is unavailable while Runner emits durable process event | Runner journals and retries; event identity/cursor remain stable |
| D04-X08 | Platform and Runner clocks disagree | Freshness/replay policy uses server receipt time where specified; sender time remains observational metadata |

## 5. Required validator and CI checks

- Parse OpenAPI as OpenAPI 3.1; reject unresolved references and invalid parameter/response structures.
- Validate each JSON Schema against the declared 2020-12 meta-schema.
- Validate every positive and negative fixture against the appropriate schema.
- Ensure each message_type in the WSS catalogue has exactly one schema branch and each schema branch is documented in the catalogue.
- Ensure every HTTP operation has request, success, authentication, conflict and retryable failure response definitions.
- Check that no schema introduces AI-PM Task/Requirement/Approval state into SEM-owned fields.
- Check all durable Runner events carry journal_id + event_sequence and that transport message_sequence remains connection-scoped.
- Enforce the tagged `expected_binding` release condition: strict unbound/bound oneOf, no legacy `expected_binding_epoch` alias on either side, `release_disposition` required on release acceptance, `binding_epoch` available on `BINDING_ALREADY_ESTABLISHED` errors, and `released_unbound` present in the execution snapshot states.
- Enforce the sixth event `execution.unbound_release_applied`: one strict branch, tombstone payload forbids every Runner/binding/stop-fence/process-exit field, fixture and negative coverage present.
- Enforce three-sequence namespace separation: WSS `message_sequence`, Runner journal `journal_id + event_sequence` and AI-PM `execution_event_sequence` must never share a schema surface; ACK echoes `execution_event_sequence` only.
- Enforce direction separation: every Runner WSS frame must fail the SEM callback schema and every SEM event must fail the Runner WSS schema (D04-F09/F10).
- Cross-check the OpenAPI release path, shared schema `$ref`s (the release request is a `$ref`, not an inline copy), conditional `BINDING_ALREADY_ESTABLISHED` error constraints and snapshot tombstone state against the JSON Schema single source of truth.
- Enforce the R2 conditional contracts: unbound release forbids `stop_policy`/binding identity, bound release requires `binding_epoch >= 1` plus a well-formed `stop_policy` (D04-F11..F13); the 409 conditional epoch/class/retryability contract and its epoch exclusivity (D04-F14..F23); the seventh-event D-03 resolution shape including mandatory `launch_id`/`containment_id`/`reason` copies (D04-F24, D04-F25, H108..H113); the FIX3 emission-order precondition and envelope immutability (H114, H115); the FIX4 pre-append validation (failure consumes no event and no sequence) and post-append rejection retention (no substitute event_id, no sequence reuse, no automatic recovery) (H116, H117).
- Run the documentation gate (`validate_sem_docs.py`): internal link resolution, D04-H case-ID uniqueness, and schema/protocol/register event-catalogue agreement.
- Run contract compatibility checks for additive optional fields, required-field changes and major-version negotiation.
- Run cross-repository contract fixtures against AI-PM Outbox/Inbox adapters before implementation is considered ready.

## 6. Still open; not silently frozen by these artifacts

1. HTTP request authentication/signature algorithm, canonicalization, timestamp/nonce replay window, key ID and rotation.
2. Exact endpoint ownership and route prefix alignment with the AI-PM server; callback URL registration and delivery authentication.
3. Complete event payload schemas for binding, delivery status, process observation, release status, uncertainty, the unbound-release tombstone and the host-isolation resolution reference: **seven schema branches exist as of 2026-11-29**; runtime event production and bilateral live callback interop remain open.
4. WSS challenge transcript candidate (Ed25519 + JCS domain-separated bytes) requires ratification, signature test vectors, challenge TTL and key-rotation overlap.
5. Full payload definitions for every WSS message, including replay snapshot, health probe/report, admission changes and release-applied evidence.
6. Exact event-journal ACK/cursor request and response, retention, compaction and recovery behavior.
7. Maximum prompt/frame sizes, content-reference alternative, compression and retention.
8. Heartbeat/resource-report intervals, freshness windows, stop grace-period policy and retry/backoff bounds.
9. Error code registry, retryability table, close/quarantine behavior and version negotiation.
10. D-01/D-02 credential bootstrap envelope and broker redemption binding.
11. D-08 capacity units and telemetry/admission constraints.
12. D-09 network, certificate and operational profile.

**Current disposition: machine-readable Draft baseline created; D-04 remains P0 OPEN and not ready for ratification or development.**

## 4.1 Bilateral ACK and identity/evidence semantic cases

| ID | Scenario | Expected result |
|---|---|---|
| D04-H40 | SEM callback ACK echoes event sequence | ACK uses `execution_event_sequence` exactly; legacy `event_sequence` is rejected |
| D04-H101 | Delivery/process/release/uncertainty event omits runner_key_version, boot_id or supervisor_instance_id | Strict schema rejects the event |
| D04-H102 | Process observation is exited with both exit_code and exit_signal | Reject; exactly one exit-status discriminator is allowed |
| D04-H103 | Process observation is exited without exact process identity or exit evidence | Reject; no process-exited fact is accepted |
| D04-H104 | Release state is process_exited without process_exit_evidence_id | Reject; no release completion/capacity release |
| D04-H105 | Evidence reference resolves to another execution/runner/boot/supervisor/binding/launch/containment | Semantic validation rejects or quarantines; cursor must not advance |
| D04-H106 | Structurally valid event has stale binding_epoch | Reject/quarantine as stale; do not overwrite newer binding observation |
| D04-H47 | exit_status_unknown has positive exact containment-empty evidence but no numeric status | Accept only as unknown process exit status; never infer exit code 0 or business success |


## 4.2 AI-PM Inbox transaction and concurrency acceptance cases

These cases complement the wire/schema cases above. They are normative test requirements for the bilateral callback adapter, not evidence that the adapter or database migration exists. The detailed transaction algorithm, canonical single-table execution projection, and SQL candidate are in the AI-PM PR #9 document [SEM Callback Inbox — Exact DDL and Concurrency Design](https://github.com/luqizheng/ai-pm/blob/docs/sem-02e-architecture-convergence/docs/architecture/server-execution-management/sem-callback-inbox-ddl-and-concurrency-design.md). That document now carries INBOX-01..INBOX-49 base Inbox cases, INBOX-50..INBOX-57 for the sixth event and projection races, INBOX-58..INBOX-71 (R2) for lock-order concurrency, eligible/last_event semantics and the host-isolation resolution event, BIND-01..BIND-14 binding-projection cases and UNBOUND-01..UNBOUND-10 unbound-release cases. The standalone 44-scenario harness (ephemeral database; no production migration) is green locally on PostgreSQL 16 and runs in the ai-pm `SEM Inbox PostgreSQL Contract Tests` GitHub Actions workflow; the production migration and callback route remain unimplemented.

| ID | Scenario | Expected result |
|---|---|---|
| D04-BI-01 | First event for execution sequence 1 | One Inbox row, one append-only Run observation, cursor 1; ACK only after commit |
| D04-BI-02 | Same event_id, execution_id, sequence and JCS payload hash replayed | Duplicate ACK; no second Run observation |
| D04-BI-03 | Same event_id with changed payload hash | 409 IDEMPOTENCY_CONFLICT; no additional writes |
| D04-BI-04 | Same event_id with changed execution_id or execution_event_sequence | 409 IDEMPOTENCY_CONFLICT; no additional writes |
| D04-BI-05 | Same execution sequence concurrently delivered under different event IDs | Exactly one commits; loser receives 409 EVENT_SEQUENCE_CONFLICT |
| D04-BI-06 | Same event ID/body concurrently delivered | Exactly one durable application; other returns duplicate after winner commits |
| D04-BI-07 | Sequence N+1 arrives before N | 409 EVENT_SEQUENCE_GAP with expected_sequence; no cursor advance |
| D04-BI-08 | N commits but response is lost; exact N is replayed | Duplicate ACK; cursor remains N |
| D04-BI-09 | Process crashes before transaction commit | Inbox, Run observation and cursor all roll back; no success ACK |
| D04-BI-10 | Same event ID is submitted from another project/source | Existing global Inbox PK prevents second row; no cross-project data disclosure |
| D04-BI-11 | Unknown execution, wrong tenant or wrong project | Non-enumerating 404; no writes |
| D04-BI-12 | Execution ID resolves to review Run | Non-enumerating 404; no writes |
| D04-BI-13 | Runner key version, boot ID, Supervisor ID or binding epoch is stale | Reject/quarantine; cursor unchanged |
| D04-BI-14 | Process-exited event lacks exact process/exit evidence | Reject; cursor unchanged |
| D04-BI-15 | Release process_exited lacks process-exit evidence reference | Reject; cursor unchanged |
| D04-BI-16 | SEM service principal submits through dedicated service route | Accepted only as service identity; never HumanActor |
| D04-BI-17 | SEM callback is persisted | No integration.job row with job_type=ai_analysis |
| D04-BI-18 | Infrastructure event reports exit_code=0 | Infrastructure observation only; no Task/Run business-success mutation |
| D04-BI-19 | N and N+1 arrive concurrently | Run-row serialization yields ordered observations and cursor N+1 |
| D04-BI-20 | Failure after Inbox insert but before Run observation | Entire transaction rolls back |
| D04-BI-21 | Failure after Run observation but before cursor advance | Entire transaction rolls back |
| D04-BI-22 | Transient database failure and retry | Same event ID/body reused; no sequence skip |
| D04-BI-23 | Non-SEM generic ingestion after migration | Existing project/source/idempotency semantics remain unchanged |
| D04-BI-24 | Duplicate JSON member names or invalid JCS input | Reject before persistence or cursor movement |

**Execution status:** specification plus a standalone real-PostgreSQL acceptance harness on the AI-PM PR #9 branch (ephemeral database, two-connection concurrency, no production migration). The harness validates the candidate DDL and transaction algorithm; it is not the production adapter, not the ai-pm migrations, and not bilateral live HTTP integration. Cases without a harness result remain specification-only requirements. No test is marked passed by the presence of this matrix alone.


### 2.4 Signed-response and conditional-GET acceptance cases (Draft addendum)

See [D-04 HTTP Signed Response and Conditional GET Addendum](./D04-HTTP-SIGNED-RESPONSE-AND-CONDITIONAL-GET-ADDENDUM.md). These cases are additional requirements and are not yet executable fixtures.

| ID | Scenario | Expected result |
|---|---|---|
| D04-H52 | Valid signed 202 response with matching X-SEM-Request-Id | Client trusts acceptance only after signature/digest/correlation verification |
| D04-H53 | Signed structured 4xx/5xx response | Client accepts typed error only after response verification |
| D04-H54 | Missing response Signature or Signature-Input | Client fails closed; no typed result |
| D04-H55 | Response Content-Digest mismatch | Client rejects before decoding/trusting body |
| D04-H56 | Response correlation header does not match request request_id/callback event_id | Client rejects as response-confusion/replay |
| D04-H57 | Valid 304 with ETag echo, empty-content digest and valid signature | Client returns NotModified only after all checks |
| D04-H58 | 304 missing ETag, signature, digest or correlation header | Client rejects; must not treat as cache hit |
| D04-H59 | 304 contains a response body | Client rejects as protocol violation |
| D04-H60 | 304 ETag differs from requested/current validator | Client rejects or performs unconditional reconciliation; never silently accepts |
| D04-H61 | Replay a previously accepted signed response nonce | Client rejects replay according to the ratified response replay scope |
| D04-H62 | Signed response uses unknown/revoked keyid | Client fails closed |
| D04-H68 | SEM→AI-PM callback ACK 200 has a valid response signature and `X-SEM-Event-Id = event_id` | Python and Node independently verify response digest/signature and associated request context |
| D04-H69 | Callback ACK response signs an `X-SEM-Event-Id` different from the request's authenticated `event_id` | Client rejects response-confusion/replay; signature verification fails; no ACK is accepted |
| D04-H70 | Platform→SEM signed 409 structured `IDEMPOTENCY_CONFLICT` response with `X-SEM-Request-Id = request_id` | Python and Node independently verify exact response digest/signature and associated request context |
| D04-H71 | Platform→SEM signed error response uses `message_id` instead of `request_id` in `X-SEM-Request-Id` | Client rejects; signature verification fails; transport message identity cannot substitute for operation/idempotency identity |
| D04-H72 | Replay a valid signed response against a different method, authority, path, request Content-Digest or (304) If-None-Match | Python and Node independently reject every mutated request-context signature base; response cannot be detached from its originating request |
| D04-H73 | GET snapshot 200 response includes ETag and a valid signature covering the exact ETag value | Python and Node verify response digest/signature and request context; ETag is a covered component |
| D04-H74 | GET snapshot 200 response ETag is modified while all other response fields remain unchanged | Signature verification fails; client rejects the altered cache validator |
| D04-H75 | Conditional 304 response ETag is modified while request `If-None-Match` and all other response fields remain unchanged | Signature verification fails; client rejects the altered cache validator |
| D04-H76 | Authenticated GET for an unknown execution returns a signed structured 404 with `X-SEM-Request-Id = request_id` | Client verifies response signature, digest and exact request context before returning typed `NotFound` |
| D04-H77 | Pre-authentication or malformed request has no trustworthy canonical request context | Generic error path does not echo attacker-controlled `request_id`, `message_id` or `event_id` as authenticated correlation; separate response-signing/correlation policy is applied |

These cases do not close P0-01 until they are represented in executable independent vectors and live request/response/replay integration tests.


### 3.2 Full RFC 8785 JCS conformance cases (Draft addendum)

See [D-04 RFC 8785 Full JCS Conformance Addendum](./D04-RFC8785-FULL-JCS-CONFORMANCE-ADDENDUM.md). The existing fixed WSS vector remains a smoke test only; these additional cases are required before P0-02 closure.

| ID | Scenario | Expected result |
|---|---|---|
| D04-W52 | UTF-16 ordering fixture with supplementary-plane and BMP property names | Python and Node produce exact RFC 8785 bytes, independently checked against a published/reference vector |
| D04-W53 | String escaping fixture with control characters, quotes, reverse solidus and non-ASCII text | Exact canonical UTF-8 bytes match reference vector |
| D04-W54 | Number serialization boundary fixture | Python and Node match RFC 8785/ECMAScript number serialization exactly |
| D04-W55 | Negative zero and non-finite numeric values | -0 serializes as 0; NaN and infinities are rejected before signing |
| D04-W56 | Duplicate object member names | Parser rejects before transcript verification; no last-key-wins acceptance |
| D04-W57 | Unpaired surrogate in transcript string/property name | Reject before UTF-8 signing; no replacement-character normalization |
| D04-W58 | Nested object/array ordering and canonicalization | Exact reference bytes match across independent implementations |
| D04-W59 | Transcript contains unknown or missing required field | Schema/semantic validation rejects before signature acceptance |
| D04-W60 | Proof uses mismatched challenge nonce, key version, audience or authority | Reject authentication and do not establish session |
| D04-W61 | Replayed challenge_id or server_nonce | Reject atomically; no second session |
| D04-W62 | Challenge expires while proof is in flight | Reject according to server receipt-time freshness rule |
| D04-W63 | Selected protocol version is unsupported or downgrade-forced | Reject; no fallback to weaker/older protocol |


### 4.3 Cross-protocol process-exit and uncertainty invariants (Draft)

| ID | Scenario | Expected result |
|---|---|---|
| D04-H63 | Runner reports Harness termination by OS signal | Runner WSS schema accepts `exit_status.kind=signal`; SEM maps the exact signal into Platform `exit_evidence.exit_signal` without fabricating an exit code |
| D04-H64 | Runner reports `exit_status.kind=unknown` with a numeric code or signal | Reject contradictory status; unknown means no numeric status is available |
| D04-H65 | SEM emits `execution.infrastructure_uncertain` without `reservation_retained=true` | Schema rejects; uncertainty must retain the durable capacity reservation until reconciliation or an explicitly authorized terminal disposition |
| D04-H66 | SEM emits `harness.process_observed` with `observation=exit_status_unknown` and a numeric exit code/signal | Reject contradictory evidence; accept only exact containment-empty evidence without numeric status |
| D04-H67 | SEM emits `harness.process_observed` with `observation=exit_status_unknown` and no numeric exit status | Accept only as infrastructure process-exit evidence with unknown numeric status; never infer business success |

These are protocol/fixture requirements. They do not prove that the production Runner Supervisor, SEM event producer or AI-PM receiver implements the mapping.


### 3.3 Handshake/application frame ownership

| ID | Scenario | Expected result |
|---|---|---|
| D04-W64 | A message_type appears in both pre-application handshake and post-handshake application schemas | Contract validation fails; the two frame ownership sets must be disjoint. `runner.session.ack` is handshake-only; `runner.session.superseded` is post-handshake-only because it is sent over an already authenticated old connection. |


### 4.4 Authenticated and pre-authentication HTTP error boundary

| ID | Scenario | Expected result |
|---|---|---|
| D04-H78 | Valid request signature over malformed JSON bytes | Authenticated signed 400; response binds exact request context and correlates only to signed Idempotency-Key; no application/database side effects |
| D04-H79 | Missing/invalid signature, unknown/revoked key, stale timestamp or replayed nonce | Generic unsigned 401; no Content-Digest/Signature response headers, no protocol correlation headers and no request/event IDs in body |
| D04-H80 | Body-size limit rejects before the complete body can be authenticated | Generic unsigned 413; no protocol signature/correlation headers or attacker-controlled IDs |
| D04-H81 | Authenticated application-level rate limit | Signed 429 with Retry-After and direction-correct correlation; request is not applied |
| D04-H82 | Authenticated application failure returns 500 | Signed 500 bound to exact request context; if response signing is unavailable, terminate response/connection and never downgrade to an unsigned correlated response |
| D04-H83 | Callback Idempotency-Key differs from envelope event_id or event_id is absent after request signature verification | Signed 400 correlated only to the authenticated Idempotency-Key header; do not echo the untrusted body event_id; no Inbox/cursor writes |
| D04-H84 | HTTP framing/parser rejects request before API handler | Outside application protocol; no protocol correlation identifiers are reflected |
| D04-H85 | Network-edge/WAF rate limit rejects before API authentication | Outside application protocol; no protocol correlation identifiers are reflected; application-level 429 remains signed |
| D04-H86 | Authenticated callback references an unknown/wrong-scope execution | Signed 404 with X-SEM-Event-Id equal to authenticated Idempotency-Key; Python and Node verify response signature and exact originating request context |
| D04-H87 | Authenticated Platform GET references an unknown execution | Signed 404 with X-SEM-Request-Id equal to authenticated Idempotency-Key; Python and Node verify response signature and exact originating request context |
| D04-H88 | Pre-authentication 401/early-413 response fixture | Python and Node assert no signature/correlation headers and a minimal error body with no message_id/in_reply_to/request_id/event_id |

These cases define response-authentication classes only. They do not close D-04 P0-01 until deterministic signed-error vectors, OpenAPI validation, middleware ordering tests, and live HTTP/replay integration pass.

| D04-H89 | execution.release_status reports requested, release_uncertain or stale_rejected before a stop fence exists and omits stop_fence_id | Accept; no fence may be fabricated before Runner durably records it |
| D04-H90 | execution.release_status reports stop_fenced/termination_requested/process_exited/released/cleanup_failed without stop_fence_id | Reject; every post-fence state must reference the exact immutable stop-fence journal record |
| D04-H91 | AI-PM requests release with expected binding `unbound` while SEM execution is queued and no Runner binding exists | Required future behavior: atomically fence dispatch and return a distinct unbound-release disposition; no Runner stop fence or process-exit evidence is fabricated |
| D04-H92 | Unbound release races with Runner dispatch and dispatch linearizes first | Reject/reconcile with the actual bound epoch; require normal fenced release, never report released_unbound |
| D04-H93 | Unbound release linearizes before dispatch, followed by delayed/late dispatch attempt | Reject all later assignment for that execution; durable unbound-release event remains replayable and idempotent |
| D04-H94 | expected_binding=unbound wins the SEM dispatch/release sequencer | Persist immutable dispatch fence and emit execution.unbound_release_applied with no Runner/binding/process-exit fields |
| D04-H95 | dispatch wins against expected_binding=unbound | Return BINDING_ALREADY_ESTABLISHED with actual binding tuple; emit no unbound-release event |
| D04-H96 | delayed dispatch/requeue after released_unbound tombstone | Reject permanently for the same execution_id |
| D04-H97 | response lost after durable unbound-release fence; exact retry | Return/replay the same release outcome and event identity |
| D04-H98 | same release_id reused with changed expected_binding or stop_policy | 409 IDEMPOTENCY_CONFLICT; no mutation |
| D04-H99 | duplicate execution.unbound_release_applied callback | AI-PM exact duplicate ACK; no projection rewrite |
| D04-H100 | new AI-PM attempt uses a new execution_id after old released_unbound | New execution is independent; old tombstone remains scoped to old execution_id |

**Case-ID integrity note (updated 2026-11-28):** The matrix contained a duplicated D04-H41..H46 block: the earlier IDs belong to HTTP cryptographic vectors, while the later six rows cover infrastructure identity/evidence validation. The latter rows are now uniquely numbered D04-H101..H106. D04-H89..H100 are the release-fence and unbound-release additions. D04-H48..H51 are now assigned to direction-confusion, three-sequence-namespace, duplicate-event-id and duplicate-sequence cases; D04-H107 covers illegal cross-event state transitions. All H-case identifiers are unique. Do not describe the H identifiers as contiguous.

### 4.6 Host-isolation resolution event cases (R2-05; schema + harness level)

The seventh event `execution.host_isolation_resolution_applied` references the D-03 append-only resolution record (protocol §7.3). One event per affected execution binding; the same `resolution_id` is shared across a multi-execution resolution.

| ID | Scenario | Expected result |
|---|---|---|
| D04-H108 | SEM emits the resolution event per affected execution with `disposition=host_physically_isolated` and the exact fenced tuple (runner_id, key version, boot_id, supervisor_instance_id) + `binding_epoch` | AI-PM records `host_isolated` with `host_isolation_disposition_id=resolution_id` ONLY on exact execution+epoch+tuple match; the event itself is not process-exit evidence and releases no capacity |
| D04-H109 | A resolution names an older boot/key/supervisor or an older `binding_epoch` than the projection's current binding | AI-PM must not apply it to the newer binding; the anti-misuse tuple match rejects; observation recorded, projection unchanged |
| D04-H110 | `disposition=inspection_inconclusive` resolution event | Observation only; quarantine and reservations remain; no `host_isolated` transition; no rebind permission |
| D04-H111 | Duplicate resolution event delivery (same event_id or a second resolution_id for the same epoch) | Inbox dedupe ACKs the exact duplicate without rewriting the projection; a different resolution_id updates the reference without regressing state; rebind permission remains an AI-PM decision |
| D04-H112 | Resolution event lost/arrives late relative to a rebind attempt | Fail-closed: AI-PM cannot take the §7.2 case-9 rebind branch before the resolution event is durably received; SEM replays the event at-least-once until ACKed |
| D04-H113 | Anyone other than an operator with `runner.quarantine.resolve` attempts to create a resolution (Runner, project user, AI-PM agent) | SEM-side rejection without state change (D-03); AI-PM treats any event referencing a nonexistent/inalid resolution as quarantined integrity failure |
| D04-H114 | SEM appends `host_isolation_resolution_applied` (`host_physically_isolated`) for an execution whose durable `started` observation is absent or not ACK-contiguous (R2-P1-FIX3, scheme A) | Emission-precondition violation: SEM must not emit; the D-03 record stays a SEM-side audit object, the AI-PM cursor is not blocked, the projection stays `bound` fail-closed, business continues on new execution_ids |
| D04-H115 | The same event_id is redelivered with any changed hash-relevant envelope field (`execution_event_sequence`, payload, `occurred_at`, `schema_version`) after durable acceptance, or a fresh event skips the next sequence (R2-P1-FIX3) | AI-PM answers the mutated envelope with `409 IDEMPOTENCY_CONFLICT` and the skipped sequence with `409 EVENT_SEQUENCE_GAP`; no writes, cursor unchanged; the only legal redelivery is the byte-identical envelope; a corrected disposition after an ACCEPTED event is a new superseding D-03 record whose event is a new event at the next contiguous sequence — an appended-but-un-ACKed event is never replaced (H116, H117) |
| D04-H116 | A resolution candidate fails any §7.3 pre-append check: incomplete D-03 record, `disposition` inconsistent with the event type, missing/empty `launch_id`/`containment_id`/`reason`, `binding_epoch` not the execution's current binding, or — for `host_physically_isolated` — the durable `started` observation absent or not ACK-contiguous (R2-P1-FIX4) | Case A — refusal BEFORE append: no durable event is created, no `execution_event_sequence` is allocated, nothing is delivered to AI-PM; the defective record stays in the SEM audit trail; after correction (new superseding D-03 record) the event is appended for the FIRST time at the next sequence once all checks pass |
| D04-H117 | An event ALREADY appended to the durable stream is answered by AI-PM with a non-success response (e.g. fail-closed launch/containment identity mismatch); a different event_id then targets the rejected event's sequence, or a later event targets the next sequence (R2-P1-FIX4) | Case B — the appended event keeps its `event_id`, sequence, payload and full envelope, un-ACKed; the byte-identical envelope is the only legal retry; no substitute event_id can occupy the taken sequence (single-assignment); the later event is answered `409 EVENT_SEQUENCE_GAP`; the AI-PM cursor does not advance; no automatic recovery — business continues on a NEW execution_id with its own sequence; the old execution's durable events are never modified, deleted or reused |

**Status:** schema branches, fixtures and validator coverage are SCHEMA VALIDATED (CI); the scenario-level AI-PM application cases are contract requirements exercised by the ai-pm harness (DISPOSITION cases); SEM-side operator-resolution runtime is RUNTIME NOT IMPLEMENTED.
