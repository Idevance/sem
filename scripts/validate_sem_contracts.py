#!/usr/bin/env python3
"""Validate SEM protocol JSON Schemas and discriminator coverage.

This is documentation-contract validation only; it does not run SEM or AI-PM.
"""
from pathlib import Path
import json
import sys
import re
import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "docs/protocol/json-schema"

def load(name):
    path = SCHEMA_DIR / name
    with path.open("r", encoding="utf-8") as stream:
        value = yaml.safe_load(stream)
    if not isinstance(value, dict):
        raise SystemExit(f"{path}: expected YAML object")
    if value.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise SystemExit(f"{path}: expected JSON Schema 2020-12")
    Draft202012Validator.check_schema(value)
    print(f"schema-ok: {path.relative_to(ROOT)}")
    return value

runner = load("runner-sem-v1.schema.yaml")
handshake = load("runner-sem-handshake-v1.schema.yaml")
platform = load("platform-sem-v1.schema.yaml")

# The application schema is intentionally bidirectional. Validate that the
# normative WSS catalogue assigns exactly one sender set to every app message.
wss_protocol = (ROOT / "docs/protocol/RUNNER-SEM-WSS-PROTOCOL-DRAFT.md").read_text(encoding="utf-8")
direction_map = {}
application_message_types = set(runner["properties"]["message_type"]["enum"])
for line in wss_protocol.splitlines():
    if not line.startswith("|"):
        continue
    cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
    if len(cells) != 3:
        continue
    direction, message_cell, _purpose = cells
    if direction not in {"SEM → Runner", "Runner → SEM", "Either direction"}:
        continue
    message_types = re.findall(r"`([^`]+)`", message_cell)
    allowed_senders = (
        {"SEM"} if direction == "SEM → Runner"
        else {"Runner"} if direction == "Runner → SEM"
        else {"SEM", "Runner"}
    )
    for message_type in message_types:
        # The catalogue also lists four pre-application handshake frames;
        # this validator covers only the post-handshake application schema.
        if message_type not in application_message_types:
            continue
        if message_type in direction_map:
            raise SystemExit(f"duplicate WSS direction entry: {message_type}")
        direction_map[message_type] = allowed_senders

runner_types = set(runner["properties"]["message_type"]["enum"])
if set(direction_map) != runner_types:
    missing = sorted(runner_types - set(direction_map))
    extra = sorted(set(direction_map) - runner_types)
    raise SystemExit(f"WSS direction catalogue mismatch; missing={missing}, extra={extra}")
for message_type, allowed_senders in direction_map.items():
    if not allowed_senders or not allowed_senders <= {"SEM", "Runner"}:
        raise SystemExit(f"invalid WSS sender set for {message_type}: {allowed_senders}")

runner_types = set(runner["properties"]["message_type"]["enum"])
runner_branches = {
    item["if"]["properties"]["message_type"]["const"]
    for item in runner.get("allOf", [])
    if isinstance(item, dict)
    and isinstance(item.get("if"), dict)
    and isinstance(item["if"].get("properties"), dict)
    and isinstance(item["if"]["properties"].get("message_type"), dict)
    and "const" in item["if"]["properties"]["message_type"]
}
if runner_types != runner_branches:
    missing = sorted(runner_types - runner_branches)
    extra = sorted(runner_branches - runner_types)
    raise SystemExit(f"Runner WSS message branch mismatch; missing={missing}, extra={extra}")

# Durable Runner observations share one journal stream across reconnects.
# Keep this allow-list aligned with the WSS protocol and D-05 event model.
durable_runner_types = {
    "execution.delivery_received",
    "harness.starting",
    "harness.started",
    "harness.start_failed",
    "harness.process_exited",
    "execution.release_applied",
    "runner.admission.changed",
}
journal_required_types = set()
for item in runner.get("allOf", []):
    condition = item.get("if", {}).get("properties", {}).get("message_type", {})
    required = item.get("then", {}).get("required", [])
    if "journal_id" in required and "event_sequence" in required:
        values = condition.get("enum", [])
        journal_required_types.update(values)
if durable_runner_types != journal_required_types:
    missing = sorted(durable_runner_types - journal_required_types)
    extra = sorted(journal_required_types - durable_runner_types)
    raise SystemExit(
        f"Runner durable journal coverage mismatch; missing={missing}, extra={extra}"
    )

event_defs = platform["$defs"]["SemInfrastructureEventEnvelope"]["oneOf"]
event_names = set(platform["$defs"]["EventBase"]["properties"]["event_type"]["enum"])
event_branches = set()
for item in event_defs:
    ref = item.get("$ref", "")
    name = ref.rsplit("/", 1)[-1]
    definition = platform["$defs"].get(name)
    if not definition:
        raise SystemExit(f"missing event definition: {name}")
    for branch in definition.get("allOf", []):
        props = branch.get("properties", {})
        event_type = props.get("event_type", {}).get("const")
        if event_type:
            event_branches.add(event_type)
if event_names != event_branches:
    missing = sorted(event_names - event_branches)
    extra = sorted(event_branches - event_names)
    raise SystemExit(f"SEM event branch mismatch; missing={missing}, extra={extra}")

# P0-07 (R2): the release request is a strict two-branch oneOf. The unbound
# branch forbids stop_policy and any binding identity; the bound branch
# requires binding_epoch >= 1 and a well-formed stop policy. Both reject
# unknown fields. The legacy untagged expected_binding_epoch alias stays
# rejected by envelope additionalProperties:false.
release_request = platform["$defs"]["ExecutionReleaseRequest"]
release_branch_refs = [item.get("$ref", "").rsplit("/", 1)[-1] for item in release_request.get("oneOf", [])]
if sorted(release_branch_refs) != ["BoundReleaseRequest", "UnboundReleaseRequest"]:
    raise SystemExit(f"ExecutionReleaseRequest must be a strict oneOf of Unbound/Bound, got {release_branch_refs}")
unbound_request = platform["$defs"]["UnboundReleaseRequest"]
bound_request = platform["$defs"]["BoundReleaseRequest"]
if unbound_request.get("additionalProperties") is not False or bound_request.get("additionalProperties") is not False:
    raise SystemExit("both release request branches must reject unknown top-level fields")
unbound_props = unbound_request.get("properties", {})
if "stop_policy" in unbound_props or "binding_epoch" in unbound_props:
    raise SystemExit("unbound release request must forbid stop_policy and binding_epoch")
unbound_binding = unbound_props.get("expected_binding", {})
if unbound_binding.get("properties", {}).get("state", {}).get("const") != "unbound" or unbound_binding.get("additionalProperties") is not False:
    raise SystemExit("unbound expected_binding must pin state=unbound and reject unknown members")
if "stop_policy" not in bound_request.get("required", []):
    raise SystemExit("bound release request must require stop_policy")
bound_binding = bound_request.get("properties", {}).get("expected_binding", {})
if bound_binding.get("properties", {}).get("binding_epoch", {}).get("minimum") != 1:
    raise SystemExit("bound expected_binding must require binding_epoch >= 1")
if bound_binding.get("additionalProperties") is not False:
    raise SystemExit("bound expected_binding must reject unknown members")
if "expected_binding_epoch" in unbound_props or "expected_binding_epoch" in bound_request.get("properties", {}):
    raise SystemExit("legacy untagged expected_binding_epoch must not exist on either release branch")

# P0-07: the sixth event must exist, be a distinct branch, and carry no
# Runner/binding/process-exit identity at all.
if "execution.unbound_release_applied" not in event_names:
    raise SystemExit("execution.unbound_release_applied must be a SEM event type")
unbound_event = platform["$defs"]["UnboundReleaseAppliedPayload"]
forbidden = {"binding_epoch", "runner_id", "runner_key_version", "boot_id",
             "supervisor_instance_id", "delivery_id", "stop_fence_id",
             "process_exit_evidence_id", "launch_id", "containment_id",
             "process_identity", "exit_evidence"}
payload_props = set(unbound_event.get("properties", {}))
if forbidden & payload_props:
    raise SystemExit(f"unbound release event must not carry Runner/binding/process fields: {sorted(forbidden & payload_props)}")
if unbound_event.get("properties", {}).get("disposition", {}).get("const") != "released_unbound":
    raise SystemExit("unbound release event disposition must be const released_unbound")
if "dispatch_fence_id" not in unbound_event.get("required", []):
    raise SystemExit("unbound release event must require dispatch_fence_id")

# R2: the seventh event (host-isolation resolution) exists, references the
# D-03 resolution record, and stays process-exit-free.
if "execution.host_isolation_resolution_applied" not in event_names:
    raise SystemExit("execution.host_isolation_resolution_applied must be a SEM event type")
resolution_event = platform["$defs"]["HostIsolationResolutionAppliedPayload"]
for field in ("resolution_id", "disposition", "runner_id", "runner_key_version", "boot_id",
              "supervisor_instance_id", "binding_epoch", "launch_id", "containment_id",
              "resolved_at", "reason"):
    if field not in resolution_event.get("required", []):
        raise SystemExit(f"host-isolation resolution event must require {field}")
resolution_props = resolution_event.get("properties", {})
if resolution_props.get("containment_id", {}).get("minLength") != 1:
    raise SystemExit("host-isolation containment_id must be a non-empty string")
reason_props = resolution_props.get("reason", {})
if reason_props.get("minLength") != 1 or reason_props.get("maxLength") != 512:
    raise SystemExit("host-isolation reason must be a non-empty string of at most 512 chars")
if resolution_props.get("launch_id", {}).get("format") != "uuid":
    raise SystemExit("host-isolation launch_id must be a UUID")
resolution_forbidden = {"stop_fence_id", "process_exit_evidence_id", "process_identity",
                        "exit_evidence", "exit_code", "exit_signal", "dispatch_fence_id"}
if resolution_forbidden & set(resolution_event.get("properties", {})):
    raise SystemExit("host-isolation resolution event must not carry process-exit/stop-fence identity")
resolution_states = set(resolution_event.get("properties", {}).get("disposition", {}).get("enum", []))
if resolution_states != {"host_physically_isolated", "inspection_inconclusive"}:
    raise SystemExit("host-isolation resolution disposition enum must match the D-03 audit record")

# Release acceptance must expose the release_disposition outcome discriminator.
release_acceptance = platform["$defs"]["ReleaseAcceptanceEnvelope"]
if "release_disposition" not in release_acceptance.get("required", []):
    raise SystemExit("ReleaseAcceptanceEnvelope must require release_disposition")
if set(release_acceptance["properties"]["release_disposition"]["enum"]) != {"bound_release_accepted", "unbound_release_fenced"}:
    raise SystemExit("release_disposition enum must be bound_release_accepted/unbound_release_fenced")

# R2: 409 BINDING_ALREADY_ESTABLISHED is schema-conditioned, not description-only.
error_schema = platform["$defs"]["ProtocolErrorEnvelope"]["properties"]["error"]
error_variants = error_schema.get("allOf", [])
if not error_variants:
    raise SystemExit("ProtocolErrorEnvelope.error must express conditional constraints via allOf")
conditional_blocks = [variant for variant in error_variants if isinstance(variant, dict) and "if" in variant]
binding_required_block = next(
    (v for v in conditional_blocks if v["if"].get("properties", {}).get("code", {}).get("const") == "BINDING_ALREADY_ESTABLISHED"),
    None,
)
if binding_required_block is None:
    raise SystemExit("BINDING_ALREADY_ESTABLISHED must have a conditional then-block")
then = binding_required_block.get("then", {})
if "binding_epoch" not in then.get("required", []) or "execution_id" not in then.get("required", []):
    raise SystemExit("BINDING_ALREADY_ESTABLISHED must require execution_id and binding_epoch")
if then.get("properties", {}).get("class", {}).get("const") != "conflict":
    raise SystemExit("BINDING_ALREADY_ESTABLISHED must pin class=conflict")
if then.get("properties", {}).get("retryable", {}).get("const") is not False:
    raise SystemExit("BINDING_ALREADY_ESTABLISHED must pin retryable=false")
epoch_only_block = next(
    (v for v in conditional_blocks if "binding_epoch" in v.get("if", {}).get("required", [])),
    None,
)
if epoch_only_block is None:
    raise SystemExit("binding_epoch must be allowed only for BINDING_ALREADY_ESTABLISHED (if-then guard missing)")

# D04 three-sequence separation: Runner journal event_sequence, WSS
# connection-scoped message_sequence and AI-PM execution_event_sequence are
# three distinct namespaces and must never share a schema surface.
if "message_sequence" not in runner.get("required", []) or "event_sequence" in runner.get("required", []):
    raise SystemExit("WSS frames require transport message_sequence; durable journal fields stay conditional")
for definition_name, definition in platform["$defs"].items():
    if not isinstance(definition, dict):
        continue
    props = set(definition.get("properties", {}))
    for nested in definition.get("properties", {}).values():
        if isinstance(nested, dict) and isinstance(nested.get("properties"), dict):
            props |= set(nested["properties"])
    leaked = {"message_sequence", "journal_id"} & props
    if leaked:
        raise SystemExit(f"platform schema {definition_name} leaked WSS/journal sequence fields: {sorted(leaked)}")
for definition_name, definition in runner.get("$defs", {}).items():
    if not isinstance(definition, dict):
        continue
    props = set(definition.get("properties", {}))
    for nested in definition.get("properties", {}).values():
        if isinstance(nested, dict) and isinstance(nested.get("properties"), dict):
            props |= set(nested["properties"])
    if "execution_event_sequence" in props:
        raise SystemExit(f"Runner schema {definition_name} leaked AI-PM execution_event_sequence")

# Acknowledgements echo execution_event_sequence only, never an ambiguous
# journal/transport alias.
ack_props = set(platform["$defs"]["EventAcknowledgementEnvelope"]["properties"])
if "execution_event_sequence" not in ack_props or {"event_sequence", "message_sequence"} & ack_props:
    raise SystemExit("ACK must echo execution_event_sequence and no sequence alias")

# The handshake schema must keep all pre-application frames separate from
# the post-handshake WSS application message enum.
handshake_types = {
    definition["properties"]["message_type"]["const"]
    for definition in handshake["$defs"].values()
    if isinstance(definition, dict)
    and isinstance(definition.get("properties"), dict)
    and isinstance(definition["properties"].get("message_type"), dict)
    and "const" in definition["properties"]["message_type"]
}
if "runner.session.ack" not in handshake_types:
    raise SystemExit("runner.session.ack must be owned by handshake schema")
if handshake_types & runner_types:
    raise SystemExit(
        "Handshake/application frame ownership overlaps: "
        + ", ".join(sorted(handshake_types & runner_types))
    )
if "runner.session.superseded" not in runner_types:
    raise SystemExit("runner.session.superseded must remain a post-handshake application frame")

# Cross-check the OpenAPI draft against the JSON Schema single source of truth.
openapi_path = ROOT / "docs/protocol/openapi/platform-sem-v1-draft.yaml"
openapi = yaml.safe_load(openapi_path.read_text(encoding="utf-8"))
schemas = openapi["components"]["schemas"]
release_path = openapi["paths"]["/internal/sem/v1/executions/{execution_id}/release"]["post"]
request_ref = release_path["requestBody"]["content"]["application/json"]["schema"].get("$ref", "")
if request_ref != "#/components/schemas/ExecutionReleaseRequestedEnvelope":
    raise SystemExit("release operation must reference the ExecutionReleaseRequestedEnvelope schema")
for name in ("ExecutionReleaseRequestedEnvelope", "SemInfrastructureEventEnvelope", "EventAcknowledgementEnvelope", "ExecutionReleaseRequest"):
    ref = schemas.get(name, {}).get("$ref", "")
    if not ref.startswith("../json-schema/platform-sem-v1.schema.yaml#/"):
        raise SystemExit(f"OpenAPI {name} must reference the shared JSON Schema, got {ref!r}")
if "released_unbound" not in schemas["ExecutionSnapshotEnvelope"]["properties"]["infrastructure_state"]["enum"]:
    raise SystemExit("ExecutionSnapshotEnvelope.infrastructure_state must include released_unbound")
if "release_disposition" not in schemas["ReleaseAcceptanceEnvelope"].get("required", []):
    raise SystemExit("OpenAPI ReleaseAcceptanceEnvelope must require release_disposition")
openapi_error = schemas["ProtocolErrorEnvelope"]["properties"]["error"]
openapi_conditional = [v for v in openapi_error.get("allOf", []) if isinstance(v, dict) and "if" in v]
if not any(
    v["if"].get("properties", {}).get("code", {}).get("const") == "BINDING_ALREADY_ESTABLISHED"
    and "binding_epoch" in v.get("then", {}).get("required", [])
    for v in openapi_conditional
):
    raise SystemExit("OpenAPI ProtocolErrorEnvelope.error must conditionally require binding_epoch on BINDING_ALREADY_ESTABLISHED")
print("openapi-ok: release path, shared schema refs, tagged release, conditional 409, snapshot tombstone state")

print(f"coverage-ok: {len(runner_types)} Runner WSS messages, {len(event_names)} SEM event payloads")

# ---------------------------------------------------------------------------
# Runner Identity V1（HTTP runner 通道）：schema、shape fixtures、
# canonical transcript 独立复算、OpenAPI 路由一致性。
# ---------------------------------------------------------------------------

runner_identity = load("runner-identity-v1.schema.yaml")
runner_identity_defs = runner_identity["components"]["schemas"]

runner_fixtures_path = ROOT / "tests/protocol/fixtures/runner-identity-v1-fixtures.json"
runner_fixtures = json.loads(runner_fixtures_path.read_text(encoding="utf-8"))
positive = runner_fixtures["positive"]

fixture_definition_map = {
    "redeem_request": "RedeemRequest",
    "redeem_result_201": "RedeemResult",
    "challenge_result": "ChallengeResult",
    "rotation_request": "RotationRequest",
    "rotation_request_issuance": "RotationCredentialRequest",
    "rotation_request_issuance_result": "RotationCredentialResult",
    "verify_result_with_sem_rotation_notice": "VerifyResult",
    "sem_rotation_ack_request": "SemRotationAckRequest",
    "sem_rotation_ack_result": "SemRotationAckResult",
}
if set(positive) != set(fixture_definition_map):
    raise SystemExit(
        "runner-identity-v1-fixtures.json positive keys changed without validation mapping: "
        + ", ".join(sorted(set(positive) ^ set(fixture_definition_map)))
    )
for fixture_name, definition_name in fixture_definition_map.items():
    Draft202012Validator(runner_identity_defs[definition_name]).validate(positive[fixture_name])
    print(f"runner-identity-fixture-ok: {fixture_name} -> {definition_name}")

# canonical transcript 独立复算（受限 JCS：ASCII 字符串 + 整数；
# 与 Rust RFC 8785 实现对 ASCII/整数域等价）。
challenge = positive["challenge_result"]
transcript = json.loads(challenge["canonical_transcript"])
envelope = challenge["envelope"]
expected_fields = {"audience", "authority", "challenge_id", "computer_id", "runner_id",
                   "key_version", "nonce", "issued_at", "expires_at", "purpose"}
if set(transcript) != expected_fields:
    raise SystemExit(
        "challenge canonical_transcript field set drifted: "
        + ", ".join(sorted(set(transcript) ^ expected_fields))
    )
for field in ("challenge_id", "computer_id", "runner_id", "key_version", "nonce",
              "issued_at", "expires_at", "purpose"):
    if transcript[field] != envelope[field]:
        raise SystemExit(f"canonical_transcript.{field} must equal envelope.{field}")
if transcript["audience"] != runner_fixtures["domains"]["audience"]:
    raise SystemExit("canonical_transcript.audience must match domains.audience")
recomputed = json.dumps(transcript, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
if recomputed != challenge["canonical_transcript"]:
    raise SystemExit("canonical_transcript must be the restricted-JCS encoding of the transcript")
print("runner-identity-canonical-transcript-ok: independent JCS recomputation matches fixture")

# negative 表结构检查：每条必须带 case/expect_status/expect_error_code，
# 且状态码为 4xx。
for entry in runner_fixtures["negative"]:
    missing = {"case", "expect_status", "expect_error_code"} - set(entry)
    if missing:
        raise SystemExit(f"negative fixture missing {missing}: {entry!r}")
    # 4xx = 业务拒绝；5xx 仅允许显式 fail-closed（如 503 通道禁用）。
    if not (400 <= entry["expect_status"] <= 599):
        raise SystemExit(f"negative fixture status must be 4xx/5xx: {entry!r}")
print(f"runner-identity-negative-ok: {len(runner_fixtures['negative'])} negative cases")

# OpenAPI 与实现路由一致性（6 条 runner 通道路径：redeem / challenge /
# verify / rotation / rotation-credential 签发 / SEM rotation ack）。
runner_openapi_path = ROOT / "docs/protocol/openapi/runner-identity-v1-draft.yaml"
runner_openapi = yaml.safe_load(runner_openapi_path.read_text(encoding="utf-8"))
expected_paths = {
    "/enrollments/redeem": "post",
    "/auth/challenges": "post",
    "/auth/verifications": "post",
    "/keys/rotations": "post",
    "/keys/rotation-requests": "post",
    "/keys/sem-rotation-acks": "post",
}
actual_paths = {
    path: method
    for path, operations in runner_openapi.get("paths", {}).items()
    for method in operations
    if isinstance(operations, dict)
}
if actual_paths != expected_paths:
    raise SystemExit(
        "runner-identity OpenAPI paths must match the implemented router: "
        + repr(actual_paths)
    )
print("runner-identity-openapi-ok: 6 paths match the implemented runner router")
