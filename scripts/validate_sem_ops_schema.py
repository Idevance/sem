#!/usr/bin/env python3
"""Validates the SEM ops read JSON Schema (draft 2020-12) and smoke-validates
representative instances: a RunnerDetail, a SemHealth, a Problem, plus the
normative negative cases (unknown field rejected, missing display_summary
rejected, stale-freshness resource snapshot accepted with unknown values).

Style-aligned with the protocol contract validators; runs in the SDKs CI job.
"""

import io
import sys

import yaml
from jsonschema import Draft202012Validator

SCHEMA_PATH = "docs/protocol/json-schema/sem-ops-v1.schema.yaml"

RUNNER_DETAIL = {
    "runner_id": "55555555-5555-4555-8555-555555555555",
    "device_id": "66666666-6666-4666-8666-666666666666",
    "connection_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    "connection_epoch": 3,
    "supervision_mode": "unattended",
    "connected_at": "2026-11-29T00:00:00Z",
    "last_seen_at": "2026-11-29T00:00:05Z",
    "capabilities": ["linux"],
    "transport": "connected",
    "liveness": "healthy",
    "admission": "accepting",
    "capacity": "unknown",
    "dispatch_eligibility": {"eligible": False, "reason": "resource sample stale"},
    "supervisor_state": "healthy",
    "display_summary": "online",
    "host_env": {
        "ip": "10.0.0.8",
        "os": "Ubuntu 22.04",
        "os_version": "5.15.0-91-generic",
        "arch": "x86_64",
    },
    "resource_snapshot": {"freshness": "unknown"},
    "active_execution_count": 1,
    "process_registry_state": "consistent",
}


def target(schema: dict, defname: str) -> Draft202012Validator:
    return Draft202012Validator(
        {"allOf": [{"$ref": f"#/$defs/{defname}"}], "$defs": schema["$defs"]}
    )


def must_fail(validator: Draft202012Validator, instance, why: str) -> None:
    try:
        validator.validate(instance)
    except Exception:
        return
    raise SystemExit(f"negative case passed validation but must fail: {why}")


def main() -> int:
    schema = yaml.safe_load(io.open(SCHEMA_PATH, encoding="utf-8"))
    Draft202012Validator.check_schema(schema)

    target(schema, "RunnerDetail").validate(RUNNER_DETAIL)
    # Stale/unknown resource data surfaces as unknown, never zero (freshness
    # unknown with no numeric overrides is a valid snapshot).
    target(schema, "SemHealth").validate(
        {
            "status": "degraded",
            "components": [{"component": "ops_api", "readiness": "unknown"}],
            "observed_at": "2026-11-29T00:00:00Z",
        }
    )
    target(schema, "Problem").validate(
        {
            "type": "about:blank",
            "title": "unauthorized",
            "status": 401,
            "detail": "expired bearer token",
        }
    )

    # Negative: unknown fields are rejected on composites.
    with_unknown = dict(RUNNER_DETAIL)
    with_unknown["hacked_field"] = True
    must_fail(target(schema, "RunnerDetail"), with_unknown, "unknown field must be rejected")

    # Negative: the six dimensions must not collapse — display_summary alone
    # (or a derived boolean) is not a substitute for the dimension fields.
    missing_dimension = dict(RUNNER_DETAIL)
    missing_dimension.pop("display_summary")
    must_fail(
        target(schema, "RunnerStatusDimensions"),
        missing_dimension,
        "display_summary is required alongside the dimensions",
    )

    # Negative: enum values are closed.
    bad_enum = dict(RUNNER_DETAIL)
    bad_enum["capacity"] = "online"
    must_fail(target(schema, "RunnerSummary"), bad_enum, "capacity enum is closed")

    print("sem-ops-v1 schema: valid; smoke instances pass; negatives rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
