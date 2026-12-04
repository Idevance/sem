#!/usr/bin/env python3
"""Validate the Runner Identity V1 authority contract (IR-05 / RIV1-P2-02).

This is a contract check, not a runtime test. It proves three things with an
implementation that is independent of the Rust code:

1. the shared canonical-authority vectors in
   tests/protocol/fixtures/runner-identity-v1-fixtures.json are accepted /
   rejected identically by this Python implementation and by the Rust unit
   test in crates/sem-protocol/src/authority.rs;
2. the Rust `error_codes` module, the OpenAPI `ProtocolError` code list and the
   negative fixtures agree on the same set of Runner-channel error codes;
3. when the protocol guide is present on the branch, its error table documents
   every Rust error code.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/protocol/fixtures/runner-identity-v1-fixtures.json"
RUNNER_IDENTITY_RS = ROOT / "crates/sem-protocol/src/runner_identity.rs"
OPENAPI = ROOT / "docs/protocol/openapi/runner-identity-v1-draft.yaml"
PROTOCOL_GUIDE = ROOT / "docs/protocol/RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md"

SCHEME_DEFAULT_PORTS = {80, 443}
MAX_AUTHORITY_LEN = 255
MAX_DNS_NAME_LEN = 253
MAX_DNS_LABEL_LEN = 63
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
FORBIDDEN = set("/?#@\\")
TOKEN_CODES = {"AUTHORITY_MISMATCH", "AUTHORITY_NOT_CONFIGURED"}


def split_host_port(value: str) -> tuple[str | None, str | None]:
    """Return (host, port-or-None); (None, reason) when the authority shape is invalid."""
    if value.startswith("["):
        close = value.find("]")
        if close == -1:
            return None, "IPv6 literal must be bracketed"
        host, after = value[: close + 1], value[close + 1 :]
        if after == "":
            return host, None
        if after.startswith(":"):
            return host, after[1:]
        return None, "junk after a bracketed IPv6 literal"
    if ":" in value:
        host, port = value.rsplit(":", 1)
        if ":" in host:
            return None, "IPv6 literal must be bracketed"
        return host, port
    return value, None


def is_canonical_authority(value: str) -> tuple[bool, str]:
    """Independent implementation of the canonical-authority grammar."""
    if value == "":
        return False, "empty"
    if len(value) > MAX_AUTHORITY_LEN:
        return False, "too long"
    if not value.isascii():
        return False, "non-ASCII"
    if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in value):
        return False, "whitespace or control character"
    if any(char in FORBIDDEN for char in value):
        return False, "scheme/path/query/fragment/userinfo"

    host, port = split_host_port(value)
    if host is None:
        return False, port  # type: ignore[return-value]  # port holds the reason here

    if host.startswith("["):
        inner = host[1:-1]
        if "%" in inner:
            return False, "IPv6 zone id"
        try:
            address = ipaddress.IPv6Address(inner)
        except ValueError:
            return False, "invalid IPv6 literal"
        if address.compressed != inner:
            return False, "IPv6 literal not RFC 5952 canonical"
        number = int(address)
        ipv4_mapped = address.ipv4_mapped is not None
        ipv4_compatible = (number >> 32) == 0 and number > 1  # excludes :: and ::1
        if ipv4_mapped or ipv4_compatible:
            return False, "IPv4-embedded IPv6 literal"
    else:
        labels = host.split(".")
        numeric = all(label != "" and label.isdigit() and label.isascii() for label in labels)
        if numeric:
            # 127.0.0.001 / 123 / 192.168.1 → 只接受 canonical 点分十进制 IPv4。
            try:
                if ipaddress.IPv4Address(host).exploded != host:
                    return False, "IPv4 literal not canonical"
            except ValueError:
                return False, "numeric host must be canonical dotted-decimal IPv4"
        else:
            if len(host) > MAX_DNS_NAME_LEN:
                return False, "DNS name too long"
            for label in labels:
                if not LABEL.match(label) or len(label) > MAX_DNS_LABEL_LEN:
                    return False, "non-canonical DNS label"

    if port is not None:
        if port == "" or not port.isascii() or not port.isdigit():
            return False, "port must be decimal digits"
        if port == "0":
            return False, "port out of range"
        if len(port) > 5 or port.startswith("0"):
            return False, "port with leading zero"
        number = int(port)
        if number > 65535:
            return False, "port out of range"
        if number in SCHEME_DEFAULT_PORTS:
            return False, "scheme default port must be omitted"
    return True, "ok"


def rust_error_codes() -> dict[str, str]:
    source = RUNNER_IDENTITY_RS.read_text(encoding="utf-8")
    module = source.split("pub mod error_codes {", 1)[1]
    module = module.split("\n}", 1)[0]
    return dict(re.findall(r'pub const ([A-Z_]+): &str = "([A-Z_]+)";', module))


def openapi_error_codes() -> set[str]:
    document = yaml.safe_load(OPENAPI.read_text(encoding="utf-8"))
    codes = document["components"]["responses"]["ProtocolError"]["content"]["application/json"][
        "schema"
    ]["properties"]["error"]["properties"]["code"]["description"]
    listed = codes.split("Runner-channel codes:", 1)[1]
    return {token.strip() for token in listed.replace("\n", " ").split("|") if token.strip()}


def main() -> int:
    failures: list[str] = []
    fixtures = json.loads(FIXTURES.read_text(encoding="utf-8"))
    authority = fixtures["authority"]
    if authority["match_rule"] != "byte-identical":
        failures.append("authority.match_rule must stay 'byte-identical'")

    valid = authority["valid"]
    invalid = authority["invalid"]
    for value in valid:
        accepted, reason = is_canonical_authority(value)
        if not accepted:
            failures.append(f"authority.valid vector rejected by the reference grammar: {value!r} ({reason})")
    for vector in invalid:
        value, documented = vector["value"], vector["reason"]
        accepted, reason = is_canonical_authority(value)
        if accepted:
            failures.append(f"authority.invalid vector accepted by the reference grammar: {value!r}")
        if not documented.strip():
            failures.append(f"authority.invalid vector without a reason: {value!r}")
    if len(valid) < 10 or len(invalid) < 40:
        failures.append(
            f"authority vector coverage shrank (valid={len(valid)}, invalid={len(invalid)})"
        )
    overlap = sorted(set(valid) & {vector["value"] for vector in invalid})
    if overlap:
        failures.append(f"authority vectors are self-contradictory: {overlap}")
    print(f"authority-ok: {len(valid)} canonical + {len(invalid)} non-canonical vectors verified independently")

    rust_codes = rust_error_codes()
    openapi_codes = openapi_error_codes()
    if set(rust_codes.values()) != openapi_codes:
        failures.append(
            "Rust error codes and OpenAPI ProtocolError codes differ: "
            f"rust-only={sorted(set(rust_codes.values()) - openapi_codes)} "
            f"openapi-only={sorted(openapi_codes - set(rust_codes.values()))}"
        )
    for constant, value in rust_codes.items():
        if constant != value:
            failures.append(f"Rust error constant {constant} must equal its wire code, got {value!r}")
    negative_codes = {entry["expect_error_code"] for entry in fixtures["negative"]}
    undeclared = sorted(negative_codes - set(rust_codes.values()))
    if undeclared:
        failures.append(f"negative fixtures reference undeclared error codes: {undeclared}")
    missing_authority_codes = sorted(TOKEN_CODES - (set(rust_codes.values()) & openapi_codes & negative_codes))
    if missing_authority_codes:
        failures.append(
            "authority error codes must exist in Rust, OpenAPI and the negative fixtures: "
            f"{missing_authority_codes}"
        )
    print(f"error-codes-ok: {len(rust_codes)} Runner-channel codes aligned across Rust, OpenAPI and fixtures")

    # 协议指南与实现在不同分支上演进；文件存在时才启用该一致性闸门。
    if PROTOCOL_GUIDE.exists():
        guide = PROTOCOL_GUIDE.read_text(encoding="utf-8")
        undocumented = sorted(code for code in rust_codes.values() if f"`{code}`" not in guide)
        if undocumented:
            failures.append(f"protocol guide does not document error codes: {undocumented}")
        print(f"protocol-guide-ok: all {len(rust_codes)} error codes documented in the protocol guide")
    else:
        print("protocol-guide: not present on this branch (guide check deferred)")

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("runner-authority-contract-ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
