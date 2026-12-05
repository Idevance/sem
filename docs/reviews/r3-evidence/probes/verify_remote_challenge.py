#!/usr/bin/env python3
"""R3 review probe: verify a challenge envelope received from the SEM on the Linux
real machine against the service public key pinned for the Phase-E runs
(reviewer scaffolding; reads only the PUBLIC fields of the anchor file)."""
import base64
import json
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BS = chr(92)  # backslash


def jstr(s: str) -> str:
    out = '"'
    for ch in s:
        if ch == '"':
            out += BS + '"'
        elif ch == BS:
            out += BS + BS
        elif ch == "\b":
            out += BS + "b"
        elif ch == "\f":
            out += BS + "f"
        elif ch == "\n":
            out += BS + "n"
        elif ch == "\r":
            out += BS + "r"
        elif ch == "\t":
            out += BS + "t"
        elif ord(ch) < 0x20:
            out += BS + "u%04x" % ord(ch)
        else:
            out += ch
    return out + '"'


def canon(v) -> str:
    if isinstance(v, dict):
        return "{" + ",".join(jstr(k) + ":" + canon(v[k]) for k in sorted(v)) + "}"
    if isinstance(v, str):
        return jstr(v)
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if v is None:
        return "null"
    raise TypeError(type(v))


def main() -> None:
    anchor_path, authority, *responses = sys.argv[1:]
    anchor = json.load(open(anchor_path, encoding="utf-8"))
    pinned = Ed25519PublicKey.from_public_bytes(base64.b64decode(anchor["public_key"]))
    for path in responses:
        doc = json.load(open(path, encoding="utf-8"))
        env = doc["envelope"]
        base = {
            "audience": "sem-runner-channel-v1",
            "authority": authority,
            "purpose": env["purpose"],
            "computer_id": env["computer_id"],
            "runner_id": env["runner_id"],
            "key_version": env["key_version"],
            "challenge_id": env["challenge_id"],
            "nonce": env["nonce"],
            "issued_at": env["issued_at"],
            "expires_at": env["expires_at"],
        }
        with_kind = dict(base)
        with_kind["kind"] = "challenge"
        signed = b"SEM-RUNNER-ASSERTION-V1\n" + canon(with_kind).encode("utf-8")
        try:
            pinned.verify(base64.b64decode(doc["sem_service"]["signature"]), signed)
            signature = "VALID against the pinned service public key"
        except Exception as exc:  # noqa: BLE001 - probe reports the failure text
            signature = "INVALID: %s" % exc
        print(
            "computer=%s runner=%s key_version=%s canonical_transcript_matches_rebuild=%s sem_signature=%s key_id_matches_anchor=%s"
            % (
                env["computer_id"][:8],
                env["runner_id"][:8],
                env["key_version"],
                canon(base) == doc["canonical_transcript"],
                signature,
                doc["sem_service"]["key_id"] == anchor["key_id"],
            )
        )


if __name__ == "__main__":
    main()
