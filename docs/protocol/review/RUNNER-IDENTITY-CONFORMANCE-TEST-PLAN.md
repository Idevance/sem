# Runner Identity HTTP V1 — Cross-Platform Conformance Test Plan

- Status: **DRAFT — acceptance plan**
- Applies to: SEM server, Linux Runner (Rust), Windows Desktop Agent (C#).
- Contract baseline: SEM PR #10 implementation, PR #11 protocol guide, PR #12 proposed crypto fixture.
- Goal: prove wire and cryptographic interoperability, not merely that each implementation passes its own tests.

## 1. Test artifacts and versioning

All three implementations must consume one versioned fixture set from SEM. The release bundle must include:
- OpenAPI 3.1 document;
- JSON Schema (Draft 2020-12);
- canonical wire examples and negative fixtures;
- Ed25519/JCS crypto vectors;
- fixture manifest containing protocol version, fixture version, generator/provenance and SHA-256 digests.

Do not copy expected signatures into separate Rust and C# test files. Do not regenerate expected values independently.

The proposed PR #12 fixture is a candidate until its SEM CI passes and its values are independently verified against the production transcript implementation.

## 2. Test layers

### Layer A — pure deterministic protocol tests

Run without PostgreSQL, network, wall-clock, or OS secrets:
- DTO encode/decode and required/unknown-field behavior;
- UUID and base64 profiles/decoded lengths;
- canonical transcript construction;
- exact UTF-8 bytes including domain prefix and final LF;
- Ed25519 verification for every positive vector;
- all mutation negatives;
- identity assertion audience/expiry and key_id pinning behavior.

### Layer B — HTTP contract tests

Run SEM router with deterministic clock, deterministic IDs/randomness, and a test database or repository fake:
- exact routes and methods;
- status code + error code + error class;
- request envelope and response shape;
- wrong message_type/schema_version;
- malformed JSON, oversized body and unknown fields;
- host/authority allowlist and canonicalization;
- TLS ingress topology / direct backend bypass rejection;
- secret redaction in application and proxy logs.

### Layer C — stateful integration tests

Run against real PostgreSQL:
- enrollment success and one-time code consumption;
- concurrent enrollment and duplicate request_id;
- exact replay result including original enrolled_at;
- challenge issuance, expiration, single use and concurrent replay;
- authentication serialized against rotation;
- rotation K1→K2, K1 rejection, K2 success;
- same request_id / changed payload / changed authority / changed signature;
- lost response and same-request retry;
- recovery with and without process/host isolation evidence;
- audit event immutability under the runtime DB role;
- challenge retention cleanup.

### Layer D — cross-platform end-to-end matrix

Use the same SEM test instance and fixture version for all combinations:

| SEM | Runner | Required result |
|---|---|---|
| Rust SEM | Linux Rust | Enrollment, authenticate, rotate, restart, authenticate |
| Rust SEM | Windows C# | Enrollment, authenticate, rotate, restart, authenticate |
| Rust SEM | Linux Rust + Windows C# | Same fixture outputs and wire semantics |
| SEM behind production-like ingress | Linux + Windows | Authority and TLS behavior identical |
| SEM key rollover test environment | Linux + Windows | Explicit trust update; old/new key transition follows documented policy |

## 3. Mandatory cryptographic vector assertions

For every positive vector, each language must assert:
1. public key bytes match the fixture;
2. canonical UTF-8 bytes match exactly;
3. domain-prefixed signed bytes match exactly;
4. signature decodes to exactly 64 bytes;
5. signature verifies under the expected public key;
6. a one-byte mutation fails verification.

Required vector categories:
- Runner authenticate proof;
- Runner key-rotation proof;
- SEM challenge envelope for authenticate;
- SEM challenge envelope for key_rotation;
- SEM identity assertion.

Required negative mutations:
- authority changed (including port);
- challenge_id, ComputerId, RunnerId changed;
- key_version changed;
- purpose changed;
- nonce changed;
- issued_at / expires_at changed;
- rotation request_id, new public key or new key version changed;
- challenge kind removed/changed;
- domain prefix changed or CRLF substituted;
- canonical JSON whitespace/property order changed;
- invalid/unknown SEM key_id.

## 4. Retry and crash matrix

For enrollment and rotation, inject process/network failure at:
- before request write;
- after partial request write;
- after SEM transaction commit but before response;
- after response receipt but before local state commit;
- during local atomic state replacement.

Expected behavior:
- preserve exact request_id and request payload until outcome is resolved;
- never generate a second identity or rotation while outcome is unknown;
- never promote pending key before server commit is confirmed;
- never discard old key before the rotation state is durably committed locally;
- server replay returns the original immutable result, including operation timestamp.

For challenge and proof verification:
- challenge request response lost → request a fresh challenge;
- verification response lost/unknown → do not assume success; obtain a fresh challenge and authenticate again;
- consumed challenge must never be reused.

## 5. Acceptance evidence

A protocol freeze proposal requires:
- all Layer A–D tests passing;
- shared fixture digest identical across repositories;
- Rust and C# conformance reports attached to their PRs;
- SEM route/schema contract validation;
- production-like TLS ingress bypass test;
- platform key storage tests on actual Linux and Windows hosts;
- no unresolved P1 review finding;
- independent security reviewer sign-off.

Passing unit tests alone is insufficient.
