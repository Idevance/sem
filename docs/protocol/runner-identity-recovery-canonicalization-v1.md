# Runner Identity Recovery Canonicalization Spec V1

- Profile: `SEM-RUNNER-RECOVERY-CANONICALIZATION-V1`
- Status: **DRAFT — READY FOR INDEPENDENT REVIEW. No implementation approval.**
- Date: 2026-12-06
- Authority: the `smark-sem` repository owns this specification and the conformance test vectors it defines.
- Consumers: SEM (Rust, `smark-sem`), Linux Runner (Rust, `smark-linux-runner`), Windows Runner (C#, `smark-window-runner`).
- Companion design document: `docs/architecture/runner-identity-renewal-and-recovery-v1-design-proposal.md` (§5.4, §5.5). That document incorporates this spec by reference; on any conflict between the two, **this spec wins for byte-level encoding** and the design document must be corrected to match.
- Related: [SEM #30](https://github.com/luqizheng/smark-sem/issues/30), [Linux #16](https://github.com/luqizheng/smark-linux-runner/issues/16), [Windows #8](https://github.com/luqizheng/smark-window-runner/issues/8); independent review R2 findings C.1–C.6 (2026-12-06).

> This document is a design-stage protocol specification. It defines a byte-exact canonical encoding so that an implementation in Rust and an implementation in C#, both following only this text, produce identical byte streams and identical digests for identical inputs. No word in it may be read as "implementer's choice". It does not authorize any implementation, and the conformance vectors it defines do not exist yet (§14).

## 1. Protocol scope and authority

### 1.1 Scope

This specification defines, completely and uniquely:

1. the canonical byte stream for a Runner identity **key-recovery operation payload** — the input tuple described by the companion design document §5.4 ("operation payload digest");
2. the SHA-256 digest construction over that byte stream;
3. the persisted and compared representation of the digest;
4. the validation rules that must reject, before any digest is computed, any input outside the encoding's domain (fail-closed behavior);
5. the conformance test-vector format, its single authoritative source, and the cross-repository rules for consuming it.

### 1.2 Out of scope

This spec does not define: HTTP or CLI surfaces, database schema, the uniqueness guard or migration (design proposal §5.4), replay/read-back semantics (design proposal §5.5), local adoption rules, transport, or TLS. Domain separation is the only place where this encoding touches other protocols: it guarantees a recovery digest can never be confused with any other SEM digest.

### 1.3 Authority and conflict resolution

- SEM is the protocol authority: it owns this document, its version registry (§2), and the conformance vectors (§12, §14).
- The Linux Runner and Windows Runner implement this spec without dialects. Neither platform may add, drop, reorder, or re-encode fields, or substitute platform-convenient encodings.
- Normative keywords **MUST / MUST NOT / MAY** are used as in RFC 2119.
- The companion design document §5.5 quotes this spec's field order and rules for readability. If the two texts ever disagree, this spec is authoritative and the design text must be fixed; implementations follow this spec.

## 2. Versioning and domain separation

### 2.1 Domain tag (fixed, mandatory)

Every canonical byte stream begins with this exact 29-byte prefix, written verbatim, with no length prefix:

| Property | Value |
|---|---|
| ASCII content | `SMARK-SEM-RUNNER-RECOVERY-V1` (28 bytes) |
| Terminator | exactly one `0x00` byte (1 byte) |
| Total width | **29 bytes**, fixed |
| Byte values (hex) | `53 4d 41 52 4b 2d 53 45 4d 2d 52 55 4e 4e 45 52 2d 52 45 43 4f 56 45 52 59 2d 56 31 00` |

Rules:

- The tag is a fixed protocol constant. It is not an example, not configurable, and not selectable per deployment or per language.
- The 28 ASCII content bytes contain no `0x00`; the single `0x00` is the terminator and is part of the tag. There is no additional terminator anywhere else in the stream (§9).
- The tag is not length-prefixed; its fixed width and terminator make it self-delimiting, and the first length prefix in the stream belongs to the canonicalization version field (§2.3).

### 2.2 Purpose of domain separation

The tag binds every digest to exactly one protocol purpose and one canonicalization version family. Consequences that implementations get for free, and MUST NOT circumvent:

- A recovery-operation digest can never be presented as, compared against, or verified as a digest of another SEM protocol surface (enrollment, rotation, challenge transcripts, data-channel payloads) or vice versa.
- Any implementation that verifies a digest MUST first check the stream (or, when reconstructing, construct it) with this exact tag; a mismatch is a hard rejection, never a fallback.

### 2.3 Canonicalization version

- The version is an ASCII decimal string with no sign, no leading zeros, and no surrounding whitespace. The initial and currently **only** registered version is the one-character string `1` (single byte `0x31`).
- The version participates in the digest as an ordinary length-prefixed string field (§3, field 1, immediately after the domain tag). It is also persisted in the recovery receipt as a JSON string (design proposal §5.4, P3-3).
- The version registry is the table below. Any value not present in the registry is an **unknown version**.

| Version string | Status | Spec |
|---|---|---|
| `"1"` | registered — current | this document |

### 2.4 Unknown-version behavior (fail-closed)

On encountering a version not in the registry, an implementation MUST:

- refuse to compute a digest for it;
- refuse to compare any stored digest against a receipt recorded under it;
- refuse to declare two digests equivalent across versions;
- NOT guess, infer, or "upgrade" the version and recompute;
- surface an explicit rejection with reason code `UNKNOWN_CANONICALIZATION_VERSION` (§13).

A receipt recorded under an unknown version remains displayable historical data, but its digest is permanently uncomparable. This is intended: digests are only ever compared within one registered version.

### 2.5 Version upgrade rules

A version bump is required when any of the following changes: the domain tag bytes; the field order; the field set (any field added, removed, renamed, or re-typed); any field's encoding, width, or signedness; the digest algorithm; or the version-string spelling rules of this section. Additive receipt fields that do not participate in the digest do NOT bump the version. Bumping a version is a protocol decision: SEM proposes the new version, it is approved through the owner-decision process (design proposal §12, IDL-OD-07 for this V1), a new vector set is published (§14) before any implementation adopts the new version, and both Runner repositories adopt it only through their pinned sync procedure (§12.3). Old versions are never redefined after registration; their rules stay frozen in their own spec revision.

## 3. Canonical field order

The canonical byte stream is the domain tag followed by exactly these fields, in exactly this order. The order is the sole authority; it matches design proposal §5.5. There are no optional fields, no repetitions, no reordering, and no omissions.

| # | Field | Content | Width | Encoding |
|---|---|---|---|---|
| 0 | *(domain tag)* | §2.1 constant | 29 bytes fixed | verbatim, no prefix |
| 1 | `canonicalization_version` | registered version string | variable | length-prefixed UTF-8 (ASCII) |
| 2 | `computer_id` | immutable Computer identifier | 36 bytes fixed | canonical UUID text, §4 |
| 3 | `recovery_operation_id` | operation identifier | 36 bytes fixed | canonical UUID text, §4 |
| 4 | `expected_runner_id` | expected active Runner identifier | 36 bytes fixed | canonical UUID text, §4 |
| 5 | `expected_source_key_version` | expected current key version | 8 bytes fixed | u64 big-endian, §5 |
| 6 | `public_key_fingerprint` | SHA-256 of the 32-byte replacement public key | 32 bytes fixed | raw bytes |
| 7 | `operator` | operator identifier | variable | length-prefixed UTF-8, §6 |
| 8 | `reason` | exact operator-supplied reason | variable | length-prefixed UTF-8, §6 |
| 9 | `process_isolation_evidence_ref` | evidence reference (process isolation) | variable | length-prefixed UTF-8, §6/§7 |
| 10 | `ledger_reconciliation_ref` | evidence reference (ledger reconciliation) | variable | length-prefixed UTF-8, §6/§7 |

Rules:

- Length-prefixed encoding means: an 8-byte unsigned big-endian byte count (the UTF-8 **byte** length, not a character or UTF-16-code-unit count), immediately followed by exactly that many bytes.
- The two evidence references are distinct fields in the fixed order shown: process-isolation first, ledger-reconciliation second. They are not interchangeable, and neither may be encoded into the other's slot.
- The field set is closed. Anything not listed here — timestamps, quiescence data, observed pending-execution counts, actual source/target versions, request IDs — MUST NOT enter the stream. Those values are receipt or gate data, not digest inputs.
- Fields 2–4 are the only UUIDs in the stream. Every UUID that participates in the digest is covered by §4; there are no other UUID forms or binary UUID encodings in this protocol.

## 4. UUID canonical representation

Applies to `computer_id`, `recovery_operation_id`, `expected_runner_id`.

### 4.1 Canonical form

The canonical form is the lowercase, hyphenated, 36-character text form:

- shape: `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, hyphens at positions 9, 14, 19, 24 (1-based);
- all hex digits lowercase (`0-9`, `a-f`);
- total length exactly 36 characters;
- formal pattern: `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`.

### 4.2 Validation rules (before encoding)

- An input UUID value MUST be rejected — with reason code `UUID_NOT_CANONICAL` — unless it matches the canonical form exactly. Rejected forms include, exhaustively by category: uppercase digits; missing hyphens (32-char compact form); braces (`{...}`); URN prefix (`urn:uuid:`); any additional whitespace, leading/trailing newline, carriage return, or zero-width characters; any other deviation.
- Validation MUST be implemented as a **direct character-and-length check**: length exactly 36; hyphens at the fixed positions; every other position one of `0-9a-f`. A platform regex MAY be used only in addition, never instead — the trailing-newline trap makes regex `$` semantics platform-dependent (PostgreSQL `$` does not match before a trailing newline, while several language regex engines do), and this protocol must not depend on regex dialect behavior. A 37-character input of 36 canonical characters plus a trailing newline is therefore **rejected** (length check), matching the PostgreSQL CHECK predicate's measured behavior on PostgreSQL 16.16 (independent review R2).
- Variant and version bits (RFC 4122) are **not** validated. Any 36-character string of the canonical shape is in domain. This is deliberate: it keeps the digest input domain identical to the PostgreSQL `::uuid` cast domain and to the database CHECK guard in design proposal §5.4, so a value that passes application validation and a value that passes the database guard are the same set.
- A value MUST be validated in its textual form and encoded as the validated text's own UTF-8 bytes. Round-tripping through a platform UUID type (`uuid` crate, .NET `Guid`) is allowed only for internal parsing convenience and MUST NOT change the encoded bytes; a platform type that normalizes, uppercases, or re-braces output MUST NOT have its output encoded.

### 4.3 Encoding

The 36 canonical UTF-8 bytes are written at the field's fixed position, with **no length prefix** (the width is guaranteed by validation).

## 5. Integer encoding and bounds

### 5.1 Length prefixes

Every length prefix in the stream is an unsigned 64-bit integer encoded as exactly 8 bytes, **big-endian** (`most significant byte first`). The count is the number of bytes in the following field payload. Big-endian is mandatory on every platform: Rust MUST use explicit `to_be_bytes` (never native-endian serialization), and C# MUST use explicit big-endian writes (e.g. `BinaryPrimitives.WriteUInt64BigEndian`) — never `BitConverter.GetBytes`, whose byte order follows the platform.

### 5.2 Key version (`expected_source_key_version`)

- Semantic value domain: **1 ≤ v ≤ 2^63 − 1**. This matches the database column domain exactly (`BIGINT` with `CHECK (key_version >= 1)` in migration `0002_computer_identity.sql`).
- Validation before encoding: the value MUST be an integer in the domain above. Values 0, negative values, values ≥ 2^63, and non-integer inputs MUST be rejected with reason code `KEY_VERSION_OUT_OF_DOMAIN` before any digest computation. Rejection is semantic: the value is never bit-reinterpreted, truncated, wrapped, or clamped.
- Encoding: the value's 8-byte big-endian unsigned representation. For every in-domain value this is identical to the value's two's-complement big-endian representation as a non-negative 64-bit integer; there is no separate "signed" form in the stream.
- The digest encodes the **value**, not any textual spelling. Textual variants of the same value (leading zeros, `+` sign) are an upstream CLI-parsing concern; once parsed and validated, all spellings of one value produce one encoding.

### 5.3 Future integer fields

If a future canonicalization version admits a new integer field, that field's exact width, signedness, domain, and byte order MUST be pinned in the version's spec text before any implementation encodes it. Implicit widening, truncation, or sign reinterpretation between a field's defined type and its digest encoding is forbidden in every version.

## 6. String and UTF-8 handling

Applies to `canonicalization_version`, `operator`, `reason`, `process_isolation_evidence_ref`, `ledger_reconciliation_ref`.

### 6.1 Valid content

A string field's content is a sequence of Unicode scalar values, encoded as UTF-8; the stream consumes exactly those bytes.

### 6.2 Invalid UTF-8 and unpaired surrogates (fail-closed)

- Rust: input read from raw byte sources (OS args, files) MUST be validated as UTF-8; invalid byte sequences MUST be rejected with reason code `INVALID_UTF8` before digest computation. Values already typed as `str`/`String` are valid by construction.
- C#: `System.String` is UTF-16 and can hold **unpaired surrogates**. Encoding them with the default `Encoding.UTF8` property silently substitutes replacement bytes — a forbidden implicit language behavior that would change the digest. C# implementations MUST encode validation-sensitive string fields with a throwing UTF-8 encoder (`new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)`) so unpaired surrogates raise an error, reported as reason code `UNPAIRED_SURROGATE`, instead of being silently replaced.
- The general rule, for every platform: input that is not well-formed Unicode MUST be **rejected**, never replaced, escaped, stripped, or repaired.

### 6.3 Control characters (fail-closed)

A string field containing any character of Unicode general category **Cc** — U+0000–U+001F, U+007F–U+009F — MUST be rejected with reason code `CONTROL_CHARACTER` before digest computation. This includes NUL (structurally harmless thanks to length prefixes, but rejected uniformly), tab, CR, LF, DEL, and the C1 range. Rejection, not stripping.

### 6.4 No normalization, no transformation

The encoding MUST NOT apply any of the following, at any stage: Unicode normalization (NFC/NFD/NFKC/NFKD), case folding or case mapping, whitespace trimming, line-ending conversion, escape reinterpretation, or any "cleanup". The bytes digested are exactly the bytes of the validated input. Two inputs differing by a single character — including a single invisible character — produce different digests; that is required behavior, verified by the differential vectors (§14).

### 6.5 Length limits

The encoding itself imposes no maximum field length (the u64 prefix domain is the mathematical bound). Deployment-level input limits (CLI argument bounds, protocol payload bounds) are validation policy that runs **before** digest computation; they may reject inputs but MUST NOT alter the encoding of accepted inputs, and are therefore invisible to this spec and to the vectors.

## 7. Evidence-reference encoding

- `process_isolation_evidence_ref` and `ledger_reconciliation_ref` are ordinary string fields under §6, in the fixed order of §3.
- Their content is opaque to this spec: no URL parsing, no path canonicalization, no case normalization, no scheme validation. What the operator supplied — after §6 validation — is what is digested, byte for byte.
- Both fields are mandatory in the stream. Their *non-emptiness* is an upstream SEM CLI contract (design proposal §5.4), not an encoding rule; the encoding layer defines deterministic output for zero-length content (§8) so vectors can exercise it.

## 8. Missing/null/empty semantics

- **The stream has no optional fields.** All ten fields of §3 are always present. "Missing" is not expressible in the encoding; an implementation that cannot supply a value for a field MUST fail closed (reason code `DIGEST_INPUT_MISSING`) — it MUST NOT substitute a default, a placeholder, an empty string, or a zero value.
- **Empty is not missing.** An empty string is a present field with byte length 0: encoded as an 8-byte big-endian `0x00` count followed by zero payload bytes. Missing is a caller error. The vectors distinguish these two cases explicitly (§14).
- **No NULL representation exists.** Nullable upstream concepts (e.g. absent audit properties) never reach the digest. JSON `null` in a vector input slot is a fixture-schema error, not an encodable value.
- **No default substitution.** There is no "unknown operator", "empty reason" placeholder, or version-fallback anywhere in this protocol.

## 9. Canonical byte stream construction

Construction is a single deterministic procedure. For a validated input tuple and a registered version, exactly one byte stream exists.

1. Write the 29-byte domain tag (§2.1).
2. Write field 1 (`canonicalization_version`): 8-byte big-endian byte count, then the version string's bytes.
3. Write field 2 (`computer_id`): 36 bytes per §4.
4. Write field 3 (`recovery_operation_id`): 36 bytes per §4.
5. Write field 4 (`expected_runner_id`): 36 bytes per §4.
6. Write field 5 (`expected_source_key_version`): 8 bytes per §5.2.
7. Write field 6 (`public_key_fingerprint`): the 32 raw SHA-256 bytes of the replacement public key — raw, never hex-encoded inside the stream.
8. Write field 7 (`operator`): length-prefixed per §6.
9. Write field 8 (`reason`): length-prefixed per §6.
10. Write field 9 (`process_isolation_evidence_ref`): length-prefixed per §6/§7.
11. Write field 10 (`ledger_reconciliation_ref`): length-prefixed per §6/§7.
12. Stop. There is no padding, no trailer, no total-length prefix, and no terminator at the end of the stream.

Illustrative, non-normative layout of the deterministic first 38 bytes for version `1` (tag 29 bytes + version length prefix 8 bytes + version payload 1 byte; these values follow from §2 alone):

```
53 4d 41 52 4b 2d 53 45 4d 2d 52 55 4e 4e 45 52   "SMARK-SEM-RUNNER"
2d 52 45 43 4f 56 45 52 59 2d 56 31 00            "-RECOVERY-V1\0"
00 00 00 00 00 00 00 01 31                        u64BE(1) + '1'
```

Every byte after that is determined by the input tuple alone. Full input-to-digest worked examples are the province of the vector set (§14), not of this document.

## 10. SHA-256 digest construction

- `digest = SHA-256(canonical byte stream)` per FIPS 180-4, producing 32 raw bytes.
- The hash input is the stream of §9 and nothing else: no out-of-band length tag, no metadata, no version outside the stream (the version is already field 1 — this is restated here because it is a common implementation error to hash it twice or not at all).
- The digest MUST be computed only after every validation in §2/§4/§5/§6 has passed. A rejected input never produces a digest.
- Verifiers reconstruct the stream from receipt data under the receipt's recorded version and compare digests; they never "verify" a digest by re-hashing a stream built from partially guessed inputs.

## 11. Hex representation

- The digest is persisted, compared, and displayed as exactly 64 characters of **lowercase** hexadecimal: `^[0-9a-f]{64}$`.
- Uppercase, mixed case, `0x`-prefixed, base64, base32, spaced, or truncated forms are non-conformant and MUST NOT be persisted or accepted in comparisons.
- Comparison is exact equality of the 64-character form. The receipt's `detail` stores the hex form, never raw bytes (design proposal §5.5).

## 12. Cross-platform conformance requirements

### 12.1 Consumers

All three implementations below compute and/or verify this digest and are conformance subjects of the same vectors:

| Repository | Language | Role |
|---|---|---|
| `smark-sem` | Rust | authority; computes and verifies the digest; consumes the authoritative vector file directly |
| `smark-linux-runner` | Rust | consumer; computes the digest for its protected recovery journal and local verification |
| `smark-window-runner` | C# | consumer; computes the digest for its DPAPI-protected recovery journal and local verification |

SEM's own implementation is explicitly a conformance subject (R2 finding C.2): the vector suite gates SEM, not only the two Runners.

### 12.2 Single authoritative vector source (C.2)

- The only authoritative home of the vector set is the `smark-sem` repository, directory `tests/protocol/fixtures/`, files named exactly:
  - `runner-recovery-canonicalization-v1.json` — the vectors (schema in §14);
  - `runner-recovery-canonicalization-v1.manifest.json` — the integrity pin (schema in §14.5);
  - `PROVENANCE-runner-recovery-canonicalization-v1.md` — provenance record.
- SEM maintains and extends the vectors. No other repository, fork, branch, or tool may claim an independent authoritative copy.
- The two Runner repositories carry **read-only, byte-identical tracked copies** of the vector file and manifest at the same relative path (`tests/protocol/fixtures/`), each copy's provenance header recording the exact SEM commit it was copied from ("the pin").
- No repository may generate vectors at test time, edit vector content, or keep a local subset. A vector that appears wrong in a Runner copy is reported upstream to SEM; the only remedies are an implementation fix in the consuming repo, or a new SEM-authored vector set plus a new pin.

### 12.3 Sync procedure (Runner repositories)

1. Read the current pin (SEM commit) from the local copy's provenance record.
2. Obtain the vector file and manifest exactly as committed at that SEM commit (or the target commit of a deliberate pin upgrade).
3. Copy both files byte-for-byte into the local mirror path; update the provenance record's pin.
4. The change is a reviewable PR in the Runner repository whose diff is exactly: the two file updates plus the provenance pin. CI must pass on both sides; the SEM-side manifest hash must equal the hash recomputed over the copied file.

### 12.4 CI verification (all three repositories)

Each repository's CI MUST, on every relevant change:

1. **Copy integrity.** Recompute SHA-256 over the local vector file bytes and require equality with `vector_file_sha256` in the local manifest. (Runners thus detect both accidental local edits and, at pin-upgrade time, staleness.)
2. **Positive vectors.** For every `positive` vector: construct the canonical byte stream from the vector input, require it to equal `expected_canonical_bytes_hex` byte for byte, and require the computed digest hex to equal `expected_digest_hex`.
3. **Negative vectors.** For every `negative` vector: require rejection, at the vector's `stage`, with the vector's `reason_code`.
4. **Differential vectors.** For every `differential` vector (§14.4): apply the modification, require the modified stream's digest to equal `expected_modified_digest_hex`, and require the asserted relation to the base digest (inequality) to hold.
5. **Fail hard.** Any mismatch — bytes, digest, rejection stage/reason, or copy hash — is a hard CI failure. No warnings, no skips, no environment-conditional bypasses.

A conformance claim that rests on documentation rather than on this shared vector suite is invalid by definition. Until the vector files exist and all three suites consume them (§12.2), no cross-platform conformance may be claimed for this digest.

### 12.5 Platform implementation notes (forbidden constructs)

- Rust: `to_be_bytes` for all integers; never native-endian (`NativeEndian`) serialization; `str` UTF-8 guarantees apply, raw-byte inputs validated per §6.2.
- C#: `BinaryPrimitives.WriteUInt64BigEndian` (or equivalent explicit big-endian writes) for all integers; never `BitConverter.GetBytes` for stream writing; `new UTF8Encoding(false, true)` for validation-sensitive encoding — never the default `Encoding.UTF8` property for these fields (§6.2).
- All platforms: no culture-sensitive string operations anywhere in the encode path (no `ToLower()`/`ToUpper()` with locale rules, no `StringInfo` normalization, no `CompareInfo`-based sorting). Validation is per §4.2's direct character check, not per platform regex dialect.
- Length prefixes count **UTF-8 bytes**; deriving them from UTF-16 code-unit counts (natural in C#) or character counts is a conformance failure caught by the multi-byte vectors (§14.6).

## 13. Error handling and fail-closed behavior

### 13.1 Validation order

Processing is a fixed pipeline; each stage runs only after the previous stage passed:

1. **Version check** — the `canonicalization_version` input must be a registered version string (§2.3/§2.4).
2. **Field validation** — every field validated per §4 (UUIDs), §5 (key version), §6 (strings). All fields validated; the pipeline does not stop at the first field for reporting purposes unless the implementation reports one deterministic reason per §13.2 (reporting order is not observable in the digest and MAY be per-field or first-failure, but MUST be deterministic).
3. **Stream construction** — §9.
4. **Digest** — §10.

### 13.2 Reason codes (language-neutral, stable)

| Code | Stage | Condition |
|---|---|---|
| `UNKNOWN_CANONICALIZATION_VERSION` | version_check | version string not in the registry (§2.4); includes empty, signed, zero-padded, and whitespace variants |
| `UUID_NOT_CANONICAL` | input_validation | UUID field fails §4.2 |
| `KEY_VERSION_OUT_OF_DOMAIN` | input_validation | key version outside 1..2^63−1 or non-integer (§5.2) |
| `INVALID_UTF8` | input_validation | byte-level input is not valid UTF-8 (§6.2) |
| `UNPAIRED_SURROGATE` | input_validation | UTF-16-native input contains an unpaired surrogate (§6.2) |
| `CONTROL_CHARACTER` | input_validation | string field contains a Cc character (§6.3) |
| `DIGEST_INPUT_MISSING` | input_validation | a mandatory field was not supplied (§8) |

Reason codes are stable identifiers for tests and logs; they are part of this spec and may be extended only with a spec revision.

### 13.3 Failure behavior

- Any rejection aborts the whole operation: nothing is digested, nothing is persisted, no partial state remains.
- A caller holding a rejected or uncomputed digest MUST NOT proceed to any SEM mutation; recovery is by supplying corrected input, never by a fallback digest, legacy mode, or "best-effort" encoding.
- A receipt recorded under an unknown version (§2.4) is display-only history; comparisons against it are refused with `UNKNOWN_CANONICALIZATION_VERSION`.
- Every failure is observable: implementations surface the reason code (and the offending field, where applicable) to their caller; silent failure or silent correction is forbidden.

## 14. Test vector schema

This section defines the fixture format, integrity pinning, and coverage matrix. **The vector files do not exist yet.** This revision creates their contract only; the vectors are authored by SEM after — and gated by — independent review of this spec and owner approval (IDL-OD-07). No implementation may claim conformance before they exist and pass (§12.4).

### 14.1 Files and byte discipline

| File (under `tests/protocol/fixtures/` in each repository) | Content |
|---|---|
| `runner-recovery-canonicalization-v1.json` | the vectors; single JSON document, UTF-8, LF newlines, no BOM; the SEM-published bytes are canonical — copies must be byte-identical (§12.2) |
| `runner-recovery-canonicalization-v1.manifest.json` | integrity pin over the vector file |
| `PROVENANCE-runner-recovery-canonicalization-v1.md` | provenance: authoring method, SEM commit, date, and (in Runner copies) the pin |

### 14.2 Vector file schema

Top level:

```json
{
  "schema_version": 1,
  "profile": "SEM-RUNNER-RECOVERY-CANONICALIZATION-V1",
  "canonicalization_version": "1",
  "domain_tag_ascii_with_terminator": "SMARK-SEM-RUNNER-RECOVERY-V1\u0000",
  "warning": "Deterministic TEST-ONLY values. Public test vectors, never secrets; never reuse any value here in a deployed system.",
  "vectors": [ "... vector objects, §14.3–§14.4 ..." ]
}
```

Input tuple rules (the ten fields are defined by §3 and mandatory under §8):

- Every positive vector and every differential vector's base input MUST supply all ten fields.
- A negative vector MUST supply all ten fields except when it specifically tests `DIGEST_INPUT_MISSING`; that one negative vector MAY omit exactly one mandatory field. Every other field MUST remain present and valid.
- An omitted property is the only representation of a missing field. JSON `null`, an empty string, zero, or a placeholder MUST NOT stand in for a missing field. JSON `null` remains a fixture-schema error.
- Unknown-version negatives are not missing-field tests: they MUST include all ten fields, with only the version value deliberately unknown.

Input fields:

| Input field | JSON type | Notes |
|---|---|---|
| `canonicalization_version` | string | `"1"` for all current vectors except the unknown-version negatives |
| `computer_id` | string | canonical UUID text (or a deliberately non-canonical spelling in a negative) |
| `recovery_operation_id` | string | same |
| `expected_runner_id` | string | same |
| `expected_source_key_version` | integer | JSON integer, no quotes, no floats |
| `public_key_fingerprint_hex` | string | 64 lowercase hex chars denoting the 32 raw bytes that enter the stream |
| `operator` | string | |
| `reason` | string | |
| `process_isolation_evidence_ref` | string | |
| `ledger_reconciliation_ref` | string | |

Byte-exact override: any string field MAY instead be expressed as `<field>_bytes_hex` (hex of the raw bytes the implementation must feed its validation pipeline). This exists so invalid-UTF-8 boundaries can be expressed deterministically — JSON strings cannot carry invalid UTF-8 — and so C# builds the identical invalid bytes. When the override is present it replaces the string form for that field in that vector.

### 14.3 Positive and negative vector objects

Positive:

```json
{
  "id": "rec-canon-v1-pos-001",
  "kind": "positive",
  "description": "minimal legal input",
  "rule_refs": ["§2", "§3", "§4", "§5", "§9", "§10"],
  "input": { "...all ten fields..." },
  "expected_canonical_bytes_hex": "<hex of the full stream>",
  "expected_digest_hex": "<64 lowercase hex>"
}
```

Negative — rejection happens before a comparable digest exists, so no expected bytes/digest are present. Ordinary negative vectors include all ten fields with one deliberately invalid value. The sole exception is a `DIGEST_INPUT_MISSING` vector, which omits exactly one mandatory property and supplies all other nine fields validly:

```json
{
  "id": "rec-canon-v1-neg-015",
  "kind": "negative",
  "description": "one mandatory field is absent",
  "rule_refs": ["§8", "§13.2"],
  "input": { "...exactly nine valid fields; omit one mandatory property entirely..." },
  "expected_error": { "stage": "input_validation", "reason_code": "DIGEST_INPUT_MISSING" }
}
```

`stage` ∈ { `version_check`, `input_validation` }; `reason_code` ∈ the §13.2 registry. Schema-level rules: every `expected_digest_hex`/`expected_canonical_bytes_hex` MUST match its §11/§9 shape; every vector MUST carry at least one `rule_refs` entry pointing at a section of this spec — a vector without traceability is invalid; vector `id`s are unique and immutable once published.

The JSON block above is an illustrative schema shape. Its placeholder values are not conformance data; the normative values exist only in the published vector file once authored.

### 14.4 Differential vectors

Some required coverage is relational ("this change must change the digest"). Differential vectors express it against a base positive vector:

```json
{
  "id": "rec-canon-v1-diff-001",
  "kind": "differential",
  "base_vector_id": "rec-canon-v1-pos-001",
  "description": "single-field change",
  "rule_refs": ["§3", "§6.4", "§10"],
  "modification": { "field": "reason", "operation": "replace", "value": "<one different character>" },
  "expected_modified_digest_hex": "<64 lowercase hex of the modified stream>",
  "assertion": "modified_digest != base_digest"
}
```

Modifications used by this coverage class:

- `{ "field": "<one of the nine non-version digest fields>", "operation": "replace", "value": ... }` — replace exactly one input field and reconstruct the stream through the normal V1 validation and encoding pipeline.
- `{ "field": "canonicalization_version", "operation": "replace_encoded_bytes_for_hash_probe", "value_hex": "32" }` — the one-byte V1 version payload `0x31` is replaced with `0x32` in a copy of the already-constructed base stream, preserving its 8-byte length prefix, and SHA-256 is recomputed directly. This is a **stream-level hash-sensitivity probe only**: it bypasses version validation deliberately, does not define/register version `"2"`, and MUST NOT be treated as a valid V1 digest or accepted/persisted by any implementation. Normal input validation still rejects `"2"` as `UNKNOWN_CANONICALIZATION_VERSION` (§2.4, §13.2).
- `{ "field": "operator_and_reason", "operation": "swap_values" }` — swapping the values of two length-prefixed fields; proves the fixed field order is felt in the digest (§3).
- `{ "field": "domain_tag", "operation": "replace_bytes", "value_hex": "..." }` — rebuild the stream with a hypothetical different tag (explicitly non-normative, used only inside the probe); proves the domain tag participates (§2).

### 14.5 Manifest schema

```json
{
  "schema_version": 1,
  "profile": "SEM-RUNNER-RECOVERY-CANONICALIZATION-V1",
  "spec_document": "docs/protocol/runner-identity-recovery-canonicalization-v1.md",
  "spec_commit": "<full 40-hex SEM commit that last changed the vector file>",
  "canonicalization_version": "1",
  "vector_file": "runner-recovery-canonicalization-v1.json",
  "vector_file_sha256": "<64 lowercase hex over the exact vector file bytes>"
}
```

SEM CI verifies the manifest against the working tree (authoritative self-check). Runner CI verifies the local copy against the local manifest (§12.4 step 1).

### 14.6 Coverage matrix (reserved; vectors not yet authored)

Every vector below is traceable to the cited rules. IDs are reserved now; values are authored later per §14. This matrix is the required minimum; SEM MAY add vectors but MUST NOT remove or redefine reserved ones without a spec revision.

| Reserved ID | Kind | Purpose | Rules |
|---|---|---|---|
| `rec-canon-v1-pos-001` | positive | minimal legal input (shortest valid strings; key version 1) | §3–§10 |
| `rec-canon-v1-pos-002` | positive | plain ASCII typical input | §6 |
| `rec-canon-v1-pos-003` | positive | CJK multi-byte UTF-8 in operator/reason/refs | §6.1, §12.5 |
| `rec-canon-v1-pos-004` | positive | empty-string vs missing: zero-length string field encodes deterministically (length prefix 0); no CLI path produces it, the encoding layer must still define it | §8 |
| `rec-canon-v1-pos-005` | positive | string boundaries: astral-plane character (4-byte UTF-8) and combining marks; catches UTF-16-code-unit length bugs | §6.1, §12.5 |
| `rec-canon-v1-pos-006` | positive | key version minimum `1` | §5.2 |
| `rec-canon-v1-pos-007` | positive | key version maximum `2^63 − 1` (BIGINT edge) | §5.2 |
| `rec-canon-v1-pos-008` | positive | whitespace is data: internal/trailing spaces and punctuation preserved verbatim | §6.4 |
| `rec-canon-v1-neg-001` | negative | uppercase UUID spelling | §4.2 |
| `rec-canon-v1-neg-002` | negative | braced UUID `{...}` | §4.2 |
| `rec-canon-v1-neg-003` | negative | unhyphenated 32-char UUID | §4.2 |
| `rec-canon-v1-neg-004` | negative | URN UUID `urn:uuid:` | §4.2 |
| `rec-canon-v1-neg-005` | negative | canonical UUID + trailing newline (the regex-`$` trap) | §4.2 |
| `rec-canon-v1-neg-006` | negative | canonical UUID + trailing space | §4.2 |
| `rec-canon-v1-neg-007` | negative | invalid UTF-8 bytes via `_bytes_hex` override | §6.2 |
| `rec-canon-v1-neg-008` | negative | C0 control character (U+0001) in operator | §6.3 |
| `rec-canon-v1-neg-009` | negative | DEL (U+007F) and C1 (U+009F) boundary characters in reason | §6.3 |
| `rec-canon-v1-neg-010` | negative | key version `0` | §5.2 |
| `rec-canon-v1-neg-011` | negative | key version `2^63` (outside BIGINT domain) | §5.2 |
| `rec-canon-v1-neg-012` | negative | key version `-1` | §5.2 |
| `rec-canon-v1-neg-013` | negative | unknown canonicalization version `"2"` | §2.4 |
| `rec-canon-v1-neg-014` | negative | unknown version spelling `"01"` (leading zero) | §2.3/§2.4 |
| `rec-canon-v1-neg-015` | negative | omit exactly one mandatory input property; all other nine fields are valid and present (`DIGEST_INPUT_MISSING`) | §8, §13.2 |
| `rec-canon-v1-diff-001` | differential | single-field change ⇒ digest changes | §10, §14.4 |
| `rec-canon-v1-diff-002` | differential | swapped operator/reason values ⇒ digest changes (field order is felt) | §3, §14.4 |
| `rec-canon-v1-diff-003` | differential | replaced domain tag ⇒ digest changes (domain separation is felt) | §2, §14.4 |
| `rec-canon-v1-diff-004-01` | differential | `canonicalization_version`: stream-level hash-sensitivity probe only; not a valid V1 input | §2.3, §9, §10, §14.4 |
| `rec-canon-v1-diff-004-02` | differential | `computer_id`: replace this field only | §3, §4, §10, §14.4 |
| `rec-canon-v1-diff-004-03` | differential | `recovery_operation_id`: replace this field only | §3, §4, §10, §14.4 |
| `rec-canon-v1-diff-004-04` | differential | `expected_runner_id`: replace this field only | §3, §4, §10, §14.4 |
| `rec-canon-v1-diff-004-05` | differential | `expected_source_key_version`: replace this field only | §3, §5, §10, §14.4 |
| `rec-canon-v1-diff-004-06` | differential | `public_key_fingerprint`: replace this field only | §3, §10, §14.4 |
| `rec-canon-v1-diff-004-07` | differential | `operator`: replace this field only | §3, §6, §10, §14.4 |
| `rec-canon-v1-diff-004-08` | differential | `reason`: replace this field only | §3, §6, §10, §14.4 |
| `rec-canon-v1-diff-004-09` | differential | `process_isolation_evidence_ref`: replace this field only | §3, §6, §7, §10, §14.4 |
| `rec-canon-v1-diff-004-10` | differential | `ledger_reconciliation_ref`: replace this field only | §3, §6, §7, §10, §14.4 |

Length-prefix notes: the prefix is fixed-width u64 BE in every version, so "prefix width" boundaries beyond byte-count correctness are not constructible as test data; coverage therefore targets count correctness (bytes vs characters vs UTF-16 units) — pos-003/pos-005 — and the zero-length boundary — pos-004. A prefix count greater than 2^64−1 is unrepresentable by construction and requires no vector.

Correct-digest and lowercase-hex coverage is inherent: every positive vector's `expected_digest_hex` is a full SHA-256 value in the §11 form, and CI enforces the schema shape of every expected field (§14.3).

### 14.7 Authoring and publication procedure

1. SEM authors the vectors in a docs-plus-fixtures revision **after** this spec and the design proposal pass independent review and IDL-OD-07 is approved.
2. Expected values are computed by an independent reference implementation (not by the consuming implementations under test) and cross-checked by at least two independent toolchains (e.g. Python `hashlib` and Rust `sha2`) before publication.
3. Publication = the vector file + manifest + PROVENANCE in one SEM commit; `spec_commit` records it.
4. Runner repositories then perform §12.3. No Runner-authored vector values are ever valid.

## 15. Protocol evolution and compatibility

- **Registry freeze.** Registered versions (§2.3) are immutable after registration. Fixes to a registered version's text may only clarify; they may not change any byte, order, width, or rule of the encoding. Real changes require a new version.
- **Version bump procedure.** Per §2.5: SEM proposal → owner approval (IDL-OD-07-style gate) → new spec text + new vector set published → implementations adopt by explicit pin upgrade. Adoption may be staggered across repositories; nothing requires simultaneous cutover.
- **Cross-version rules.** Digests are never compared across versions (§2.4). Receipts permanently carry their recorded version and are append-only; historical receipts are never rewritten under a new version. An old implementation encountering a new version fails closed — the safe default.
- **Compatibility with the design proposal.** The field order here matches design proposal §5.5; §5.5 is this spec's mirror, not a competing definition (§1.3, C.5). Changes to encoding rules are made here first.
- **Transport independence.** This spec is about byte encoding, not transport. It creates no TLS/HTTPS work and does not touch the SEM 2.0 transport-security deferral (SEM `AGENTS.md` rule 2).
- **Scope stability.** This spec does not turn SEM into an agent tool and does not alter Runner scheduling duties (SEM `AGENTS.md` rule 3): it only fixes the bytes both platforms must agree on so SEM can verify recovery operations.

---

**READY FOR INDEPENDENT REVIEW — Draft only.** This spec is unreviewed; IDL-OD-07 (its approval) is open; the vectors of §14 do not exist; no implementation exists; no cross-platform conformance may be claimed. It does not modify PR #31's approved baseline and must be reviewed as its follow-up.
