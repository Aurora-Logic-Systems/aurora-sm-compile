<!-- SPDX-License-Identifier: Apache-2.0 -->
# `.sm` Wire Format Specification, wire-spec v0.1.1 (container format 2)

**Status:** Normative for wire-spec v0.1.1. Supersedes container format 1 (the v0.1 draft). Open items are listed in section 15.

"MUST", "MUST NOT", "SHOULD" and "MAY" mark requirements. "Unspecified" means this document does not define the behavior, and implementations MUST NOT infer it.

## 1. Overview

A `.sm` file is a single binary container: a fixed 112-byte header followed by an opaque payload. For policy packages, the payload is a version 1 policy encoded as JSON (section 12).

All multi-byte integers are **big-endian**. Fields are contiguous, with no padding or alignment. Digest and signature fields are raw bytes, not hex text.

### 1.1 Changes from container format 1 (v0.1)

| Topic | Format 1 (v0.1) | Format 2 (wire-spec v0.1.1) |
|---|---|---|
| Header size | 105 bytes | 112 bytes |
| Format byte (offset 4) | `0x01` | `0x02` |
| Spec version, algorithm IDs, reserved | absent | offsets 5 to 11 |
| Payload length position | offset 101 | offset 12 |
| Digest input | payload only | `auth_header \|\| payload` |
| Signature message | payload only | `auth_header \|\| payload` |
| Header authenticated | no | yes, every byte (section 6) |
| Ed25519 acceptance rule | unspecified | strict (section 5.4) |

Format 1 and format 2 are **not** interoperable. A format 2 reader MUST reject a format 1 file, and every known format 1 reader rejects a format 2 file at its offset 4 check (section 11).

## 2. Definitions

| Term | Meaning |
|---|---|
| `P` | The payload bytes, exactly as stored. |
| `n` | `len(P)`, in bytes. |
| `auth_header` | File bytes `[0, 16)`: every header field that precedes the digest. |
| `M` | The authenticated message: `auth_header \|\| P` (byte concatenation, no separator). `len(M) = 16 + n`. |
| pinned key | The 32-byte Ed25519 public key the verifier obtained through a trusted channel before reading the file. |
| `MAX_POLICY_BYTES` | `1_048_576` (`1 << 20`). |

## 3. Container layout

### 3.1 Byte layout

| Offset (dec) | Offset (hex) | Size | Field | Type | Required value | Authenticated by |
|---:|---:|---:|---|---|---|---|
| 0 | `0x00` | 4 | Magic | bytes | ASCII `SMPK` = `53 4D 50 4B` | digest and signature (in `M`) |
| 4 | `0x04` | 1 | Container format | u8 | `0x02` | digest and signature (in `M`) |
| 5 | `0x05` | 1 | Spec version major | u8 | `0x00` | digest and signature (in `M`) |
| 6 | `0x06` | 1 | Spec version minor | u8 | `0x01` | digest and signature (in `M`) |
| 7 | `0x07` | 1 | Spec version patch | u8 | `0x01` | digest and signature (in `M`) |
| 8 | `0x08` | 1 | Hash algorithm ID | u8 | `0x01` = SHA-256 | digest and signature (in `M`) |
| 9 | `0x09` | 1 | Signature algorithm ID | u8 | `0x01` = Ed25519 (PureEdDSA, RFC 8032) | digest and signature (in `M`) |
| 10 | `0x0A` | 2 | Reserved | u16 BE | `0x0000` | digest and signature (in `M`) |
| 12 | `0x0C` | 4 | Payload length `n` | u32 BE | `0 ≤ n ≤ 1_048_576` | digest and signature (in `M`) |
| 16 | `0x10` | 32 | Digest | bytes | `SHA-256(M)` | recomputation equality (section 5.2) |
| 48 | `0x30` | 64 | Signature | bytes | `Ed25519-Sign(seed, M)` = `R (32) \|\| S (32)` | strict verification (section 5.4) |
| 112 | `0x70` | `n` | Payload `P` | bytes | canonical JSON policy (section 12) | digest and signature (in `M`) |

Total file size MUST be exactly `112 + n`. The largest valid file is `112 + 1_048_576 = 1_048_688` bytes.

The first 16 bytes of every valid format 2 file are therefore fixed except for the last 4:

```text
53 4D 50 4B  02  00 01 01  01  01  00 00  nn nn nn nn
 S  M  P  K  fmt  0. 1. 1  sha  ed  rsvd   n (u32 BE)
```

### 3.2 Reference constants

These are the normative values. Implementations SHOULD use these names.

```rust
pub const MAGIC: [u8; 4] = *b"SMPK";
pub const FORMAT_VERSION: u8 = 2;
pub const SPEC_VERSION: [u8; 3] = [0, 1, 1];
pub const HASH_ALG_SHA256: u8 = 0x01;
pub const SIG_ALG_ED25519: u8 = 0x01;
pub const RESERVED: [u8; 2] = [0x00, 0x00];

pub const OFF_MAGIC: usize = 0;
pub const OFF_FORMAT: usize = 4;
pub const OFF_SPEC_VERSION: usize = 5;
pub const OFF_HASH_ALG: usize = 8;
pub const OFF_SIG_ALG: usize = 9;
pub const OFF_RESERVED: usize = 10;
pub const OFF_PAYLOAD_LEN: usize = 12;
pub const OFF_DIGEST: usize = 16;
pub const OFF_SIGNATURE: usize = 48;
pub const OFF_PAYLOAD: usize = 112;

pub const AUTH_HEADER_LEN: usize = 16;
pub const DIGEST_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;
pub const PUBLIC_KEY_LEN: usize = 32;
pub const SEED_LEN: usize = 32;
pub const HEADER_LEN: usize = AUTH_HEADER_LEN + DIGEST_LEN + SIGNATURE_LEN; // 112

pub const MAX_POLICY_BYTES: usize = 1 << 20; // 1_048_576
pub const MAX_PACKAGE_BYTES: usize = HEADER_LEN + MAX_POLICY_BYTES; // 1_048_688

const _: () = assert!(HEADER_LEN == 112);
const _: () = assert!(OFF_PAYLOAD == HEADER_LEN);
const _: () = assert!(MAX_POLICY_BYTES <= u32::MAX as usize);
```

### 3.3 Field rules

- **Container format** and **spec version** are exact-match fields. A reader MUST reject any value other than `0x02` and `00 01 01`. There is no "compatible minor version" rule.
- **Algorithm IDs** are exact-match fields. They exist so that a future format can name other algorithms. They do **not** provide runtime algorithm negotiation: a v0.1.1 reader MUST reject every value other than `0x01`, and MUST NOT select an algorithm from the file.
- **Reserved** MUST be written as `0x0000` and MUST be rejected if non-zero.
- The container format (offset 4) and the policy `version` member (section 12) are separate fields.

## 4. Size limits

- `n` MUST NOT exceed `MAX_POLICY_BYTES` (1,048,576).
- A writer MUST refuse to serialize a larger payload.
- A reader MUST reject a larger declared length **before** allocating or reading the payload.
- A reader MUST NOT read more than `MAX_PACKAGE_BYTES + 1` bytes from its source. The extra byte exists only to detect trailing data.
- A zero-length payload is structurally valid in a container. This does not make it a valid policy; it fails JSON parsing after authentication.

## 5. Digest and signature

### 5.1 The authenticated message

```text
auth_header = file[0..16]            (magic, format, spec version, hash ID, signature ID, reserved, n)
M           = auth_header || P       (16 + n bytes, no separator, no length prefix beyond the n inside auth_header)
```

The digest field and the signature field are outputs of the computation, so they are not part of `M`. Section 6 shows that they are still covered.

Because every `auth_header` byte except `n` is a constant, `auth_header` is fully determined by `n`. A verifier that holds only `P` can rebuild it (section 9).

### 5.2 Digest

`digest = SHA-256(M)` (FIPS 180-4).

A reader MUST recompute `SHA-256(M)` from the bytes it read and compare all 32 bytes with the digest field. The digest is not secret, so constant-time comparison is not required. The digest alone authenticates nothing, because anyone can recompute it. It is an integrity check and the package fingerprint (section 10).

### 5.3 Signature

`signature = Ed25519-Sign(seed, M)`

- PureEdDSA as in RFC 8032 section 5.1. The message is `M` itself: not the digest, no Ed25519ph prehashing, no Ed25519ctx context string.
- The signer's secret key is a 32-byte seed. The public key is 32 bytes. The signature is 64 bytes, `R || S`.
- Signing is deterministic: the same seed and `M` give the same signature, so the same seed and payload give a byte-identical file.
- Domain separation comes from `M` itself, which always begins with `SMPK 02`. A container signature therefore cannot be confused with an actuation token signature, whose message begins with `SOV_ACT_V01:`. Implementations MUST still use separate keys for policy signing and token signing.
- The public key is **not** stored in the container or the payload. A verifier MUST obtain it through a trusted channel before reading the file and MUST NOT accept a key from the file, the payload or any unauthenticated source.

### 5.4 Verification strictness

Verification MUST be strict. A signature is accepted only if all of the following hold:

1. The pinned key is a canonical encoding of a curve point and is not of small order. This is checked once, when the verifier is constructed, and failure is `InvalidPublicKey`.
2. `S < L` (the group order). A non-canonical `S` is rejected.
3. `R` is a canonical encoding of a point that is not of small order.
4. The cofactorless equation `[S]B = R + [k]A` holds, with `k = SHA-512(R || A || M) mod L`.

This is exactly the behavior of `ed25519_dalek::VerifyingKey::verify_strict` in ed25519-dalek 2.x, which both reference implementations MUST use. A plain `verify` call MUST NOT be used.

### 5.5 Exact-byte rule

The payload is signed and stored verbatim. Signing and packaging MUST NOT reformat, re-encode or normalize it. A change to whitespace, member order or a trailing newline changes `M`, so the digest and signature must be regenerated.

## 6. Coverage

Every bit of a format 2 file is bound by at least one check that runs **before** the payload is parsed. A change to any single bit, a truncation at any length, or any trailing byte causes rejection.

| Bytes | Field | A modification is rejected by |
|---|---|---|
| 0 to 3 | Magic | Structural check `BadMagic`; also in `M` |
| 4 | Container format | Structural check `UnsupportedVersion`; also in `M` |
| 5 to 7 | Spec version | Structural check `UnsupportedSpecVersion`; also in `M` |
| 8 | Hash algorithm ID | Structural check `UnsupportedHashAlgorithm`; also in `M` |
| 9 | Signature algorithm ID | Structural check `UnsupportedSignatureAlgorithm`; also in `M` |
| 10 to 11 | Reserved | Structural check `ReservedNonZero`; also in `M` |
| 12 to 15 | Payload length | `PayloadTooLarge` or `LengthMismatch`; also in `M` |
| 16 to 47 | Digest | `DigestMismatch` (no longer equals `SHA-256(M)`) |
| 48 to 111 | Signature | `BadSignature` (strict verification of `M`) |
| 112 onward | Payload | `DigestMismatch` first, `BadSignature` if the digest were also forged |
| past `112 + n` | Trailing data | `LengthMismatch` |

The structural checks give early, specific errors. The cryptographic checks are what make the coverage hold against an attacker who rewrites header fields to other values that pass the structural checks in a future format: every header byte is inside `M`, so changing it invalidates the signature even if the structural checks were relaxed.

The known-answer file in section 14 was checked exhaustively: all 1,424 single-bit flips of its 178 bytes are rejected, as are all 178 truncations and appended bytes.

## 7. Reading a package

### 7.1 Procedure

A reader MUST perform these steps in this order and MUST stop at the first failure. On failure it MUST return no payload, no partial policy and no default state.

| Step | Check | Error |
|---:|---|---|
| 0 | Before reading: the pinned key decodes and is not of small order. | `InvalidPublicKey` |
| 1 | At least 112 bytes are available. | `FileTooShort` |
| 2 | Bytes 0 to 3 equal `SMPK`. | `BadMagic` |
| 3 | Byte 4 equals `0x02`. | `UnsupportedVersion(byte)` |
| 4 | Bytes 5 to 7 equal `00 01 01`. | `UnsupportedSpecVersion([u8; 3])` |
| 5 | Byte 8 equals `0x01`. | `UnsupportedHashAlgorithm(byte)` |
| 6 | Byte 9 equals `0x01`. | `UnsupportedSignatureAlgorithm(byte)` |
| 7 | Bytes 10 to 11 equal `00 00`. | `ReservedNonZero` |
| 8 | `n = u32::from_be_bytes(bytes 12..16)` and `n ≤ 1_048_576`. Checked before allocating. | `PayloadTooLarge { len }` |
| 9 | Exactly `n` bytes follow offset 112: read at most `n + 1` and require exactly `n`. Rejects truncation and trailing data. | `LengthMismatch { declared }` |
| 10 | `SHA-256(bytes[0..16] \|\| P)` equals bytes 16 to 47. | `DigestMismatch` |
| 11 | `verify_strict(pinned_key, bytes[0..16] \|\| P, bytes[48..112])` succeeds. | `BadSignature` |
| 12 | Only now: hand `P` to the JSON policy parser and validator (section 12). | parser errors |

Steps 1 to 9 do **not** authenticate the package. A consumer MUST NOT parse, log the contents of, or act on `P` before steps 10 and 11 both succeed. I/O failures while reading are errors in their own right and are never treated as end of file.

### 7.2 Stream readers

A reader that consumes a `std::io::Read` MUST read exactly 112 header bytes first, run steps 1 to 8, and then read with a limit of `n + 1` bytes. It MUST NOT read the source to its end without a limit.

## 8. Writing a package

A writer MUST:

1. Produce the final payload bytes `P` (for the compiler, the canonical JSON of a validated policy).
2. Refuse if `n > MAX_POLICY_BYTES`.
3. Build `auth_header` from the constants in section 3.2 and `n` as u32 big-endian.
4. Compute `M = auth_header || P`, `digest = SHA-256(M)` and `signature = Ed25519-Sign(seed, M)`.
5. Emit `auth_header || digest || signature || P`, and nothing after it.

The writer MUST NOT emit format 1 files. Given the same seed and payload, output MUST be byte-identical across runs and platforms.

## 9. Detached signatures

A payload and its 64-byte signature may be exchanged without a container. The signature is the same value as in the container: `Ed25519-Sign(seed, M)` with `M = auth_header(n) || P`, where `auth_header(n)` is rebuilt from the constants in section 3.2 and `n = len(P)`.

- A detached verifier MUST rebuild `auth_header(n)` and verify over `M`. It MUST NOT verify over `P` alone. A format 1 detached signature, which covers `P` alone, therefore fails.
- A detached payload MUST satisfy `n ≤ MAX_POLICY_BYTES`, because `n` must fit the header it is signed under.
- The reference CLI writes a detached signature as 128 lowercase hexadecimal characters followed by a line feed.
- A detached signature and the container built from the same seed and payload carry identical signature bytes, so either can be converted to the other without the seed.

## 10. Package fingerprint

The **package fingerprint** is the 32-byte digest field, `SHA-256(M)`. Components that need to name an authenticated policy (for example the 32-byte policy field of a `SOV_ACT_V01` actuation token, or an operator-pinned expected digest) MUST use the package fingerprint, computed from verified bytes, and MUST NOT use `SHA-256(P)`. Using the same value everywhere means a token minted for one package format can never match a policy loaded under another.

## 11. Versioning and downgrade

- A v0.1.1 reader accepts only container format `0x02` with spec version `00 01 01`. It MUST NOT fall back to format 1 parsing for any input.
- Every known format 1 reader checks offset 4 for `0x01`, so it rejects format 2 files with an unsupported-version error. No format 1 reader can misread a format 2 file as valid.
- A format 1 signature cannot be moved into a format 2 container: it signs `P`, and a format 2 reader verifies `M`.
- A future format MUST change byte 4, and SHOULD change the spec version bytes as well.

## 12. Policy payload

### 12.1 Encoding

A version 1 policy payload is a JSON document encoded as UTF-8. TOML is not a payload encoding. A TOML source must be converted to JSON **before** hashing and signing. The compiler emits a canonical JSON form; the rules of that form are not yet published (section 15), and v0.1.1 readers do not enforce it.

### 12.2 Known members

This table describes the shapes seen in version 1 examples. It is not a complete schema.

| Member | Observed JSON type | Notes |
|---|---|---|
| `version` | integer | Value `1`. |
| `initial_state` | string | A state name. |
| `transitions` | object: state name to array of state names | A state with no listed successors uses `[]`. |
| `tool_rules` | object: tool name to rule object | Absent from some examples. |
| `tool_rules.<name>.allowed_states` | array of strings | The only rule member shown in the minimal examples. |

Minimal example used as a valid policy in the reference tests and in section 14:

```json
{"version":1,"initial_state":"a","transitions":{"a":["b"],"b":[]}}
```

### 12.3 Validation

A signer SHOULD parse and validate a policy before signing it, and refuse to sign one that fails. A reference tool may also offer an explicit unvalidated mode that signs arbitrary bytes. **A valid signature therefore does not prove that a payload is a valid policy.** Consumers MUST validate the payload after authentication and MUST fail closed on any validation error.

The reference tests expect each of these to be rejected:

| Input | What it shows |
|---|---|
| `not json` | A non-JSON payload is rejected. |
| `{"version":2}` | This document is rejected. It also omits other members, so it does not isolate the cause. |
| `{"version":1,"initial_state":"a","transitions":{"a":["b"],"b":["a"]}}` | A graph with no terminal state is rejected. In the valid examples, a terminal state has an empty successor array. |

Passing these cases is not sufficient for conformance.

### 12.4 Unspecified schema rules

- Which members are required or optional.
- Handling of unknown members and duplicate keys.
- State and tool name syntax, and length or count limits.
- Whether every referenced state must be a key of `transitions`.
- Reachability rules and the full definition of a terminal state.
- Handling of duplicate or empty arrays, other than `[]` for a terminal state.
- Other members of a tool rule.
- The canonical JSON form (member order, whitespace, string escaping, number format, trailing newline).

## 13. Reference CLI input limits

These are tool limits, not container fields:

- The policy input file is limited to 1,048,576 bytes. This is a tool limit and is **not** the definition of `MAX_POLICY_BYTES`, although the values are equal.
- A package input file is limited to `MAX_PACKAGE_BYTES` (1,048,688) bytes, read with one extra byte to detect oversize input.
- Detached output in unvalidated mode still applies the size limit in section 4, because the signature covers `n` (section 9).

## 14. Known-answer vectors

All values are lowercase hexadecimal. The seed `07` repeated 32 times is a **test-only** key; it is public and MUST NOT be used for real packages.

### 14.1 Key

| Item | Value |
|---|---|
| Seed | `0707070707070707070707070707070707070707070707070707070707070707` |
| Public key | `ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c` |

### 14.2 Vector A: minimal policy (`n` = 66)

| Item | Value |
|---|---|
| Payload (ASCII) | `{"version":1,"initial_state":"a","transitions":{"a":["b"],"b":[]}}` |
| Payload | `7b2276657273696f6e223a312c22696e697469616c5f7374617465223a2261222c227472616e736974696f6e73223a7b2261223a5b2262225d2c2262223a5b5d7d7d` |
| `auth_header` | `534d504b020001010101000000000042` |
| Digest `SHA-256(M)` | `fedea435008ee8277df1866b297aff29f927a725934f9bdc9ad27a3bffcfa3cb` |
| Signature | `1b148f55dcfaa62a29d4a111112248d015389b283bc3bf6e3e935e72c2b9d1ddc9f87bc17f05f849812c5153570c7b9bed909d3a0e891ec188cfd63e22c6cb02` |
| File length | 178 |
| SHA-256 of the whole file | `6dde75ef3157c4dcdcf77acbe6a80253ff46e8a5b435d2568351d158ea05af43` |
| `SHA-256(P)` (format 1 digest, for contrast only) | `3160a8a78251ecb81137ed03c152e762be79b17393fd0cce9eec2ec768d518b6` |

Complete file:

```text
534d504b020001010101000000000042fedea435008ee8277df1866b297aff29
f927a725934f9bdc9ad27a3bffcfa3cb1b148f55dcfaa62a29d4a111112248d0
15389b283bc3bf6e3e935e72c2b9d1ddc9f87bc17f05f849812c5153570c7b9b
ed909d3a0e891ec188cfd63e22c6cb027b2276657273696f6e223a312c22696e
697469616c5f7374617465223a2261222c227472616e736974696f6e73223a7b
2261223a5b2262225d2c2262223a5b5d7d7d
```

### 14.3 Vector B: empty payload (`n` = 0)

Structurally valid and authentic; rejected afterwards by the policy parser.

| Item | Value |
|---|---|
| `auth_header` | `534d504b020001010101000000000000` |
| Digest | `d723d310d731acfb2a9a64d382c5795c59d89aa7886ac2a5306ea86771f57b7d` |
| Signature | `09c9748f5622fb8d23379af4c581b0d0f57806b8fcd1ee538163128cc9b1cc8a4481dfe9c3ab26ff4c2dd0c01c00179e60e2e216a05b06307ed94e8b8bfdf306` |
| File length | 112 |
| SHA-256 of the whole file | `9db12f18ff3a16c1ba32450937badcb3b87f9aa44b030316ffba8ef80a735e6f` |

### 14.4 Negative vectors (derived from vector A)

| Mutation | Expected error |
|---|---|
| Any truncation to 0 to 111 bytes | `FileTooShort` |
| Any truncation to 112 to 177 bytes | `LengthMismatch` |
| Append one byte (`00`, `0a` or `ff`) | `LengthMismatch` |
| Byte 0 `53` becomes `54` | `BadMagic` |
| Byte 4 `02` becomes `01` | `UnsupportedVersion(1)` |
| Byte 7 `01` becomes `00` | `UnsupportedSpecVersion([0, 1, 0])` |
| Byte 8 becomes `02` | `UnsupportedHashAlgorithm(2)` |
| Byte 9 becomes `02` | `UnsupportedSignatureAlgorithm(2)` |
| Byte 11 becomes `01` | `ReservedNonZero` |
| Bytes 12 to 15 become `00 10 00 01` (1,048,577) | `PayloadTooLarge` |
| Bytes 12 to 15 become `00 00 00 41` (65) | `LengthMismatch` |
| Flip any bit in bytes 16 to 47 | `DigestMismatch` |
| Flip any bit in bytes 48 to 111 | `BadSignature` |
| Flip any bit in bytes 112 to 177 | `DigestMismatch` |
| Replace bytes 48 to 111 with the format 1 signature `Ed25519-Sign(seed, P)` | `BadSignature` |
| Verify vector A with the public key of seed `09` repeated 32 times | `BadSignature` |
| Format 1 file of the same payload (105-byte header, byte 4 = `01`) | `UnsupportedVersion(1)` |

## 15. Open items

1. Publish the canonical JSON encoding used by the compiler, so that independent compilers produce identical bytes from the same source. Decide whether readers will enforce it in a later format.
2. Publish the complete payload schema and validation rules (section 12.4).
3. Key rotation: v0.1.1 has no key identifier. A verifier pins exactly one key. A key identifier, if needed, requires a new container format.

Closed in v0.1.1: the value of `MAX_POLICY_BYTES` (section 2), Ed25519 verification strictness (section 5.4), header authentication (section 6) and known-answer vectors (section 14).
