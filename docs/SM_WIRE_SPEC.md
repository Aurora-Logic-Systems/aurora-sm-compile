<!-- SPDX-License-Identifier: Apache-2.0 -->
# `.sm` Wire Format Specification, Container Version 1

**Status:** Draft. Open items are listed in section 8.

"MUST" and "MUST NOT" mark requirements. "Unspecified" means this draft does not define the behavior, and implementations should not infer it.

## 1. Overview

A `.sm` file is a single binary container: a fixed 105-byte header followed by an opaque payload. For policy packages, the payload is a version 1 policy encoded as JSON (section 6).

All multi-byte integers are **big-endian**. Fields are contiguous, with no padding or alignment. Digest and signature fields are raw bytes, not hex text.

## 2. Container layout

| Offset (bytes) | Size | Field          | Encoding / value                              |
|---------------:|-----:|----------------|-----------------------------------------------|
| 0              | 4    | Magic          | ASCII `SMPK` (`53 4D 50 4B`)                  |
| 4              | 1    | Format version | Unsigned 8-bit integer, `0x01`                |
| 5              | 32   | Digest         | SHA-256 of the payload                        |
| 37             | 64   | Signature      | Ed25519 signature over the payload            |
| 101            | 4    | Payload length | Unsigned 32-bit integer, big-endian (`n`)     |
| 105            | `n`  | Payload        | Raw bytes                                     |

Total file size MUST be exactly `105 + n`.

The container version (offset 4) and the policy `version` member (section 6) are separate fields.

## 3. Size limits

- `n` MUST NOT exceed the implementation constant `MAX_POLICY_BYTES`. MAX_POLICY_BYTES = 1048576 (section 8).
- A writer MUST refuse to serialize a larger payload.
- A reader MUST reject a larger declared length.
- A zero-length payload is structurally valid in a container. This does not make it a valid policy.

## 4. Digest and signature

### 4.1 Digest

`digest = SHA-256(payload)`

The input is the exact payload bytes. It excludes every header field. The digest alone does not authenticate anything, because anyone can recompute it.

### 4.2 Signature

`signature = Ed25519-Sign(secret_key, payload)`

- The message is the raw payload bytes. It is not the digest, and Ed25519ph prehashing is not used.
- No context string, prefix or domain separator is added.
- The secret key is supplied as a 32-byte seed. The public key is 32 bytes. The signature is 64 bytes.
- Signing is deterministic: the same seed and payload give the same signature.
- The public key is **not** stored in the container. A verifier MUST obtain it separately through a trusted channel.
- Acceptance rules for edge cases (such as non-canonical encodings or small-order points, often described as strict versus permissive verification) are unspecified.

### 4.3 Exact-byte rule

The payload is signed and stored verbatim. Signing and packaging MUST NOT reformat, re-encode or normalize it. A change to whitespace, member order or a trailing newline changes the payload, so the digest and signature must be regenerated.

### 4.4 Coverage

The signature covers **only the payload**. Magic, format version, digest and payload length are not signed. They are constrained by the structural and digest checks, but readers MUST NOT treat header fields as authenticated metadata.

### 4.5 Detached signatures

A payload and its 64-byte signature may also be exchanged without a container. The signature is computed as in section 4.2. The reference CLI writes a detached signature as 128 lowercase hexadecimal characters followed by a line feed.

## 5. Reading a package

### 5.1 Structural checks

A reader MUST reject the file if any check fails. This order matches the reference reader:

1. File size is at least 105 bytes.
2. Magic equals `SMPK`.
3. Format version equals 1.
4. Declared length does not exceed `MAX_POLICY_BYTES`.
5. The number of bytes after offset 105 equals the declared length. This rejects both truncated files and trailing data.

Passing these checks does **not** authenticate the package.

### 5.2 Authentication

6. Compute SHA-256 of the payload and compare it with the digest field.
7. Verify the Ed25519 signature over the payload with the trusted public key.

Both MUST succeed. The reference behavior checks the digest first, then the signature. A consumer MUST NOT parse or act on the payload before both succeed.

## 6. Policy payload

### 6.1 Encoding

A version 1 policy payload is a JSON document. TOML is not a payload encoding. A TOML source template must be converted to JSON **before** hashing and signing.

### 6.2 Known members

This table describes the shapes seen in version 1 examples. It is not a complete schema.

| Member | Observed JSON type | Notes |
|---|---|---|
| `version` | integer | Value `1`. |
| `initial_state` | string | A state name. |
| `transitions` | object: state name to array of state names | A state with no listed successors uses `[]`. |
| `tool_rules` | object: tool name to rule object | Absent from some examples. |
| `tool_rules.<name>.allowed_states` | array of strings | The only rule member shown. |

Minimal example used as a valid policy in the reference tests:

```json
{"version":1,"initial_state":"a","transitions":{"a":["b"],"b":[]}}
```

### 6.3 Validation

By default, the reference signer parses and validates a policy before signing it, and refuses to sign one that fails. It also offers an explicit unvalidated mode that signs arbitrary bytes. **A valid signature therefore does not prove that a payload is a valid policy.** Consumers MUST validate the payload after authentication.

The reference tests expect each of these to be rejected:

| Input | What it shows |
|---|---|
| `not json` | A non-JSON payload is rejected. |
| `{"version":2}` | This document is rejected. It also omits other members, so it does not isolate the cause. |
| `{"version":1,"initial_state":"a","transitions":{"a":["b"],"b":["a"]}}` | Annotated "no terminal": a graph with no terminal state is rejected. In the valid examples, a terminal state has an empty successor array. |

Passing these cases is not sufficient for conformance.

### 6.4 Unspecified schema rules

- Which members are required or optional.
- Handling of unknown members and duplicate keys.
- State and tool name syntax, and length or count limits.
- Whether every referenced state must be a key of `transitions`.
- Reachability rules and the full definition of a terminal state.
- Handling of duplicate or empty arrays, other than `[]` for a terminal state.
- Other members of a tool rule.
- A canonical JSON form (member order, whitespace, string escaping, trailing newline).

## 7. Reference CLI input limits

These are tool limits, not container fields:

- The policy input file is limited to 1,048,576 bytes. This is **not** the definition of `MAX_POLICY_BYTES`.
- In unvalidated mode with detached output only, the container size check in section 3 is not applied. A detached signature therefore does not show that a payload fits in a container.

## 8. Open items before version 1 is final

1. MAX_POLICY_BYTES = 1048576
2. Publish the complete payload schema and validation rules (section 6.4).
3. Choose the Ed25519 verification strictness.
4. Define a canonical JSON encoding, so that independent compilers produce identical bytes from the same source.
5. Publish known-answer test vectors.
