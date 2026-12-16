# Milestone 2 unification audit: shared `package.rs` for wire-spec v0.1.1

Scope: every struct, constant, error variant and behavior that differs between the `aurora-sm-compile` container code and the `naked_harness` (Azimuth) package code, and what each must become so that one shared, dependency-free `package.rs` can serve both crates. Target format: `SM_WIRE_SPEC.md` in this folder (container format 2, 112-byte header).

## 1. What was actually uploaded

The uploads are flat, so the repository of each file was inferred from its contents.

| Uploaded file | Repository and path (inferred) | Evidence |
|---|---|---|
| `SM_WIRE_SPEC.md` | `aurora-sm-compile/docs/SM_WIRE_SPEC.md` | Container format 1 draft, Apache-2.0 SPDX header. |
| `container.rs` | `aurora-sm-compile/src/container.rs` | `use crate::policy::Policy` with `from_toml` and `to_canonical_json`; `VerifiedPackage`. |
| `error.rs` | `aurora-sm-compile/src/error.rs` | `Error` enum with `Diagnostic`, `Position`, `crate::MAX_INPUT_BYTES`. |
| `lib.rs` | `naked_harness/src/lib.rs` | Declares `security`, `state`, `interceptor`, `token`; exports `HarnessError`, `PackageVerifier`. |
| `policy.rs` | `naked_harness/src/policy/mod.rs` (4 lines) | `pub mod ast; pub mod parser; pub use ast::Policy;`. **This is not aurora's `src/policy.rs`.** |
| `parser.rs` | `naked_harness/src/policy/parser.rs` | `HarnessError`, `PackageVerifier`, `parse_verified`. |
| `ast.rs` | `naked_harness/src/policy/ast.rs` | serde policy schema, `SUPPORTED_VERSION`. |
| `packager.rs` | `naked_harness/src/bin/packager.rs` | `use naked_harness::...`; `SignedPackage`, `PackageSigner`, CLI. |
| `main.rs` | `naked_harness/src/bin/harness-runner` main (exact path not visible) | `harness-runner` usage text; `unpack_package`. |
| `sm_actuator.rs` | `naked_harness/src/bin/sm_actuator.rs` | `sm-actuator` usage text; `package_digest`. |
| `state.rs`, `interceptor.rs`, `token.rs` | `naked_harness/src/` | Module names in `lib.rs`. |

`naked_harness` is the crate this project calls Azimuth: its visible files hold 148 `#[test]` functions (ast 15, parser 17, state 18, interceptor 17, token 13, packager 18, harness-runner 28, sm-actuator 22). That leaves 13 of the stated 161 tests in files that were not uploaded, most likely `security.rs` and `error.rs`.

### 1.1 Missing files (please upload)

| File | Why it is needed for Milestone 2 |
|---|---|
| `naked_harness/src/security.rs` | Defines `PackageVerifier` (`new`, `verify`, `verify_signature`, `digest`) and `DIGEST_LENGTH`. Every activation path calls it. Without it I cannot tell whether it uses `verify` or `verify_strict`, whether it compares the digest before the signature, or what its 13-or-so tests assert. |
| `naked_harness/src/error.rs` | Defines `HarnessError`. Visible variants are listed in section 4, but the full set, its `Display` text and its `From` impls are not visible. |
| `aurora-sm-compile/src/policy.rs` | Defines `Policy::from_toml`, `to_canonical_json` and `from_json`. Needed to publish the canonical JSON form (spec open item 1). |
| `aurora-sm-compile/src/lib.rs` | `error.rs` refers to `crate::MAX_INPUT_BYTES`, `crate::SEED_LEN`, `crate::HEADER_LEN`, so `lib.rs` re-exports container constants. Its public API must survive Milestone 2. |
| Both `Cargo.toml` files | To confirm the exact `ed25519-dalek` and `sha2` versions, which must match for a shared module. |
| `aurora-sm-compile` tests (43) | None of the 43 tests is in the uploaded files, so I cannot list which of them encode the format 1 layout. |

I did not guess the contents of any missing file. Everything below about them is marked "not visible".

### 1.2 Correction to the task framing

`naked_harness/src/policy/parser.rs` does **not** parse the container. It owns `MAX_POLICY_BYTES` and `parse_verified` (verify, then JSON parse). The format 1 header is parsed in four other places, listed in section 2.

## 2. Every place the format 1 layout is encoded

| # | Location | Role | Reads or writes | Notes |
|---:|---|---|---|---|
| 1 | `aurora-sm-compile/src/container.rs` `compile`, `read_package_from` | Library writer and stream reader | both | Streams with `Read::take`; validates the policy after authentication. |
| 2 | `naked_harness/src/bin/packager.rs` `SignedPackage::{to_bytes, from_bytes}`, `PackageSigner::sign_raw` | CLI writer and slice reader | both | `from_bytes` is structural only; authentication is a separate `verify` call. |
| 3 | `naked_harness` harness-runner `unpack_package`, `load_harness` | Runtime reader | read | Own copies of `PKG_MAGIC`, `PKG_VERSION`, `PKG_HEADER_LEN`, and a private `Package` struct. |
| 4 | `naked_harness/src/bin/sm_actuator.rs` `package_digest` | Fingerprint reader | read | Own copies of the constants. Checks framing, then returns `SHA-256(payload)` without checking the signature (documented). Does **not** check `declared ≤ MAX_POLICY_BYTES`; it relies on the file read cap instead. |
| 5 | Test builders: harness-runner `build_package`, sm-actuator `package_digest_matches_policy_bytes_and_rejects_bad_framing` | Fixtures | write | Hand-build format 1 bytes "independent of sm-packager". |

All four readers agree on: big-endian u32 length at offset 101, exact-length rule (rejects truncation and trailing bytes), magic check, version byte `0x01` at offset 4, and empty payload accepted structurally. They disagree on the items in sections 3 to 6.

## 3. Constants

| Constant | aurora `container.rs` | packager.rs | harness-runner | sm-actuator | parser.rs / security.rs | v0.1.1 shared value |
|---|---|---|---|---|---|---|
| Magic | `MAGIC: [u8; 4] = *b"SMPK"` | `MAGIC` (same) | `PKG_MAGIC` (private) | `PKG_MAGIC` (private) | none | `MAGIC = *b"SMPK"` |
| Format version | `FORMAT_VERSION: u8 = 1` | `FORMAT_VERSION: u8 = 1` | `PKG_VERSION = 1` | `PKG_VERSION = 1` | none | `FORMAT_VERSION = 2` |
| Spec version | none | none | none | none | none | `SPEC_VERSION = [0, 1, 1]` (new) |
| Algorithm IDs | none | none | none | none | none | `HASH_ALG_SHA256 = 1`, `SIG_ALG_ED25519 = 1` (new) |
| Header length | `HEADER_LEN = 105` (literal) | `HEADER_LEN = 4 + 1 + DIGEST_LENGTH + SIGNATURE_LENGTH + 4` | `PKG_HEADER_LEN = 4 + 1 + 32 + 64 + 4` | same as runner | none | `AUTH_HEADER_LEN = 16`, `HEADER_LEN = 112` |
| Length offset | implicit (split_at) | `5 + DIGEST_LENGTH + SIGNATURE_LENGTH` | `101` literal | `PKG_HEADER_LEN - 4` | none | `OFF_PAYLOAD_LEN = 12` |
| Digest offset | implicit | `5` | `5` literal | none | none | `OFF_DIGEST = 16` |
| Signature offset | implicit | `5 + DIGEST_LENGTH` | `37` literal | none | none | `OFF_SIGNATURE = 48` |
| `MAX_POLICY_BYTES` | `usize = 1_048_576` | imported from parser.rs | imported from parser.rs | none (uses `MAX_PACKAGE_BYTES`) | `usize = 1 << 20` | `1 << 20` (same value; one definition) |
| Max package read | `n + 1` after header (stream) | none (slice in) | `MAX_POLICY_BYTES + PKG_HEADER_LEN` | `MAX_PACKAGE_BYTES: u64 = (1 << 20) + 105` (literal 105) | none | `MAX_PACKAGE_BYTES = 1_048_688` |
| Digest length | via `Sha256` | `DIGEST_LENGTH` from security.rs | `32` literal | `32` literal | `DIGEST_LENGTH` (not visible) | `DIGEST_LEN = 32` |
| Seed length | `SEED_LEN = 32` | `SECRET_KEY_LENGTH` (dalek) | none | none | none | `SEED_LEN = 32` |
| Public key length | `[u8; 32]` argument | `PUBLIC_KEY_LENGTH` (dalek) | none | none | not visible | `PUBLIC_KEY_LEN = 32` |
| Signature length | via dalek | `SIGNATURE_LENGTH` (dalek) | `64` literal | none | none | `SIGNATURE_LEN = 64` |
| TOML input cap | `MAX_INPUT_BYTES` (value not visible) | `CLI_MAX_INPUT = 1 << 20` | none | none | none | stays crate-local (tool limit, not wire) |

The `sm-actuator` literal `105` and the harness-runner literal offsets `5`, `37`, `101` must all go. In Milestone 2 every one of them should import from `package.rs`.

## 4. Error variants

### 4.1 Mapping table

| Condition (spec section 7) | aurora `Error` today | naked_harness today | Proposed `package::PackageError` |
|---|---|---|---|
| Pinned key not a valid point | `InvalidPublicKey` | `PackageVerifier::new` error (variant not visible) | `InvalidPublicKey` |
| Seed not 32 bytes | `SeedLength { len }` | `CryptographicFailure(String)` | `SeedLength { len }` |
| Fewer than header bytes | `FileTooShort` | `InvalidPayload("package is N bytes, shorter than...")` | `FileTooShort { len }` |
| Bad magic | `BadMagic` | `InvalidPayload("bad package magic")` | `BadMagic` |
| Format byte | `UnsupportedVersion(u8)` | `InvalidPayload("unsupported package format version...")` | `UnsupportedVersion(u8)` |
| Spec version | none | none | `UnsupportedSpecVersion([u8; 3])` (new) |
| Hash algorithm ID | none | none | `UnsupportedHashAlgorithm(u8)` (new) |
| Signature algorithm ID | none | none | `UnsupportedSignatureAlgorithm(u8)` (new) |
| Reserved non-zero | none | none | `ReservedNonZero` (new) |
| Declared length too large | `PayloadTooLarge { len: u64 }` | `InvalidPayload("declared payload ... exceeds ...")` | `PayloadTooLarge { len: u64 }` |
| Truncated or trailing | `LengthMismatch { declared: u32 }` | `InvalidPayload("payload length mismatch ...")` | `LengthMismatch { declared: u32 }` |
| Digest mismatch | `DigestMismatch` | `SignatureMismatch` | `DigestMismatch` |
| Signature invalid | `BadSignature` | `SignatureMismatch` | `BadSignature` |
| I/O while reading | `Io(std::io::Error)` | not applicable (slice input) | `Io(std::io::ErrorKind)` |

### 4.2 How each crate keeps its existing errors

- **aurora:** `Error` is `#[non_exhaustive]`, so adding `UnsupportedSpecVersion`, `UnsupportedHashAlgorithm`, `UnsupportedSignatureAlgorithm` and `ReservedNonZero` is not a breaking change. `impl From<PackageError> for Error` maps one to one. `FileTooShort` gains no field in aurora's own enum, to keep its `Display` text.
- **naked_harness:** `impl From<PackageError> for HarnessError` maps every structural error to `InvalidPayload(String)` and **both** `DigestMismatch` and `BadSignature` to `SignatureMismatch`. This is required, not cosmetic: `packager.rs` `tampering_is_detected` asserts that a flipped digest gives `SignatureMismatch`, and harness-runner `package_contents_are_authenticated_before_activation` asserts the same for a flipped payload and a pinned wrong digest. Seed errors stay `CryptographicFailure`.
- `PackageError` should derive `Debug, Clone, PartialEq, Eq` so that naked_harness tests can keep using `assert_eq!`. That is why the I/O variant carries `std::io::ErrorKind` (which is `Eq`) instead of `std::io::Error`; aurora maps it back to its existing `Error::Io`.

## 5. Structs and functions

| Concept | aurora | naked_harness | Difference to resolve |
|---|---|---|---|
| Authenticated result | `VerifiedPackage { payload, policy }`, private fields, only constructed after digest, signature and policy validation | none; `parse_verified` returns `Policy`, `Harness::activate` verifies again | Shared module should return an opaque `AuthenticatedPayload` (private field, no public constructor) that each crate then parses with its own policy type. aurora keeps `VerifiedPackage` as a wrapper. |
| Unauthenticated parsed container | none (single pass) | `SignedPackage { pub payload, pub signature, pub digest }` and harness-runner `Package { payload, signature, digest }` | v0.1.1 adds only `n` to the header, and `n` is implied by `payload.len()`, so `SignedPackage` keeps the same three fields. harness-runner `Package` is deleted in favour of it. |
| Writer | free fn `compile(source, seed)`: TOML to canonical JSON, sign, frame | `PackageSigner::from_seed`, `sign_policy`, `sign_raw`, `SignedPackage::to_bytes` | Shared `encode(payload, seed) -> Result<Vec<u8>, PackageError>`; both front ends call it. |
| Verifier | `read_package_from(reader, &[u8; 32])` builds `VerifyingKey` per call | `PackageVerifier::new(key)` then `verify(payload, sig, digest)` (not visible) | Shared `PinnedKey::new(&[u8; 32])` checks the key once (spec step 0). `PackageVerifier` wraps it. |
| Fingerprint | none | `PackageVerifier::digest(payload)` = `SHA-256(payload)`; stored as `Harness::policy_digest()`; put into token `policy` field; `sm-actuator --package` recomputes it | Becomes `SHA-256(auth_header(n) \|\| payload)`, the container digest field (spec section 10). |
| Detached verify | none | `verify_signature(payload, sig)`; harness-runner `--policy --signature` path | Rebuild `auth_header(len)` and verify over `M` (spec section 9). |

## 6. Behavioral differences

| Behavior | aurora | naked_harness | v0.1.1 requirement |
|---|---|---|---|
| Ed25519 acceptance | `verify_strict` | `token.rs` uses `verify_strict`; `PackageVerifier` not visible | `verify_strict` everywhere (spec 5.4). |
| Input model | `std::io::Read`, bounded `take` | whole slice, file read capped at `MAX + 105` | Shared code exposes both `decode(&[u8])` and `decode_from<R: Read>`; the slice path is the core. |
| Policy validation after auth | inside `read_package_from` | separate `parse` call | Stays crate-local; `package.rs` is payload-agnostic. |
| Digest pinning | none | harness-runner `--digest` overrides the embedded digest | `--digest` now means "expected package fingerprint" (`SHA-256(M)`). Help text must change. |
| Declared length cap in fingerprint reader | n/a | `sm-actuator` skips it | Shared `decode` always applies it. |
| Double verification | single pass | `parse_verified` then `Harness::activate` both verify | Harmless; keep unless you want the cost back. |

## 7. Dependencies

Both crates already depend on `ed25519-dalek` (2.x API: `SigningKey`, `verify_strict`) and `sha2`. naked_harness also uses `serde`, `serde_json`, `bytes` and `thiserror`. "Zero-dependency" for `package.rs` is therefore taken to mean: **no crate that is not already in both `Cargo.toml` files**, and nothing beyond `std`, `ed25519-dalek` and `sha2` inside `package.rs` (no serde, no thiserror, no bytes). A literally `std`-only module would need hand-written SHA-256 and Ed25519, which I recommend against. Versions must be confirmed once the `Cargo.toml` files are uploaded.

How to share one file between two repositories without a new crate: vendor an identical `src/package.rs` into both, and make both test suites run the section 14 known-answer vectors. Any divergence that changes bytes then fails both suites. A small internal path or git crate is the alternative if both repositories end up in one workspace.

## 8. Proposed `package.rs` surface (signatures only; code is Milestone 2)

```rust
// std + ed25519-dalek + sha2 only. No panics on any input.
pub const MAGIC: [u8; 4];            // and every constant in SM_WIRE_SPEC.md section 3.2
pub enum PackageError { /* section 4.1 */ }
pub struct PinnedKey(/* ed25519_dalek::VerifyingKey */);
impl PinnedKey { pub fn new(bytes: &[u8; 32]) -> Result<Self, PackageError>; }
pub fn auth_header(n: u32) -> [u8; AUTH_HEADER_LEN];
pub fn fingerprint(payload: &[u8]) -> Result<[u8; DIGEST_LEN], PackageError>;   // SHA-256(M)
pub fn sign(payload: &[u8], seed: &[u8; SEED_LEN]) -> Result<[u8; SIGNATURE_LEN], PackageError>;
pub fn encode(payload: &[u8], seed: &[u8; SEED_LEN]) -> Result<Vec<u8>, PackageError>;
pub struct Unverified<'a> { /* payload, digest, signature borrowed from input */ }
pub fn parse_structure(bytes: &[u8]) -> Result<Unverified<'_>, PackageError>;   // steps 1-9
pub struct AuthenticatedPayload { /* private */ }
impl Unverified<'_> { pub fn authenticate(&self, key: &PinnedKey) -> Result<AuthenticatedPayload, PackageError>; } // steps 10-11
pub fn decode(bytes: &[u8], key: &PinnedKey) -> Result<AuthenticatedPayload, PackageError>;
pub fn decode_from<R: std::io::Read>(r: R, key: &PinnedKey) -> Result<AuthenticatedPayload, PackageError>;
pub fn verify_detached(payload: &[u8], sig: &[u8; SIGNATURE_LEN], key: &PinnedKey) -> Result<AuthenticatedPayload, PackageError>;
```

## 9. Existing tests that encode the format 1 rule

Moving to v0.1.1 changes the signed message, so any test that signs the bare payload or hard-codes a format 1 offset cannot pass unchanged. The table lists every such test in the uploaded files and the smallest edit that keeps its name and intent. Test counts do not change.

| File | Test or helper | Format 1 dependency | Edit in Milestone 2 |
|---|---|---|---|
| state.rs | helper `fx()` | `sk.sign(PAYLOAD)`, `PackageVerifier::digest(PAYLOAD)` | Sign with `package::sign`; digest with `package::fingerprint`. Fixes all 18 state tests. |
| state.rs | `valid_activation` | asserts `policy_digest() == SHA-256(PAYLOAD)` | Compare to `package::fingerprint(PAYLOAD)`. |
| interceptor.rs | helper `interceptor()` | `sk.sign(payload)` | Same helper swap. Fixes all 17 interceptor tests that build a harness. |
| parser.rs | helper `active()`, `parse_verified_checks_authenticity_first` | `sk.sign(payload)` | Same helper swap. |
| packager.rs | `signed_policy_verifies` | `verify_signature(POLICY, sig)` over bare payload | Detached verify over `M`. |
| packager.rs | `container_round_trip_and_layout` | `bytes[101..105]`, `bytes[4] == FORMAT_VERSION` | Offsets `12..16`; add assertions for bytes 5 to 11. |
| packager.rs | `malformed_containers_are_rejected` | `version[4] = 2` (now the valid value), `huge[101..105]` | Use `version[4] = 1` (downgrade) and `huge[12..16]`. |
| packager.rs | `tampering_is_detected` | struct-level flips | Unchanged if `From<PackageError>` maps as in 4.2. |
| harness-runner | helpers `signed()`, `build_package()` | sign bare payload; format 1 bytes by hand | Build format 2 by hand from the spec constants (keeps the "independent of sm-packager" intent). |
| harness-runner | `unpacks_a_valid_package` | `pkg.digest == SHA-256(POLICY)` | Compare to fingerprint. |
| harness-runner | `rejects_malformed_packages` | `huge[101..105]` | `huge[12..16]`. |
| harness-runner | `package_contents_are_authenticated_before_activation` | `sig[40]` (now inside the digest), `forged[37..101]` | `sig[50]`, `forged[48..112]` signed over `M`. |
| harness-runner | `rejects_bad_signature_tamper_and_digest`, token tests | digest = `SHA-256(policy)` | Use fingerprint. |
| sm-actuator | `package_digest_matches_policy_bytes_and_rejects_bad_framing` | builds format 1 by hand, expects `SHA-256(payload)` | Build format 2; expect fingerprint. |
| sm-actuator | constant `MAX_PACKAGE_BYTES` | literal `105` | Import from `package.rs`. |
| security.rs, error.rs | not visible | likely sign bare payloads | Audit after upload. |
| aurora (43 tests) | not visible | likely `HEADER_LEN == 105`, offsets | Audit after upload. |

`token.rs` tests are unaffected: the token known-answer test uses a fixed 32-byte policy value, not a computed digest.

## 10. Milestone 2 order of work

1. Upload the missing files in section 1.1 and confirm the choice on test fixtures.
2. Add `package.rs` to both crates with the section 14 vectors as its first tests.
3. Switch aurora `container.rs` to it; re-run the 43 tests.
4. Switch `security.rs`, `packager.rs`, harness-runner and `sm-actuator` to it, delete their private constants, and apply the fixture edits in section 9; re-run the 161 tests.
5. Change the fingerprint used by `Harness::policy_digest`, the token `policy` field and `sm-actuator --package` to `SHA-256(M)`.
