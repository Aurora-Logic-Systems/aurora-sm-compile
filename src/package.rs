// SPDX-License-Identifier: Apache-2.0
//! The `SMPK` container, wire-spec v0.1.1 (container format 2).
//!
//! This file is shared byte for byte by `aurora-sm-compile` and `naked_harness`.
//! It depends only on `std`, `ed25519-dalek` and `sha2`, and it compiles against
//! both ed25519-dalek 2.x / sha2 0.10 and ed25519-dalek 3.x / sha2 0.11. Do not
//! add a `crate::` reference or any other dependency: each crate maps
//! [`PackageError`] into its own error type.
//!
//! Layout (all integers big-endian, no padding):
//!
//! ```text
//! offset  size  field                    value
//!      0     4  magic                    "SMPK"
//!      4     1  container format         0x02
//!      5     3  spec version             00 01 01
//!      8     1  hash algorithm ID        0x01 (SHA-256)
//!      9     1  signature algorithm ID   0x01 (Ed25519)
//!     10     2  reserved                 00 00
//!     12     4  payload length n (u32)   0 ..= 1_048_576
//!     16    32  digest                   SHA-256(M)
//!     48    64  signature                Ed25519(seed, M)
//!    112     n  payload
//!
//! M = bytes[0..16] || payload
//! ```
//!
//! Every reader runs the checks of wire-spec section 7 in order and stops at the
//! first failure. No payload byte is returned before the digest and the strict
//! Ed25519 signature have both passed.

use std::fmt;
use std::io::Read;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Constants (wire-spec v0.1.1 section 3.2)
// ---------------------------------------------------------------------------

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
pub const HEADER_LEN: usize = AUTH_HEADER_LEN + DIGEST_LEN + SIGNATURE_LEN;

/// Largest payload, in bytes, inclusive.
pub const MAX_POLICY_BYTES: usize = 1 << 20;
/// Largest valid archive, in bytes, inclusive.
pub const MAX_PACKAGE_BYTES: usize = HEADER_LEN + MAX_POLICY_BYTES;

const _: () = assert!(HEADER_LEN == 112);
const _: () = assert!(OFF_PAYLOAD == HEADER_LEN);
const _: () = assert!(OFF_DIGEST == AUTH_HEADER_LEN);
const _: () = assert!(OFF_SIGNATURE == OFF_DIGEST + DIGEST_LEN);
const _: () = assert!(OFF_PAYLOAD_LEN + 4 == AUTH_HEADER_LEN);
const _: () = assert!(MAX_POLICY_BYTES == 1_048_576);
const _: () = assert!(MAX_POLICY_BYTES <= u32::MAX as usize);

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Every way a package operation can fail. No variant carries key material or
/// payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackageError {
    /// The pinned key does not decode to a curve point, or has small order.
    InvalidPublicKey,
    /// Fewer than [`HEADER_LEN`] bytes were available.
    FileTooShort { len: usize },
    BadMagic,
    /// Container format byte (offset 4) is not [`FORMAT_VERSION`].
    UnsupportedVersion(u8),
    UnsupportedSpecVersion([u8; 3]),
    UnsupportedHashAlgorithm(u8),
    UnsupportedSignatureAlgorithm(u8),
    ReservedNonZero,
    /// Declared or actual payload length exceeds [`MAX_POLICY_BYTES`].
    PayloadTooLarge { len: u64 },
    /// The bytes after the header do not match the declared length
    /// (truncation or trailing data).
    LengthMismatch { declared: u32 },
    DigestMismatch,
    BadSignature,
    /// Reading the source failed. Never treated as end of input.
    Io { kind: std::io::ErrorKind, message: String },
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => write!(f, "invalid or weak Ed25519 public key"),
            Self::FileTooShort { len } => {
                write!(f, "archive is {len} bytes, shorter than the {HEADER_LEN}-byte header")
            }
            Self::BadMagic => write!(f, "bad magic: not an SMPK container"),
            Self::UnsupportedVersion(v) => write!(
                f,
                "unsupported container format version {v} (supported: {FORMAT_VERSION})"
            ),
            Self::UnsupportedSpecVersion([a, b, c]) => {
                write!(f, "unsupported wire spec version {a}.{b}.{c} (supported: 0.1.1)")
            }
            Self::UnsupportedHashAlgorithm(id) => write!(f, "unsupported hash algorithm id {id}"),
            Self::UnsupportedSignatureAlgorithm(id) => {
                write!(f, "unsupported signature algorithm id {id}")
            }
            Self::ReservedNonZero => write!(f, "reserved header bytes are not zero"),
            Self::PayloadTooLarge { len } => write!(
                f,
                "payload length {len} exceeds the limit of {MAX_POLICY_BYTES} bytes"
            ),
            Self::LengthMismatch { declared } => write!(
                f,
                "bytes after the header do not match the declared payload length {declared} \
                 (truncated or trailing data)"
            ),
            Self::DigestMismatch => write!(f, "package digest mismatch"),
            Self::BadSignature => write!(f, "signature verification failed"),
            Self::Io { message, .. } => write!(f, "I/O error: {message}"),
        }
    }
}

impl std::error::Error for PackageError {}

impl From<std::io::Error> for PackageError {
    fn from(e: std::io::Error) -> Self {
        Self::Io { kind: e.kind(), message: e.to_string() }
    }
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// An Ed25519 public key obtained through a trusted channel and checked once
/// (wire-spec section 7.1 step 0): it decodes, and it is not of small order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKey {
    key: VerifyingKey,
}

impl PinnedKey {
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, PackageError> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| PackageError::InvalidPublicKey)?;
        if key.is_weak() {
            return Err(PackageError::InvalidPublicKey);
        }
        Ok(Self { key })
    }

    /// Accepts a slice, failing closed unless it is exactly 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, PackageError> {
        let arr: &[u8; PUBLIC_KEY_LEN] =
            bytes.try_into().map_err(|_| PackageError::InvalidPublicKey)?;
        Self::from_bytes(arr)
    }

    /// The public key for a 32-byte signing seed.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self { key: SigningKey::from_bytes(seed).verifying_key() }
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.key.to_bytes()
    }
}

// ---------------------------------------------------------------------------
// Message construction
// ---------------------------------------------------------------------------

fn checked_len(len: usize) -> Result<u32, PackageError> {
    if len > MAX_POLICY_BYTES {
        return Err(PackageError::PayloadTooLarge { len: len as u64 });
    }
    // Cannot fail: MAX_POLICY_BYTES fits in u32 (const assertion above).
    u32::try_from(len).map_err(|_| PackageError::PayloadTooLarge { len: len as u64 })
}

/// The authenticated header `bytes[0..16]` for a payload of `payload_len` bytes.
/// Every byte except the length is a constant, so the header is a function of
/// the length alone.
pub fn auth_header(payload_len: usize) -> Result<[u8; AUTH_HEADER_LEN], PackageError> {
    let n = checked_len(payload_len)?;
    let mut h = [0u8; AUTH_HEADER_LEN];
    h[OFF_MAGIC..OFF_FORMAT].copy_from_slice(&MAGIC);
    h[OFF_FORMAT] = FORMAT_VERSION;
    h[OFF_SPEC_VERSION..OFF_HASH_ALG].copy_from_slice(&SPEC_VERSION);
    h[OFF_HASH_ALG] = HASH_ALG_SHA256;
    h[OFF_SIG_ALG] = SIG_ALG_ED25519;
    h[OFF_RESERVED..OFF_PAYLOAD_LEN].copy_from_slice(&RESERVED);
    h[OFF_PAYLOAD_LEN..AUTH_HEADER_LEN].copy_from_slice(&n.to_be_bytes());
    Ok(h)
}

fn sha256_of_message(header: &[u8; AUTH_HEADER_LEN], payload: &[u8]) -> [u8; DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(header);
    hasher.update(payload);
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn message(header: &[u8; AUTH_HEADER_LEN], payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(AUTH_HEADER_LEN + payload.len());
    m.extend_from_slice(header);
    m.extend_from_slice(payload);
    m
}

/// The package fingerprint, `SHA-256(auth_header(n) || payload)`: the digest
/// field of the archive (wire-spec section 10).
pub fn fingerprint(payload: &[u8]) -> Result<[u8; DIGEST_LEN], PackageError> {
    Ok(sha256_of_message(&auth_header(payload.len())?, payload))
}

/// The detached signature for `payload`: `Ed25519-Sign(seed, M)`. Identical to
/// the signature field of the archive built from the same seed and payload.
pub fn sign_detached(
    payload: &[u8],
    seed: &[u8; SEED_LEN],
) -> Result<[u8; SIGNATURE_LEN], PackageError> {
    let header = auth_header(payload.len())?;
    Ok(SigningKey::from_bytes(seed).sign(&message(&header, payload)).to_bytes())
}

/// Constant-time comparison of two 32-byte digests.
fn digest_eq(a: &[u8; DIGEST_LEN], b: &[u8; DIGEST_LEN]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Digest check, then strict signature check, over `M`.
fn authenticate(
    header: &[u8; AUTH_HEADER_LEN],
    payload: &[u8],
    digest: &[u8; DIGEST_LEN],
    signature: &[u8; SIGNATURE_LEN],
    key: &PinnedKey,
) -> Result<(), PackageError> {
    if !digest_eq(&sha256_of_message(header, payload), digest) {
        return Err(PackageError::DigestMismatch);
    }
    let signature = Signature::from_bytes(signature);
    key.key
        .verify_strict(&message(header, payload), &signature)
        .map_err(|_| PackageError::BadSignature)
}

/// Verifies a detached `(payload, signature)` pair against the expected
/// fingerprint and the pinned key (wire-spec section 9). The header is rebuilt
/// from `payload.len()`; a signature over the bare payload never verifies.
pub fn verify_detached(
    payload: &[u8],
    signature: &[u8; SIGNATURE_LEN],
    expected_fingerprint: &[u8; DIGEST_LEN],
    key: &PinnedKey,
) -> Result<(), PackageError> {
    let header = auth_header(payload.len())?;
    authenticate(&header, payload, expected_fingerprint, signature, key)
}

/// Strict signature check only, over `auth_header(n) || payload`.
pub fn verify_signature(
    payload: &[u8],
    signature: &[u8; SIGNATURE_LEN],
    key: &PinnedKey,
) -> Result<(), PackageError> {
    let header = auth_header(payload.len())?;
    let signature = Signature::from_bytes(signature);
    key.key
        .verify_strict(&message(&header, payload), &signature)
        .map_err(|_| PackageError::BadSignature)
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

/// Frames an already computed digest and signature around `payload`. Use
/// [`pack_archive`] unless the signature was produced elsewhere. The values are
/// not checked here; every reader checks them.
pub fn assemble(
    payload: &[u8],
    digest: &[u8; DIGEST_LEN],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<Vec<u8>, PackageError> {
    let header = auth_header(payload.len())?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(digest);
    out.extend_from_slice(signature);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Hashes, signs and frames `payload` exactly as given (wire-spec section 8).
/// The output is deterministic: the same seed and payload give the same bytes.
pub fn pack_archive(payload: &[u8], seed: &[u8; SEED_LEN]) -> Result<Vec<u8>, PackageError> {
    let header = auth_header(payload.len())?;
    let digest = sha256_of_message(&header, payload);
    let signature = SigningKey::from_bytes(seed).sign(&message(&header, payload)).to_bytes();
    assemble(payload, &digest, &signature)
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// A structurally valid archive that has **not** been authenticated. It exposes
/// no payload accessor: call [`UnverifiedArchive::authenticate`] first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedArchive<'a> {
    header: [u8; AUTH_HEADER_LEN],
    digest: [u8; DIGEST_LEN],
    signature: [u8; SIGNATURE_LEN],
    payload: &'a [u8],
}

impl<'a> UnverifiedArchive<'a> {
    /// The digest field as stored. Not trustworthy until authenticated.
    pub fn claimed_digest(&self) -> &[u8; DIGEST_LEN] {
        &self.digest
    }

    /// The signature field as stored.
    pub fn signature(&self) -> &[u8; SIGNATURE_LEN] {
        &self.signature
    }

    /// Declared payload length. Equal to the actual length after parsing.
    pub fn payload_len(&self) -> usize {
        self.payload.len()
    }

    /// Steps 10 and 11: digest, then strict signature. Returns the payload only
    /// if both pass.
    pub fn authenticate(&self, key: &PinnedKey) -> Result<&'a [u8], PackageError> {
        authenticate(&self.header, self.payload, &self.digest, &self.signature, key)?;
        Ok(self.payload)
    }

    /// Splits into `(payload, digest, signature)` for callers that keep the
    /// parts and authenticate later through [`verify_detached`]. The payload is
    /// still unauthenticated.
    pub fn into_unverified_parts(self) -> (&'a [u8], [u8; DIGEST_LEN], [u8; SIGNATURE_LEN]) {
        (self.payload, self.digest, self.signature)
    }
}

/// Steps 2 to 8 on the fixed header. Returns the declared payload length.
fn check_header(header: &[u8; HEADER_LEN]) -> Result<usize, PackageError> {
    if header[OFF_MAGIC..OFF_FORMAT] != MAGIC {
        return Err(PackageError::BadMagic);
    }
    if header[OFF_FORMAT] != FORMAT_VERSION {
        return Err(PackageError::UnsupportedVersion(header[OFF_FORMAT]));
    }
    let spec = [
        header[OFF_SPEC_VERSION],
        header[OFF_SPEC_VERSION + 1],
        header[OFF_SPEC_VERSION + 2],
    ];
    if spec != SPEC_VERSION {
        return Err(PackageError::UnsupportedSpecVersion(spec));
    }
    if header[OFF_HASH_ALG] != HASH_ALG_SHA256 {
        return Err(PackageError::UnsupportedHashAlgorithm(header[OFF_HASH_ALG]));
    }
    if header[OFF_SIG_ALG] != SIG_ALG_ED25519 {
        return Err(PackageError::UnsupportedSignatureAlgorithm(header[OFF_SIG_ALG]));
    }
    if header[OFF_RESERVED..OFF_PAYLOAD_LEN] != RESERVED {
        return Err(PackageError::ReservedNonZero);
    }
    let declared = u32::from_be_bytes([
        header[OFF_PAYLOAD_LEN],
        header[OFF_PAYLOAD_LEN + 1],
        header[OFF_PAYLOAD_LEN + 2],
        header[OFF_PAYLOAD_LEN + 3],
    ]);
    match usize::try_from(declared) {
        Ok(n) if n <= MAX_POLICY_BYTES => Ok(n),
        _ => Err(PackageError::PayloadTooLarge { len: u64::from(declared) }),
    }
}

fn split_header(
    header: &[u8; HEADER_LEN],
) -> ([u8; AUTH_HEADER_LEN], [u8; DIGEST_LEN], [u8; SIGNATURE_LEN]) {
    let mut auth = [0u8; AUTH_HEADER_LEN];
    let mut digest = [0u8; DIGEST_LEN];
    let mut signature = [0u8; SIGNATURE_LEN];
    auth.copy_from_slice(&header[..OFF_DIGEST]);
    digest.copy_from_slice(&header[OFF_DIGEST..OFF_SIGNATURE]);
    signature.copy_from_slice(&header[OFF_SIGNATURE..OFF_PAYLOAD]);
    (auth, digest, signature)
}

/// Steps 1 to 9: structure only. Nothing is authenticated.
pub fn parse_structure(bytes: &[u8]) -> Result<UnverifiedArchive<'_>, PackageError> {
    let header: &[u8; HEADER_LEN] = bytes
        .get(..HEADER_LEN)
        .and_then(|h| h.try_into().ok())
        .ok_or(PackageError::FileTooShort { len: bytes.len() })?;
    let declared = check_header(header)?;
    let payload = &bytes[HEADER_LEN..];
    if payload.len() != declared {
        // `declared` passed the u32 limit check, so the cast is exact.
        return Err(PackageError::LengthMismatch { declared: declared as u32 });
    }
    let (header, digest, signature) = split_header(header);
    Ok(UnverifiedArchive { header, digest, signature, payload })
}

/// Reads, checks and authenticates an in-memory archive (steps 1 to 11).
/// Returns the payload, which is now safe to hand to a parser.
pub fn unpack_archive<'a>(bytes: &'a [u8], key: &PinnedKey) -> Result<&'a [u8], PackageError> {
    parse_structure(bytes)?.authenticate(key)
}

/// Like [`unpack_archive`], for an archive that must extend exactly to the end
/// of `reader`. Reads at most `HEADER_LEN + n + 1` bytes and never reads to the
/// end of an unbounded source.
pub fn unpack_archive_from<R: Read>(mut reader: R, key: &PinnedKey) -> Result<Vec<u8>, PackageError> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    reader.by_ref().take(HEADER_LEN as u64).read_to_end(&mut header)?;
    let len = header.len();
    let header: [u8; HEADER_LEN] =
        header.try_into().map_err(|_| PackageError::FileTooShort { len })?;
    let declared = check_header(&header)?;

    // One extra byte detects trailing data.
    let mut payload = Vec::with_capacity(declared + 1);
    reader.take(declared as u64 + 1).read_to_end(&mut payload)?;
    if payload.len() != declared {
        return Err(PackageError::LengthMismatch { declared: declared as u32 });
    }
    let (auth, digest, signature) = split_header(&header);
    authenticate(&auth, &payload, &digest, &signature, key)?;
    Ok(payload)
}

// ---------------------------------------------------------------------------
// Tests: wire-spec v0.1.1 section 14 known-answer and negative vectors. The
// expected bytes were produced by independent tooling (Python `cryptography`)
// and must never be regenerated with this code.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];
    const PUBLIC: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
    const PAYLOAD_A: &[u8] = br#"{"version":1,"initial_state":"a","transitions":{"a":["b"],"b":[]}}"#;
    const HEADER_A: &str = "534d504b020001010101000000000042";
    const DIGEST_A: &str = "fedea435008ee8277df1866b297aff29f927a725934f9bdc9ad27a3bffcfa3cb";
    const SIGNATURE_A: &str = "1b148f55dcfaa62a29d4a111112248d015389b283bc3bf6e3e935e72c2b9d1dd\
                               c9f87bc17f05f849812c5153570c7b9bed909d3a0e891ec188cfd63e22c6cb02";
    const FILE_SHA256_A: &str = "6dde75ef3157c4dcdcf77acbe6a80253ff46e8a5b435d2568351d158ea05af43";
    const HEADER_B: &str = "534d504b020001010101000000000000";
    const DIGEST_B: &str = "d723d310d731acfb2a9a64d382c5795c59d89aa7886ac2a5306ea86771f57b7d";
    const SIGNATURE_B: &str = "09c9748f5622fb8d23379af4c581b0d0f57806b8fcd1ee538163128cc9b1cc8a\
                               4481dfe9c3ab26ff4c2dd0c01c00179e60e2e216a05b06307ed94e8b8bfdf306";
    const FILE_SHA256_B: &str = "9db12f18ff3a16c1ba32450937badcb3b87f9aa44b030316ffba8ef80a735e6f";

    fn unhex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn sha256(bytes: &[u8]) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finalize().to_vec()
    }

    fn key() -> PinnedKey {
        PinnedKey::from_slice(&unhex(PUBLIC)).unwrap()
    }

    /// Vector A, built from the published hex, not from `pack_archive`.
    fn vector_a() -> Vec<u8> {
        let mut f = unhex(HEADER_A);
        f.extend(unhex(DIGEST_A));
        f.extend(unhex(SIGNATURE_A));
        f.extend_from_slice(PAYLOAD_A);
        f
    }

    fn err(bytes: &[u8]) -> PackageError {
        unpack_archive(bytes, &key()).unwrap_err()
    }

    #[test]
    fn layout_constants() {
        assert_eq!(
            (AUTH_HEADER_LEN, HEADER_LEN, MAX_POLICY_BYTES, MAX_PACKAGE_BYTES),
            (16, 112, 1_048_576, 1_048_688)
        );
        assert_eq!((OFF_PAYLOAD_LEN, OFF_DIGEST, OFF_SIGNATURE, OFF_PAYLOAD), (12, 16, 48, 112));
        assert_eq!((FORMAT_VERSION, SPEC_VERSION, HASH_ALG_SHA256, SIG_ALG_ED25519), (2, [0, 1, 1], 1, 1));
    }

    #[test]
    fn key_matches_vector() {
        assert_eq!(PinnedKey::from_seed(&SEED).to_bytes().to_vec(), unhex(PUBLIC));
    }

    #[test]
    fn vector_a_packs_byte_for_byte() {
        let packed = pack_archive(PAYLOAD_A, &SEED).unwrap();
        assert_eq!(packed, vector_a());
        assert_eq!(packed.len(), 178);
        assert_eq!(sha256(&packed), unhex(FILE_SHA256_A));
        assert_eq!(auth_header(PAYLOAD_A.len()).unwrap().to_vec(), unhex(HEADER_A));
        assert_eq!(fingerprint(PAYLOAD_A).unwrap().to_vec(), unhex(DIGEST_A));
        assert_eq!(sign_detached(PAYLOAD_A, &SEED).unwrap().to_vec(), unhex(SIGNATURE_A));
    }

    #[test]
    fn vector_b_empty_payload_packs_byte_for_byte() {
        let packed = pack_archive(b"", &SEED).unwrap();
        let mut expected = unhex(HEADER_B);
        expected.extend(unhex(DIGEST_B));
        expected.extend(unhex(SIGNATURE_B));
        assert_eq!(packed, expected);
        assert_eq!(packed.len(), HEADER_LEN);
        assert_eq!(sha256(&packed), unhex(FILE_SHA256_B));
        assert_eq!(unpack_archive(&packed, &key()).unwrap(), b"");
    }

    #[test]
    fn round_trip_slice_and_stream() {
        let a = vector_a();
        assert_eq!(unpack_archive(&a, &key()).unwrap(), PAYLOAD_A);
        assert_eq!(unpack_archive_from(a.as_slice(), &key()).unwrap(), PAYLOAD_A);
        let parsed = parse_structure(&a).unwrap();
        assert_eq!(parsed.payload_len(), PAYLOAD_A.len());
        assert_eq!(parsed.claimed_digest().to_vec(), unhex(DIGEST_A));
        assert_eq!(parsed.authenticate(&key()).unwrap(), PAYLOAD_A);
    }

    #[test]
    fn packing_is_deterministic() {
        assert_eq!(pack_archive(PAYLOAD_A, &SEED).unwrap(), pack_archive(PAYLOAD_A, &SEED).unwrap());
    }

    #[test]
    fn every_single_bit_flip_is_rejected_with_the_region_error() {
        let a = vector_a();
        for i in 0..a.len() {
            for bit in 0..8 {
                let mut g = a.clone();
                g[i] ^= 1 << bit;
                let e = err(&g);
                let ok = match i {
                    0..=3 => e == PackageError::BadMagic,
                    4 => e == PackageError::UnsupportedVersion(g[4]),
                    5..=7 => matches!(e, PackageError::UnsupportedSpecVersion(_)),
                    8 => e == PackageError::UnsupportedHashAlgorithm(g[8]),
                    9 => e == PackageError::UnsupportedSignatureAlgorithm(g[9]),
                    10 | 11 => e == PackageError::ReservedNonZero,
                    12..=15 => matches!(
                        e,
                        PackageError::PayloadTooLarge { .. } | PackageError::LengthMismatch { .. }
                    ),
                    16..=47 => e == PackageError::DigestMismatch,
                    48..=111 => e == PackageError::BadSignature,
                    _ => e == PackageError::DigestMismatch,
                };
                assert!(ok, "offset {i} bit {bit}: {e:?}");
                // The stream reader agrees with the slice reader.
                assert_eq!(unpack_archive_from(g.as_slice(), &key()).unwrap_err(), e);
            }
        }
    }

    #[test]
    fn every_truncation_and_trailing_byte_is_rejected() {
        let a = vector_a();
        for len in 0..a.len() {
            let e = err(&a[..len]);
            if len < HEADER_LEN {
                assert_eq!(e, PackageError::FileTooShort { len });
            } else {
                assert_eq!(e, PackageError::LengthMismatch { declared: 66 });
            }
            assert!(unpack_archive_from(&a[..len], &key()).is_err());
        }
        for extra in [0x00u8, 0x0a, 0xff] {
            let mut g = a.clone();
            g.push(extra);
            assert_eq!(err(&g), PackageError::LengthMismatch { declared: 66 });
            assert_eq!(
                unpack_archive_from(g.as_slice(), &key()).unwrap_err(),
                PackageError::LengthMismatch { declared: 66 }
            );
        }
    }

    #[test]
    fn negative_vector_table() {
        let set = |i: usize, v: u8| {
            let mut g = vector_a();
            g[i] = v;
            err(&g)
        };
        assert_eq!(set(0, 0x54), PackageError::BadMagic);
        assert_eq!(set(4, 0x01), PackageError::UnsupportedVersion(1));
        assert_eq!(set(7, 0x00), PackageError::UnsupportedSpecVersion([0, 1, 0]));
        assert_eq!(set(8, 0x02), PackageError::UnsupportedHashAlgorithm(2));
        assert_eq!(set(9, 0x02), PackageError::UnsupportedSignatureAlgorithm(2));
        assert_eq!(set(11, 0x01), PackageError::ReservedNonZero);

        let mut g = vector_a();
        g[12..16].copy_from_slice(&[0x00, 0x10, 0x00, 0x01]);
        assert_eq!(err(&g), PackageError::PayloadTooLarge { len: 1_048_577 });
        g[12..16].copy_from_slice(&[0x00, 0x00, 0x00, 0x41]);
        assert_eq!(err(&g), PackageError::LengthMismatch { declared: 65 });
    }

    #[test]
    fn declared_length_is_checked_before_the_body() {
        for declared in [MAX_POLICY_BYTES as u32 + 1, u32::MAX] {
            let mut header = vector_a()[..HEADER_LEN].to_vec();
            header[12..16].copy_from_slice(&declared.to_be_bytes());
            let expected = PackageError::PayloadTooLarge { len: u64::from(declared) };
            assert_eq!(err(&header), expected);
            // An endless stream behind a too-large header is never read.
            let stream = header.as_slice().chain(std::io::repeat(0));
            assert_eq!(unpack_archive_from(stream, &key()).unwrap_err(), expected);
        }
    }

    #[test]
    fn stream_reader_stops_after_the_declared_length() {
        let a = vector_a();
        let stream = a.as_slice().chain(std::io::repeat(0));
        assert_eq!(
            unpack_archive_from(stream, &key()).unwrap_err(),
            PackageError::LengthMismatch { declared: 66 }
        );
    }

    #[test]
    fn format_1_archive_is_rejected() {
        // Same payload, format 1 layout and payload-only rule.
        let sk = SigningKey::from_bytes(&SEED);
        let mut v1 = b"SMPK\x01".to_vec();
        v1.extend(sha256(PAYLOAD_A));
        v1.extend_from_slice(&sk.sign(PAYLOAD_A).to_bytes());
        v1.extend_from_slice(&(PAYLOAD_A.len() as u32).to_be_bytes());
        v1.extend_from_slice(PAYLOAD_A);
        assert_eq!(err(&v1), PackageError::UnsupportedVersion(1));
    }

    #[test]
    fn payload_only_signature_is_rejected_in_archive_and_detached() {
        let legacy = SigningKey::from_bytes(&SEED).sign(PAYLOAD_A).to_bytes();
        let mut g = vector_a();
        g[48..112].copy_from_slice(&legacy);
        assert_eq!(err(&g), PackageError::BadSignature);
        assert_eq!(verify_signature(PAYLOAD_A, &legacy, &key()), Err(PackageError::BadSignature));
    }

    #[test]
    fn recomputed_digest_does_not_rescue_a_changed_payload() {
        let mut g = vector_a();
        let changed = br#"{"version":1,"initial_state":"a","transitions":{"a":["c"],"c":[]}}"#;
        g[HEADER_LEN..].copy_from_slice(changed);
        let digest = fingerprint(changed).unwrap();
        g[16..48].copy_from_slice(&digest);
        assert_eq!(err(&g), PackageError::BadSignature);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let other = PinnedKey::from_seed(&[9u8; 32]);
        assert_eq!(unpack_archive(&vector_a(), &other), Err(PackageError::BadSignature));
    }

    #[test]
    fn invalid_and_weak_keys_are_rejected_when_pinned() {
        // Identity point: decodes, but has small order.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(PinnedKey::from_bytes(&identity), Err(PackageError::InvalidPublicKey));
        // y = 2 is not on the curve.
        let mut off_curve = [0u8; 32];
        off_curve[0] = 2;
        assert_eq!(PinnedKey::from_bytes(&off_curve), Err(PackageError::InvalidPublicKey));
        assert_eq!(PinnedKey::from_slice(&[0u8; 31]), Err(PackageError::InvalidPublicKey));
    }

    #[test]
    fn non_canonical_s_is_rejected() {
        // S + L is non-canonical and must fail strict verification.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut g = vector_a();
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(g[80 + i]) + u16::from(L[i]) + carry;
            g[80 + i] = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "S + L must fit in 32 bytes for this vector");
        assert_eq!(err(&g), PackageError::BadSignature);
    }

    #[test]
    fn detached_signature_matches_the_archive_and_verifies() {
        let sig = sign_detached(PAYLOAD_A, &SEED).unwrap();
        let fp = fingerprint(PAYLOAD_A).unwrap();
        assert!(verify_detached(PAYLOAD_A, &sig, &fp, &key()).is_ok());
        assert!(verify_signature(PAYLOAD_A, &sig, &key()).is_ok());
        let mut wrong = fp;
        wrong[0] ^= 1;
        assert_eq!(verify_detached(PAYLOAD_A, &sig, &wrong, &key()), Err(PackageError::DigestMismatch));
        let mut bad = sig;
        bad[0] ^= 1;
        assert_eq!(verify_detached(PAYLOAD_A, &bad, &fp, &key()), Err(PackageError::BadSignature));
        let a = vector_a();
        let (payload, digest, signature) = parse_structure(&a).unwrap().into_unverified_parts();
        assert_eq!((payload, digest, signature), (PAYLOAD_A, fp, sig));
    }

    #[test]
    fn size_limit_for_writer_and_detached_paths() {
        let at = vec![b' '; MAX_POLICY_BYTES];
        let archive = pack_archive(&at, &SEED).unwrap();
        assert_eq!(archive.len(), MAX_PACKAGE_BYTES);
        assert_eq!(unpack_archive(&archive, &key()).unwrap().len(), MAX_POLICY_BYTES);

        let over = vec![b' '; MAX_POLICY_BYTES + 1];
        let too_large = PackageError::PayloadTooLarge { len: MAX_POLICY_BYTES as u64 + 1 };
        assert_eq!(pack_archive(&over, &SEED), Err(too_large.clone()));
        assert_eq!(fingerprint(&over), Err(too_large.clone()));
        assert_eq!(sign_detached(&over, &SEED), Err(too_large.clone()));
        assert_eq!(assemble(&over, &[0; 32], &[0; 64]), Err(too_large.clone()));
        assert_eq!(verify_signature(&over, &[0; 64], &key()), Err(too_large));
    }

    #[test]
    fn io_errors_are_reported_not_treated_as_eof() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(std::io::ErrorKind::Other, "boom"))
            }
        }
        assert!(matches!(
            unpack_archive_from(Failing, &key()),
            Err(PackageError::Io { kind: std::io::ErrorKind::Other, .. })
        ));
    }

    #[test]
    fn errors_display_without_secrets() {
        assert_eq!(PackageError::BadMagic.to_string(), "bad magic: not an SMPK container");
        assert!(PackageError::UnsupportedSpecVersion([0, 1, 0]).to_string().contains("0.1.0"));
        assert!(PackageError::FileTooShort { len: 3 }.to_string().contains("112"));
    }
}
