// SPDX-License-Identifier: Apache-2.0
use std::fmt;

/// A 1-based source position. The column counts Unicode scalar values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

impl Position {
    /// Position of a byte offset within `source`.
    pub(crate) fn of(source: &[u8], offset: usize) -> Self {
        let before = &source[..offset.min(source.len())];
        let line_start = before
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1);
        Position {
            line: 1 + before.iter().filter(|&&b| b == b'\n').count(),
            // UTF-8 continuation bytes do not start a character.
            column: 1 + before[line_start..]
                .iter()
                .filter(|&&b| (b & 0xC0) != 0x80)
                .count(),
        }
    }
}

/// What was wrong, in which field, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Field path such as `transitions.idle[1]`, or `<document>`.
    pub field: String,
    /// Source position, when one is available.
    pub position: Option<Position>,
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(p) = self.position {
            write!(f, "line {}, column {}: ", p.line, p.column)?;
        }
        write!(f, "field `{}`: {}", self.field, self.message)
    }
}

/// Every failure the library can report. No variant carries key material.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// TOML source exceeds [`crate::MAX_INPUT_BYTES`].
    InputTooLarge,
    /// The TOML source or JSON payload is not well formed.
    Parse(Diagnostic),
    /// The document is well formed but is not a valid policy.
    Policy(Diagnostic),
    /// Canonical or declared payload length exceeds [`crate::MAX_POLICY_BYTES`].
    PayloadTooLarge {
        len: u64,
    },
    /// The signing seed is not exactly 32 bytes.
    SeedLength {
        len: usize,
    },
    FileTooShort,
    BadMagic,
    /// Container format byte (offset 4) is not [`crate::FORMAT_VERSION`].
    UnsupportedVersion(u8),
    /// Wire spec version bytes (offsets 5 to 7) are not `0.1.1`.
    UnsupportedSpecVersion([u8; 3]),
    UnsupportedHashAlgorithm(u8),
    UnsupportedSignatureAlgorithm(u8),
    /// Reserved header bytes (offsets 10 to 11) are not zero.
    ReservedNonZero,
    /// The file is truncated or has trailing bytes.
    LengthMismatch {
        declared: u32,
    },
    DigestMismatch,
    InvalidPublicKey,
    BadSignature,
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InputTooLarge => {
                write!(f, "TOML input exceeds {} bytes", crate::MAX_INPUT_BYTES)
            }
            Error::Parse(d) => write!(f, "parse error: {d}"),
            Error::Policy(d) => write!(f, "invalid policy: {d}"),
            Error::PayloadTooLarge { len } => write!(
                f,
                "payload length {len} exceeds the limit of {} bytes",
                crate::MAX_POLICY_BYTES
            ),
            Error::SeedLength { len } => write!(
                f,
                "seed must be exactly {} bytes, got {len}",
                crate::SEED_LEN
            ),
            Error::FileTooShort => write!(
                f,
                "file is shorter than the {}-byte header",
                crate::HEADER_LEN
            ),
            Error::BadMagic => write!(f, "bad magic: not an SMPK container"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported container format version {v}"),
            Error::UnsupportedSpecVersion([a, b, c]) => {
                write!(f, "unsupported wire spec version {a}.{b}.{c}")
            }
            Error::UnsupportedHashAlgorithm(id) => write!(f, "unsupported hash algorithm id {id}"),
            Error::UnsupportedSignatureAlgorithm(id) => {
                write!(f, "unsupported signature algorithm id {id}")
            }
            Error::ReservedNonZero => write!(f, "reserved header bytes are not zero"),
            Error::LengthMismatch { declared } => write!(
                f,
                "bytes after the header do not match the declared payload length {declared}"
            ),
            Error::DigestMismatch => write!(f, "payload digest mismatch"),
            Error::InvalidPublicKey => write!(f, "invalid Ed25519 public key"),
            Error::BadSignature => write!(f, "signature verification failed"),
            Error::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<crate::package::PackageError> for Error {
    fn from(e: crate::package::PackageError) -> Self {
        use crate::package::PackageError as P;
        match e {
            P::InvalidPublicKey => Error::InvalidPublicKey,
            P::FileTooShort { .. } => Error::FileTooShort,
            P::BadMagic => Error::BadMagic,
            P::UnsupportedVersion(v) => Error::UnsupportedVersion(v),
            P::UnsupportedSpecVersion(v) => Error::UnsupportedSpecVersion(v),
            P::UnsupportedHashAlgorithm(id) => Error::UnsupportedHashAlgorithm(id),
            P::UnsupportedSignatureAlgorithm(id) => Error::UnsupportedSignatureAlgorithm(id),
            P::ReservedNonZero => Error::ReservedNonZero,
            P::PayloadTooLarge { len } => Error::PayloadTooLarge { len },
            P::LengthMismatch { declared } => Error::LengthMismatch { declared },
            P::DigestMismatch => Error::DigestMismatch,
            P::BadSignature => Error::BadSignature,
            P::Io { kind, message } => Error::Io(std::io::Error::new(kind, message)),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
