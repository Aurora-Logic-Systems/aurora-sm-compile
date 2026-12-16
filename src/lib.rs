// SPDX-License-Identifier: Apache-2.0
//! Ahead-of-time compiler for declarative `.sm.toml` policy templates.
//!
//! Pipeline: strict parse, validate, RFC 8785 JSON, size check, SHA-256 and
//! Ed25519 over `header[0..16] || payload`, `SMPK` container (wire-spec v0.1.1,
//! container format 2).
//!
//! Items marked **provisional** fill gaps in the draft wire specification.
//! They are not part of an official schema or a final specification.
//!
//! Policies are data only. Nothing in a policy is executed.

#![forbid(unsafe_code)]

mod container;
mod error;
pub mod package;
mod policy;

pub use container::{
    compile, read_package, read_package_from, VerifiedPackage, FORMAT_VERSION, HEADER_LEN, MAGIC,
    MAX_PACKAGE_BYTES, MAX_POLICY_BYTES, SEED_LEN,
};
pub use error::{Diagnostic, Error, Position};
pub use package::{PackageError, PinnedKey};
pub use policy::{Policy, MAX_INPUT_BYTES};

#[cfg(test)]
mod tests;
