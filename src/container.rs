// SPDX-License-Identifier: Apache-2.0
//! The `SMPK` container, wire-spec v0.1.1 (container format 2).
//!
//! Framing, hashing, signing and verification live in [`crate::package`], which
//! is shared byte for byte with `naked_harness`. This module adds the compiler
//! front end (TOML to canonical JSON) and policy validation after
//! authentication.

use std::io::Read;

use crate::error::Error;
use crate::package::{self, PinnedKey};
use crate::policy::Policy;

pub use crate::package::{
    FORMAT_VERSION, HEADER_LEN, MAGIC, MAX_PACKAGE_BYTES, MAX_POLICY_BYTES, SEED_LEN,
};

/// Compiles a `.sm.toml` source into a signed `.sm` archive.
///
/// `seed` is the caller's 32-byte Ed25519 secret seed. This crate never
/// generates, prints or stores it. Only validated policies can be signed.
pub fn compile(source: &[u8], seed: &[u8]) -> Result<Vec<u8>, Error> {
    let seed: &[u8; SEED_LEN] = seed
        .try_into()
        .map_err(|_| Error::SeedLength { len: seed.len() })?;
    // These bytes are final: they are hashed, signed and stored unchanged.
    let payload = Policy::from_toml(source)?.to_canonical_json();
    Ok(package::pack_archive(&payload, seed)?)
}

/// An authenticated package whose payload passed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPackage {
    payload: Vec<u8>,
    policy: Policy,
    fingerprint: [u8; package::DIGEST_LEN],
}

impl VerifiedPackage {
    /// The exact signed bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The package fingerprint, `SHA-256(header[0..16] || payload)`, equal to
    /// the archive's digest field (wire-spec section 10).
    pub fn fingerprint(&self) -> &[u8; package::DIGEST_LEN] {
        &self.fingerprint
    }
}

/// Reads, authenticates and validates an in-memory archive.
///
/// See [`read_package_from`].
pub fn read_package(archive: &[u8], public_key: &[u8; 32]) -> Result<VerifiedPackage, Error> {
    let key = PinnedKey::from_bytes(public_key)?;
    let payload = package::unpack_archive(archive, &key)?.to_vec();
    verified(payload)
}

/// Reads one archive that must extend to the end of `reader`.
///
/// Checks run in the order of wire-spec section 7: the pinned key first, then
/// structure, digest and strict signature. The payload is not parsed until all
/// of them have passed. `public_key` must come from a trusted channel.
///
/// The payload is not required to be in canonical form.
pub fn read_package_from<R: Read>(
    reader: R,
    public_key: &[u8; 32],
) -> Result<VerifiedPackage, Error> {
    let key = PinnedKey::from_bytes(public_key)?;
    let payload = package::unpack_archive_from(reader, &key)?;
    verified(payload)
}

/// Builds the result from an authenticated payload. A signature does not prove
/// the policy is valid, so it is validated here.
fn verified(payload: Vec<u8>) -> Result<VerifiedPackage, Error> {
    let fingerprint = package::fingerprint(&payload)?;
    let policy = Policy::from_json(&payload)?;
    Ok(VerifiedPackage { payload, policy, fingerprint })
}
