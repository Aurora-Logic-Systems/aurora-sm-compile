// SPDX-License-Identifier: Apache-2.0
//! The `SMPK` container, format version 1.

use std::io::Read;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::policy::Policy;

pub const MAGIC: [u8; 4] = *b"SMPK";
pub const FORMAT_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 105;
pub const SEED_LEN: usize = 32;

/// Largest canonical payload, in bytes, inclusive. Supplied by the owner.
/// The draft wire specification does not state a value.
pub const MAX_POLICY_BYTES: usize = 1_048_576;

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
    if payload.len() > MAX_POLICY_BYTES {
        return Err(Error::PayloadTooLarge {
            len: payload.len() as u64,
        });
    }
    let length = u32::try_from(payload.len()).expect("MAX_POLICY_BYTES fits in u32");
    let signature = SigningKey::from_bytes(seed).sign(&payload);

    let mut archive = Vec::with_capacity(HEADER_LEN + payload.len());
    archive.extend_from_slice(&MAGIC);
    archive.push(FORMAT_VERSION);
    archive.extend_from_slice(&Sha256::digest(&payload));
    archive.extend_from_slice(&signature.to_bytes());
    archive.extend_from_slice(&length.to_be_bytes());
    archive.extend_from_slice(&payload);
    Ok(archive)
}

/// An authenticated package whose payload passed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPackage {
    payload: Vec<u8>,
    policy: Policy,
}

impl VerifiedPackage {
    /// The exact signed bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }
}

/// Reads, authenticates and validates an in-memory archive.
///
/// See [`read_package_from`].
pub fn read_package(archive: &[u8], public_key: &[u8; 32]) -> Result<VerifiedPackage, Error> {
    read_package_from(archive, public_key)
}

/// Reads one archive that must extend to the end of `reader`.
///
/// Checks run in the order of wire specification section 5. The payload is not
/// parsed until the digest and signature have both passed. `public_key` must
/// come from a trusted channel. Verification uses `verify_strict`, a
/// **provisional** choice.
///
/// The payload is not required to be in canonical form.
pub fn read_package_from<R: Read>(
    mut reader: R,
    public_key: &[u8; 32],
) -> Result<VerifiedPackage, Error> {
    // 1. Header present.
    let mut header = Vec::with_capacity(HEADER_LEN);
    reader
        .by_ref()
        .take(HEADER_LEN as u64)
        .read_to_end(&mut header)?;
    let header: [u8; HEADER_LEN] = header.try_into().map_err(|_| Error::FileTooShort)?;

    let (magic, rest) = header.split_at(4);
    let (version, rest) = rest.split_at(1);
    let (digest, rest) = rest.split_at(32);
    let (signature, length) = rest.split_at(64);

    // 2. Magic. 3. Format version.
    if magic != MAGIC {
        return Err(Error::BadMagic);
    }
    if version[0] != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion(version[0]));
    }
    // 4. Declared length, checked before allocating for the payload.
    let declared = u32::from_be_bytes(length.try_into().expect("length field is 4 bytes"));
    let n = usize::try_from(declared)
        .ok()
        .filter(|&n| n <= MAX_POLICY_BYTES)
        .ok_or(Error::PayloadTooLarge {
            len: declared.into(),
        })?;
    // 5. Exactly `n` bytes remain. Reading one extra byte detects trailing data.
    let mut payload = Vec::with_capacity(n + 1);
    reader.take(n as u64 + 1).read_to_end(&mut payload)?;
    if payload.len() != n {
        return Err(Error::LengthMismatch { declared });
    }
    // 6. Digest.
    if Sha256::digest(&payload).as_slice() != digest {
        return Err(Error::DigestMismatch);
    }
    // 7. Signature.
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| Error::InvalidPublicKey)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::BadSignature)?;
    key.verify_strict(&payload, &signature)
        .map_err(|_| Error::BadSignature)?;

    // Authenticated. A signature does not prove the policy is valid.
    let policy = Policy::from_json(&payload)?;
    Ok(VerifiedPackage { payload, policy })
}
