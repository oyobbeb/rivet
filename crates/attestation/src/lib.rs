//! Bind evidence to an enrolled key and a single scoped device operation.
//! A valid quote proves what the pinned key signed. A software key can make
//! the same claim. Hardware provenance requires independent enrollment checks.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use ring::{
    digest::{self, SHA256},
    signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey},
};
use std::fmt;

/// A provider's trusted policy, parameterized by its evidence format.
pub trait Verifier<E> {
    /// Failure reported by this provider.
    type Error;

    /// Check evidence against a server-computed binding.
    /// The caller must enforce challenge freshness, single use and authorization.
    fn verify(&self, expected: &[u8; 32], evidence: E) -> Result<(), Self::Error>;
}

/// A rejected key, quote or policy comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Expected a 65-byte uncompressed SEC1 key.
    InvalidKey,
    /// The quote does not match the supported TPM profile.
    InvalidQuote,
    /// The pinned attestation key rejected the signature.
    InvalidSignature,
    /// The signed challenge differs from the expected binding.
    WrongBinding,
    /// The signed measurements differ from policy.
    WrongMeasurements,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidKey => "expected an uncompressed P-256 public key",
            Self::InvalidQuote => "invalid TPM quote profile",
            Self::InvalidSignature => "invalid quote signature",
            Self::WrongBinding => "quote binding mismatch",
            Self::WrongMeasurements => "PCR digest mismatch",
        })
    }
}

impl std::error::Error for Error {}

fn key(bytes: &[u8]) -> Result<&[u8; 65], Error> {
    let key: &[u8; 65] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
    if key[0] != 4 {
        return Err(Error::InvalidKey);
    }
    Ok(key)
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut digest = digest::Context::new(&SHA256);
    for part in parts {
        digest.update(part);
    }
    let mut bytes = [0; 32];
    bytes.copy_from_slice(digest.finish().as_ref());
    bytes
}

/// Compute SHA-256 over the Rivet domain, enrolled device key and exact
/// Scope::message(nonce) bytes. Verify the device signature separately.
pub fn binding(device_key: &[u8], device_message: &[u8]) -> Result<[u8; 32], Error> {
    Ok(hash(&[
        b"Rivet/attestation/v1\0",
        key(device_key)?,
        device_message,
    ]))
}

/// A TPM 2.0 lab profile pinned by the server before receiving evidence.
pub struct Tpm2 {
    ak: [u8; 65],
    pcr_digest: [u8; 32],
}

impl Tpm2 {
    /// Pin a P-256 attestation key and raw SHA-256 bank values for PCRs 0 and 7.
    /// The signature verifier checks curve membership during verification.
    pub fn new(ak: &[u8], pcr0: &[u8; 32], pcr7: &[u8; 32]) -> Result<Self, Error> {
        Ok(Self {
            ak: *key(ak)?,
            pcr_digest: hash(&[pcr0, pcr7]),
        })
    }
}

/// Untrusted output of a single TPM2_Quote operation.
pub struct Tpm2Quote<'a> {
    /// Raw signed TPMS_ATTEST, without a TPM2B length prefix.
    pub attest: &'a [u8],
    /// ECDSA P-256 signature in ASN.1 DER.
    pub signature_der: &'a [u8],
}

impl Verifier<Tpm2Quote<'_>> for Tpm2 {
    type Error = Error;

    fn verify(&self, expected: &[u8; 32], quote: Tpm2Quote<'_>) -> Result<(), Error> {
        let (binding, pcr_digest) = fields(quote.attest).ok_or(Error::InvalidQuote)?;
        if !(8..=72).contains(&quote.signature_der.len()) {
            return Err(Error::InvalidSignature);
        }
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.ak)
            .verify(quote.attest, quote.signature_der)
            .map_err(|_| Error::InvalidSignature)?;
        if binding != expected {
            return Err(Error::WrongBinding);
        }
        if pcr_digest != &self.pcr_digest {
            return Err(Error::WrongMeasurements);
        }
        Ok(())
    }
}

fn fields(bytes: &[u8]) -> Option<(&[u8; 32], &[u8; 32])> {
    // TPM_GENERATED_VALUE, TPM_ST_ATTEST_QUOTE, a 34-byte SHA-256 qualified name.
    let bytes = bytes.strip_prefix(b"\xffTCG\x80\x18\x00\x22\x00\x0b")?;
    let (_name_hash, bytes) = bytes.split_first_chunk::<32>()?;
    let (extra_data, bytes) = bytes.strip_prefix(b"\x00\x20")?.split_first_chunk::<32>()?;
    let (_clock_and_counters, bytes) = bytes.split_first_chunk::<16>()?;
    let (0 | 1, bytes) = bytes.split_first()? else {
        return None;
    };
    let (_firmware_version, bytes) = bytes.split_first_chunk::<8>()?;
    // One SHA-256 selection, three-byte bitmap with bits 0 and 7, 32-byte digest.
    let digest = bytes.strip_prefix(b"\x00\x00\x00\x01\x00\x0b\x03\x81\x00\x00\x00\x20")?;
    Some((extra_data, digest.try_into().ok()?))
}
