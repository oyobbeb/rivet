#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey},
};
use std::{
    collections::{HashMap, hash_map::Entry},
    fmt,
    time::{Duration, Instant},
};

const DOMAIN: &[u8] = b"Rivet/device/v1\0";
const CAPACITY: usize = 4096;
const LIFETIME: Duration = Duration::from_secs(60);

/// Validation and challenge failures. Keep detailed errors local to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// An identifier is empty, too long or contains a disallowed byte.
    InvalidScope,
    /// The key does not have the uncompressed P-256 encoding.
    InvalidPublicKey,
    /// The challenge store has reached its outstanding limit.
    Capacity,
    /// The OS could not supply a fresh nonce.
    RandomUnavailable,
    /// The nonce was never issued, was evicted, or has already been used.
    UnknownChallenge,
    /// The nonce reached its deadline.
    Expired,
    /// The current key or scope differs from the approval at issuance.
    EnrollmentChanged,
    /// Verification failed for this key and message.
    InvalidSignature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidScope => "invalid device scope",
            Self::InvalidPublicKey => "expected an uncompressed P-256 public key",
            Self::Capacity => "too many outstanding challenges",
            Self::RandomUnavailable => "fresh random nonce unavailable",
            Self::UnknownChallenge => "unknown or consumed challenge",
            Self::Expired => "challenge expired",
            Self::EnrollmentChanged => "device approval changed",
            Self::InvalidSignature => "invalid device signature",
        })
    }
}

impl std::error::Error for Error {}

/// Exact service, tenant, device and action covered by a device proof.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Scope([String; 4]);

impl Scope {
    /// Each identifier accepts 1 to 64 ASCII letters, digits, dots, underscores or hyphens.
    pub fn new(audience: &str, tenant: &str, device: &str, action: &str) -> Result<Self, Error> {
        let fields = [audience, tenant, device, action];
        for field in fields {
            if !(1..=64).contains(&field.len())
                || !field
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(Error::InvalidScope);
            }
        }
        Ok(Self(fields.map(str::to_owned)))
    }

    /// Bytes for the device's ECDSA P-256 with SHA-256 signing operation.
    /// Use the expected local scope. Sign the message directly with a DER-output
    /// SHA-256 signing API, without hashing it beforehand.
    pub fn message(&self, nonce: &[u8; 32]) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        for field in &self.0 {
            bytes.extend_from_slice(field.as_bytes());
            bytes.push(0);
        }
        bytes.extend_from_slice(nonce);
        bytes
    }
}

/// An administrator-approved device public key for one scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrollment {
    scope: Scope,
    public_key: [u8; 65],
}

impl Enrollment {
    /// Use a trusted enrollment record. This checks SEC1 length and prefix.
    /// The verifier checks that the point lies on P-256 during proof verification.
    pub fn new(scope: Scope, public_key: &[u8]) -> Result<Self, Error> {
        let public_key: [u8; 65] = public_key.try_into().map_err(|_| Error::InvalidPublicKey)?;
        if public_key[0] != 4 {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self { scope, public_key })
    }

    /// The public point approved by the administrator, in uncompressed SEC1 form.
    pub fn public_key(&self) -> &[u8; 65] {
        &self.public_key
    }

    /// The exact device proof message for this enrollment and challenge.
    pub fn message(&self, nonce: &[u8; 32]) -> Vec<u8> {
        self.scope.message(nonce)
    }
}

struct Pending {
    enrollment: Enrollment,
    expires_at: Instant,
}

/// One authoritative, in-memory set of up to 4096 outstanding challenges.
/// Serialize access across requests. A process restart invalidates all pending proofs.
#[derive(Default)]
pub struct Challenges {
    pending: HashMap<[u8; 32], Pending>,
}

impl Challenges {
    /// Issue a random nonce bound to this approval for 60 seconds.
    pub fn issue(&mut self, enrollment: &Enrollment) -> Result<[u8; 32], Error> {
        let now = Instant::now();
        if self.pending.len() >= CAPACITY {
            self.pending.retain(|_, item| item.expires_at > now);
            if self.pending.len() >= CAPACITY {
                return Err(Error::Capacity);
            }
        }
        let mut nonce = [0; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::RandomUnavailable)?;
        let Entry::Vacant(slot) = self.pending.entry(nonce) else {
            return Err(Error::RandomUnavailable);
        };
        slot.insert(Pending {
            enrollment: enrollment.clone(),
            expires_at: now + LIFETIME,
        });
        Ok(nonce)
    }

    /// Consume the nonce on the first attempt, including a failed one.
    /// Look up the current enrollment on the server and deny revoked approvals
    /// before calling this method. Accept only ASN.1 DER ECDSA signatures.
    pub fn verify(
        &mut self,
        enrollment: &Enrollment,
        nonce: &[u8; 32],
        signature_der: &[u8],
    ) -> Result<(), Error> {
        let issued = self.pending.remove(nonce).ok_or(Error::UnknownChallenge)?;
        if Instant::now() >= issued.expires_at {
            return Err(Error::Expired);
        }
        if enrollment != &issued.enrollment {
            return Err(Error::EnrollmentChanged);
        }
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, enrollment.public_key())
            .verify(&enrollment.message(nonce), signature_der)
            .map_err(|_| Error::InvalidSignature)
    }
}

#[cfg(test)]
mod tests;
