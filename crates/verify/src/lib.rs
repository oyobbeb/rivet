#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

use ring::{
    digest,
    signature::{ED25519, UnparsedPublicKey},
};
use std::{
    fmt,
    fs::File,
    io::{self, Read},
    path::Path,
};

const DOMAIN: &[u8] = b"Rivet/file/v1/sha256\0";
const MESSAGE_LEN: usize = DOMAIN.len() + digest::SHA256_OUTPUT_LEN;

/// An I/O failure, malformed proof, or failed signature check.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Io(io::Error),
    NotRegularFile,
    InvalidKeyLength,
    InvalidSignatureLength,
    InvalidSignature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
            Self::NotRegularFile => f.write_str("expected a regular file"),
            Self::InvalidKeyLength | Self::InvalidSignatureLength => {
                f.write_str("invalid key or signature length")
            }
            Self::InvalidSignature => f.write_str("signature verification failed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

struct Proof<'a> {
    key: &'a [u8; 32],
    signature: &'a [u8; 64],
}

impl<'a> Proof<'a> {
    fn parse(key: &'a [u8], signature: &'a [u8]) -> Result<Self, Error> {
        Ok(Self {
            key: key.try_into().map_err(|_| Error::InvalidKeyLength)?,
            signature: signature
                .try_into()
                .map_err(|_| Error::InvalidSignatureLength)?,
        })
    }

    fn check(self, message: &[u8; MESSAGE_LEN]) -> Result<(), Error> {
        UnparsedPublicKey::new(&ED25519, self.key)
            .verify(message, self.signature)
            .map_err(|_| Error::InvalidSignature)
    }
}

fn message(hash: digest::Digest) -> [u8; MESSAGE_LEN] {
    let mut bytes = [0; MESSAGE_LEN];
    bytes[..DOMAIN.len()].copy_from_slice(DOMAIN);
    bytes[DOMAIN.len()..].copy_from_slice(hash.as_ref());
    bytes
}

/// Build the canonical Rivet v1 message for an external signer.
/// Reads a regular file through a single handle using a fixed-size buffer.
pub fn file_message(path: impl AsRef<Path>) -> Result<[u8; MESSAGE_LEN], Error> {
    let mut file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::NotRegularFile);
    }
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut buffer = [0; 32 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(message(hash.finish())),
            Ok(n) => hash.update(&buffer[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
}

/// Check in-memory bytes with a raw 32-byte public key and a raw 64-byte signature.
pub fn verify_bytes(bytes: &[u8], public_key: &[u8], signature: &[u8]) -> Result<(), Error> {
    Proof::parse(public_key, signature)?.check(&message(digest::digest(&digest::SHA256, bytes)))
}

/// Check a regular file with a raw 32-byte public key and a raw 64-byte signature.
pub fn verify_file(
    path: impl AsRef<Path>,
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    Proof::parse(public_key, signature)?.check(&file_message(path)?)
}
