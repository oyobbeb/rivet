//! Detached file signatures for local verification against a trusted public key.
use crate::Result;
use crate::files::{read, write_new};
use ring::{
    digest,
    rand::SystemRandom,
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use std::{
    fs::{DirBuilder, File},
    io::Read,
    path::Path,
};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"Rivet/file/v1/sha256\0";

pub fn init(dir: &Path) -> Result<()> {
    let private = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "key generation failed")?;
    let pair = Ed25519KeyPair::from_pkcs8(private.as_ref()).map_err(|_| "invalid key")?;
    let builder = &mut DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    write_new(&dir.join("signing.pk8"), private.as_ref())?;
    write_new(&dir.join("verify.pub"), pair.public_key().as_ref())?;
    Ok(())
}

fn message(path: &Path) -> Result<Vec<u8>> {
    let mut f = File::open(path)?;
    if !f.metadata()?.is_file() {
        return Err("expected a regular file".into());
    }
    let mut digest = digest::Context::new(&digest::SHA256);
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    Ok([DOMAIN, digest.finish().as_ref()].concat())
}

pub fn sign(file: &Path, private: &Path, out: &Path) -> Result<()> {
    let der = Zeroizing::new(read(private, 512)?);
    let pair = Ed25519KeyPair::from_pkcs8(&der)
        .map_err(|_| "expected an Ed25519 signing key from rivet init")?;
    write_new(out, pair.sign(&message(file)?).as_ref())
}

pub fn verify(file: &Path, public: &Path, signature: &Path) -> Result<()> {
    let public = read(public, 32)?;
    let signature = read(signature, 64)?;
    if public.len() != 32 || signature.len() != 64 {
        return Err("invalid key or signature length".into());
    }
    UnparsedPublicKey::new(&ED25519, public)
        .verify(&message(file)?, &signature)
        .map_err(|_| "signature verification failed")?;
    Ok(())
}
