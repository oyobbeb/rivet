//! Detached file signatures for local verification against a trusted public key.
use crate::Result;
use crate::files::{read, write_new};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{fs::DirBuilder, path::Path};
use zeroize::Zeroizing;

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

pub fn sign(file: &Path, private: &Path, out: &Path) -> Result<()> {
    let der = Zeroizing::new(read(private, 512)?);
    let pair = Ed25519KeyPair::from_pkcs8(&der)
        .map_err(|_| "expected an Ed25519 signing key from rivet init")?;
    write_new(out, pair.sign(&rivet_verify::file_message(file)?).as_ref())
}

pub fn verify(file: &Path, public: &Path, signature: &Path) -> Result<()> {
    let public = read(public, 32)?;
    let signature = read(signature, 64)?;
    rivet_verify::verify_file(file, &public, &signature)?;
    Ok(())
}
