use rivet_verify::{Error, verify_bytes, verify_file};
use std::{io::ErrorKind, path::Path};

// OpenSSL signed the Rivet v1 domain followed by the artifact's raw SHA-256 digest.
const ARTIFACT: &[u8] = include_bytes!("vector/artifact.bin");
const KEY: &[u8; 32] = include_bytes!("vector/public.bin");
const SIGNATURE: &[u8; 64] = include_bytes!("vector/signature.bin");

#[test]
fn accepts_openssl_fixture_in_memory_and_on_disk() {
    verify_bytes(ARTIFACT, KEY, SIGNATURE).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vector/artifact.bin");
    verify_file(fixture, KEY, SIGNATURE).unwrap();
}

#[test]
fn rejects_each_changed_input() {
    let mut artifact = ARTIFACT.to_vec();
    let mut key = *KEY;
    let mut signature = *SIGNATURE;
    artifact[0] ^= 1;
    key[0] ^= 1;
    signature[0] ^= 1;
    for result in [
        verify_bytes(&artifact, KEY, SIGNATURE),
        verify_bytes(ARTIFACT, &key, SIGNATURE),
        verify_bytes(ARTIFACT, KEY, &signature),
    ] {
        assert!(matches!(result, Err(Error::InvalidSignature)));
    }
}

#[test]
fn validates_exact_lengths_before_opening_files() {
    let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vector/missing");
    for key in [&KEY[..31], &[0; 33]] {
        assert!(matches!(
            verify_file(&missing, key, SIGNATURE),
            Err(Error::InvalidKeyLength)
        ));
    }
    for signature in [&SIGNATURE[..63], &[0; 65]] {
        assert!(matches!(
            verify_file(&missing, KEY, signature),
            Err(Error::InvalidSignatureLength)
        ));
    }
    assert!(matches!(verify_file(&missing, KEY, SIGNATURE),
        Err(Error::Io(err)) if err.kind() == ErrorKind::NotFound));
}

#[test]
fn directories_are_not_artifacts() {
    assert!(matches!(
        verify_file("tests/vector", KEY, SIGNATURE),
        Err(Error::NotRegularFile | Error::Io(_))
    ));
}
