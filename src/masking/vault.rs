//! Only the table of original identifiers is encrypted. The source stays readable.
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"RVN1";
const AUTH: &str = "authentication failed: check the key, masked file and table";
pub type Key = Zeroizing<[u8; 32]>;

pub fn random<const N: usize>() -> Result<[u8; N], &'static str> {
    let mut value = [0; N];
    OsRng
        .try_fill_bytes(&mut value)
        .map_err(|_| "OS random source unavailable")?;
    Ok(value)
}

fn aad(masked: &str) -> Vec<u8> {
    [MAGIC.as_slice(), masked.as_bytes()].concat()
}

pub fn seal(names: &[String], masked: &str, key: &Key) -> Result<Vec<u8>, &'static str> {
    let cipher = Aes256Gcm::new((&**key).into());
    let nonce = Nonce::from(random::<12>()?);
    let data = Zeroizing::new(serde_json::to_vec(names).map_err(|_| "cannot encode names")?);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &data,
                aad: &aad(masked),
            },
        )
        .map_err(|_| "cannot seal name table")?;
    Ok([MAGIC.as_slice(), &nonce[..], &ciphertext[..]].concat())
}

pub fn open(bytes: &[u8], masked: &str, key: &Key) -> Result<Vec<String>, &'static str> {
    let (header, rest) = bytes.split_at_checked(4).ok_or(AUTH)?;
    if header != MAGIC {
        return Err("unknown table format");
    }
    let (iv, ciphertext) = rest.split_at_checked(12).ok_or(AUTH)?;
    let nonce = Nonce::from(<[u8; 12]>::try_from(iv).map_err(|_| AUTH)?);
    let cipher = Aes256Gcm::new((&**key).into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad(masked),
                },
            )
            .map_err(|_| AUTH)?,
    );
    serde_json::from_slice(&plain).map_err(|_| "invalid name table")
}
