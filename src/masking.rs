//! Reversible identifier masking for one standalone formula.
mod formula;
mod vault;

use crate::Result;
use crate::files::{read, write_new};
use std::{fs, path::Path};
use zeroize::Zeroizing;

const SOURCE_LIMIT: u64 = 16_384;
const TABLE_LIMIT: u64 = 65_536;

pub(super) fn demo(source: &str) -> Result<(String, usize, String)> {
    let secret = generate_key()?;
    let (text, table) = mask(source, &secret)?;
    let restored = restore(&text, &table, &secret)?;
    Ok((text, table.len(), restored))
}

pub(super) fn keygen(path: &Path) -> Result<()> {
    let secret = generate_key()?;
    write_new(path, &secret[..])
}

pub(super) fn mask_file(input: &Path, keyfile: &Path, out: &Path) -> Result<()> {
    let source = String::from_utf8(read(input, SOURCE_LIMIT)?)?;
    let (text, table) = mask(&source, &read_key(keyfile)?)?;
    fs::create_dir(out)?;
    write_new(&out.join("names.rvn"), &table)?;
    write_new(&out.join("masked.rs"), text.as_bytes())
}

pub(super) fn restore_file(dir: &Path, keyfile: &Path, dest: &Path) -> Result<()> {
    let text = String::from_utf8(read(&dir.join("masked.rs"), SOURCE_LIMIT)?)?;
    let table = read(&dir.join("names.rvn"), TABLE_LIMIT)?;
    let source = restore(&text, &table, &read_key(keyfile)?)?;
    write_new(dest, source.as_bytes())
}

fn generate_key() -> Result<vault::Key> {
    Ok(Zeroizing::new(vault::random()?))
}

fn read_key(path: &Path) -> Result<vault::Key> {
    let bytes = Zeroizing::new(read(path, 32)?);
    Ok(Zeroizing::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| "expected a 32-byte key")?,
    ))
}

fn mask(source: &str, key: &vault::Key) -> Result<(String, Vec<u8>)> {
    let (text, names) = formula::rewrite(source, None)?;
    if names.is_empty() {
        return Err("formula has no identifiers to mask".into());
    }
    let table = vault::seal(&names, &text, key)?;
    // Check now so the CLI never knowingly produces an unrestorable pair.
    let restored = restore(&text, &table, key)?;
    if formula::rewrite(&restored, None)? != (text.clone(), names) {
        return Err("round-trip verification failed".into());
    }
    Ok((text, table))
}

fn restore(text: &str, table: &[u8], key: &vault::Key) -> Result<String> {
    let names = vault::open(table, text, key)?;
    Ok(formula::rewrite(text, Some(&names))?.0)
}
