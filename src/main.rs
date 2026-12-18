#![forbid(unsafe_code)]
mod formula;
mod signing;
mod vault;

use std::{
    env,
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    process::ExitCode,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HELP: &str = "Rivet

  rivet init NEW_KEY_DIRECTORY
  rivet sign FILE SIGNING_KEY NEW_SIGNATURE
  rivet verify FILE TRUSTED_PUBLIC_KEY SIGNATURE

  rivet demo
  rivet keygen KEY
  rivet mask FORMULA.rs KEY NEW_DIRECTORY
  rivet restore DIRECTORY KEY OUTPUT.rs

Masking accepts one standalone integer formula. Save keys separately.
Signatures are detached and require an independently trusted public key.";

fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err("input too large".into());
    }
    Ok(bytes)
}

fn key(path: &Path) -> Result<vault::Key> {
    let bytes = Zeroizing::new(read(path, 32)?);
    Ok(Zeroizing::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| "expected a 32-byte key")?,
    ))
}

fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = NamedTempFile::new_in(parent)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    Ok(())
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

fn run() -> Result<()> {
    let argv: Vec<_> = env::args_os().skip(1).collect();
    let args: Vec<&Path> = argv.iter().skip(1).map(Path::new).collect();
    match (argv.first().and_then(|s| s.to_str()), args.as_slice()) {
        (None | Some("help" | "--help" | "-h"), []) => println!("{HELP}"),
        (Some("-V" | "--version"), []) => println!("rivet {}", env!("CARGO_PKG_VERSION")),
        (Some("init"), [dir]) => {
            signing::init(dir)?;
            println!("Created signing.pk8 and verify.pub. Keep signing.pk8 private.");
        }
        (Some("sign"), [file, private, out]) => {
            signing::sign(file, private, out)?;
            println!("Wrote detached signature.");
        }
        (Some("verify"), [file, public, sig]) => {
            signing::verify(file, public, sig)?;
            println!("Signature valid for this file and key.");
        }
        (Some("demo"), []) => {
            let source = include_str!("../fixtures/price.rs");
            let secret = Zeroizing::new(vault::random()?);
            let (text, table) = mask(source, &secret)?;
            println!(
                "Original\n{source}\nMasked\n{text}\nEncrypted name table: {} bytes\n\nRestored\n{}",
                table.len(),
                restore(&text, &table, &secret)?
            );
        }
        (Some("keygen"), [path]) => {
            let secret = Zeroizing::new(vault::random::<32>()?);
            write_new(path, &secret[..])?;
        }
        (Some("mask"), [input, keyfile, out]) => {
            let source = String::from_utf8(read(input, 16_384)?)?;
            let (text, table) = mask(&source, &key(keyfile)?)?;
            fs::create_dir(out)?;
            write_new(&out.join("names.rvn"), &table)?;
            write_new(&out.join("masked.rs"), text.as_bytes())?;
            println!("Created masked.rs and names.rvn. Keep the key and table private.");
        }
        (Some("restore"), [dir, keyfile, dest]) => {
            let text = String::from_utf8(read(&dir.join("masked.rs"), 16_384)?)?;
            let table = read(&dir.join("names.rvn"), 65_536)?;
            let source = restore(&text, &table, &key(keyfile)?)?;
            write_new(dest, source.as_bytes())?;
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rivet: {e}");
            ExitCode::FAILURE
        }
    }
}
