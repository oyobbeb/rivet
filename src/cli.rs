use crate::{Result, masking, signing};
use std::{env, path::Path};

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

pub(super) fn run() -> Result<()> {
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
            let (text, table_bytes, restored) = masking::demo(source)?;
            println!(
                "Original\n{source}\nMasked\n{text}\nEncrypted name table: {table_bytes} bytes\n\nRestored\n{restored}"
            );
        }
        (Some("keygen"), [path]) => masking::keygen(path)?,
        (Some("mask"), [input, keyfile, out]) => {
            masking::mask_file(input, keyfile, out)?;
            println!("Created masked.rs and names.rvn. Keep the key and table private.");
        }
        (Some("restore"), [dir, keyfile, dest]) => masking::restore_file(dir, keyfile, dest)?,
        _ => return Err(HELP.into()),
    }
    Ok(())
}
