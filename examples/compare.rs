//! Fixed fixture experiment. Only the sample in this crate is compiled.
use std::{error::Error, fs, path::Path, process::Command};
use tempfile::tempdir;

fn main() -> Result<(), Box<dyn Error>> {
    let cli = std::env::current_exe()?
        .parent()
        .and_then(Path::parent)
        .ok_or("expected Cargo's examples directory")?
        .join(format!("rivet{}", std::env::consts::EXE_SUFFIX));
    if !cli.is_file() {
        return Err("run cargo build --locked first, using the same profile".into());
    }
    let temp = tempdir()?;
    let root = temp.path();
    fs::write(
        root.join("original.rs"),
        include_str!("../fixtures/price.rs"),
    )?;
    for args in [
        &["keygen", "sample.key"][..],
        &["mask", "original.rs", "sample.key", "out"],
        &["restore", "out", "sample.key", "restored.rs"],
    ] {
        if !Command::new(&cli)
            .current_dir(root)
            .args(args)
            .status()?
            .success()
        {
            return Err("fixture transform failed".into());
        }
    }

    // Keep the path, crate name and compiler flags identical across all three builds.
    let mut baseline = None;
    for path in ["original.rs", "out/masked.rs", "restored.rs"] {
        fs::copy(root.join(path), root.join("input.rs"))?;
        let status = Command::new("rustc")
            .current_dir(root)
            .args([
                "--edition=2024",
                "--crate-type=lib",
                "--crate-name=formula",
                "--emit=obj",
                "-O",
                "input.rs",
                "-o",
                "formula.o",
            ])
            .status()?;
        if !status.success() {
            return Err("fixture compile failed".into());
        }
        let obj = fs::read(root.join("formula.o"))?;
        let verdict = match &baseline {
            None => "baseline",
            Some(original) if original == &obj => "identical",
            Some(_) => "different",
        };
        println!("{path:<16} {:>7} bytes  {verdict}", obj.len());
        baseline.get_or_insert(obj);
    }
    println!("Object equality is specific to this fixture and toolchain.");
    Ok(())
}
