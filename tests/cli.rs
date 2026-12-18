use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use tempfile::tempdir;

fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rivet"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}
fn ok(dir: &Path, args: &[&str]) {
    let result = cli(dir, args);
    assert!(result.status.success(), "{args:?}: {result:?}");
}
fn make(dir: &Path, source: &str) {
    fs::write(dir.join("input.rs"), source).unwrap();
    ok(dir, &["keygen", "private.key"]);
    ok(dir, &["mask", "input.rs", "private.key", "out"]);
}

#[test]
fn help_and_invalid_usage_go_to_different_streams() {
    let dir = tempdir().unwrap();
    let help = cli(dir.path(), &["--help"]);
    assert!(help.status.success());
    assert!(!help.stdout.is_empty() && help.stderr.is_empty());

    let missing_args = cli(dir.path(), &["verify"]);
    assert!(!missing_args.status.success());
    assert!(missing_args.stdout.is_empty());
    assert!(missing_args.stderr.ends_with(&help.stdout));
}

#[test]
fn sample_compiles_and_matches_for_10001_quantities() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    let sample = include_str!("../fixtures/price.rs");
    make(d, sample);
    let text = fs::read_to_string(d.join("out/masked.rs")).unwrap();
    assert!(text.contains("pub fn price(v0: u32)"));
    assert!(!text.contains("unit_price") && !text.contains("quantity"));
    let table = fs::read(d.join("out/names.rvn")).unwrap();
    assert!(!table.windows(10).any(|x| x == b"unit_price"));
    ok(d, &["restore", "out", "private.key", "restored.rs"]);
    assert_eq!(fs::read_to_string(d.join("restored.rs")).unwrap(), sample);

    // Only compile this repository's fixed sample. The CLI never invokes rustc.
    fs::write(
        d.join("compare.rs"),
        r#"
        mod original {include!("input.rs");}
        mod masked {include!("out/masked.rs");}
        mod restored {include!("restored.rs");}
        fn main(){
            for i in 0..=10_000 {
                let price=original::price(i);
                assert_eq!(price,masked::price(i));
                assert_eq!(price,restored::price(i));
            }
        }
    "#,
    )
    .unwrap();
    let exe = d.join(format!("compare{}", std::env::consts::EXE_SUFFIX));
    let comp = Command::new("rustc")
        .current_dir(d)
        .args(["--edition=2024", "-O", "compare.rs", "-o"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(comp.status.success(), "{comp:?}");
    assert!(Command::new(exe).status().unwrap().success());
}

#[test]
fn resolves_shadowing_without_leaking_bindings_across_branches() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    make(
        d,
        "fn score(v1:u32)->u32{ let points = v1 + 1; if points > 2 { let points = points * 2; return points; } points + v1 }",
    );
    let masked = fs::read_to_string(d.join("out/masked.rs")).unwrap();
    assert!(masked.contains("let v1 = v0 + 1;"));
    assert!(masked.contains("let v2 = v1 * 2;"));
    assert!(masked.contains("return v2;"));
    assert!(masked.contains("v1 + v0"));
    ok(d, &["restore", "out", "private.key", "out.rs"]);
    assert!(
        fs::read_to_string(d.join("out.rs"))
            .unwrap()
            .contains("let points = points * 2;")
    );
}

#[test]
fn wrong_key_altered_source_and_damaged_tables_fail_closed() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    make(d, include_str!("../fixtures/price.rs"));
    ok(d, &["keygen", "wrong.key"]);
    let rejects = |key| {
        assert!(
            !cli(d, &["restore", "out", key, "result.rs"])
                .status
                .success()
        );
        assert!(!d.join("result.rs").exists());
    };
    rejects("wrong.key");
    let file = d.join("out/masked.rs");
    let source = fs::read_to_string(&file).unwrap();
    fs::write(&file, source.replace("3000", "5000")).unwrap();
    rejects("private.key");
    fs::write(file, source).unwrap();
    let path = d.join("out/names.rvn");
    let data = fs::read(&path).unwrap();
    for i in [0, 5, 16, data.len() - 1] {
        let mut changed = data.clone();
        changed[i] ^= 1;
        fs::write(&path, changed).unwrap();
        rejects("private.key");
    }
    for size in [0, 3, 5, 14, 16, 31] {
        fs::write(&path, &data[..size]).unwrap();
        rejects("private.key");
    }
}

#[test]
fn repeated_masking_changes_the_encrypted_table_only() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    make(d, include_str!("../fixtures/price.rs"));
    ok(d, &["mask", "input.rs", "private.key", "second"]);
    let read = |name| fs::read(d.join(name)).unwrap();
    assert_eq!(read("out/masked.rs"), read("second/masked.rs"));
    assert_ne!(read("out/names.rvn"), read("second/names.rvn"));
}

#[test]
fn refuses_to_overwrite_inputs() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    make(d, include_str!("../fixtures/price.rs"));
    let key = fs::read(d.join("private.key")).unwrap();
    assert_eq!(key.len(), 32);
    for args in [
        &["keygen", "private.key"][..],
        &["mask", "input.rs", "private.key", "out"],
        &["restore", "out", "private.key", "private.key"],
    ] {
        assert!(!cli(d, args).status.success());
    }
    assert_eq!(key, fs::read(d.join("private.key")).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(d.join("private.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
}

#[test]
fn rejects_unsupported_inputs_without_writing_output() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    ok(d, &["keygen", "private.key"]);
    for input in [
        "fn f(x:u32)->u32 { x + unknown }",
        "fn f(x:u32)->u32 { g(x) }",
        "fn f(x:u32)->u32 { x + m!() }",
        "fn f(x:u32)->u32 { unsafe { x } }",
        "fn f(x:u32)->u32 { let mut t=x; t+=1; t }",
        "fn f(x:u32)->u32{x} fn g(x:u32)->u32{x}",
        "#[inline] fn f(x:u32)->u32{x}",
        "struct Record;",
        "fn f<T>(a:T)->T{a}",
        "fn f(x:u32)->u32{if true {let secret=1;} secret}",
    ] {
        fs::write(d.join("input.rs"), input).unwrap();
        assert!(
            !cli(d, &["mask", "input.rs", "private.key", "out"])
                .status
                .success(),
            "{input}"
        );
        assert!(!d.join("out").exists());
    }
}

#[test]
fn detached_signature_verifies_exact_bytes_only() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    ok(d, &["init", "keys"]);
    ok(d, &["init", "other"]);
    let path = d.join("sample data");
    let mut data = vec![17; 100_000];
    fs::write(&path, &data).unwrap();
    let sig = ["sign", "sample data", "keys/signing.pk8", "signed.sig"];
    ok(d, &sig);
    let verify = ["verify", "sample data", "keys/verify.pub", "signed.sig"];
    ok(d, &verify);
    assert_eq!(fs::read(&path).unwrap(), data);
    assert!(!cli(d, &sig).status.success());
    assert!(!cli(d, &["init", "keys"]).status.success());
    let bad = ["verify", "sample data", "other/verify.pub", "signed.sig"];
    assert!(!cli(d, &bad).status.success());
    data[80_000] ^= 1;
    fs::write(&path, &data).unwrap();
    assert!(!cli(d, &verify).status.success());
    data[80_000] ^= 1;
    fs::write(&path, &data).unwrap();
    ok(d, &verify);
    let mut damaged = fs::read(d.join("signed.sig")).unwrap();
    damaged[0] ^= 1;
    fs::write(d.join("signed.sig"), damaged).unwrap();
    assert!(!cli(d, &verify).status.success());
    fs::write(d.join("signed.sig"), [0; 63]).unwrap();
    assert!(!cli(d, &verify).status.success());
}
