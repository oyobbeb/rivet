# Contributing to Rivet

Use a current stable Rust toolchain and a native linker. Run from the project root.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked
cargo test --locked
cargo run --locked --example compare
```

Keep each pull request focused. Include a failing regression case, the expected
behavior and the platforms you tested. Use synthetic files and temporary keys.
Read [SECURITY.md](SECURITY.md) before proposing changes to key handling.

Good first contributions include a negative CLI test, a clearer error message
or an additional small arithmetic fixture. For a proposed syntax extension,
cover both a successful rewrite and rejection of ambiguous input. For a file
format change, describe migration and compatibility before changing the version.

## Source layout

Rivet builds the `rivet` command from a single Cargo package, `rivet-native`.

- [`main.rs`](src/main.rs) sets the exit status and reports errors.
- [`cli.rs`](src/cli.rs) handles arguments, command dispatch and output.
- [`files.rs`](src/files.rs) limits reads and writes new files without overwriting existing ones.
- [`signing.rs`](src/signing.rs) creates signing keys, signs files and verifies signatures.
- [`masking.rs`](src/masking.rs) runs the identifier example. Its private modules
  [`formula`](src/masking/formula.rs) and [`vault`](src/masking/vault.rs) handle
  syntax rewriting and the encrypted name table.

Keep unit tests next to the code they exercise. Test the command line in
[`tests/cli.rs`](tests/cli.rs) with disposable inputs.

## Platform checks

The CI workflow targets Linux, macOS and Windows. A local object comparison
reports an observation for that particular compiler and target. Avoid requiring
identical objects across different compilers.

Contributions are accepted under the project's [MIT license](LICENSE).
