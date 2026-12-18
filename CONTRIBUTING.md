# Contributing to Rivet

Use a current stable Rust toolchain and a native linker. Run from the project root.

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
cargo run --locked --example compare
```

Keep each pull request focused. Include a failing regression case, the expected
behavior and the platforms you tested. Use synthetic files and temporary keys.
Read [SECURITY.md](SECURITY.md) before proposing changes to key handling.

## Branches

- `main` points to a stable commit in the history of `develop`. Advance it
  only to a tested commit that leaves `develop` at least one commit ahead.
- `develop` is the default branch. Integrate features here.
- Start every `feature/<topic>` from the latest `develop`, including fixes
  and documentation. Rebase on `develop` before integration if it has moved.

Use rebase or squash to integrate each feature. Keep the history linear.
For a direct integration, fast-forward `develop` to the tested tip after
rebasing or squashing locally. CI checks branch ancestry on pushes and
checks both the source and target of pull requests.

## Choosing a change

Good first contributions include a negative CLI test, a clearer error message
or an additional small arithmetic fixture. For a proposed syntax extension,
cover both a successful rewrite and rejection of ambiguous input. For a file
format change, describe migration and compatibility before changing the version.

## Source layout

The root workspace includes the `rivet-native` CLI, three libraries and a
reference server. The optional adapters use separate manifests and lockfiles
to keep their platform and toolchain dependencies out of the core.

- [`crates/verify`](crates/verify/) owns the release signature format and independent test vector.
- [`crates/device`](crates/device/) owns the challenge protocol, expiry and replay checks.
- [`crates/attestation`](crates/attestation/) binds evidence to an operation and checks the TPM quote.
- [`server`](server/) loads operator policy and protects the launch endpoint.
- [`integrations/tauri`](integrations/tauri/) checks release data before exposing it to native code.
- [`integrations/mobile`](integrations/mobile/) contains the Swift, C and JNI boundaries.

The CLI lives in [`src`](src/).

- [`main.rs`](src/main.rs) sets the exit status and reports errors.
- [`cli.rs`](src/cli.rs) handles arguments, command dispatch and output.
- [`files.rs`](src/files.rs) limits reads and writes new files without overwriting existing ones.
- [`signing.rs`](src/signing.rs) owns the private signing operations and calls the verifier.
- [`masking.rs`](src/masking.rs) runs the identifier example. Its private modules
  [`formula`](src/masking/formula.rs) and [`vault`](src/masking/vault.rs) handle
  syntax rewriting and the encrypted name table.

Keep unit tests next to the code they exercise. Test the command line in
[`tests/cli.rs`](tests/cli.rs) with disposable inputs.

## Platform checks

Run the [server exchange](server/README.md) with Python 3 and OpenSSL 3.
Use Docker for the [software TPM exchange](server/README.md#require-a-tpm-quote-in-the-lab).
Run `cargo test --manifest-path integrations/tauri/Cargo.toml --locked` with
the [Tauri prerequisites](integrations/tauri/README.md). The [mobile checks](integrations/mobile/README.md)
compile the native libraries and exercise Swift and Java with disposable keys.
Keep real devices and simulator results separate in reports.

The CI workflow targets Linux, macOS and Windows for the root workspace. A local object comparison
reports an observation for that particular compiler and target. Avoid requiring
identical objects across different compilers.

Contributions are accepted under the project's [MIT license](LICENSE).
