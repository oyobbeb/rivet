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

The CI workflow targets Linux, macOS and Windows. A local object comparison
reports an observation for that particular compiler and target. Avoid requiring
identical objects across different compilers.

Contributions are accepted under the project's [MIT license](LICENSE).
