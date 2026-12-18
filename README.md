<p align="center"><img src="assets/rivet.svg" alt="An R secured by a sliding bolt" width="96"></p>
<h1 align="center">Rivet</h1>
<p align="center">An open-source application protection framework for native software.</p>
<p align="center"><a href="README.ko.md">한국어</a> · <a href="SECURITY.md">Security model</a> · <a href="CONTRIBUTING.md">Contribute</a> · <a href="LICENSE">MIT</a></p>

Rivet verifies signed release files and authenticates devices for a protected
server operation. The offline CLI signs and verifies files without executing
them. The SDK also accepts in-memory data.

**Status** · Experimental. The root package is `rivet-native` and the CLI is
`rivet`. Use this checkout for the examples. See the [roadmap](ROADMAP.md)
for remaining work before production use.

| Goal | Start here |
| --- | --- |
| Check a file or byte buffer in Rust | [rivet-verify](crates/verify/README.md) |
| Prove possession of an enrolled P-256 key | [rivet-device](crates/device/README.md) |
| Authorize a launch profile with Axum | [Local service](server/README.md) |
| Check a TPM quote for a specific launch request | [rivet-attestation](crates/attestation/README.md) |
| Verify release data when a Tauri app starts | [Tauri 2 adapter](integrations/tauri/README.md) |
| Verify bytes and sign a launch request with Swift or Java | [iOS and Android](integrations/mobile/README.md) |

## Try it locally

Get the [development source archive](https://github.com/oyobbeb/rivet/archive/refs/heads/develop.zip)
or clone this repository. The CLI is built from source. No crates.io download of
a package named `rivet` is needed.

Use stable Rust 1.88 or newer with a native linker. On Windows, install the MSVC
build tools. Run the commands below from the repository root. They work without
installing a global CLI.

```sh
cargo build --locked
cargo run --locked -- init demo-keys
cargo run --locked -- sign fixtures/price.rs demo-keys/signing.pk8 demo.sig
cargo run --locked -- verify fixtures/price.rs demo-keys/verify.pub demo.sig
```

Expected output on success is `Signature valid for this file and key.`
Replace `fixtures/price.rs` with the exact file you intend to distribute.
Commands return zero on success and nonzero on failure. Choose new output
paths for repeated experiments. Rivet refuses to overwrite existing files.

| File | Keep it |
| --- | --- |
| `signing.pk8` | Private. The signing key is stored unencrypted. Use a protected directory. |
| `verify.pub` | With the verifier. Pin it through an independent, trusted channel. |
| `demo.sig` | Beside the artifact. The original artifact remains unchanged. |

A valid signature links the bytes to the holder of the corresponding key.
It says nothing about which device is running the program, its current memory,
or the freshness of this version. See the [wire format and trust assumptions](SECURITY.md).

## Try device authorization

Run a local HTTP exchange with disposable keys, Python 3 and OpenSSL 3.

```sh
cargo build --locked -p rivet-server
python3 server/examples/launch.py target/debug/rivet-server
```

On Windows use the `.exe` suffix. The demo provisions a public key in a
temporary policy. One signed request receives a profile. Replay, a different
tenant and revocation are denied. The server listens only on loopback.

The [software TPM example](server/README.md#require-a-tpm-quote-in-the-lab)
also checks a signed quote against the expected request and measurements.
It uses an isolated Docker container and a disposable attestation key.

## Experiment with identifiers

```sh
cargo run --locked -- demo
cargo run --locked --example compare
```

Run `cargo build --locked` first so the comparison can locate the local CLI.
The experiment compiles the fixed price fixture three times with the same
crate name, path and optimization flags. It compares the original object
file with the masked and restored objects **byte for byte**. Equal results
are possible because a compiler can discard local names.

```rust
// Original
pub fn price(quantity: u32) -> u32 {
    let unit_price = if quantity >= 5 { 3000 } else { 4000 };
    quantity * unit_price
}

// Masked
pub fn price(v0: u32) -> u32 {
    let v1 = if v0 >= 5 { 3000 } else { 4000 };
    v0 * v1
}
```

To run the reversible example with files, use a separate key for the name table.

```sh
cargo run --locked -- keygen demo.key
cargo run --locked -- mask fixtures/price.rs demo.key demo-output
cargo run --locked -- restore demo-output demo.key restored.rs
```

Only `demo-output/names.rvn` is encrypted. Keep it and the key private.
The file `masked.rs` exposes every numeric value and decision. Editing its
bytes (including line endings) invalidates the encrypted table. Restoring
recovers the original identifiers and normalizes formatting. Ordinary comments
are discarded.

The lab accepts one trusted, standalone Rust function with primitive integer
or boolean inputs and output, immutable local bindings, arithmetic, comparisons,
blocks, conditionals and returns. It rejects calls, macros, attributes, generics
and unsafe blocks. Inputs are limited to 16 KiB with a complexity guard. Syntax
checks cannot replace compilation. The CLI never compiles the supplied text.

## Project scope

A signed file can still be inspected. Local checks cannot prevent reverse
engineering or force a machine owner to run a particular program. The server
controls access to the data it holds. Hardware attestation remains
[research](docs/attestation.md).

Run `cargo test --workspace --locked` for the core and server tests. See
[CONTRIBUTING.md](CONTRIBUTING.md) for optional adapter checks.
