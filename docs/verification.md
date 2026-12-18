# Native verification record

This record covers the local prototype on an Apple Silicon Mac. It describes
one development run. It makes no claim of certification or complete device coverage.

## What passed

| Surface | Check | Result |
| --- | --- | --- |
| Rust workspace | `cargo test --workspace --locked`, Clippy with warnings denied, documentation and package rebuilds | 32 tests including two documentation examples. All five packages rebuilt. |
| Software TPM | [Live quote exchange](../server/README.md#require-a-tpm-quote-in-the-lab) with a fresh swtpm and independent `tpm2_checkquote` checks | The server approved a matching quote once. Missing evidence consumed the attempt. Replay, a quote for another nonce and a signed quote after extending PCR 7 returned 403. |
| File format | Independent OpenSSL v1 test vector and both directions of verification with the previous CLI | Old and new CLI produced identical signatures for the same key and file. |
| Axum | [Live HTTP example](../server/examples/launch.py) with OpenSSL, Swift and Java clients | The assigned profile was returned once. Replay and wrong tenant returned 403. Disabled access returned 403 and missing policy returned 503. |
| Tauri 2 | Mock runtime startup with verified bytes, modified bytes and a state collision | Three startup tests and the Rust example passed. No GUI or installed app was exercised. |
| Swift | iOS 15 deployment target, ARM64 device and simulator linkage. Swift test executable on iOS 26.3 Simulator | Valid data passed and changed data, incorrect proof lengths and the empty replacement failed. A CryptoKit software key completed the launch exchange. |
| Java and JNI | Android NDK r28c, arm64-v8a, API 24 build. DEX tests with JNI checks on an API 35 ARM64 emulator | The same positive and negative verification checks passed. A software EC key completed the launch exchange. |

The mobile clients exchanged public keys, nonces and signatures with the
host-side test driver over standard input and output. The driver used HTTP
on loopback. This tested real signature formats and server decisions. It did
not test phone networking, certificate validation or hardware-backed keys.

## Reproduce the host tests

Follow [the contributor checks](../CONTRIBUTING.md) and [mobile build instructions](../integrations/mobile/README.md).
With Xcode, rustup stable, Python 3 and `JAVA_HOME` pointing at JDK 17 or newer,
run `sh integrations/mobile/smoke.sh` from the repository root. This builds
the Rust library, Swift and JNI clients and a local server.

The mobile test sources live under [integrations/mobile/tests](../integrations/mobile/tests/).
The verification clients read the three files in [tests/vector](../crates/verify/tests/vector/)
as their working directory. The launch clients print the uncompressed public key
as hex, read a hex nonce and return a hex DER signature. Run
`python3 server/examples/launch.py SERVER_BINARY CLIENT_COMMAND [ARGS...]`
to connect either client to a fresh isolated policy and service.

## Still open

- Test signed iOS and Android app bundles on physical devices with platform key handles.
- Validate release, update, downgrade and recovery behavior on supported desktop systems.
- Exercise authenticated remote transport, provider-backed evidence and revocation
  across multiple instances. Run the [attestation experiments](attestation.md).
- Complete an independent security review before making a production claim.
