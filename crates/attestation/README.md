# Rivet Attestation

Verify evidence for one device operation against a policy supplied by the
server. The `Verifier<E>` trait accepts a 32-byte expected binding and
provider-specific evidence. The caller owns authorization and single-use
challenge state.

## Request binding

Call `binding` with the enrolled P-256 public point and the exact bytes
of the [device proof message](https://github.com/oyobbeb/rivet/blob/develop/crates/device/README.md).
Both sides hash the following concatenation. The domain ends in a zero byte.
Use raw bytes for the key and nonce.

```text
SHA-256("Rivet/attestation/v1\0" || SEC1_device_key_65 || device_message)
```

## TPM 2.0 lab profile

Provide `Tpm2::new` with a separately approved uncompressed P-256 attestation
key (AK) and two 32-byte SHA-256 bank values. The server must authenticate
these values independently of the launch request.

Pass `Tpm2Quote` to `verify`. This profile accepts a 145-byte
`TPMS_ATTEST` without an outer length prefix. It checks the generated
magic, quote type, SHA-256 qualified name format, and 32-byte binding in
`extraData`. The quote must select exactly PCR 0 and PCR 7 in one SHA-256
bank with a three-byte bitmap. The signed digest must equal
`SHA-256(PCR0 || PCR7)`. The signature covers the original bytes and
uses ECDSA P-256 with SHA-256 and ASN.1 DER encoding.

The verifier checks the AK signature. It makes no claim about the origin
of that key, the qualified name hash, clock state, firmware or running app.
A software signer can produce the same data. See the
[lab and its limits](https://github.com/oyobbeb/rivet/blob/develop/docs/attestation.md).

## Test vector

`tests/vector` contains a public point, raw quote and DER signature from
a fresh software TPM. Both PCRs were zero. The binding was 32 copies of
`0xab`. The fixture passed `tpm2_checkquote`. No private key is needed.
Run `cargo test --locked -p rivet-attestation` from the workspace root.
