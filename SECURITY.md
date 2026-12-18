# Security model

Rivet is experimental. Its protocols and integrations have no independent
security audit and can change before 1.0. Use synthetic inputs and disposable
keys to evaluate them.

## File verification

- `init` generates an Ed25519 key pair via [ring](https://docs.rs/ring/0.17.14/ring/signature/struct.Ed25519KeyPair.html).
  The private file is a plaintext PKCS#8 v2 document. The public file contains the
  32 raw public key bytes. Restrict file and directory access, including Windows ACLs.
- The message consists of the ASCII bytes `Rivet/file/v1/sha256`, one zero byte,
  and the 32 raw SHA-256 digest bytes of the file. Rivet signs this message using
  Ed25519 and writes the raw 64-byte signature. This is a Rivet-specific format.
- Pin the verification key independently. An attacker who supplies the artifact,
  signature and trust anchor together can substitute all three.
- A successful check covers only bytes read during verification. Names, paths,
  version policy, device identity and running code fall outside this statement.
  Check the final immutable artifact after packaging and platform signing.
  Protect against replacement between verification and use. A past valid release
  can still verify after a downgrade.
- This format is independent of Authenticode and Tauri updater signatures.
  Rivet does not publish, execute, authorize or install the file.

## Device authentication and authorization

- Release keys and device keys have different purposes. Enroll a separate P-256
  public key per device through a trusted administrator. Never enroll a key
  from an unverified proof request. Protect and authenticate the enrollment
  channel before using a real device.
- [Device proofs](crates/device/README.md) bind a nonce to an audience, tenant,
  device and operation. The loopback [server](server/README.md) checks a local
  allowlist. An observed policy change or read failure drops pending proofs.
  A machine owner who controls this service can replace its policy.
- The optional [TPM lab](docs/attestation.md) checks a quote against a separate
  pinned attestation key and two reference measurements. The operator must
  authenticate these values independently. A signature alone cannot establish
  physical key storage, co-location of both keys or a trusted boot history.
  Never use the lab's zeroed registers as a production baseline.
- The example returns a profile name for one approved request. Apply access
  control directly to each protected server operation. A locally cached profile
  cannot grant access. Revocation does not recall previously released data.
- Keep the service private. Production use requires authenticated transport,
  abuse limits, durable enrollment, and shared replay protection. Malformed
  requests must never fall back to an earlier approval.

## Native integrations

The Tauri plugin retains the exact bytes it verified in native state. The app
must propagate initialization errors. The mobile bridge borrows C buffers for
one call. Callers must supply readable, immutable memory of the declared size.
Bound untrusted payloads before allocating or copying them. Use the same bytes
after verification. Keep private device keys in the platform key store.

A valid proof cannot identify a specific running process or prove hardware key
storage. Rivet does not prevent reverse engineering. See the
[platform evidence study](docs/attestation.md) for proposed checks and limits.

## Identifier experiment

The name table is a UTF-8 JSON array in binding order. The file contains the four
ASCII bytes `RVN1`, a fresh 12-byte OS-random nonce, then
[AES-256-GCM](https://docs.rs/aes-gcm/0.10.3/aes_gcm/) ciphertext with its
16-byte tag. Additional authenticated data contains `RVN1` followed by the exact
bytes of the formatted masked source. Use a fresh 32-byte key per demonstration.
Keep the key separate from the table. Key loss prevents recovery of the stored
names. Identical masked source can have different valid name tables, so retain
the correct pair for each experiment.

Only process trusted, small examples. The parser is a teaching tool, with no
sandbox or resource isolation. Masking does not hide logic, string contents or
constants. Release builds can produce identical objects before and after masking.

## Reporting

Use the host's private vulnerability reporting channel if enabled. Otherwise
ask the maintainer for a private contact before sharing details. Never include
real keys, customer data or private release files in a report.
