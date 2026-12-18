# Rivet Device

A server issues a challenge for one approved key and one operation. The device
signs the scoped message. The server checks the proof with the current approval.

## Enroll a device

Generate a separate P-256 signing key on each device. Transfer its public key to
the administrator through an authenticated enrollment channel. Confirm the
device and tenant before approving the key. Keep the private key on the device.
The server stores the uncompressed SEC1 point, 65 bytes starting with `04` in hex.
A client cannot approve a key by including it in a proof request.

## Sign a challenge

Both sides construct the same byte sequence. Start with the ASCII domain and
append four zero-terminated ASCII identifiers in order, then the raw nonce.

```text
Rivet/device/v1\0<audience>\0<tenant>\0<device>\0<action>\0<32 raw bytes>
```

Each identifier contains 1 to 64 ASCII letters, digits, dots, underscores or
hyphens. Values are case-sensitive. Configure the expected audience, identity and
operation on the client. Only the nonce comes from the challenge response.

```rust
use rivet_device::Scope;

let scope = Scope::new("demo.example", "acme", "device-1", "launch")?;
let nonce = [7; 32]; // Fixed example. Use the server nonce in a request.
let message = scope.message(&nonce);
assert_eq!(message.len(), b"Rivet/device/v1\0demo.example\0acme\0device-1\0launch\0".len() + 32);
# Ok::<(), rivet_device::Error>(())
```

Sign the message with ECDSA P-256 and SHA-256. Pass the original message to the
signing API and return the ASN.1 DER signature. A raw 64-byte `r || s` signature
has a different encoding. Release files use separate Ed25519 keys.

## Check a proof

Pass the administrator's current `Enrollment` to `Challenges::verify`. Reject
revoked entries before granting access. A matching nonce is consumed on the first
verification attempt, even if the proof fails. Unused challenges expire after
60 seconds. Each store holds up to 4096 outstanding challenges.

Keep one store per authority and serialize access to it. A process restart
invalidates outstanding challenges. Multiple replicas need shared atomic
consumption or routing to one authority. Apply rate limits before issuance.

A valid proof shows that the signer could use the approved key. It says nothing
about hardware key storage, the running binary, or the integrity of the OS.
