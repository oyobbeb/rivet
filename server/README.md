# Local launch authorization

This loopback reference server releases one profile name to an approved device.
The client has to prove possession of the enrolled key for every request.
The server has no command runner, shared secret, or remote administration API.

## Try it

Use Python 3 and OpenSSL 3. Run from the repository root.

```sh
cargo build --locked -p rivet-server
python3 server/examples/launch.py target/debug/rivet-server
```

The example generates a disposable P-256 key, registers the public point,
and runs the server on an ephemeral port. It checks successful launch,
replay, a different tenant, revocation, and a missing policy. On Windows
pass the executable path with the `.exe` suffix.

## Enroll and revoke

Start the service with `rivet-server POLICY.json [PORT]`. The default is
`127.0.0.1:8787`. Use port `0` to have the OS pick a port. The first output
line gives the local URL.

An administrator controls the JSON file. Authenticate the enrollment request
and verify the public key through a trusted channel before adding the device.
Replace the placeholder with 130 hex characters encoding the uncompressed
P-256 public point, including the initial `04`.

```json
{
  "audience": "demo.example",
  "devices": [{
    "tenant": "acme",
    "device": "device-1",
    "public_key": "<hex-encoded SEC1 public key>",
    "allow_launch": true,
    "profile": "standard"
  }]
}
```

Keep this file in a directory writable only by the administrator. Replace it
atomically. To revoke a device, remove the row or set `allow_launch` to false.
To rotate a key, replace its approved public point. The server rereads the file
for each decision. Any observed byte change invalidates all pending challenges.
A change reverted between reads is invisible. A profile already returned cannot
be recalled. Limit files to 1 MiB and use a unique tenant and device pair per row.

## HTTP protocol

Use JSON POST requests without an Origin header. The body limit is 4 KiB.

1. Send `{"tenant":"acme","device":"device-1"}` to `/v1/challenge`. Decode
   the response's `nonce` field from hex to 32 bytes.
2. Build the [device message](../crates/device/README.md) with the locally
   configured audience and identity, the fixed action `launch`, and this nonce.
   Sign it with the enrolled P-256 key.
3. Send the same tenant and device with `nonce` and `signature` to
   `/v1/launch`. Both are hex strings. The signature uses ASN.1 DER.
   Success returns `{"profile":"standard"}` for this policy.

A denied request gets HTTP 403. An unavailable policy or exhausted challenge
store gets 503. Malformed requests get a 4xx response. Treat every failure
as a denial for that operation. Use a fresh challenge on retry.

## Require a TPM quote in the lab

Use Docker with Linux containers, Python 3, and OpenSSL 3. Run these commands
from the repository root.

```sh
cargo build --locked -p rivet-server
docker build --tag rivet-swtpm:lab server/examples/swtpm
python3 -B server/examples/attested_launch.py target/debug/rivet-server rivet-swtpm:lab
```

The example creates an isolated software TPM and a temporary device key.
It approves a valid request once. It rejects missing evidence, a retry with
the consumed nonce, replay, a stale quote, and a change to PCR 7.

To require this check for a device, add the following `attestation` entry
to its policy row. Supply the approved attestation public key and the raw
SHA-256 bank values as hex. Provision them through a trusted channel.

```json
{
  "attestation": {
    "kind": "tpm2",
    "ak": "<65-byte uncompressed P-256 point>",
    "pcr0": "<32-byte reference value>",
    "pcr7": "<32-byte reference value>"
  }
}
```

Omit the entry for device-only authentication. A null policy, an unknown
provider, or reusing the device key as the attestation key invalidates the
policy. A malformed policy returns 503 and clears outstanding challenges.

For an enrolled device with this requirement, obtain the usual challenge.
Use the [request binding](../crates/attestation/README.md) as the quote's
qualifying data. Add the following object to the signed launch request.
Keep the device signature at the top level.

```json
{
  "attestation": {
    "quote": "<hex TPMS_ATTEST>",
    "signature": "<hex DER signature over the quote>"
  }
}
```

The server consumes the nonce during device signature verification, before
checking the quote. Retry with a fresh challenge. The server rejects unsolicited
evidence and accepts no keys or reference measurements from this request.
Read [the trust limits](../docs/attestation.md) before using the example.

## Deployment boundary

This example uses local HTTP and a single in-memory challenge store. Keep it
on a trusted machine. A local administrator can change the policy and code.
A production service needs authenticated TLS, rate limits, a durable trusted
enrollment process and atomic replay protection across instances. Enforce
each protected operation at that service. A client can ignore a local startup
decision or copy a profile name. A profile is never a credential.
