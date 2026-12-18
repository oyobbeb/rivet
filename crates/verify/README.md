# Rivet Verify

Check a detached Rivet v1 signature without a CLI, private key or network connection.
Add `rivet-verify` as a path dependency on this directory.

```rust
use rivet_verify::{verify_bytes, verify_file, Error};
use std::path::Path;

fn check(asset: &[u8], path: &Path, pinned_key: &[u8], sig: &[u8]) -> Result<(), Error> {
    verify_bytes(asset, pinned_key, sig)?;
    verify_file(path, pinned_key, sig)
}
```

Prefer `verify_bytes` when a native client already has the bytes it will consume.
`verify_file` streams a regular file. A later read of the same path can see different bytes.
Pin the raw 32-byte Ed25519 public key separately from the download.
The signature covers the exact bytes, including line endings. Check version policy separately.

## Interoperability

The [OpenSSL fixture](tests/vector) consists of the binary artifact, raw public key
and raw 64-byte signature. No private key is included. Verify it independently
from this directory with OpenSSL 3 and a POSIX shell.

```sh
set -eu
d=$(mktemp -d)
trap 'rm -f "$d/key.der" "$d/message" && rmdir "$d"' EXIT
printf '\060\052\060\005\006\003\053\145\160\003\041\000' > "$d/key.der"
cat tests/vector/public.bin >> "$d/key.der"
printf 'Rivet/file/v1/sha256\000' > "$d/message"
openssl dgst -sha256 -binary tests/vector/artifact.bin >> "$d/message"
openssl pkeyutl -verify -pubin -keyform DER -inkey "$d/key.der" -rawin \
  -in "$d/message" -sigfile tests/vector/signature.bin
```

The DER prefix wraps the raw Ed25519 key for OpenSSL. The message ends in
the binary SHA-256 digest. The Rust API exposes `file_message` for external signers.
