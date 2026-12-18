# Verify release data at Tauri startup

This optional adapter requires Tauri 2.12 and Rust 1.90 or newer. It runs in
native Rust and registers no WebView commands. It needs no Rivet CLI or server.

Add `rivet-tauri` as a path dependency pointing to this directory.
Load the release bytes and their raw 64-byte signature in the host app.
Pin the raw 32-byte public key independently of the download.

```rust
use rivet_tauri::VerifiedRelease;
use tauri::{App, Builder, Context, Runtime, Manager};

fn build_app<R: Runtime>(
    builder: Builder<R>,
    context: Context<R>,
    release: Vec<u8>,
    pinned_key: [u8; 32],
    signature: Vec<u8>,
) -> tauri::Result<App<R>> {
    let app = builder
        .plugin(rivet_tauri::init(release, pinned_key, signature))
        .build(context)?;
    let verified = app.state::<VerifiedRelease>();
    let _release_bytes = verified.as_bytes();
    Ok(app)
}
```

Register the `rivet` plugin once. Tauri replaces same-name plugins on the
builder before initialization. A failed check or an existing `VerifiedRelease`
state stops the build. Propagate that error and leave the app stopped.

Use `as_bytes()` for subsequent native work so the app consumes exactly what
it verified. The host decides which releases are current and when an operation
requires online authorization. A valid signature alone does not establish
device identity or the integrity of the running process.
