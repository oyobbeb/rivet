#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

use tauri::{
    Manager, Runtime,
    plugin::{Builder, TauriPlugin},
};

/// The exact signed bytes that passed verification at startup.
pub struct VerifiedRelease(Vec<u8>);

impl VerifiedRelease {
    /// Borrow the original release data without reopening the source.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Verify one release during plugin initialization and reserve its state slot.
/// Supply the raw Ed25519 public key from an independent trust source.
pub fn init<R: Runtime>(
    release: Vec<u8>,
    trusted_key: [u8; 32],
    signature: Vec<u8>,
) -> TauriPlugin<R> {
    Builder::new("rivet")
        .setup(move |app, _| {
            rivet_verify::verify_bytes(&release, &trusted_key, &signature)?;
            if !app.manage(VerifiedRelease(release)) {
                return Err("Rivet release state is already installed".into());
            }
            Ok(())
        })
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tauri::test::{mock_builder, mock_context, noop_assets};

    const RELEASE: &[u8] = include_bytes!("../../../crates/verify/tests/vector/artifact.bin");
    const KEY: [u8; 32] = *include_bytes!("../../../crates/verify/tests/vector/public.bin");
    const SIGNATURE: &[u8] = include_bytes!("../../../crates/verify/tests/vector/signature.bin");

    #[test]
    fn publishes_the_exact_verified_release_to_rust() {
        let app = mock_builder()
            .plugin(init(RELEASE.to_vec(), KEY, SIGNATURE.to_vec()))
            .build(mock_context(noop_assets()))
            .unwrap();
        assert_eq!(app.state::<VerifiedRelease>().as_bytes(), RELEASE);
    }

    #[test]
    fn rejects_modified_release_at_startup() {
        let mut changed = RELEASE.to_vec();
        changed[0] ^= 1;
        let app = mock_builder()
            .plugin(init(changed, KEY, SIGNATURE.to_vec()))
            .build(mock_context(noop_assets()));
        assert!(matches!(app, Err(tauri::Error::PluginInitialization(name, _)) if name == "rivet"));
    }

    #[test]
    fn rejects_preexisting_release_state_at_startup() {
        let app = mock_builder()
            .manage(VerifiedRelease(Vec::new()))
            .plugin(init(RELEASE.to_vec(), KEY, SIGNATURE.to_vec()))
            .build(mock_context(noop_assets()));
        assert!(matches!(app, Err(tauri::Error::PluginInitialization(name, _)) if name == "rivet"));
    }
}
