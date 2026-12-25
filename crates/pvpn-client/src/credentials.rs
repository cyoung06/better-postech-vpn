//! Optional password storage in the operating system's credential store
//! (macOS Keychain, Windows Credential Manager, Secret Service on Linux).
//! Passwords are never written to configuration files or logs.

#[cfg(target_os = "android")]
pub use android::*;

/// Android: the app provides a store backed by the Android Keystore.
#[cfg(target_os = "android")]
mod android {
    use std::sync::OnceLock;

    use pvpn_core::state::{AppError, ErrorCode};

    pub trait Store: Send + Sync {
        fn store(&self, username: &str, password: &str) -> Result<(), AppError>;
        fn load(&self, username: &str) -> Result<Option<String>, AppError>;
        fn delete(&self, username: &str) -> Result<(), AppError>;
    }

    static STORE: OnceLock<Box<dyn Store>> = OnceLock::new();

    pub fn set_store(store: Box<dyn Store>) {
        let _ = STORE.set(store);
    }

    fn store() -> Result<&'static dyn Store, AppError> {
        STORE.get().map(|s| s.as_ref()).ok_or_else(|| {
            AppError::new(ErrorCode::KeyringUnavailable, "credential store not ready")
        })
    }

    pub fn store_password(username: &str, password: &str) -> Result<(), AppError> {
        store()?.store(username, password)
    }

    pub fn load_password(username: &str) -> Result<Option<String>, AppError> {
        store()?.load(username)
    }

    pub fn delete_password(username: &str) -> Result<(), AppError> {
        store()?.delete(username)
    }
}

#[cfg(not(target_os = "android"))]
pub use keyring_store::*;

#[cfg(not(target_os = "android"))]
mod keyring_store {
    use pvpn_core::state::{AppError, ErrorCode};

    const SERVICE: &str = "dev.franknoh.better-postech-vpn";

    fn entry(username: &str) -> Result<keyring::Entry, AppError> {
        keyring::Entry::new(SERVICE, username).map_err(map_err)
    }

    fn map_err(e: keyring::Error) -> AppError {
        match e {
            keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_) => {
                AppError::new(
                    ErrorCode::KeyringUnavailable,
                    format!("credential store unavailable: {e}"),
                )
            }
            other => AppError::new(ErrorCode::KeyringUnavailable, other.to_string()),
        }
    }

    /// Stores the password for `username`.
    pub fn store_password(username: &str, password: &str) -> Result<(), AppError> {
        entry(username)?.set_password(password).map_err(map_err)
    }

    /// Returns the stored password, `Ok(None)` when there is none.
    pub fn load_password(username: &str) -> Result<Option<String>, AppError> {
        match entry(username)?.get_password() {
            Ok(p) => Ok(Some(p)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(map_err(e)),
        }
    }

    /// Deletes the stored password. Succeeds when none exists.
    pub fn delete_password(username: &str) -> Result<(), AppError> {
        match entry(username)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(map_err(e)),
        }
    }
}
