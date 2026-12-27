//! Well-known file locations.

use std::path::PathBuf;
use std::sync::OnceLock;

static CONFIG_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Sets the configuration directory where the OS provides it at run time
/// (Android). Only the first call has an effect.
pub fn set_config_dir(dir: PathBuf) {
    let _ = CONFIG_DIR.set(dir);
}

/// Directory name used on Linux and Windows.
pub const DIR_NAME: &str = "better-postech-vpn";

/// Per-user configuration directory.
///
/// * Linux: `$XDG_CONFIG_HOME/better-postech-vpn`
/// * macOS: `~/Library/Application Support/dev.franknoh.better-postech-vpn`
/// * Windows: `%APPDATA%\better-postech-vpn`
pub fn config_dir() -> Option<PathBuf> {
    if let Some(dir) = CONFIG_DIR.get() {
        return Some(dir.clone());
    }
    if let Some(dir) = std::env::var_os("PVPN_CONFIG_DIR") {
        return Some(PathBuf::from(dir));
    }
    let base = directories::BaseDirs::new()?;
    Some(if cfg!(target_os = "macos") {
        base.config_dir().join(crate::APP_ID)
    } else {
        base.config_dir().join(DIR_NAME)
    })
}

pub fn config_file() -> Option<PathBuf> {
    config_dir().map(|d| d.join("config.toml"))
}

/// Local socket path (Unix) or pipe name (Windows) of the network service.
pub fn service_endpoint() -> String {
    if let Ok(p) = std::env::var("PVPN_SOCKET") {
        return p;
    }
    if cfg!(windows) {
        r"\\.\pipe\better-postech-vpn".to_string()
    } else if cfg!(target_os = "macos") {
        "/var/run/better-postech-vpn.sock".to_string()
    } else {
        "/run/better-postech-vpn/pvpn.sock".to_string()
    }
}

/// Log file the network service appends to (it has no console on Windows).
pub fn service_log_file() -> PathBuf {
    if let Some(dir) = std::env::var_os("PVPN_LOG_DIR") {
        return PathBuf::from(dir).join("service.log");
    }
    service_state_dir().join("service.log")
}

/// Directory where the service keeps recovery state.
pub fn service_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("PVPN_STATE_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join(DIR_NAME)
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support").join(crate::APP_ID)
    } else {
        PathBuf::from("/var/lib").join(DIR_NAME)
    }
}
