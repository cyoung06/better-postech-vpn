//! Application state shared by commands, the tray and the service monitor.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use pvpn_core::config::{AppearanceConfig, Config, ConnectionConfig, Language, RoutingMode};
use pvpn_core::policy::{RoutingPolicy, RoutingSpec, RuleConflict};
use pvpn_core::rules::{RuleAction, RuleKind, RuleOrigin};
use pvpn_core::state::{AppError, ConnState, DaemonStatus};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

use crate::auth::AuthSession;

/// Whether the privileged network service can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(mobile, allow(dead_code))]
pub enum ServiceState {
    Checking,
    Available,
    /// Not installed or not running.
    Unavailable,
    /// Running, but this user may not control it.
    Unauthorized,
}

pub struct AppState {
    pub config: Mutex<Config>,
    pub config_error: Mutex<Option<AppError>>,
    pub status: Mutex<Option<DaemonStatus>>,
    pub service: Mutex<ServiceState>,
    pub auth: tokio::sync::Mutex<Option<AuthSession>>,
    /// True while a sign-in is in progress in this app.
    pub authenticating: AtomicBool,
    /// Cached keyring lookup: Some(true/false), or None if the keyring failed.
    pub saved_password: Mutex<Option<bool>>,
    pub keyring_error: Mutex<Option<AppError>>,
    /// When a browser sign-in was started.
    pub browser_signin: Mutex<Option<std::time::Instant>>,
    pub tray_available: AtomicBool,
    pub quitting: AtomicBool,
    log: Mutex<VecDeque<String>>,
}

impl AppState {
    pub fn load() -> AppState {
        let (config, config_error) = match pvpn_client::load_config() {
            Ok(c) => (c, None),
            Err(e) => (Config::default(), Some(e)),
        };
        AppState {
            config: Mutex::new(config),
            config_error: Mutex::new(config_error),
            status: Mutex::new(None),
            service: Mutex::new(ServiceState::Checking),
            auth: tokio::sync::Mutex::new(None),
            authenticating: AtomicBool::new(false),
            saved_password: Mutex::new(Some(false)),
            keyring_error: Mutex::new(None),
            browser_signin: Mutex::new(None),
            tray_available: AtomicBool::new(false),
            quitting: AtomicBool::new(false),
            log: Mutex::new(VecDeque::new()),
        }
    }

    pub fn config(&self) -> Config {
        self.config.lock().expect("config").clone()
    }

    pub fn service(&self) -> ServiceState {
        *self.service.lock().expect("service")
    }

    pub fn conn_state(&self) -> ConnState {
        self.status
            .lock()
            .expect("status")
            .as_ref()
            .map(|s| s.state)
            .unwrap_or_default()
    }

    /// A line for the diagnostics report. Never pass secrets here.
    pub fn log(&self, line: impl Into<String>) {
        let line = line.into();
        #[cfg(target_os = "android")]
        android_log(&line);
        let mut l = self.log.lock().expect("log");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        l.push_back(format!("[{now}] {line}"));
        while l.len() > 200 {
            l.pop_front();
        }
    }

    pub fn log_lines(&self) -> Vec<String> {
        self.log.lock().expect("log").iter().cloned().collect()
    }

    /// Re-reads whether a password is stored for the configured user.
    pub fn refresh_saved_password(&self) {
        let cfg = self.config();
        let (saved, err) = match cfg.account.username.as_deref() {
            Some(u) if cfg.account.remember_password => {
                match pvpn_client::credentials::load_password(u) {
                    Ok(p) => (Some(p.is_some()), None),
                    Err(e) => (None, Some(e)),
                }
            }
            _ => (Some(false), None),
        };
        *self.saved_password.lock().expect("saved") = saved;
        *self.keyring_error.lock().expect("keyring") = err;
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleView {
    pub id: String,
    pub origin: RuleOrigin,
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleAction,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountView {
    pub username: Option<String>,
    pub remember_password: bool,
    /// None when the credential store could not be read.
    pub has_saved_password: Option<bool>,
}

/// Everything the UI renders, pushed as the `snapshot` event.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub version: &'static str,
    pub platform: &'static str,
    pub server_host: &'static str,
    pub service: ServiceState,
    pub status: Option<DaemonStatus>,
    pub authenticating: bool,
    pub mode: RoutingMode,
    pub rules: Vec<RuleView>,
    pub rule_conflicts: Vec<RuleConflict>,
    pub invalid_rules: Vec<String>,
    pub connection: ConnectionConfig,
    pub appearance: AppearanceConfig,
    pub account: AccountView,
    pub tray_available: bool,
    pub config_error: Option<AppError>,
    pub keyring_error: Option<AppError>,
}

pub const PLATFORM: &str = if cfg!(target_os = "macos") {
    "macos"
} else if cfg!(target_os = "android") {
    "android"
} else if cfg!(windows) {
    "windows"
} else {
    "linux"
};

pub fn snapshot(state: &AppState) -> Snapshot {
    let cfg = state.config();
    let rules = cfg
        .rules()
        .into_iter()
        .map(|r| RuleView {
            id: r.id,
            origin: r.origin,
            kind: r.target.kind(),
            value: r.target.display(),
            action: r.action,
            enabled: r.enabled,
        })
        .collect();
    Snapshot {
        version: pvpn_core::VERSION,
        platform: PLATFORM,
        server_host: pvpn_core::OFFICIAL_SERVER_HOST,
        service: state.service(),
        status: state.status.lock().expect("status").clone(),
        authenticating: state.authenticating.load(Ordering::SeqCst),
        mode: cfg.routing.mode,
        rules,
        rule_conflicts: RoutingPolicy::from_config(&cfg).conflicts(),
        invalid_rules: cfg.rule_issues().into_iter().map(|i| i.rule_id).collect(),
        connection: cfg.connection.clone(),
        appearance: cfg.appearance.clone(),
        account: AccountView {
            username: cfg.account.username.clone(),
            remember_password: cfg.account.remember_password,
            has_saved_password: *state.saved_password.lock().expect("saved"),
        },
        tray_available: state.tray_available.load(Ordering::SeqCst),
        config_error: state.config_error.lock().expect("config error").clone(),
        keyring_error: state.keyring_error.lock().expect("keyring").clone(),
    }
}

/// Pushes the current snapshot to the UI and refreshes the tray.
pub fn emit(app: &AppHandle) {
    let state = app.state::<AppState>();
    let snap = snapshot(&state);
    #[cfg(desktop)]
    crate::tray::update(app, &snap);
    let _ = app.emit("snapshot", snap);
}

/// Saves the configuration, informs the service and the UI.
pub async fn commit_config(app: &AppHandle, cfg: Config) -> Result<(), AppError> {
    pvpn_client::save_config(&cfg)?;
    let spec = RoutingSpec::from_config(&cfg);
    {
        let state = app.state::<AppState>();
        *state.config.lock().expect("config") = cfg;
        *state.config_error.lock().expect("config error") = None;
    }
    emit(app);
    let state = app.state::<AppState>();
    if state.service() == ServiceState::Available {
        // Routing changes apply without reconnecting.
        let r = crate::backend::update_routing(app, spec).await;
        if let Err(e) = r {
            state.log(format!("routing update: {e}"));
            return Err(e);
        }
    }
    Ok(())
}

/// Keeps a subscription to the network service and mirrors its status.
#[cfg(desktop)]
pub fn start_monitor(app: AppHandle) {
    use pvpn_client::service::ServiceClient;
    use pvpn_core::state::ErrorCode;
    use std::time::Duration;
    tauri::async_runtime::spawn(async move {
        let mut last = ServiceState::Checking;
        loop {
            let state = app.state::<AppState>();
            match ServiceClient::connect().await {
                Ok(c) => {
                    // Make sure the service uses this user's current rules.
                    let spec = RoutingSpec::from_config(&state.config());
                    let r = async {
                        let mut c2 = ServiceClient::connect().await?;
                        c2.update_routing(spec).await
                    }
                    .await;
                    if let Err(e) = r {
                        state.log(format!("initial routing sync: {e}"));
                    }
                    match c.subscribe().await {
                        Ok(mut stream) => {
                            set_service(&app, ServiceState::Available, &mut last);
                            while let Some(s) = stream.next().await {
                                *state.status.lock().expect("status") = Some(s);
                                emit(&app);
                            }
                            state.log("network service connection closed");
                            *state.status.lock().expect("status") = None;
                            set_service(&app, ServiceState::Unavailable, &mut last);
                            emit(&app);
                        }
                        Err(e) => {
                            state.log(format!("subscribe: {e}"));
                            set_service(&app, ServiceState::Unavailable, &mut last);
                        }
                    }
                }
                Err(e) => {
                    let s = if e.code == ErrorCode::PermissionDenied {
                        ServiceState::Unauthorized
                    } else {
                        ServiceState::Unavailable
                    };
                    if s != last {
                        state.log(format!("network service: {e}"));
                    }
                    set_service(&app, s, &mut last);
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

#[cfg(desktop)]
fn set_service(app: &AppHandle, s: ServiceState, last: &mut ServiceState) {
    if *last == s {
        return;
    }
    *last = s;
    *app.state::<AppState>().service.lock().expect("service") = s;
    emit(app);
}

/// The language for native UI (tray), following the app setting.
pub fn korean(app: &AppHandle) -> bool {
    match app.state::<AppState>().config().appearance.language {
        Language::Ko => true,
        Language::En => false,
        Language::System => sys_locale::get_locale()
            .map(|l| l.to_ascii_lowercase().starts_with("ko"))
            .unwrap_or(false),
    }
}

/// Plain-text diagnostics without credentials, cookies or personal data
/// beyond the HEMOS user name.
pub async fn diagnostics_text(app: &AppHandle) -> String {
    let state = app.state::<AppState>();
    let snap = snapshot(&state);
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    line(format!(
        "Better POSTECH VPN {} ({})",
        snap.version, PLATFORM
    ));
    line(format!("Server: {}", snap.server_host));
    line(format!("Network service: {:?}", snap.service));
    line(format!("Routing mode: {:?}", snap.mode));
    if let Some(e) = &snap.config_error {
        line(format!("Configuration error: {e}"));
    }
    if let Some(e) = &snap.keyring_error {
        line(format!("Credential store: {e}"));
    }
    for r in &snap.rules {
        line(format!(
            "Rule {} {} {} {}",
            if r.enabled { "on " } else { "off" },
            r.value,
            if r.action == RuleAction::Vpn {
                "vpn"
            } else {
                "direct"
            },
            r.id
        ));
    }
    for c in &snap.rule_conflicts {
        line(format!(
            "Rule conflict: {:?} {} / {}",
            c.kind, c.rule_id, c.other_rule_id
        ));
    }
    if let Some(s) = &snap.status {
        line(format!("State: {:?}", s.state));
        if let Some(e) = &s.last_error {
            line(format!("Last error: {e}"));
        }
        if let Some(t) = &s.tunnel {
            line(format!(
                "Tunnel: {} · {} routes · {} learned",
                t.interface, t.routes, t.learned
            ));
        }
        if let Some(p) = &s.server_policy {
            line(format!(
                "Server policy: split routes {} · excludes {} · DNS {} · full tunnel requested {}",
                p.includes.len(),
                p.excludes.len(),
                p.dns.len(),
                p.full_tunnel_requested
            ));
        }
        for c in &s.address_conflicts {
            line(format!(
                "Shared address {}: VPN {:?} / direct {:?}",
                c.ip, c.vpn_names, c.direct_names
            ));
        }
    }
    if snap.service == ServiceState::Available {
        match crate::backend::diagnostics(app).await {
            Ok(d) => {
                line(format!("Service: {} ({})", d.service_version, d.platform));
                line(format!(
                    "OpenConnect: {}",
                    d.openconnect.as_deref().unwrap_or("not found")
                ));
                line(format!(
                    "Route backend: {}",
                    d.route_backend.as_deref().unwrap_or("-")
                ));
                line(format!(
                    "DNS backend: {}",
                    d.dns_backend.as_deref().unwrap_or("-")
                ));
                for r in &d.routes {
                    line(format!("  route {r}"));
                }
                for r in &d.blocked {
                    line(format!("  blocked {r}"));
                }
                for r in &d.learned {
                    line(format!("  learned {r}"));
                }
                if !d.recent_log.is_empty() {
                    line("OpenConnect log:".into());
                    for l in &d.recent_log {
                        line(format!("  {l}"));
                    }
                }
            }
            Err(e) => line(format!("Service diagnostics unavailable: {e}")),
        }
    }
    let app_log = state.log_lines();
    if !app_log.is_empty() {
        line("App log:".into());
        for l in app_log {
            line(format!("  {l}"));
        }
    }
    out
}

/// Copies a diagnostics line to logcat.
#[cfg(target_os = "android")]
fn android_log(line: &str) {
    use std::ffi::CString;
    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(
            prio: std::ffi::c_int,
            tag: *const std::ffi::c_char,
            text: *const std::ffi::c_char,
        ) -> std::ffi::c_int;
    }
    const INFO: std::ffi::c_int = 4;
    if let Ok(text) = CString::new(line) {
        // SAFETY: both strings are NUL-terminated and outlive the call.
        unsafe { __android_log_write(INFO, c"pvpn".as_ptr(), text.as_ptr()) };
    }
}
