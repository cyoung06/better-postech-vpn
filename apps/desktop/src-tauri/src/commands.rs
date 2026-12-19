//! Commands invoked by the UI. Errors are `AppError` values that the UI
//! localizes by code; details are only shown in diagnostics.

use pvpn_client::service::ServiceClient;
use pvpn_core::config::{Language, RoutingMode, Theme};
use pvpn_core::ipc::Explanation;
use pvpn_core::policy::{ConflictKind, RoutingPolicy};
use pvpn_core::rules::{RuleAction, RuleKind, RuleTarget};
use pvpn_core::state::{AppError, ErrorCode};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::auth::{self, AuthOutcome, AuthSubmission};
use crate::state::{self, AppState, Snapshot};

fn rule_err(e: pvpn_core::rules::RuleError) -> AppError {
    AppError::new(ErrorCode::InvalidRule, e.to_string())
}

#[tauri::command]
pub fn get_snapshot(app: AppHandle) -> Snapshot {
    state::snapshot(&app.state::<AppState>())
}

#[tauri::command]
pub async fn connect(app: AppHandle) -> Result<AuthOutcome, AppError> {
    auth::start(&app).await
}

#[tauri::command]
pub async fn auth_submit(
    app: AppHandle,
    submission: AuthSubmission,
) -> Result<AuthOutcome, AppError> {
    auth::submit(&app, submission).await
}

#[tauri::command]
pub async fn auth_cancel(app: AppHandle) {
    auth::cancel(&app).await
}

#[tauri::command]
pub async fn auth_open_browser(app: AppHandle, url: String) -> Result<(), AppError> {
    auth::open_browser(&app, url)
}

#[tauri::command]
pub async fn disconnect(app: AppHandle) -> Result<(), AppError> {
    auth::cancel(&app).await;
    ServiceClient::connect().await?.disconnect().await
}

#[tauri::command]
pub async fn set_mode(app: AppHandle, mode: RoutingMode) -> Result<(), AppError> {
    let mut cfg = app.state::<AppState>().config();
    cfg.routing.mode = mode;
    state::commit_config(&app, cfg).await
}

#[tauri::command]
pub async fn set_rule_enabled(app: AppHandle, id: String, enabled: bool) -> Result<(), AppError> {
    let mut cfg = app.state::<AppState>().config();
    cfg.set_rule_enabled(&id, enabled).map_err(rule_err)?;
    state::commit_config(&app, cfg).await
}

#[tauri::command]
pub async fn add_rule(
    app: AppHandle,
    value: String,
    action: RuleAction,
) -> Result<String, AppError> {
    let mut cfg = app.state::<AppState>().config();
    let rule = cfg.add_custom_rule(&value, action).map_err(rule_err)?;
    state::commit_config(&app, cfg).await?;
    Ok(rule.id)
}

#[tauri::command]
pub async fn update_rule(
    app: AppHandle,
    id: String,
    value: String,
    action: RuleAction,
) -> Result<(), AppError> {
    let mut cfg = app.state::<AppState>().config();
    cfg.update_custom_rule(&id, &value, action)
        .map_err(rule_err)?;
    state::commit_config(&app, cfg).await
}

#[tauri::command]
pub async fn remove_rule(app: AppHandle, id: String) -> Result<(), AppError> {
    let mut cfg = app.state::<AppState>().config();
    cfg.remove_custom_rule(&id).map_err(rule_err)?;
    state::commit_config(&app, cfg).await
}

#[tauri::command]
pub async fn reset_rules(app: AppHandle) -> Result<(), AppError> {
    let mut cfg = app.state::<AppState>().config();
    cfg.reset_rules();
    state::commit_config(&app, cfg).await
}

#[derive(Debug, Serialize)]
pub struct RuleCheck {
    /// Normalized value as it will be saved.
    pub value: Option<String>,
    pub kind: Option<RuleKind>,
    /// Why the value is invalid (English, for diagnostics); `None` when valid.
    pub error: Option<String>,
    pub duplicate: bool,
    pub conflicts: Vec<RuleCheckConflict>,
}

#[derive(Debug, Serialize)]
pub struct RuleCheckConflict {
    pub kind: ConflictKind,
    pub other_value: String,
    pub other_builtin: bool,
}

/// Validates a rule as the user types and reports conflicts it would cause.
#[tauri::command]
pub fn check_rule(
    app: AppHandle,
    value: String,
    action: RuleAction,
    id: Option<String>,
) -> RuleCheck {
    let mut cfg = app.state::<AppState>().config();
    let target = match RuleTarget::parse(&value) {
        Ok(t) => t,
        Err(e) => {
            return RuleCheck {
                value: None,
                kind: None,
                error: Some(e.to_string()),
                duplicate: false,
                conflicts: vec![],
            };
        }
    };
    let result = match &id {
        Some(id) => cfg.update_custom_rule(id, &value, action).map(|r| r.id),
        None => cfg.add_custom_rule(&value, action).map(|r| r.id),
    };
    let new_id = match result {
        Ok(i) => i,
        Err(pvpn_core::rules::RuleError::Duplicate(_)) => {
            return RuleCheck {
                value: Some(target.display()),
                kind: Some(target.kind()),
                error: None,
                duplicate: true,
                conflicts: vec![],
            };
        }
        Err(e) => {
            return RuleCheck {
                value: None,
                kind: None,
                error: Some(e.to_string()),
                duplicate: false,
                conflicts: vec![],
            };
        }
    };
    let rules = cfg.rules();
    let lookup = |rid: &str| rules.iter().find(|r| r.id == rid);
    let conflicts = RoutingPolicy::from_config(&cfg)
        .conflicts()
        .into_iter()
        .filter_map(|c| {
            let other = if c.rule_id == new_id {
                &c.other_rule_id
            } else if c.other_rule_id == new_id {
                &c.rule_id
            } else {
                return None;
            };
            let o = lookup(other)?;
            Some(RuleCheckConflict {
                kind: c.kind,
                other_value: o.target.display(),
                other_builtin: o.origin == pvpn_core::rules::RuleOrigin::Builtin,
            })
        })
        .collect();
    RuleCheck {
        value: Some(target.display()),
        kind: Some(target.kind()),
        error: None,
        duplicate: false,
        conflicts,
    }
}

#[derive(Debug, Deserialize)]
pub struct SettingsPatch {
    pub auto_reconnect: Option<bool>,
    pub connect_on_startup: Option<bool>,
    pub minimize_to_tray: Option<bool>,
    pub theme: Option<Theme>,
    pub language: Option<Language>,
}

#[tauri::command]
pub async fn update_settings(app: AppHandle, patch: SettingsPatch) -> Result<(), AppError> {
    let mut cfg = app.state::<AppState>().config();
    if let Some(v) = patch.auto_reconnect {
        cfg.connection.auto_reconnect = v;
    }
    if let Some(v) = patch.connect_on_startup {
        cfg.connection.connect_on_startup = v;
    }
    if let Some(v) = patch.minimize_to_tray {
        cfg.connection.minimize_to_tray = v;
    }
    if let Some(v) = patch.theme {
        cfg.appearance.theme = v;
    }
    if let Some(v) = patch.language {
        cfg.appearance.language = v;
    }
    // Only the routing part reaches the service, so this never reconnects.
    state::commit_config(&app, cfg).await
}

#[tauri::command]
pub async fn forget_password(app: AppHandle) -> Result<(), AppError> {
    let st = app.state::<AppState>();
    let mut cfg = st.config();
    if let Some(u) = &cfg.account.username {
        pvpn_client::credentials::delete_password(u)?;
    }
    cfg.account.remember_password = false;
    pvpn_client::save_config(&cfg)?;
    *st.config.lock().expect("config") = cfg;
    st.refresh_saved_password();
    state::emit(&app);
    Ok(())
}

/// Disconnects, signs out of the server session and forgets the account.
#[tauri::command]
pub async fn sign_out(app: AppHandle) -> Result<(), AppError> {
    auth::cancel(&app).await;
    let st = app.state::<AppState>();
    if st.conn_state().is_active()
        && let Ok(mut c) = ServiceClient::connect().await
    {
        let _ = c.disconnect().await;
    }
    let mut cfg = st.config();
    if let Some(u) = &cfg.account.username
        && let Err(e) = pvpn_client::credentials::delete_password(u)
    {
        st.log(format!("keyring: {e}"));
    }
    cfg.account.username = None;
    cfg.account.remember_password = false;
    cfg.account.mfa_method = None;
    pvpn_client::save_config(&cfg)?;
    *st.config.lock().expect("config") = cfg;
    st.refresh_saved_password();
    state::emit(&app);
    Ok(())
}

#[tauri::command]
pub async fn diagnostics(app: AppHandle) -> String {
    state::diagnostics_text(&app).await
}

#[tauri::command]
pub async fn explain(target: String) -> Result<Explanation, AppError> {
    state::explain(target).await
}

#[tauri::command]
pub async fn install_service(app: AppHandle) -> Result<(), AppError> {
    crate::service_setup::install(&app).await
}

#[tauri::command]
pub async fn quit(app: AppHandle) {
    crate::quit(&app).await
}

/// Shows a sign-in prompt as a native sheet (macOS), so system AutoFill can
/// fill it. Fails on other platforms; the UI then uses its own form.
#[tauri::command]
pub async fn auth_native_prompt(
    app: AppHandle,
    prompt: crate::native_prompt::NativePrompt,
) -> Result<crate::native_prompt::NativeAnswer, AppError> {
    crate::native_prompt::show(&app, prompt).await
}

/// Closes the native sign-in sheet, if one is open.
#[tauri::command]
pub fn auth_native_close(app: AppHandle) {
    crate::native_prompt::close(&app)
}
