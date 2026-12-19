//! HEMOS sign-in against the official F5 logon pages.
//!
//! Prompts are parsed from the real server pages and rendered natively by
//! the UI. Steps that cannot be rendered natively (authenticator enrollment,
//! unknown pages) are completed on the official page itself in a separate
//! window. The resulting session cookie goes only to the local network
//! service, which hands it to OpenConnect on stdin.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use pvpn_auth::{AuthClient, AuthPrompt, AuthStep, BrowserReason, FieldKind, FieldRole, FormKind};
use pvpn_client::login::{LoginInput, autofill, mfa_method_label};
use pvpn_client::service::ServiceClient;
use pvpn_core::ipc::{ConnectRequest, Secret};
use pvpn_core::policy::RoutingSpec;
use pvpn_core::state::{AppError, ErrorCode};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_opener::OpenerExt;

use crate::state::{self, AppState, ServiceState};

pub struct AuthSession {
    client: AuthClient,
    input: LoginInput,
    remember: bool,
    prompt: Option<AuthPrompt>,
}

/// A field as the UI renders it.
#[derive(Debug, Clone, Serialize)]
pub struct FieldView {
    pub name: String,
    pub role: FieldRole,
    /// text | password | choice | checkbox
    pub kind: &'static str,
    pub label: Option<String>,
    pub options: Vec<OptionView>,
    /// Prefilled value (never a password).
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OptionView {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PromptView {
    pub kind: FormKind,
    pub title: Option<String>,
    pub message: Option<String>,
    pub fields: Vec<FieldView>,
    pub error: Option<ErrorCode>,
    pub remember: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthOutcome {
    /// The session was handed to the network service.
    Connected,
    Prompt(PromptView),
    /// Continue on the official page in a browser window.
    Browser {
        reason: BrowserReason,
        url: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthSubmission {
    /// Field name → value, for the fields of the current prompt.
    pub values: HashMap<String, String>,
    pub remember: bool,
}

fn view(p: &AuthPrompt, s: &AuthSession, korean: bool) -> PromptView {
    // The logon-page `auth` method field is submitted automatically (see
    // pvpn_client::login::autofill): POSTECH requires it, but it is not a real
    // second factor, so it is never shown. A genuine second factor arrives
    // later as its own challenge prompt (FieldRole::Otp).
    let fields = p
        .fields
        .iter()
        .filter(|f| f.role != FieldRole::MfaMethod)
        .map(|f| {
            let (kind, options) = match &f.kind {
                FieldKind::Text => ("text", vec![]),
                FieldKind::Password => ("password", vec![]),
                FieldKind::Checkbox { .. } => ("checkbox", vec![]),
                FieldKind::Choice { options } => (
                    "choice",
                    options
                        .iter()
                        .map(|o| OptionView {
                            value: o.value.clone(),
                            label: if f.role == FieldRole::MfaMethod {
                                mfa_method_label(&o.value, &o.label, korean)
                            } else {
                                o.label.clone()
                            },
                        })
                        .collect(),
                ),
            };
            let value = match (f.role, &f.kind) {
                (FieldRole::Username, _) => s.input.username.clone(),
                (FieldRole::MfaMethod, FieldKind::Choice { options }) => s
                    .input
                    .mfa_method
                    .as_ref()
                    .and_then(|m| {
                        options
                            .iter()
                            .find(|o| o.value.eq_ignore_ascii_case(m))
                            .map(|o| o.value.clone())
                    })
                    .or_else(|| options.iter().find(|o| o.selected).map(|o| o.value.clone())),
                _ => None,
            };
            FieldView {
                name: f.name.clone(),
                role: f.role,
                kind,
                label: f.label.clone(),
                options,
                value,
            }
        })
        .collect();
    PromptView {
        kind: p.kind,
        title: p.title.clone(),
        message: p.message.clone(),
        fields,
        error: p.error.as_ref().map(|e| e.code),
        remember: s.remember,
    }
}

fn require_service(app: &AppHandle) -> Result<(), AppError> {
    match app.state::<AppState>().service() {
        ServiceState::Available => Ok(()),
        ServiceState::Unauthorized => Err(AppError::new(
            ErrorCode::PermissionDenied,
            "not allowed to control the network service",
        )),
        _ => Err(AppError::new(
            ErrorCode::ServiceUnavailable,
            "network service is not running",
        )),
    }
}

fn set_authenticating(app: &AppHandle, on: bool) {
    app.state::<AppState>()
        .authenticating
        .store(on, Ordering::SeqCst);
    state::emit(app);
}

/// Starts a sign-in, filling in what is already known.
pub async fn start(app: &AppHandle) -> Result<AuthOutcome, AppError> {
    require_service(app)?;
    let st = app.state::<AppState>();
    let cfg = st.config();
    let mut password = None;
    if cfg.account.remember_password
        && let Some(u) = &cfg.account.username
    {
        match pvpn_client::credentials::load_password(u) {
            Ok(p) => password = p,
            Err(e) => {
                st.log(format!("keyring: {e}"));
                *st.keyring_error.lock().expect("keyring") = Some(e);
            }
        }
    }
    let input = LoginInput {
        username: cfg.account.username.clone(),
        password,
        mfa_method: cfg.account.mfa_method.clone(),
        otp: None,
    };
    set_authenticating(app, true);
    let result = async {
        let client = AuthClient::new()?;
        let step = client.start().await?;
        Ok::<_, AppError>((client, step))
    }
    .await;
    let (client, step) = match result {
        Ok(v) => v,
        Err(e) => {
            set_authenticating(app, false);
            return Err(e);
        }
    };
    let mut session = AuthSession {
        client,
        input,
        remember: cfg.account.remember_password,
        prompt: None,
    };
    let out = drive(app, &mut session, step).await;
    finish_drive(app, session, out).await
}

/// Submits the user's answers to the current prompt.
pub async fn submit(app: &AppHandle, sub: AuthSubmission) -> Result<AuthOutcome, AppError> {
    let st = app.state::<AppState>();
    let mut guard = st.auth.lock().await;
    let mut session = guard
        .take()
        .ok_or_else(|| AppError::new(ErrorCode::Cancelled, "no sign-in in progress"))?;
    drop(guard);
    let prompt = session
        .prompt
        .take()
        .ok_or_else(|| AppError::new(ErrorCode::Cancelled, "no prompt"))?;
    session.remember = sub.remember;
    for f in &prompt.fields {
        let Some(v) = sub.values.get(&f.name) else {
            continue;
        };
        match f.role {
            FieldRole::Username => session.input.username = Some(v.trim().to_string()),
            FieldRole::Password => session.input.password = Some(v.clone()),
            FieldRole::MfaMethod => session.input.mfa_method = Some(v.clone()),
            FieldRole::Otp => session.input.otp = Some(v.trim().to_string()),
            _ => {}
        }
    }
    let (mut values, _) = autofill(&prompt, &session.input);
    for f in &prompt.fields {
        if let Some(v) = sub.values.get(&f.name) {
            values.entry(f.name.clone()).or_insert_with(|| v.clone());
        }
    }
    // A code is single-use.
    session.input.otp = None;
    set_authenticating(app, true);
    let out = match session.client.submit(&values).await {
        Ok(step) => drive(app, &mut session, step).await,
        Err(e) => Err(e.into()),
    };
    // A rejected answer ends the server's logon session. Start a new one so
    // the user can correct the answer in the same dialog.
    if let Err(e) = &out
        && matches!(
            e.code,
            ErrorCode::InvalidCredentials | ErrorCode::MfaFailed | ErrorCode::SessionExpired
        )
    {
        let code = e.code;
        if code == ErrorCode::InvalidCredentials {
            session.input.password = None;
        }
        let restarted = async {
            let client = AuthClient::new()?;
            let step = client.start().await?;
            Ok::<_, AppError>((client, step))
        }
        .await;
        if let Ok((client, step)) = restarted {
            session.client = client;
            let out = drive(app, &mut session, step).await.map(|o| match o {
                AuthOutcome::Prompt(mut v) => {
                    v.error = v.error.or(Some(code));
                    AuthOutcome::Prompt(v)
                }
                o => o,
            });
            return finish_drive(app, session, out).await;
        }
    }
    finish_drive(app, session, out).await
}

pub async fn cancel(app: &AppHandle) {
    let st = app.state::<AppState>();
    st.auth.lock().await.take();
    st.browser_signin.lock().expect("browser").take();
    if let Some(w) = app.get_webview_window("signin") {
        let _ = w.close();
    }
    set_authenticating(app, false);
}

async fn finish_drive(
    app: &AppHandle,
    session: AuthSession,
    out: Result<AuthOutcome, AppError>,
) -> Result<AuthOutcome, AppError> {
    let st = app.state::<AppState>();
    match &out {
        Ok(AuthOutcome::Prompt(_)) => {
            *st.auth.lock().await = Some(session);
            // Waiting for the user, not authenticating.
            set_authenticating(app, false);
        }
        Ok(AuthOutcome::Browser { .. }) => {
            set_authenticating(app, false);
        }
        Ok(AuthOutcome::Connected) => {
            set_authenticating(app, false);
        }
        Err(e) => {
            st.log(format!("sign-in: {e}"));
            set_authenticating(app, false);
        }
    }
    out
}

/// Follows server steps, answering automatically while all inputs are known.
async fn drive(
    app: &AppHandle,
    s: &mut AuthSession,
    mut step: AuthStep,
) -> Result<AuthOutcome, AppError> {
    let korean = state::korean(app);
    let mut automatic = 0;
    loop {
        match step {
            AuthStep::Success { session_cookie } => {
                hand_over(app, session_cookie, s).await?;
                return Ok(AuthOutcome::Connected);
            }
            AuthStep::BrowserRequired { reason, url } => {
                return Ok(AuthOutcome::Browser { reason, url });
            }
            AuthStep::Prompt(p) => {
                if let Some(e) = &p.error {
                    // Ask again for what the server rejected.
                    match e.code {
                        ErrorCode::InvalidCredentials => s.input.password = None,
                        _ => s.input.otp = None,
                    }
                }
                let (values, missing) = autofill(&p, &s.input);
                if missing.is_empty() && p.error.is_none() && automatic < 4 {
                    automatic += 1;
                    step = s.client.submit(&values).await?;
                    continue;
                }
                let v = view(&p, s, korean);
                s.prompt = Some(p);
                return Ok(AuthOutcome::Prompt(v));
            }
        }
    }
}

/// Stores account settings and hands the session to the network service.
async fn hand_over(app: &AppHandle, cookie: Secret, s: &AuthSession) -> Result<(), AppError> {
    let st = app.state::<AppState>();
    let mut cfg = st.config();
    let username = s.input.username.clone().filter(|u| !u.is_empty());
    let previous_user = cfg.account.username.clone();
    cfg.account.username = username.clone();
    cfg.account.mfa_method = s.input.mfa_method.clone().or(cfg.account.mfa_method);
    cfg.account.remember_password = s.remember;
    if let Some(u) = &username {
        if s.remember {
            if let Some(p) = &s.input.password
                && let Err(e) = pvpn_client::credentials::store_password(u, p)
            {
                // Connecting still works; the password is just not saved.
                st.log(format!("keyring: {e}"));
                cfg.account.remember_password = false;
                *st.keyring_error.lock().expect("keyring") = Some(e);
            }
        } else {
            let _ = pvpn_client::credentials::delete_password(u);
        }
    }
    if let Some(prev) = previous_user.filter(|p| Some(p) != username.as_ref()) {
        let _ = pvpn_client::credentials::delete_password(&prev);
    }
    pvpn_client::save_config(&cfg)?;
    *st.config.lock().expect("config") = cfg;
    st.refresh_saved_password();
    connect_service(app, cookie).await
}

async fn connect_service(app: &AppHandle, cookie: Secret) -> Result<(), AppError> {
    let st = app.state::<AppState>();
    let cfg = st.config();
    let req = ConnectRequest {
        session_cookie: cookie,
        routing: RoutingSpec::from_config(&cfg),
        auto_reconnect: cfg.connection.auto_reconnect,
        username: cfg.account.username.clone(),
    };
    ServiceClient::connect().await?.connect_vpn(req).await?;
    st.log("session handed to the network service");
    Ok(())
}

/// Opens the official logon page in a separate window for steps that must be
/// completed there. Once the server's webtop is reached, the session cookie is
/// read from that window's private cookie store and the window is closed.
pub fn open_browser(app: &AppHandle, url: String) -> Result<(), AppError> {
    require_service(app)?;
    let url: url::Url = url
        .parse()
        .map_err(|_| AppError::new(ErrorCode::ProtocolMismatch, "invalid URL"))?;
    if url.scheme() != "https" || url.host_str() != Some(pvpn_core::OFFICIAL_SERVER_HOST) {
        return Err(AppError::new(
            ErrorCode::ProtocolMismatch,
            "refusing to open a page outside the official server",
        ));
    }
    if let Some(w) = app.get_webview_window("signin") {
        let _ = w.set_focus();
        return Ok(());
    }
    let handle = app.clone();
    let title = if state::korean(app) {
        "POSTECH 연결 — vpn.postech.ac.kr"
    } else {
        "Connect to POSTECH — vpn.postech.ac.kr"
    };
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    WebviewWindowBuilder::new(app, "signin", WebviewUrl::External(url))
        .title(title)
        .inner_size(480.0, 680.0)
        .min_inner_size(380.0, 480.0)
        .incognito(true)
        // Only https pages may load in this window.
        .on_navigation(|u| u.scheme() == "https")
        .on_page_load(move |w, payload| {
            let u = payload.url();
            let at_webtop = u.host_str() == Some(pvpn_core::OFFICIAL_SERVER_HOST)
                && u.path().starts_with("/vdesk/");
            if payload.event() != tauri::webview::PageLoadEvent::Finished
                || !at_webtop
                || done.swap(true, Ordering::SeqCst)
            {
                return;
            }
            let app = handle.clone();
            let cookie_url = u.clone();
            // Cookies must be read off the event thread (WebView2 deadlocks otherwise).
            std::thread::spawn(move || {
                let cookies = w.cookies_for_url(cookie_url).unwrap_or_default();
                let header: Vec<String> = cookies
                    .iter()
                    .map(|c| format!("{}={}", c.name(), c.value()))
                    .collect();
                let has_session = cookies.iter().any(|c| c.name() == "MRHSession");
                let _ = w.close();
                tauri::async_runtime::spawn(async move {
                    let st = app.state::<AppState>();
                    if !has_session {
                        st.log("browser sign-in finished without a session");
                        return;
                    }
                    if let Err(e) = connect_service(&app, Secret(header.join("; "))).await {
                        st.log(format!("browser sign-in: {e}"));
                    }
                    state::emit(&app);
                });
            });
        })
        .build()
        .map_err(|e| AppError::new(ErrorCode::Internal, e.to_string()))?;
    Ok(())
}

/// How long after the official page is opened in the browser its launch link
/// is accepted.
const BROWSER_SIGNIN_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Opens the official logon page in the system browser, where the user's
/// browser and password manager extensions work. After signing in, the user
/// clicks the webtop's network access link, which opens an `f5-vpn://` launch
/// link handled by [`handle_launch_link`].
pub fn open_system_browser(app: &AppHandle) -> Result<(), AppError> {
    require_service(app)?;
    let st = app.state::<AppState>();
    let url = format!("https://{}/", pvpn_core::OFFICIAL_SERVER_HOST);
    *st.browser_signin.lock().expect("browser") = Some(std::time::Instant::now());
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|e| AppError::new(ErrorCode::Internal, e.to_string()))?;
    st.log("official page opened in the system browser");
    Ok(())
}

/// Handles an `f5-vpn://` launch link from the browser: exchanges its
/// one-time code for a session and hands the session to the network service.
/// Links are accepted only for the official server and only shortly after the
/// user started a browser sign-in here, so a web page cannot connect the user
/// to a session of someone else's choosing.
pub fn handle_launch_link(app: &AppHandle, url: url::Url) {
    if url.scheme() != "f5-vpn" {
        return;
    }
    let st = app.state::<AppState>();
    // Parameter values are never logged: the one-time code is a secret.
    let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
    if params.get("server").map(String::as_str) != Some(pvpn_core::OFFICIAL_SERVER_HOST) {
        st.log("ignored a launch link for another server");
        return;
    }
    let started = st.browser_signin.lock().expect("browser").take();
    if !started.is_some_and(|t| t.elapsed() < BROWSER_SIGNIN_WINDOW) {
        st.log("ignored a launch link: no browser sign-in was started here");
        return;
    }
    crate::show_main(app);
    let Some(otc) = params.get("otc").cloned() else {
        let mut names: Vec<&str> = params.keys().map(String::as_str).collect();
        names.sort_unstable();
        st.log(format!(
            "launch link without a one-time code (parameters: {})",
            names.join(", ")
        ));
        let e = AppError::new(
            ErrorCode::ProtocolMismatch,
            "launch link has no one-time code",
        );
        let _ = app.emit("browser-signin-error", e);
        return;
    };
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        // The browser session replaces any sign-in in progress in the app.
        app.state::<AppState>().auth.lock().await.take();
        if let Some(w) = app.get_webview_window("signin") {
            let _ = w.close();
        }
        set_authenticating(&app, true);
        let result = match pvpn_auth::session_from_otc(&otc).await {
            Ok(cookie) => connect_service(&app, cookie).await,
            Err(e) => Err(e.into()),
        };
        set_authenticating(&app, false);
        if let Err(e) = result {
            app.state::<AppState>().log(format!("browser sign-in: {e}"));
            let _ = app.emit("browser-signin-error", e);
        }
    });
}
