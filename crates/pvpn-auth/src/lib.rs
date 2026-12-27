//! Web logon client for the official POSTECH VPN (F5 BIG-IP APM).
//!
//! This crate performs only the authentication step, unprivileged, directly
//! against `vpn.postech.ac.kr` with normal certificate validation. Its result
//! is the F5 session cookie, which is handed to the privileged network
//! service over local IPC (never via command-line arguments). It does not
//! bypass any server check: pages it cannot handle natively (authenticator
//! enrollment, endpoint inspection) are reported to the caller.

pub mod page;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::cookie::{CookieStore, Jar};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use url::Url;

use pvpn_core::ipc::Secret;
use pvpn_core::state::{AppError, ErrorCode};

pub use page::{ChoiceOption, FieldKind, FieldRole, FormField, FormKind};
use page::{Page, ParsedForm, encode_submission, parse_page};

/// A step that needs user input, rendered natively by clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPrompt {
    pub kind: FormKind,
    /// Server-provided heading or instruction (e.g. where a code was sent).
    pub title: Option<String>,
    /// Server-provided informational text.
    pub message: Option<String>,
    pub fields: Vec<FormField>,
    /// Set when the previous submission was rejected.
    pub error: Option<PromptError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptError {
    pub code: ErrorCode,
    /// The server's own message, if it provided one.
    pub server_message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserReason {
    /// Authenticator app enrollment (QR code) must be completed on the official page.
    Enrollment,
    /// The server presented a page this client cannot render natively.
    UnsupportedPage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthStep {
    Prompt(AuthPrompt),
    Success { session_cookie: Secret },
    BrowserRequired { reason: BrowserReason, url: String },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("the VPN server could not be reached: {0}")]
    ServerUnavailable(String),
    #[error("the server denied access{}", fmt_msg(.0))]
    AccessDenied(Option<String>),
    #[error("second-factor verification failed{}", fmt_msg(.0))]
    MfaFailed(Option<String>),
    #[error("the logon session expired{}", fmt_msg(.0))]
    SessionExpired(Option<String>),
    #[error("the server requires endpoint inspection, which this client does not support")]
    UnsupportedServerPolicy,
    #[error("unexpected server response: {0}")]
    Protocol(String),
    #[error("no authentication step is pending")]
    NotStarted,
}

fn fmt_msg(m: &Option<String>) -> String {
    m.as_ref().map(|m| format!(" ({m})")).unwrap_or_default()
}

impl From<AuthError> for AppError {
    fn from(e: AuthError) -> Self {
        let code = match &e {
            AuthError::ServerUnavailable(_) => ErrorCode::ServerUnavailable,
            AuthError::AccessDenied(_) => ErrorCode::InvalidCredentials,
            AuthError::MfaFailed(_) => ErrorCode::MfaFailed,
            AuthError::SessionExpired(_) => ErrorCode::SessionExpired,
            AuthError::UnsupportedServerPolicy => ErrorCode::UnsupportedServerPolicy,
            AuthError::Protocol(_) | AuthError::NotStarted => ErrorCode::ProtocolMismatch,
        };
        AppError::new(code, e.to_string())
    }
}

struct Pending {
    form: ParsedForm,
    url: Url,
}

/// One logon attempt. Create a new client for each attempt.
pub struct AuthClient {
    http: reqwest::Client,
    base: Url,
    jar: Arc<Jar>,
    pending: Mutex<Option<Pending>>,
}

const MAX_AUTO_SUBMITS: usize = 5;

/// The HTTP User-Agent used for logon requests.
///
/// We drive POSTECH's browser logon flow (`/my.policy`), so we present a normal
/// browser identity. The server returns the same logon form regardless of this
/// value, so it does not change whether a second factor is required — that is
/// decided entirely by the server's access policy. Override with
/// `PVPN_USER_AGENT` only for experiments.
fn user_agent() -> String {
    if let Ok(ua) = std::env::var("PVPN_USER_AGENT") {
        if !ua.trim().is_empty() {
            return ua;
        }
    }
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) \
     Chrome/131.0.0.0 Safari/537.36"
        .to_string()
}

impl AuthClient {
    /// Client for the official server.
    pub fn new() -> Result<Self, AuthError> {
        let base = Url::parse(&format!("https://{}/", pvpn_core::OFFICIAL_SERVER_HOST))
            .expect("valid URL");
        Self::with_base_url(base)
    }

    /// Client for an explicit base URL. Used by tests with a local server.
    #[doc(hidden)]
    pub fn with_base_url(base: Url) -> Result<Self, AuthError> {
        let jar = Arc::new(Jar::default());
        let http = http_client()
            .cookie_provider(jar.clone())
            .redirect(Policy::limited(10))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent(user_agent())
            .https_only(base.scheme() == "https")
            .build()
            .map_err(|e| AuthError::Protocol(e.to_string()))?;
        Ok(AuthClient {
            http,
            base,
            jar,
            pending: Mutex::new(None),
        })
    }

    pub fn server_url(&self) -> &Url {
        &self.base
    }

    /// Starts a new logon and returns the first step.
    pub async fn start(&self) -> Result<AuthStep, AuthError> {
        let resp = self
            .http
            .get(self.base.clone())
            .send()
            .await
            .map_err(net_err)?;
        self.handle(resp, None).await
    }

    /// Submits values for the pending prompt, keyed by field name.
    pub async fn submit(&self, values: &HashMap<String, String>) -> Result<AuthStep, AuthError> {
        let (body, url, kind) = {
            let guard = self.pending.lock().expect("lock");
            let p = guard.as_ref().ok_or(AuthError::NotStarted)?;
            let url = match &p.form.action {
                Some(a) => p
                    .url
                    .join(a)
                    .map_err(|e| AuthError::Protocol(e.to_string()))?,
                None => p.url.clone(),
            };
            (encode_submission(&p.form, values), url, p.form.kind)
        };
        self.ensure_same_origin(&url)?;
        let resp = self
            .http
            .post(url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .map_err(net_err)?;
        self.handle(resp, Some(kind)).await
    }

    fn ensure_same_origin(&self, url: &Url) -> Result<(), AuthError> {
        if url.origin() != self.base.origin() {
            return Err(AuthError::Protocol(format!(
                "refusing to submit credentials to another origin ({})",
                url.host_str().unwrap_or("?")
            )));
        }
        Ok(())
    }

    fn session_cookie(&self) -> Option<Secret> {
        let header = self.jar.cookies(&self.base)?;
        let value = header.to_str().ok()?.to_string();
        let has_session = value.split(';').any(|c| {
            let c = c.trim();
            c.strip_prefix("MRHSession=")
                .is_some_and(|v| !v.is_empty() && v != "deleted")
        });
        has_session.then_some(Secret(value))
    }

    async fn handle(
        &self,
        mut resp: reqwest::Response,
        prev: Option<FormKind>,
    ) -> Result<AuthStep, AuthError> {
        for _ in 0..=MAX_AUTO_SUBMITS {
            let status = resp.status();
            let url = resp.url().clone();
            if status.is_server_error() {
                return Err(AuthError::ServerUnavailable(format!("HTTP {status}")));
            }
            let body = resp.text().await.map_err(net_err)?;
            if url.path().starts_with("/vdesk/") {
                *self.pending.lock().expect("lock") = None;
                return match self.session_cookie() {
                    Some(session_cookie) => Ok(AuthStep::Success { session_cookie }),
                    None => Err(AuthError::Protocol(
                        "logon finished without a session cookie".into(),
                    )),
                };
            }
            match parse_page(&body, url.path()) {
                Page::Form(form) => {
                    let error = match (prev, form.kind) {
                        (Some(FormKind::Logon), FormKind::Logon) => {
                            Some(ErrorCode::InvalidCredentials)
                        }
                        (Some(FormKind::Challenge), FormKind::Logon | FormKind::Challenge) => {
                            Some(ErrorCode::MfaFailed)
                        }
                        _ => None,
                    };
                    let prompt = AuthPrompt {
                        kind: form.kind,
                        title: form.title.clone(),
                        message: if error.is_some() {
                            None
                        } else {
                            form.message.clone()
                        },
                        fields: form.fields.clone(),
                        error: error.map(|code| PromptError {
                            code,
                            server_message: form.message.clone(),
                        }),
                    };
                    *self.pending.lock().expect("lock") = Some(Pending { form, url });
                    return Ok(AuthStep::Prompt(prompt));
                }
                Page::AutoSubmit { action, hidden } => {
                    let target = match action {
                        Some(a) => url
                            .join(&a)
                            .map_err(|e| AuthError::Protocol(e.to_string()))?,
                        None => url.clone(),
                    };
                    self.ensure_same_origin(&target)?;
                    // Build the body before awaiting: the serializer is not Send.
                    let body = {
                        let mut ser = url::form_urlencoded::Serializer::new(String::new());
                        for (k, v) in &hidden {
                            ser.append_pair(k, v);
                        }
                        ser.finish()
                    };
                    resp = self
                        .http
                        .post(target)
                        .header(
                            reqwest::header::CONTENT_TYPE,
                            "application/x-www-form-urlencoded",
                        )
                        .body(body)
                        .send()
                        .await
                        .map_err(net_err)?;
                    continue;
                }
                Page::Enrollment => {
                    *self.pending.lock().expect("lock") = None;
                    return Ok(AuthStep::BrowserRequired {
                        reason: BrowserReason::Enrollment,
                        url: self.base.to_string(),
                    });
                }
                Page::EndpointInspection => return Err(AuthError::UnsupportedServerPolicy),
                Page::Logout { message } => {
                    *self.pending.lock().expect("lock") = None;
                    return Err(match prev {
                        Some(FormKind::Challenge) => AuthError::MfaFailed(message),
                        Some(_) => AuthError::AccessDenied(message),
                        None => AuthError::SessionExpired(message),
                    });
                }
                Page::Unknown => {
                    *self.pending.lock().expect("lock") = None;
                    if prev.is_none() && !status.is_success() {
                        return Err(AuthError::ServerUnavailable(format!("HTTP {status}")));
                    }
                    return Ok(AuthStep::BrowserRequired {
                        reason: BrowserReason::UnsupportedPage,
                        url: self.base.to_string(),
                    });
                }
            }
        }
        Err(AuthError::Protocol(
            "too many automatic form submissions".into(),
        ))
    }
}

/// Ends an F5 session on the server. Best effort.
pub async fn logout(session_cookie: &Secret) -> Result<(), AuthError> {
    let url = format!(
        "https://{}/vdesk/hangup.php3?hangup_error=1",
        pvpn_core::OFFICIAL_SERVER_HOST
    );
    let client = http_client()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .https_only(true)
        .user_agent(user_agent())
        .build()
        .map_err(|e| AuthError::Protocol(e.to_string()))?;
    client
        .get(url)
        .header(reqwest::header::COOKIE, session_cookie.expose())
        .send()
        .await
        .map_err(net_err)?;
    Ok(())
}

/// TLS settings for the official server. Android uses bundled Mozilla roots;
/// other platforms the OS verifier.
pub fn tls_config() -> rustls::ClientConfig {
    #[cfg(target_os = "android")]
    {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }
    #[cfg(not(target_os = "android"))]
    {
        use rustls_platform_verifier::ConfigVerifierExt;
        rustls::ClientConfig::with_platform_verifier().expect("platform TLS verifier")
    }
}

/// An HTTP client builder using [`tls_config`] where the default would not work.
pub fn http_client() -> reqwest::ClientBuilder {
    let b = reqwest::Client::builder();
    #[cfg(target_os = "android")]
    let b = b.tls_backend_preconfigured({
        let mut c = tls_config();
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        c
    });
    b
}

/// Exchanges the one-time code (`otc`) from an `f5-vpn://` launch link for a
/// session cookie.
pub async fn session_from_otc(otc: &str) -> Result<Secret, AuthError> {
    let base =
        Url::parse(&format!("https://{}/", pvpn_core::OFFICIAL_SERVER_HOST)).expect("valid URL");
    session_from_otc_at(&base, otc).await
}

/// Used by tests.
#[doc(hidden)]
pub async fn session_from_otc_at(base: &Url, otc: &str) -> Result<Secret, AuthError> {
    if otc.is_empty() || otc.len() > 256 || !otc.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(AuthError::Protocol("malformed one-time code".into()));
    }
    let client = http_client()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .https_only(base.scheme() == "https")
        .user_agent(user_agent())
        .build()
        .map_err(|e| AuthError::Protocol(e.to_string()))?;
    let url = base
        .join("vdesk/get_sessid_for_token.php3")
        .expect("valid URL");
    let resp = client
        .get(url)
        .header("X-ACCESS-Session-Token", otc)
        .send()
        .await
        .map_err(net_err)?;
    let status = resp.status();
    if status.is_server_error() {
        return Err(AuthError::ServerUnavailable(format!("HTTP {status}")));
    }
    let headers = resp.headers();
    let from_header = headers
        .get("X-ACCESS-Session-ID")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let from_cookie = || {
        headers
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|c| {
                let v = c.split(';').next()?.trim().strip_prefix("MRHSession=")?;
                (!v.is_empty() && v != "deleted").then(|| v.to_string())
            })
    };
    match from_header.or_else(from_cookie) {
        Some(sid) if sid.chars().all(|c| c.is_ascii_alphanumeric()) => {
            Ok(Secret(format!("MRHSession={sid}")))
        }
        Some(_) => Err(AuthError::Protocol("malformed session id".into())),
        None => Err(AuthError::SessionExpired(Some(format!(
            "no session for the one-time code (HTTP {status})"
        )))),
    }
}

fn net_err(e: reqwest::Error) -> AuthError {
    // Error text from reqwest never includes request bodies.
    let mut msg = e.to_string();
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    AuthError::ServerUnavailable(msg)
}

#[cfg(test)]
mod ua_tests {
    use super::user_agent;

    #[test]
    fn user_agent_defaults_to_browser_and_respects_override() {
        // SAFETY: this test does not run concurrently with other env readers here.
        unsafe { std::env::remove_var("PVPN_USER_AGENT") };
        assert!(user_agent().starts_with("Mozilla/5.0"));
        unsafe { std::env::set_var("PVPN_USER_AGENT", "custom/1.0") };
        assert_eq!(user_agent(), "custom/1.0");
        unsafe { std::env::set_var("PVPN_USER_AGENT", "   ") };
        assert!(user_agent().starts_with("Mozilla/5.0"));
        unsafe { std::env::remove_var("PVPN_USER_AGENT") };
    }
}
