use pvpn_core::state::{AppError, ErrorCode};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TunnelError {
    #[error("the VPN server could not be reached: {0}")]
    ServerUnavailable(String),
    #[error("the session is no longer valid")]
    SessionExpired,
    #[error("the server offers no network access resource")]
    NoVpnResource,
    #[error("the server refused the tunnel (HTTP {0})")]
    Refused(u16),
    #[error("PPP negotiation did not finish in time")]
    NegotiationTimeout,
    #[error("the server stopped answering")]
    PeerTimeout,
    #[error("the server closed the tunnel{}", .0.as_ref().map(|r| format!(" ({r})")).unwrap_or_default())]
    Closed(Option<String>),
    #[error("unexpected server response: {0}")]
    Protocol(String),
}

impl From<TunnelError> for AppError {
    fn from(e: TunnelError) -> Self {
        let code = match &e {
            TunnelError::ServerUnavailable(_) | TunnelError::PeerTimeout => {
                ErrorCode::ServerUnavailable
            }
            TunnelError::SessionExpired => ErrorCode::SessionExpired,
            TunnelError::NoVpnResource | TunnelError::Refused(_) => {
                ErrorCode::UnsupportedServerPolicy
            }
            TunnelError::NegotiationTimeout | TunnelError::Closed(_) | TunnelError::Protocol(_) => {
                ErrorCode::TunnelFailed
            }
        };
        AppError::new(code, e.to_string())
    }
}

pub(crate) fn net_err(e: impl std::fmt::Display) -> TunnelError {
    TunnelError::ServerUnavailable(e.to_string())
}
