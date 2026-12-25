//! Where connections run: the privileged network service on desktop, the
//! in-process tunnel on Android.

use pvpn_core::ipc::{ConnectRequest, DiagnosticsReport, Explanation};
use pvpn_core::policy::RoutingSpec;
use pvpn_core::state::AppError;
use tauri::AppHandle;

#[cfg(desktop)]
mod imp {
    use super::*;
    use pvpn_client::service::ServiceClient;

    pub fn start(app: AppHandle) {
        crate::state::start_monitor(app);
    }

    pub async fn connect_vpn(_app: &AppHandle, req: ConnectRequest) -> Result<(), AppError> {
        ServiceClient::connect().await?.connect_vpn(req).await
    }

    pub async fn disconnect(_app: &AppHandle) -> Result<(), AppError> {
        ServiceClient::connect().await?.disconnect().await
    }

    pub async fn update_routing(_app: &AppHandle, spec: RoutingSpec) -> Result<(), AppError> {
        ServiceClient::connect().await?.update_routing(spec).await
    }

    pub async fn diagnostics(_app: &AppHandle) -> Result<DiagnosticsReport, AppError> {
        ServiceClient::connect().await?.diagnostics().await
    }

    pub async fn explain(_app: &AppHandle, target: &str) -> Result<Explanation, AppError> {
        ServiceClient::connect().await?.explain(target).await
    }
}

#[cfg(mobile)]
mod imp {
    use super::*;
    use pvpn_core::state::ErrorCode;

    pub fn start(app: AppHandle) {
        crate::mobile::start(app);
    }

    pub async fn connect_vpn(app: &AppHandle, req: ConnectRequest) -> Result<(), AppError> {
        crate::mobile::connect(app, req).await
    }

    pub async fn disconnect(app: &AppHandle) -> Result<(), AppError> {
        crate::mobile::disconnect(app).await;
        Ok(())
    }

    pub async fn update_routing(app: &AppHandle, spec: RoutingSpec) -> Result<(), AppError> {
        crate::mobile::update_routing(app, spec);
        Ok(())
    }

    pub async fn diagnostics(_app: &AppHandle) -> Result<DiagnosticsReport, AppError> {
        Err(AppError::new(
            ErrorCode::Internal,
            "not available on mobile",
        ))
    }

    pub async fn explain(_app: &AppHandle, _target: &str) -> Result<Explanation, AppError> {
        Err(AppError::new(
            ErrorCode::Internal,
            "not available on mobile",
        ))
    }
}

pub use imp::*;
