//! Better POSTECH VPN desktop application.

mod auth;
mod commands;
mod service_setup;
mod state;
mod tray;

use std::sync::atomic::Ordering;
use std::time::Duration;

use pvpn_client::service::ServiceClient;
use tauri::{AppHandle, Manager, RunEvent, WindowEvent};

use state::AppState;

pub fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Ends the VPN session (the service restores routes and DNS), then exits.
pub async fn quit(app: &AppHandle) {
    let st = app.state::<AppState>();
    if st.quitting.swap(true, Ordering::SeqCst) {
        return;
    }
    auth::cancel(app).await;
    let state = st.conn_state();
    if state.is_active() || state.is_busy() {
        let stop = async {
            if let Ok(mut c) = ServiceClient::connect().await {
                let _ = c.disconnect().await;
                // Wait until the service reports the session is gone.
                if let Ok(mut c) = ServiceClient::connect().await {
                    for _ in 0..40 {
                        match c.status().await {
                            Ok(s) if s.state.is_active() || s.state.is_busy() => {
                                tokio::time::sleep(Duration::from_millis(200)).await
                            }
                            _ => break,
                        }
                    }
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(10), stop).await;
    }
    app.exit(0);
}

pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("PVPN_LOG")
                .unwrap_or_else(|_| "warn".into()),
        )
        .init();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app)
        }))
        // After single-instance, which forwards launch links to this plugin.
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_opener::init())
        .manage(AppState::load())
        .invoke_handler(tauri::generate_handler![
            commands::get_snapshot,
            commands::connect,
            commands::auth_submit,
            commands::auth_cancel,
            commands::auth_open_browser,
            commands::auth_open_system_browser,
            commands::disconnect,
            commands::set_mode,
            commands::set_rule_enabled,
            commands::add_rule,
            commands::update_rule,
            commands::remove_rule,
            commands::reset_rules,
            commands::check_rule,
            commands::update_settings,
            commands::forget_password,
            commands::sign_out,
            commands::diagnostics,
            commands::explain,
            commands::install_service,
            commands::quit,
        ])
        .setup(|app| {
            let handle = app.handle().clone();
            app.state::<AppState>().refresh_saved_password();
            // `f5-vpn://` launch links from the official page in the browser.
            {
                use tauri_plugin_deep_link::DeepLinkExt;
                // Installers register the scheme. Development builds register
                // it at runtime (Windows/Linux only; macOS needs the bundle).
                // Not done in release builds: it would take the scheme back
                // from F5's own client on every launch.
                #[cfg(all(debug_assertions, any(windows, target_os = "linux")))]
                if let Err(e) = app.deep_link().register_all() {
                    app.state::<AppState>()
                        .log(format!("launch link registration: {e}"));
                }
                let h = handle.clone();
                app.deep_link().on_open_url(move |event| {
                    for url in event.urls() {
                        auth::handle_launch_link(&h, url);
                    }
                });
            }
            if let Err(e) = tray::create(&handle) {
                // The app works without a tray; closing the window then quits.
                app.state::<AppState>()
                    .log(format!("tray unavailable: {e}"));
            }
            state::start_monitor(handle.clone());
            // The UI shows the window after its first render; this is a fallback.
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                if let Some(w) = handle.get_webview_window("main")
                    && !w.is_visible().unwrap_or(true)
                {
                    let _ = w.show();
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() != "main" {
                return;
            }
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let st = app.state::<AppState>();
                if st.quitting.load(Ordering::SeqCst) {
                    return;
                }
                if st.config().connection.minimize_to_tray
                    && st.tray_available.load(Ordering::SeqCst)
                {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    api.prevent_close();
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move { quit(&app).await });
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("failed to start Better VPN");
    app.run(|app, event| {
        if let RunEvent::ExitRequested { api, code, .. } = event {
            // Exits not initiated by `quit` (for example from the OS) still
            // end the VPN session first.
            if code.is_none() && !app.state::<AppState>().quitting.load(Ordering::SeqCst) {
                api.prevent_exit();
                let app = app.clone();
                tauri::async_runtime::spawn(async move { quit(&app).await });
            }
        }
    });
}
