//! Better POSTECH VPN application (desktop and Android).

mod auth;
mod backend;
mod commands;
#[cfg(mobile)]
mod mobile;
mod native_prompt;
#[cfg(desktop)]
mod service_setup;
mod state;
#[cfg(desktop)]
mod tray;

use std::sync::atomic::Ordering;
use std::time::Duration;

use tauri::{AppHandle, Manager};

use state::AppState;

pub fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        #[cfg(desktop)]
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
            let _ = backend::disconnect(app).await;
            // Wait until the session is gone.
            for _ in 0..40 {
                let s = app.state::<AppState>().conn_state();
                if !(s.is_active() || s.is_busy()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(10), stop).await;
    }
    app.exit(0);
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("PVPN_LOG")
                .unwrap_or_else(|_| "warn".into()),
        )
        .init();
    let builder = tauri::Builder::default();
    #[cfg(desktop)]
    let builder = builder
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app)
        }))
        .plugin(tauri_plugin_deep_link::init());
    #[cfg(mobile)]
    let builder = builder.plugin(mobile::plugin());
    let builder = builder
        .plugin(tauri_plugin_opener::init())
        .manage(AppState::load())
        .invoke_handler(tauri::generate_handler![
            commands::get_snapshot,
            commands::connect,
            commands::auth_submit,
            commands::auth_cancel,
            commands::auth_open_browser,
            commands::auth_open_system_browser,
            commands::auth_native_prompt,
            commands::auth_native_close,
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
            // Android reads its store once the app has started (see mobile.rs).
            #[cfg(desktop)]
            app.state::<AppState>().refresh_saved_password();
            #[cfg(desktop)]
            {
                use tauri_plugin_deep_link::DeepLinkExt;
                // Installers register the scheme; dev builds and AppImages,
                // which have no installer, register it at run time.
                #[cfg(any(windows, target_os = "linux"))]
                if cfg!(debug_assertions) || std::env::var_os("APPIMAGE").is_some() {
                    let _ = app.deep_link().register_all();
                }
                let h = handle.clone();
                app.deep_link().on_open_url(move |event| {
                    for url in event.urls() {
                        auth::handle_launch_link(&h, url);
                    }
                });
            }
            #[cfg(desktop)]
            if let Err(e) = tray::create(&handle) {
                // The app works without a tray; closing the window then quits.
                app.state::<AppState>()
                    .log(format!("tray unavailable: {e}"));
            }
            backend::start(handle.clone());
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
        });
    #[cfg(desktop)]
    let builder = builder.on_window_event(|window, event| {
        use tauri::WindowEvent;
        if window.label() != "main" {
            return;
        }
        if let WindowEvent::CloseRequested { api, .. } = event {
            let app = window.app_handle();
            let st = app.state::<AppState>();
            if st.quitting.load(Ordering::SeqCst) {
                return;
            }
            if st.config().connection.minimize_to_tray && st.tray_available.load(Ordering::SeqCst) {
                api.prevent_close();
                let _ = window.hide();
            } else {
                api.prevent_close();
                let app = app.clone();
                tauri::async_runtime::spawn(async move { quit(&app).await });
            }
        }
    });
    let app = builder
        .build(tauri::generate_context!())
        .expect("failed to start Better VPN");
    app.run(|app, event| {
        if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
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
