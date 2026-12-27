//! Android: runs the tunnel in-process on a `VpnService` interface.

use std::net::{IpAddr, ToSocketAddrs};
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pvpn_core::config::RoutingMode;
use pvpn_core::ipc::ConnectRequest;
use pvpn_core::policy::RoutingSpec;
use pvpn_core::rules::{DomainPattern, RuleAction, RuleTarget};
use pvpn_core::state::{AppError, ConnState, DaemonStatus, ErrorCode, Stats, TunnelInfo};
use serde::{Deserialize, Serialize};
use tauri::plugin::{PluginHandle, TauriPlugin};
use tauri::{AppHandle, Manager, Wry};
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, oneshot};

use crate::state::{self, AppState, ServiceState};

/// The official server's own network; always routed through the tunnel.
const CAMPUS: &str = "141.223.0.0/16";

struct Vpn(PluginHandle<Wry>);

#[derive(Default)]
struct Engine {
    stop: Option<oneshot::Sender<()>>,
}

fn engine() -> &'static Mutex<Engine> {
    static E: OnceLock<Mutex<Engine>> = OnceLock::new();
    E.get_or_init(Default::default)
}

pub fn plugin() -> TauriPlugin<Wry> {
    tauri::plugin::Builder::new("vpn")
        .setup(|app, api| {
            let handle =
                api.register_android_plugin("dev.franknoh.better_postech_vpn", "VpnPlugin")?;
            app.manage(Vpn(handle));
            Ok(())
        })
        .build()
}

pub fn start(app: AppHandle) {
    let st = app.state::<AppState>();
    if let Ok(dir) = app.path().app_config_dir() {
        pvpn_core::paths::set_config_dir(dir);
        let (cfg, err) = match pvpn_client::load_config() {
            Ok(c) => (c, None),
            Err(e) => (Default::default(), Some(e)),
        };
        *st.config.lock().expect("config") = cfg;
        *st.config_error.lock().expect("config error") = err;
    }
    pvpn_client::credentials::set_store(Box::new(Keystore(app.clone())));
    // Off the main thread: the store answers on it.
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        handle.state::<AppState>().refresh_saved_password();
        state::emit(&handle);
    });
    *st.status.lock().expect("status") = Some(DaemonStatus {
        mode: st.config().routing.mode,
        ..Default::default()
    });
    *st.service.lock().expect("service") = ServiceState::Available;
    state::emit(&app);
}

/// Passwords encrypted with a key held in the Android Keystore.
struct Keystore(AppHandle);

#[derive(Serialize)]
struct Credential<'a> {
    username: &'a str,
    password: Option<&'a str>,
}

#[derive(Deserialize)]
struct Loaded {
    password: Option<String>,
}

impl Keystore {
    fn run<T: serde::de::DeserializeOwned>(
        &self,
        cmd: &str,
        username: &str,
        password: Option<&str>,
    ) -> Result<T, AppError> {
        self.0
            .state::<Vpn>()
            .0
            .run_mobile_plugin(cmd, Credential { username, password })
            .map_err(|e| AppError::new(ErrorCode::KeyringUnavailable, e.to_string()))
    }
}

impl pvpn_client::credentials::Store for Keystore {
    fn store(&self, username: &str, password: &str) -> Result<(), AppError> {
        self.run::<serde_json::Value>("storePassword", username, Some(password))
            .map(drop)
    }

    fn load(&self, username: &str) -> Result<Option<String>, AppError> {
        self.run::<Loaded>("loadPassword", username, None)
            .map(|l| l.password)
    }

    fn delete(&self, username: &str) -> Result<(), AppError> {
        self.run::<serde_json::Value>("deletePassword", username, None)
            .map(drop)
    }
}

#[derive(Deserialize)]
struct Granted {
    granted: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Establish {
    address: String,
    mtu: u16,
    dns: Vec<String>,
    routes: Vec<String>,
    excludes: Vec<String>,
    search_domains: Vec<String>,
}

#[derive(Deserialize)]
struct Fd {
    fd: i32,
}

async fn call<T: serde::de::DeserializeOwned + Send + 'static>(
    app: &AppHandle,
    cmd: &'static str,
    args: impl Serialize + Send + 'static,
) -> Result<T, AppError> {
    let app = app.clone();
    tokio::task::spawn_blocking(move || app.state::<Vpn>().0.run_mobile_plugin::<T>(cmd, args))
        .await
        .map_err(|e| AppError::new(ErrorCode::Internal, e.to_string()))?
        .map_err(|e| AppError::new(ErrorCode::TunnelFailed, e.to_string()))
}

fn set_status(app: &AppHandle, f: impl FnOnce(&mut DaemonStatus)) {
    let st = app.state::<AppState>();
    {
        let mut s = st.status.lock().expect("status");
        f(s.get_or_insert_with(Default::default));
    }
    state::emit(app);
}

pub async fn connect(app: &AppHandle, req: ConnectRequest) -> Result<(), AppError> {
    let g: Granted = call(app, "prepare", ()).await?;
    if !g.granted {
        return Err(AppError::new(
            ErrorCode::PermissionDenied,
            "VPN permission was not granted",
        ));
    }
    disconnect(app).await;
    let (stop_tx, stop_rx) = oneshot::channel();
    engine().lock().expect("engine").stop = Some(stop_tx);
    set_status(app, |s| {
        *s = DaemonStatus {
            state: ConnState::Connecting,
            mode: req.routing.mode,
            username: req.username.clone(),
            ..Default::default()
        }
    });
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let cookie = req.session_cookie.clone();
        let result = session(&app, req, stop_rx).await;
        let _ = call::<serde_json::Value>(&app, "stop", ()).await;
        let _ = pvpn_auth::logout(&cookie).await;
        if let Err(e) = &result {
            app.state::<AppState>().log(format!("tunnel: {e}"));
        }
        set_status(&app, |s| {
            s.state = if result.is_ok() {
                ConnState::Disconnected
            } else {
                ConnState::Failed
            };
            s.last_error = result.err();
            s.connected_since = None;
            s.tunnel = None;
        });
    });
    Ok(())
}

pub async fn disconnect(app: &AppHandle) {
    let stop = engine().lock().expect("engine").stop.take();
    if let Some(stop) = stop {
        set_status(app, |s| s.state = ConnState::Disconnecting);
        let _ = stop.send(());
    }
}

/// Routing changes apply from the next connection: Android has no way to
/// change an established interface's routes.
pub fn update_routing(_app: &AppHandle, _spec: RoutingSpec) {}

async fn session(
    app: &AppHandle,
    req: ConnectRequest,
    stop: oneshot::Receiver<()>,
) -> Result<(), AppError> {
    let base = url::Url::parse(&format!("https://{}/", pvpn_core::OFFICIAL_SERVER_HOST))
        .expect("valid URL");
    let cfg = pvpn_tunnel::config::fetch(&base, &req.session_cookie).await?;
    let tunnel = pvpn_tunnel::connect(&cfg).await?;
    let n = tunnel.negotiated().clone();
    let address = n
        .ipv4
        .ok_or_else(|| AppError::new(ErrorCode::TunnelFailed, "no IPv4 address assigned"))?;
    let (routes, excludes) = routes(&req.routing).await;
    let dns: Vec<String> = n
        .dns
        .iter()
        .chain(&cfg.dns)
        .filter(|d| matches!(d, IpAddr::V4(_)))
        .map(|d| d.to_string())
        .collect();
    let fd: Fd = call(
        app,
        "establish",
        Establish {
            address: address.to_string(),
            mtu: n.mtu,
            dns,
            routes: routes.clone(),
            excludes,
            search_domains: cfg.search_domains.clone(),
        },
    )
    .await?;
    // SAFETY: the plugin detached this descriptor and hands its ownership over.
    let fd = unsafe { OwnedFd::from_raw_fd(fd.fd) };
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    set_status(app, |s| {
        s.state = ConnState::Connected;
        s.connected_since = Some(since);
        s.tunnel = Some(TunnelInfo {
            interface: "tun".into(),
            server_address: Some(address.to_string()),
            routes: routes.len(),
            learned: 0,
            unrealizable: vec![],
        });
    });
    pump(app, tunnel, fd, stop).await
}

/// Routes into the tunnel, and routes kept out of it.
async fn routes(spec: &RoutingSpec) -> (Vec<String>, Vec<String>) {
    let full = spec.mode == RoutingMode::Full || spec.default_action == RuleAction::Vpn;
    let mut include = vec![if full { "0.0.0.0/0" } else { CAMPUS }.to_string()];
    let mut exclude = Vec::new();
    for r in spec.rules.iter().filter(|r| r.enabled) {
        let nets: Vec<String> = match RuleTarget::parse(&r.value) {
            Ok(RuleTarget::Cidr(net)) if net.addr().is_ipv4() => vec![net.to_string()],
            // Android routes by address; names resolve once, now.
            Ok(RuleTarget::Domain(DomainPattern::Exact(name))) => {
                tokio::task::spawn_blocking(move || {
                    (name.as_str(), 443)
                        .to_socket_addrs()
                        .map(|a| {
                            a.filter(|a| a.is_ipv4())
                                .map(|a| format!("{}/32", a.ip()))
                                .collect()
                        })
                        .unwrap_or_default()
                })
                .await
                .unwrap_or_default()
            }
            _ => vec![],
        };
        match r.action {
            RuleAction::Vpn if !full => include.extend(nets),
            RuleAction::Direct if full => exclude.extend(nets),
            _ => {}
        }
    }
    (include, exclude)
}

/// Moves packets between the interface and the tunnel until either ends or
/// a disconnect is requested.
async fn pump(
    app: &AppHandle,
    tunnel: pvpn_tunnel::Tunnel,
    fd: OwnedFd,
    mut stop: oneshot::Receiver<()>,
) -> Result<(), AppError> {
    set_nonblocking(&fd)?;
    // SAFETY: `fd` is an open descriptor owned by the AsyncFd until it drops.
    let dev = unsafe { AsyncFd::register(fd) }.map_err(|e| io_err(e.into_parts().1))?;
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(256);
    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(256);
    let mut run = tokio::spawn(tunnel.run(out_rx, in_tx));
    let rx = Arc::new(AtomicU64::new(0));
    let tx = Arc::new(AtomicU64::new(0));
    let mut stats = tokio::time::interval(Duration::from_secs(1));
    let mut buf = vec![0u8; 65536];
    let mut out_tx = Some(out_tx);
    loop {
        tokio::select! {
            r = dev.readable() => {
                let mut guard = r.map_err(io_err)?;
                loop {
                    match guard.try_io(|fd| read(fd.get_ref(), &mut buf)) {
                        Ok(Ok(n)) if n > 0 => {
                            tx.fetch_add(n as u64, Ordering::Relaxed);
                            if let Some(t) = &out_tx {
                                let _ = t.try_send(buf[..n].to_vec());
                            }
                        }
                        Ok(Ok(_)) => break,
                        Ok(Err(e)) => return Err(io_err(e)),
                        Err(_would_block) => break,
                    }
                }
            }
            p = in_rx.recv() => {
                if let Some(p) = p {
                    rx.fetch_add(p.len() as u64, Ordering::Relaxed);
                    let _ = write(dev.get_ref(), &p);
                }
            }
            _ = &mut stop, if out_tx.is_some() => {
                // Closing the outbound side ends the PPP session politely.
                out_tx = None;
            }
            r = &mut run => {
                return match r {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err(e.into()),
                    Err(e) => Err(AppError::new(ErrorCode::Internal, e.to_string())),
                };
            }
            _ = stats.tick() => set_status(app, |s| {
                s.stats = Stats {
                    rx_bytes: rx.load(Ordering::Relaxed),
                    tx_bytes: tx.load(Ordering::Relaxed),
                    ..Default::default()
                };
            }),
        }
    }
}

fn set_nonblocking(fd: &OwnedFd) -> Result<(), AppError> {
    use std::os::fd::AsRawFd;
    // SAFETY: plain fcntl calls on a descriptor we own.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io_err(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn read(fd: &OwnedFd, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    // SAFETY: reads into a buffer we own, within its length.
    let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn write(fd: &OwnedFd, buf: &[u8]) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    // SAFETY: writes from a buffer we own, within its length.
    let n = unsafe { libc::write(fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn io_err(e: std::io::Error) -> AppError {
    AppError::new(ErrorCode::TunnelFailed, e.to_string())
}
