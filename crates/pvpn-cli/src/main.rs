//! `pvpn` — command-line and headless client for Better POSTECH VPN.

mod output;
mod service_install;

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use pvpn_auth::{AuthClient, AuthStep, FieldKind, FieldRole, FormField};
use pvpn_client::login::{LoginInput, autofill, mfa_method_label};
use pvpn_client::service::ServiceClient;
use pvpn_core::config::RoutingMode;
use pvpn_core::ipc::ConnectRequest;
use pvpn_core::policy::RoutingSpec;
use pvpn_core::rules::RuleAction;
use pvpn_core::state::{AppError, ConnState, ErrorCode};

#[derive(Parser)]
#[command(
    name = "pvpn",
    version,
    about = "Better POSTECH VPN — unofficial client for vpn.postech.ac.kr",
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Via {
    Vpn,
    Direct,
}

impl From<Via> for RuleAction {
    fn from(v: Via) -> Self {
        match v {
            Via::Vpn => RuleAction::Vpn,
            Via::Direct => RuleAction::Direct,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    Split,
    Full,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sign in with HEMOS and connect.
    #[command(visible_alias = "up")]
    Connect {
        /// HEMOS ID (defaults to the last used ID).
        #[arg(short, long)]
        user: Option<String>,
        /// Read the password from standard input.
        #[arg(long)]
        password_stdin: bool,
        /// Second-factor method offered by the server, e.g. SMTP or QR.
        #[arg(long)]
        mfa: Option<String>,
        /// Store the password in the OS credential store after signing in.
        #[arg(long)]
        remember: bool,
        /// Return as soon as the connection is requested.
        #[arg(long)]
        no_wait: bool,
    },
    /// Disconnect.
    #[command(visible_alias = "down")]
    Disconnect,
    /// Show the connection status.
    Status {
        #[arg(long)]
        json: bool,
        /// Keep printing status changes.
        #[arg(short, long)]
        watch: bool,
    },
    /// Show or set the routing mode.
    Mode { mode: Option<Mode> },
    /// Manage routing rules.
    #[command(subcommand)]
    Rules(RulesCmd),
    /// Explain how a host name or address is routed.
    Explain {
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Technical details for troubleshooting.
    Diagnostics {
        #[arg(long)]
        json: bool,
    },
    /// Show configuration file location and contents.
    Config {
        #[arg(long)]
        path: bool,
    },
    /// Account and stored credentials.
    #[command(subcommand)]
    Account(AccountCmd),
    /// Run the privileged network service in the foreground.
    Daemon {
        /// Path to the OpenConnect executable.
        #[arg(long, env = "PVPN_OPENCONNECT")]
        openconnect: Option<PathBuf>,
        /// Additional user ids allowed to control the service.
        #[arg(long = "allow-uid")]
        allow_uid: Vec<u32>,
        /// Local socket path or pipe name.
        #[arg(long, env = "PVPN_SOCKET")]
        socket: Option<String>,
        /// Log network operations without changing the system.
        #[arg(long)]
        dry_run: bool,
        /// Started by the Windows service manager.
        #[arg(long, hide = true)]
        service: bool,
    },
    /// Install or remove the network service (requires administrator rights).
    #[command(subcommand)]
    Service(ServiceCmd),
    /// Internal: OpenConnect script hook.
    #[command(hide = true)]
    Hook,
    /// Experimental: sign in and negotiate the built-in tunnel without
    /// routing any traffic, then print what the server assigned.
    #[command(hide = true)]
    TunnelProbe {
        #[arg(short, long)]
        user: Option<String>,
    },
}

#[derive(Subcommand)]
enum RulesCmd {
    /// List rules.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Add a domain (example.com, *.example.com) or CIDR rule.
    Add {
        value: String,
        #[arg(long, value_enum)]
        via: Via,
    },
    /// Change a custom rule.
    Edit {
        id: String,
        #[arg(long)]
        value: Option<String>,
        #[arg(long, value_enum)]
        via: Option<Via>,
    },
    /// Delete a custom rule.
    Remove { id: String },
    /// Enable a rule.
    Enable { id: String },
    /// Disable a rule.
    Disable { id: String },
    /// Enable both built-in rules and delete all custom rules.
    Reset {
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum AccountCmd {
    /// Show the saved HEMOS ID and password status.
    Show,
    /// Delete the stored password.
    ForgetPassword,
    /// Disconnect, forget the password and the saved ID.
    SignOut,
}

#[derive(Subcommand)]
enum ServiceCmd {
    Install {
        /// Desktop user allowed to control the service (default: the invoking user).
        #[arg(long)]
        user: Option<String>,
    },
    Uninstall,
    Status,
}

/// A `tracing` writer that appends to a shared log file.
#[derive(Clone)]
struct FileWriter(std::sync::Arc<std::sync::Mutex<std::fs::File>>);

impl std::io::Write for FileWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.0.lock() {
            Ok(mut f) => f.write(buf),
            Err(_) => Ok(buf.len()),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self.0.lock() {
            Ok(mut f) => f.flush(),
            Err(_) => Ok(()),
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for FileWriter {
    type Writer = FileWriter;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn main() {
    let cli = Cli::parse();
    let is_daemon = matches!(cli.command, Cmd::Daemon { .. });
    let filter = std::env::var("PVPN_LOG").unwrap_or_else(|_| {
        if is_daemon {
            // The service has no console on Windows; capture enough to diagnose.
            "info,pvpn_daemon=debug,pvpn_core=debug".into()
        } else {
            "warn".into()
        }
    });
    // The Windows service writes to no console, so also append to a log file.
    let log_file = is_daemon
        .then(|| {
            let path = pvpn_core::paths::service_log_file();
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .ok()
        })
        .flatten();
    match log_file {
        Some(file) => {
            use tracing_subscriber::fmt::writer::MakeWriterExt;
            let file = FileWriter(std::sync::Arc::new(std::sync::Mutex::new(file)));
            tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new(&filter))
                .with_writer(std::io::stderr.and(file))
                .with_ansi(false)
                .with_target(false)
                .init();
        }
        None => {
            tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new(&filter))
                .with_writer(std::io::stderr)
                .with_target(false)
                .init();
        }
    }

    #[cfg(windows)]
    if let Cmd::Daemon { service: true, .. } = &cli.command {
        if let Err(e) = service_install::windows::run_as_service() {
            eprintln!("service: {e}");
            std::process::exit(1);
        }
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let code = rt.block_on(async {
        match run(cli).await {
            Ok(code) => code,
            Err(e) => {
                match e.downcast_ref::<AppError>() {
                    Some(app) => eprintln!("error: {}", output::describe_error(app)),
                    None => eprintln!("error: {e:#}"),
                }
                1
            }
        }
    });
    std::process::exit(code);
}

async fn run(cli: Cli) -> Result<i32> {
    match cli.command {
        Cmd::Connect {
            user,
            password_stdin,
            mfa,
            remember,
            no_wait,
        } => connect(user, password_stdin, mfa, remember, no_wait).await,
        Cmd::Disconnect => {
            let mut c = ServiceClient::connect().await?;
            c.disconnect().await?;
            let mut stream = ServiceClient::connect().await?.subscribe().await?;
            let _ = tokio::time::timeout(Duration::from_secs(15), async {
                while let Some(s) = stream.next().await {
                    if matches!(s.state, ConnState::Disconnected | ConnState::Failed) {
                        break;
                    }
                }
            })
            .await;
            println!("Disconnected");
            Ok(0)
        }
        Cmd::Status { json, watch } => {
            let c = ServiceClient::connect().await;
            let mut c = match c {
                Ok(c) => c,
                Err(e) if !json && e.code == ErrorCode::ServiceUnavailable => {
                    println!(
                        "Network service is not running. Install it with `sudo pvpn service install`."
                    );
                    return Ok(3);
                }
                Err(e) => return Err(e.into()),
            };
            if watch {
                let mut stream = c.subscribe().await?;
                while let Some(s) = stream.next().await {
                    if json {
                        println!("{}", serde_json::to_string(&s)?);
                    } else {
                        output::print_status(&s);
                        println!();
                    }
                }
                return Ok(0);
            }
            let s = c.status().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&s)?);
            } else {
                output::print_status(&s);
            }
            Ok(0)
        }
        Cmd::Mode { mode } => {
            let mut cfg = pvpn_client::load_config()?;
            match mode {
                None => println!(
                    "{}",
                    if cfg.routing.mode == RoutingMode::Split {
                        "split"
                    } else {
                        "full"
                    }
                ),
                Some(m) => {
                    cfg.routing.mode = match m {
                        Mode::Split => RoutingMode::Split,
                        Mode::Full => RoutingMode::Full,
                    };
                    pvpn_client::save_config(&cfg)?;
                    push_routing(&cfg).await;
                    println!(
                        "Routing mode: {}",
                        if cfg.routing.mode == RoutingMode::Split {
                            "split"
                        } else {
                            "full"
                        }
                    );
                }
            }
            Ok(0)
        }
        Cmd::Rules(cmd) => rules(cmd).await,
        Cmd::Explain { target, json } => {
            let mut c = ServiceClient::connect().await?;
            let cfg = pvpn_client::load_config()?;
            // Explanations use the saved rules even when disconnected.
            let _ = c.update_routing(RoutingSpec::from_config(&cfg)).await;
            let e = c.explain(&target).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&e)?);
            } else {
                output::print_explanation(&e);
            }
            Ok(0)
        }
        Cmd::Diagnostics { json } => {
            let mut c = ServiceClient::connect().await?;
            let d = c.diagnostics().await?;
            let s = c.status().await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "status": s, "diagnostics": d })
                    )?
                );
            } else {
                output::print_diagnostics(&s, &d);
            }
            Ok(0)
        }
        Cmd::Config { path } => {
            let p = pvpn_client::config_path()?;
            if path {
                println!("{}", p.display());
            } else {
                println!("# {}", p.display());
                print!("{}", pvpn_client::load_config()?.to_toml());
            }
            Ok(0)
        }
        Cmd::Account(cmd) => account(cmd).await,
        Cmd::Daemon {
            openconnect,
            mut allow_uid,
            socket,
            dry_run,
            service: _,
        } => {
            #[cfg(unix)]
            {
                if !dry_run && !nix::unistd::Uid::effective().is_root() {
                    bail!("the network service must run as root (try: sudo pvpn daemon)");
                }
                // `sudo pvpn daemon` lets the invoking user control it.
                if let Some(uid) = std::env::var("SUDO_UID").ok().and_then(|u| u.parse().ok()) {
                    allow_uid.push(uid);
                }
            }
            pvpn_daemon::run(pvpn_daemon::ServiceOptions {
                endpoint: socket,
                openconnect,
                allowed_uids: allow_uid,
                dry_run,
            })
            .await?;
            Ok(0)
        }
        Cmd::Service(cmd) => {
            match cmd {
                ServiceCmd::Install { user } => service_install::install(user)?,
                ServiceCmd::Uninstall => service_install::uninstall()?,
                ServiceCmd::Status => {
                    let running = ServiceClient::connect().await.is_ok();
                    println!("{}", if running { "running" } else { "not running" });
                    return Ok(if running { 0 } else { 3 });
                }
            }
            Ok(0)
        }
        Cmd::Hook => Ok(pvpn_daemon::hook::hook_main().await),
        Cmd::TunnelProbe { user } => tunnel_probe(user).await,
    }
}

/// Sends the saved routing configuration to the service if it is running.
async fn push_routing(cfg: &pvpn_core::config::Config) {
    if let Ok(mut c) = ServiceClient::connect().await
        && let Err(e) = c.update_routing(RoutingSpec::from_config(cfg)).await
    {
        eprintln!("warning: {}", output::describe_error(&e));
    }
}

fn prompt_line(label: &str) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        bail!("{label} is required; run interactively");
    }
    eprint!("{label}: ");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn prompt_secret(label: &str) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        bail!("{label} is required; run interactively or use --password-stdin");
    }
    Ok(rpassword::prompt_password(format!("{label}: "))?)
}

fn prompt_field(f: &FormField) -> Result<String> {
    let label = f.label.clone().unwrap_or_else(|| f.name.clone());
    match (&f.kind, f.role) {
        (FieldKind::Choice { options }, role) => {
            eprintln!(
                "{}",
                if role == FieldRole::MfaMethod {
                    "Second factor:".to_string()
                } else {
                    format!("{label}:")
                }
            );
            for (i, o) in options.iter().enumerate() {
                eprintln!(
                    "  {}) {}",
                    i + 1,
                    mfa_method_label(&o.value, &o.label, false)
                );
            }
            let pick = prompt_line("Choose")?;
            let idx: usize = pick.parse().context("enter a number")?;
            options
                .get(idx.wrapping_sub(1))
                .map(|o| o.value.clone())
                .ok_or_else(|| anyhow!("invalid choice"))
        }
        (FieldKind::Checkbox { value }, _) => {
            let a = prompt_line(&format!("{label} [y/N]"))?;
            Ok(if a.eq_ignore_ascii_case("y") {
                value.clone()
            } else {
                String::new()
            })
        }
        (_, FieldRole::Otp) => prompt_line(&format!("Verification code ({label})")),
        (FieldKind::Password, _) => prompt_secret(&label),
        _ => prompt_line(&label),
    }
}

async fn connect(
    user: Option<String>,
    password_stdin: bool,
    mfa: Option<String>,
    remember: bool,
    no_wait: bool,
) -> Result<i32> {
    let mut cfg = pvpn_client::load_config()?;
    // Check the service first so the user does not sign in for nothing.
    let mut svc = ServiceClient::connect().await?;
    let username = match user.or_else(|| cfg.account.username.clone()) {
        Some(u) => u,
        None => prompt_line("HEMOS ID")?,
    };
    let mut password = None;
    if password_stdin {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        password = Some(s.trim_end_matches(['\r', '\n']).to_string());
    } else if cfg.account.remember_password {
        match pvpn_client::credentials::load_password(&username) {
            Ok(p) => password = p,
            Err(e) => eprintln!("warning: {}", output::describe_error(&e)),
        }
    }
    let mut input = LoginInput {
        username: Some(username.clone()),
        password,
        mfa_method: mfa,
        otp: None,
    };

    let Some(cookie) = sign_in(&mut input).await? else {
        return Ok(4);
    };

    cfg.account.username = Some(username.clone());
    if remember && let Some(p) = &input.password {
        match pvpn_client::credentials::store_password(&username, p) {
            Ok(()) => cfg.account.remember_password = true,
            Err(e) => eprintln!("warning: {}", output::describe_error(&e)),
        }
    }
    pvpn_client::save_config(&cfg)?;

    let stream = ServiceClient::connect().await?.subscribe().await?;
    svc.connect_vpn(ConnectRequest {
        session_cookie: cookie,
        routing: RoutingSpec::from_config(&cfg),
        auto_reconnect: cfg.connection.auto_reconnect,
        username: Some(username),
    })
    .await?;
    if no_wait {
        println!("Connecting");
        return Ok(0);
    }
    let mut stream = stream;
    let result = tokio::time::timeout(Duration::from_secs(90), async {
        while let Some(s) = stream.next().await {
            match s.state {
                ConnState::Connected => return Ok(s),
                ConnState::Failed => {
                    return Err(s.last_error.unwrap_or_else(|| {
                        AppError::new(ErrorCode::TunnelFailed, "connection failed")
                    }));
                }
                _ => {}
            }
        }
        Err(AppError::new(
            ErrorCode::ServiceUnavailable,
            "network service stopped",
        ))
    })
    .await;
    match result {
        Ok(Ok(s)) => {
            output::print_status(&s);
            Ok(0)
        }
        Ok(Err(e)) => Err(e.into()),
        Err(_) => bail!("timed out waiting for the tunnel; check `pvpn status`"),
    }
}

async fn rules(cmd: RulesCmd) -> Result<i32> {
    let mut cfg = pvpn_client::load_config()?;
    let changed = match cmd {
        RulesCmd::List { json } => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "rules": RoutingSpec::from_config(&cfg).rules, "issues": cfg.rule_issues() })
                    )?
                );
            } else {
                output::print_rules(&cfg);
            }
            false
        }
        RulesCmd::Add { value, via } => {
            let r = cfg
                .add_custom_rule(&value, via.into())
                .map_err(|e| AppError::new(ErrorCode::InvalidRule, e.to_string()))?;
            println!("Added {} ({})", r.value, r.id);
            true
        }
        RulesCmd::Edit { id, value, via } => {
            let cur = cfg
                .routing
                .custom_rules
                .iter()
                .find(|r| r.id == id)
                .cloned();
            let (v, a) = match &cur {
                Some(c) => (
                    value.unwrap_or(c.value.clone()),
                    via.map(RuleAction::from).unwrap_or(c.action),
                ),
                None => (
                    value.unwrap_or_default(),
                    via.map(RuleAction::from).unwrap_or(RuleAction::Vpn),
                ),
            };
            let r = cfg
                .update_custom_rule(&id, &v, a)
                .map_err(|e| AppError::new(ErrorCode::InvalidRule, e.to_string()))?;
            println!("Updated {} ({})", r.value, r.id);
            true
        }
        RulesCmd::Remove { id } => {
            cfg.remove_custom_rule(&id)
                .map_err(|e| AppError::new(ErrorCode::InvalidRule, e.to_string()))?;
            println!("Removed {id}");
            true
        }
        RulesCmd::Enable { id } => {
            cfg.set_rule_enabled(&id, true)
                .map_err(|e| AppError::new(ErrorCode::InvalidRule, e.to_string()))?;
            println!("Enabled {id}");
            true
        }
        RulesCmd::Disable { id } => {
            cfg.set_rule_enabled(&id, false)
                .map_err(|e| AppError::new(ErrorCode::InvalidRule, e.to_string()))?;
            println!("Disabled {id}");
            true
        }
        RulesCmd::Reset { yes } => {
            if !yes {
                let a =
                    prompt_line("Enable both built-in rules and delete all custom rules? [y/N]")?;
                if !a.eq_ignore_ascii_case("y") {
                    return Ok(1);
                }
            }
            cfg.reset_rules();
            println!("Rules reset");
            true
        }
    };
    if changed {
        pvpn_client::save_config(&cfg)?;
        for c in pvpn_core::policy::RoutingPolicy::from_config(&cfg).conflicts() {
            eprintln!("note: {}", output::describe_conflict(&c));
        }
        push_routing(&cfg).await;
    }
    Ok(0)
}

async fn account(cmd: AccountCmd) -> Result<i32> {
    let mut cfg = pvpn_client::load_config()?;
    match cmd {
        AccountCmd::Show => {
            println!(
                "HEMOS ID:  {}",
                cfg.account.username.as_deref().unwrap_or("—")
            );
            println!(
                "Password:  {}",
                if cfg.account.remember_password {
                    "stored in the system credential store"
                } else {
                    "not stored"
                }
            );
        }
        AccountCmd::ForgetPassword => {
            if let Some(u) = &cfg.account.username {
                pvpn_client::credentials::delete_password(u)?;
            }
            cfg.account.remember_password = false;
            pvpn_client::save_config(&cfg)?;
            println!("Stored password deleted");
        }
        AccountCmd::SignOut => {
            if let Ok(mut c) = ServiceClient::connect().await {
                let _ = c.disconnect().await;
            }
            if let Some(u) = &cfg.account.username {
                let _ = pvpn_client::credentials::delete_password(u);
            }
            cfg.account = Default::default();
            pvpn_client::save_config(&cfg)?;
            println!("Signed out");
        }
    }
    Ok(0)
}

/// Signs in with HEMOS, prompting for what is missing. `None` when the server
/// requires a step that must be done in a web browser.
async fn sign_in(input: &mut LoginInput) -> Result<Option<pvpn_core::ipc::Secret>> {
    eprintln!("Signing in to {} ...", pvpn_core::OFFICIAL_SERVER_HOST);
    let auth = AuthClient::new().map_err(AppError::from)?;
    let mut step = auth.start().await.map_err(AppError::from)?;
    let cookie = loop {
        match step {
            AuthStep::Success { session_cookie } => break session_cookie,
            AuthStep::BrowserRequired { url, .. } => {
                eprintln!("The server requires a step that must be completed in a web browser");
                eprintln!(
                    "(for example, authenticator app registration). Open {url}, finish it, then run `pvpn connect` again."
                );
                return Ok(None);
            }
            AuthStep::Prompt(prompt) => {
                if let Some(err) = &prompt.error {
                    let msg = output::describe_error(&AppError::new(
                        err.code,
                        err.server_message.clone().unwrap_or_default(),
                    ));
                    if !std::io::stdin().is_terminal() {
                        bail!("{msg}");
                    }
                    eprintln!("{msg}");
                    // Ask again for what was rejected.
                    match err.code {
                        ErrorCode::InvalidCredentials => input.password = None,
                        _ => input.otp = None,
                    }
                }
                if let Some(t) = prompt
                    .title
                    .as_deref()
                    .filter(|_| prompt.kind != pvpn_auth::FormKind::Logon)
                {
                    eprintln!("{t}");
                }
                if let Some(m) = prompt.message.as_deref() {
                    eprintln!("{m}");
                }
                let (mut values, missing) = autofill(&prompt, input);
                for f in missing {
                    let v = prompt_field(f)?;
                    match f.role {
                        FieldRole::Password => input.password = Some(v.clone()),
                        FieldRole::MfaMethod => input.mfa_method = Some(v.clone()),
                        _ => {}
                    }
                    values.insert(f.name.clone(), v);
                }
                // A code is single-use.
                input.otp = None;
                step = auth.submit(&values).await.map_err(AppError::from)?;
            }
        }
    };
    Ok(Some(cookie))
}

async fn tunnel_probe(user: Option<String>) -> Result<i32> {
    let cfg = pvpn_client::load_config()?;
    let username = match user.or(cfg.account.username) {
        Some(u) => u,
        None => prompt_line("HEMOS ID")?,
    };
    let password = if cfg.account.remember_password {
        pvpn_client::credentials::load_password(&username)
            .ok()
            .flatten()
    } else {
        None
    };
    let mut input = LoginInput {
        username: Some(username),
        password,
        mfa_method: cfg.account.mfa_method,
        otp: None,
    };
    let Some(cookie) = sign_in(&mut input).await? else {
        return Ok(4);
    };
    let base = url::Url::parse(&format!("https://{}/", pvpn_core::OFFICIAL_SERVER_HOST))?;
    let result = async {
        let tc = pvpn_tunnel::config::fetch(&base, &cookie).await?;
        println!("framing:  {:?}", tc.framing);
        println!("ipv4/v6:  {}/{}", tc.ipv4, tc.ipv6);
        println!("dns:      {:?}", tc.dns);
        println!("search:   {:?}", tc.search_domains);
        println!("include:  {:?}", tc.split_include);
        println!("exclude:  {:?}", tc.split_exclude);
        println!("default:  {}", tc.default_route);
        let t = pvpn_tunnel::connect(&tc).await?;
        println!("assigned: {:?}", t.negotiated());
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let (in_tx, _in_rx) = tokio::sync::mpsc::channel(1);
        drop(tx);
        t.run(rx, in_tx).await
    }
    .await;
    let _ = pvpn_auth::logout(&cookie).await;
    result.map_err(AppError::from)?;
    println!("tunnel negotiated and closed");
    Ok(0)
}
