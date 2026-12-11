use crate::{
    cert_prompt::{CertPromptBroker, CertPromptPayload},
    form_prompt::{FormPromptBroker, FormPromptPayload},
    system_tray::AppSystemTray,
};
use openconnect_core::{
    Connectable, Status, VpnClient,
    config::{ConfigBuilder, EntrypointBuilder, LogLevel},
    events::EventHandlers,
    storage::{StoredConfigError, StoredConfigs, StoredServer},
};
use openconnect_oidc::{
    obtain_cookie_by_oidc_token,
    oidc_token::{OIDC_REDIRECT_URI, OpenIDTokenAuth, OpenIDTokenAuthConfig, OpenIDTokenAuthError},
};
use std::{path::PathBuf, sync::Arc};
use tauri::{
    Emitter, Manager, State,
    async_runtime::{RwLock, Sender, channel},
};
use tokio::sync::mpsc::error::SendError;

#[allow(clippy::enum_variant_names)]
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("Config error: {0}")]
    ConfigError(#[from] openconnect_core::storage::StoredConfigError),

    #[error("Openconnect error: {0}")]
    OpenconnectError(#[from] openconnect_core::result::OpenconnectError),

    #[error("Channel error: {0}")]
    ChannelError(#[from] SendError<VpnEvent>),

    #[error("Tauri error: {0}")]
    TauriError(#[from] tauri::Error),

    #[error("OpenID error: {0}")]
    OpenIdError(#[from] OpenIDTokenAuthError),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub enum VpnEvent {
    Status { status: StatusPayload },
    // Boxed so `SendError<VpnEvent>` (inside `StateError`) stays small.
    CertPrompt { prompt: Box<CertPromptPayload> },
    FormPrompt { prompt: Box<FormPromptPayload> },
}

#[derive(serde::Serialize, Debug, Clone)]
pub struct StatusPayload {
    pub status: String,
    pub message: Option<String>,
}

impl From<Status> for StatusPayload {
    fn from(status: Status) -> Self {
        let (status, message) = match status {
            Status::Initialized => ("INITIALIZED".to_string(), None),
            Status::Connecting(msg) => ("CONNECTING".to_string(), Some(msg)),
            Status::Connected => ("CONNECTED".to_string(), None),
            Status::Disconnecting => ("DISCONNECTING".to_string(), None),
            Status::Disconnected => ("DISCONNECTED".to_string(), None),
            Status::Error(err) => ("ERROR".to_string(), Some(err.to_string())),
        };

        Self { status, message }
    }
}

pub struct AppState {
    pub(crate) event_tx: Sender<VpnEvent>,
    pub(crate) client: RwLock<Option<Arc<VpnClient>>>,
    pub(crate) stored_configs: RwLock<StoredConfigs>,
    pub(crate) vpnc_script: String,
    pub(crate) cert_prompts: Arc<CertPromptBroker>,
    pub(crate) form_prompts: Arc<FormPromptBroker>,
}

impl AppState {
    pub async fn handle_with_vpnc_script(
        app: &mut tauri::App,
        vpnc_script: &str,
        config_file: PathBuf,
    ) -> Result<(), StateError> {
        let (event_tx, mut event_rx) = channel::<VpnEvent>(100);
        let app_state = AppState::new(event_tx, vpnc_script, config_file).await?;
        app.manage(app_state);

        let handle = app.handle().clone();

        tauri::async_runtime::spawn(async move {
            while let Some(event) = event_rx.recv().await {
                let handle = handle.clone();
                let app_system_tray: State<'_, Arc<AppSystemTray>> = handle.state();
                match event {
                    VpnEvent::Status { status } => {
                        tracing::info!(
                            "[event] backend emitting vpnStatus: {} {}",
                            status.status,
                            status.message.as_deref().unwrap_or("")
                        );
                        let is_connected = status.status == "CONNECTED";
                        if let Err(e) = handle.emit("vpnStatus", Some(status)) {
                            eprintln!("Error while emitting event: {:?}", e);
                        }
                        if let Err(e) = app_system_tray.recreate(&handle).await {
                            eprintln!("Error while updating tray: {:?}", e);
                        }
                        if is_connected {
                            run_post_connect_diagnostics();
                        }
                    }
                    VpnEvent::CertPrompt { prompt } => {
                        tracing::info!("[event] backend emitting vpnCertPrompt id={}", prompt.id);
                        // The connection may have been started from the tray while hidden.
                        if let Some(window) = handle.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.unminimize();
                            let _ = window.set_focus();
                        }
                        if let Err(e) = handle.emit("vpnCertPrompt", Some(prompt)) {
                            eprintln!("Error while emitting event: {:?}", e);
                        }
                    }
                    VpnEvent::FormPrompt { prompt } => {
                        tracing::info!(
                            "[event] backend emitting vpnFormPrompt id={} field={:?}",
                            prompt.id,
                            prompt.field_name
                        );
                        // The connection may have been started from the tray while hidden.
                        if let Some(window) = handle.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.unminimize();
                            let _ = window.set_focus();
                        }
                        if let Err(e) = handle.emit("vpnFormPrompt", Some(prompt)) {
                            eprintln!("Error while emitting event: {:?}", e);
                        }
                    }
                }
            }
        });

        Ok(())
    }

    pub async fn get_status_and_name(&self) -> Result<(StatusPayload, Option<String>), StateError> {
        let client = self.client.read().await;
        let name = client.as_ref().and_then(|c| c.get_server_name());
        let state = client
            .as_ref()
            .map_or(Status::Initialized, |c| c.get_status());
        Ok((state.into(), name))
    }

    pub async fn trigger_state_retrieve(&self) -> Result<(), StateError> {
        let (status, _server_name) = self.get_status_and_name().await?;
        Ok(self.event_tx.send(VpnEvent::Status { status }).await?)
    }

    pub async fn connect_with_server_name(&self, server_name: &str) -> Result<(), StateError> {
        let stored_server = self.stored_configs.read().await;
        let server = stored_server.servers.get(server_name);
        match server {
            Some(StoredServer::Password(_)) => self.connect_with_user_pass(server_name).await,
            Some(StoredServer::Oidc(_)) => self.connect_with_oidc(server_name).await,
            None => Err(StoredConfigError::BadInput("Server not found".to_string()).into()),
        }
    }

    pub async fn connect_with_user_pass(&self, server_name: &str) -> Result<(), StateError> {
        let stored_server = self.stored_configs.read().await;
        let password_server = stored_server.get_server_as_password_server(server_name)?;
        let password_server = password_server.decrypted_by(&stored_server.cipher);
        let server_url =
            effective_server_url(&password_server.server, password_server.group.as_deref());

        let config = ConfigBuilder::default()
            .vpncscript(&self.vpnc_script)
            .loglevel(LogLevel::Info)
            .build()?;

        let mut entrypoint_builder = EntrypointBuilder::new();
        entrypoint_builder
            .name(&password_server.name)
            .server(&server_url)
            .username(&password_server.username)
            .password(password_server.password.as_deref().unwrap_or(""))
            .accept_insecure_cert(password_server.allow_insecure.unwrap_or(false))
            .enable_udp(true);
        if let Some(server_cert) = password_server.server_cert.as_deref() {
            entrypoint_builder.server_cert(server_cert);
        }
        let entrypoint = entrypoint_builder.build()?;
        drop(stored_server);

        let event_handlers = self.create_event_handler(&password_server.name);

        let client = VpnClient::new(config, event_handlers)?;
        {
            self.client.write().await.replace(client.clone());
        }
        Self::spawn_connection(client, entrypoint);

        Ok(())
    }

    pub async fn connect_with_oidc(&self, server_name: &str) -> Result<(), StateError> {
        let stored_server = self.stored_configs.read().await;
        let oidc_server = stored_server
            .get_server_as_oidc_server(server_name)?
            .clone();
        drop(stored_server);

        let allow_insecure = oidc_server.allow_insecure.unwrap_or(false);

        let openid_config = OpenIDTokenAuthConfig {
            issuer_url: oidc_server.issuer.clone(),
            redirect_uri: OIDC_REDIRECT_URI.to_string(),
            client_id: oidc_server.client_id.clone(),
            client_secret: oidc_server.client_secret.clone(),
            use_pkce_challenge: true,
        };

        let mut openid = OpenIDTokenAuth::new(openid_config).await?;
        let (authorize_url, req_state, _) = openid.auth_request();

        open::that(authorize_url.to_string())?;
        let (code, callback_state) = openid.wait_for_callback().await?;

        if req_state.secret() != callback_state.secret() {
            return Err(OpenIDTokenAuthError::StateValidationError(
                "State validation failed".to_string(),
            )
            .into());
        }

        let token = openid.exchange_token(code).await?;
        let server_url = effective_server_url(&oidc_server.server, oidc_server.group.as_deref());
        let cookie = obtain_cookie_by_oidc_token(&server_url, &token, allow_insecure)
            .await
            .ok_or_else(|| {
                StateError::IoError(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Failed to obtain cookie",
                ))
            })?;

        let config = ConfigBuilder::default()
            .vpncscript(&self.vpnc_script)
            .loglevel(LogLevel::Info)
            .build()?;

        let mut entrypoint_builder = EntrypointBuilder::new();
        entrypoint_builder
            .name(&oidc_server.name)
            .server(&server_url)
            .cookie(&cookie)
            .accept_insecure_cert(allow_insecure);
        if let Some(server_cert) = oidc_server.server_cert.as_deref() {
            entrypoint_builder.server_cert(server_cert);
        }
        let entrypoint = entrypoint_builder.build()?;

        let event_handlers = self.create_event_handler(&oidc_server.name);

        let client = VpnClient::new(config, event_handlers)?;
        {
            self.client.write().await.replace(client.clone());
        }
        Self::spawn_connection(client, entrypoint);

        Ok(())
    }

    /// Run the (blocking) connection on a worker thread. The peer-certificate handler may block
    /// there waiting for the user's decision; failures are reported through status events.
    fn spawn_connection(client: Arc<VpnClient>, entrypoint: openconnect_core::config::Entrypoint) {
        tauri::async_runtime::spawn_blocking(move || {
            if client.init_connection(entrypoint).is_ok() {
                let _ = client.run_loop();
            }
        });
    }

    /// Apply the user's answer to a certificate prompt, persisting the fingerprint on acceptance.
    pub async fn respond_cert_prompt(&self, id: u64, accept: bool) -> Result<(), StateError> {
        let Some(resolved) = self.cert_prompts.resolve(id) else {
            return Err(StoredConfigError::BadInput(
                "Certificate prompt expired or already answered".to_string(),
            )
            .into());
        };

        if accept {
            let saved = self
                .stored_configs
                .write()
                .await
                .set_server_cert(&resolved.server_name, Some(&resolved.fingerprint))
                .await
                .map(|_| ());
            if let Err(e) = saved {
                // Still honour the decision for this session, but surface the failure.
                resolved.respond(true);
                return Err(e.into());
            }
        }

        resolved.respond(accept);
        Ok(())
    }

    pub async fn disconnect(&self) -> Result<(), StateError> {
        tracing::info!("[disconnect] user-initiated disconnect requested");
        if let Some(client) = self.client.read().await.as_ref() {
            let client = client.clone();
            tauri::async_runtime::spawn_blocking(move || client.disconnect()).await?;
        }

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        self.client.write().await.take();

        Ok(())
    }

    pub fn create_event_handler(
        &self,
        server_name: &str,
    ) -> openconnect_core::events::EventHandlers {
        let event_tx_for_state = self.event_tx.clone();
        let event_tx_for_cert = self.event_tx.clone();
        let event_tx_for_form = self.event_tx.clone();
        let cert_prompts = Arc::clone(&self.cert_prompts);
        let form_prompts = Arc::clone(&self.form_prompts);
        let server_name = server_name.to_string();
        let server_name_form = server_name.clone();

        EventHandlers::default()
            .with_handle_connection_state_change(move |state| {
                let event_tx = event_tx_for_state.clone();
                // Send from the caller thread without spawning a per-event task:
                // spawned tasks race and can deliver status events out of order
                // (an early INITIALIZED can arrive after later CONNECTING stages,
                // resetting the GUI mid-connect). The callback always runs on a
                // blocking connection thread, so `blocking_send` is valid here.
                let _ = event_tx.blocking_send(VpnEvent::Status {
                    status: state.into(),
                });
            })
            .with_handle_peer_cert_verify(move |prompt| {
                // Runs on the blocking connection thread (see `spawn_connection`).
                cert_prompts.ask_blocking(&server_name, prompt, |payload| {
                    let event_tx = event_tx_for_cert.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = event_tx
                            .send(VpnEvent::CertPrompt {
                                prompt: Box::new(payload),
                            })
                            .await;
                    });
                })
            })
            .with_handle_form_text_prompt(move |prompt| {
                // Runs on the blocking connection thread (inside the auth-form callback).
                form_prompts.ask_blocking(&server_name_form, prompt, |payload| {
                    let event_tx = event_tx_for_form.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = event_tx
                            .send(VpnEvent::FormPrompt {
                                prompt: Box::new(payload),
                            })
                            .await;
                    });
                })
            })
    }

    pub async fn new(
        event_tx: Sender<VpnEvent>,
        vpnc_script: &str,
        config_file: PathBuf,
    ) -> Result<Self, StateError> {
        let mut stored_configs = StoredConfigs::new(None, config_file);
        stored_configs.read_from_file().await?;
        Ok(Self {
            event_tx,
            client: RwLock::new(None),
            stored_configs: RwLock::new(stored_configs),
            vpnc_script: vpnc_script.to_string(),
            cert_prompts: Arc::new(CertPromptBroker::default()),
            form_prompts: Arc::new(FormPromptBroker::default()),
        })
    }

    /// Apply the user's answer to an extra authentication-field prompt (e.g. 2FA code).
    pub async fn respond_form_prompt(
        &self,
        id: u64,
        value: Option<String>,
    ) -> Result<(), StateError> {
        let Some(resolved) = self.form_prompts.resolve(id) else {
            return Err(StoredConfigError::BadInput(
                "Form prompt expired or already answered".to_string(),
            )
            .into());
        };
        resolved.respond(value);
        Ok(())
    }
}

/// After a successful CONNECTED transition, dump a snapshot of tunnel state to the
/// main log so one connect attempt fully characterizes the outcome:
/// - utun interfaces & their addresses
/// - IPv4/IPv6 routes
/// - resolver state
/// - whether the vpnc-script shim recorded any invocations (and its recent tail)
#[cfg(target_os = "macos")]
fn run_post_connect_diagnostics() {
    std::thread::spawn(move || {
        // Give the vpnc-script a moment to configure the tunnel.
        std::thread::sleep(std::time::Duration::from_secs(5));

        extra::add_extra_routes();

        tracing::info!("[netdiag] begin post-connect diagnostics");
        for (label, cmd) in [
            ("ifconfig", "/sbin/ifconfig -a || ifconfig -a"),
            (
                "routes",
                "/usr/sbin/netstat -rn | head -60 || netstat -rn | head -60",
            ),
            (
                "resolver",
                "/usr/sbin/scutil --dns | head -40 || scutil --dns | head -40",
            ),
            ("whoami & uid", "whoami; id -u"),
        ] {
            match std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(cmd)
                .output()
            {
                Ok(out) => {
                    let text = String::from_utf8_lossy(&out.stdout);
                    for line in text.lines() {
                        tracing::info!("[netdiag][{}] {}", label, line);
                    }
                    if !out.status.success() {
                        tracing::warn!("[netdiag][{}] exit {}", label, out.status);
                    }
                }
                Err(e) => tracing::error!("[netdiag][{}] failed to run {}: {}", label, cmd, e),
            }
        }

        const SHIM_LOG: &str = "/tmp/vpnc-script-exec.log";
        match std::fs::read_to_string(SHIM_LOG) {
            Ok(content) => {
                let lines: Vec<&str> = content.lines().collect();
                tracing::info!(
                    "[netdiag] vpnc-script shim log: {} total lines",
                    lines.len()
                );
                let tail = lines.len().saturating_sub(40).max(0);
                for line in &lines[tail..] {
                    tracing::info!("[netdiag][shim] {}", line);
                }
            }
            Err(e) => tracing::error!("[netdiag] vpnc-script shim log MISSING: {}", e),
        }
        tracing::info!("[netdiag] end post-connect diagnostics");
    });
}

// A no-op on non-macOS (invoke style matches the macOS implementation above).
#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
fn run_post_connect_diagnostics() {}

/// Extra-route augmentation (macOS, after tunnel up).
///
/// Resolve the gateway URL for a connect attempt.
///
/// - If the stored server URL already carries a path (e.g. `https://vpn.example.com/cdu`),
///   it is used verbatim.
/// - Otherwise an explicit per-server `group` (from the stored config) is appended.
/// - With neither, CDU gateways (`*.cdu.edu.au`) default to the `/cdu` split-tunnel
///   auth group: the `/full` (or trailing-slash) group drags ALL traffic through the
///   tunnel at the server's 1300 MTU and breaks streaming/media for every user;
///   `/cdu` reaches CDU resources while leaving general internet direct (verified
///   live on a user's Mac: CDU hosts reachable, Teams/media unaffected).
fn effective_server_url(server: &str, group: Option<&str>) -> String {
    // Already has a path beyond the host? Use as-is.
    let after_scheme = server
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(server);
    let has_path = after_scheme
        .split_once('/')
        .map(|(_, path)| !path.is_empty())
        .unwrap_or(false);

    if let Some(group) = group {
        let group = group.trim().trim_start_matches('/');
        if !group.is_empty() && !has_path {
            return format!("{}/{}", server.trim_end_matches('/'), group);
        }
        return server.to_string();
    }

    if !has_path && server.contains("cdu.edu.au") {
        return format!("{}/cdu", server.trim_end_matches('/'));
    }
    server.to_string()
}

/// Startup self-heal: purge leftover `State:/Network/Service/utun*/{DNS,IPv4}`
/// scutil keys from a previous session whose disconnect path never ran (e.g.
/// the process was killed instead of disconnecting cleanly). If such a scoped
/// DNS key survives with tunnel-only nameservers, the next connect attempt
/// resolves the VPN gateway through unreachable servers and fails with
/// getaddrinfo NXDOMAIN after a 30s hang (surfacing as cookie error -5).
///
/// The app is elevated (root) by the time this runs, so SCDynamicStore writes
/// succeed. Idempotent and harmless when nothing is stale.
#[cfg(target_os = "macos")]
fn purge_stale_tunnel_dns() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    // Do not touch scutil state if a tunnel is genuinely live — vpnc-script
    // owns that state while connected.
    if any_tunnel_has_ipv4() {
        tracing::info!("[dns-heal] tunnel interface with IPv4 present; skipping purge");
        return;
    }

    // Fixed-range iteration instead of parsing `scutil list`: the list output
    // format is not a documented contract, and silently matching zero keys is
    // exactly the failure we must avoid. Removing a nonexistent key is a no-op
    // that only prints "No such key" — cheap and safe.
    let mut removed = 0usize;
    let mut errors = 0usize;
    for n in 0..32u32 {
        for kind in ["DNS", "IPv4"] {
            let key = format!("State:/Network/Service/utun{n}/{kind}");
            match scutil_remove(&key) {
                Ok(true) => {
                    removed += 1;
                    tracing::info!("[dns-heal] removed stale key {key}");
                }
                Ok(false) => {}
                Err(e) => {
                    errors += 1;
                    tracing::warn!("[dns-heal] failed to remove {key}: {e}");
                }
            }
        }
    }

    // Verify end-state: if scoped CDU resolvers are still installed with no
    // tunnel up, the next connect will hang 30s and fail with error -5.
    if dns_still_has_cdu_resolvers() {
        tracing::error!(
            "[dns-heal] stale CDU scoped resolver persists after purge ({} removed, {} errors) — connects will fail with error -5 until removed (sudo scutil remove, or reboot)",
            removed,
            errors
        );
    } else {
        tracing::info!(
            "[dns-heal] purge complete ({} removed, {} errors); no stale CDU resolver",
            removed,
            errors
        );
    }
}

/// Run `open / remove <key> / close` through scutil, reporting the outcome.
/// Ok(true) = removed, Ok(false) = key absent, Err = removal failed.
fn scutil_remove(key: &str) -> Result<bool, String> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let mut child = Command::new("scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let script = format!("open\nremove {key}\nclose\n");
    child
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(script.as_bytes())
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let err = String::from_utf8_lossy(&out.stderr);
    let err = err.trim();
    if err.is_empty() {
        Ok(true)
    } else if err.contains("No such key") {
        Ok(false)
    } else {
        Err(err.to_string())
    }
}

/// True if any utun interface has an IPv4 address configured (a live tunnel).
fn any_tunnel_has_ipv4() -> bool {
    use std::process::Command;
    (0..32u32).any(|n| {
        Command::new("ifconfig")
            .arg(format!("utun{n}"))
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|l| l.trim_start().starts_with("inet "))
            })
            .unwrap_or(false)
    })
}

/// True if the dynamic store still exposes the (tunnel-only) CDU DNS servers.
fn dns_still_has_cdu_resolvers() -> bool {
    use std::process::Command;
    let Ok(out) = Command::new("scutil").arg("--dns").output() else {
        return false;
    };
    let s = String::from_utf8_lossy(&out.stdout);
    s.contains("138.80.255.100") || s.contains("138.80.255.200")
}

/// Invoke the macOS DNS self-heal at startup (caller ensures the process is
/// already elevated).
#[cfg(target_os = "macos")]
pub fn startup_dns_self_heal() {
    tracing::info!("[startup] purging stale tunnel DNS state");
    purge_stale_tunnel_dns();
}

#[cfg(not(target_os = "macos"))]
pub fn startup_dns_self_heal() {}

/// Some VPN gateways under-advertise their reachable ranges in the split-tunnel
/// route list (e.g. CDU pushes =~ 138.80.54.0/24 and 10.x/24s, but internal hosts
/// also live in 138.80.162.0/24, which only full-tunnel/AnyConnect profiles see).
/// This adds supplemental routes through the tunnel after connect.
///
/// Routes can be customized by writing one route spec per line to
/// `/tmp/openconnect-gui-extra-routes` (format: `-net <cidr>` or a full route
/// command tail); when the file is absent the built-in defaults are used.
/// Route entries that already exist are treated as non-fatal (idempotent reconnects).
#[cfg(target_os = "macos")]
mod extra {
    const OVERLAY_ROUTES_FILE: &str = "/tmp/openconnect-gui-extra-routes";

    fn default_routes() -> Vec<String> {
        Vec::from(["-net 138.80.0.0/16".to_string()])
    }

    fn route_list() -> Vec<String> {
        match std::fs::read_to_string(OVERLAY_ROUTES_FILE) {
            Ok(text) => text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(ToString::to_string)
                .collect(),
            Err(_) => default_routes(),
        }
    }

    /// Find the tunnel interface carrying the VPN's tunnel-range IP (138.80.x.x),
    /// by parsing `/sbin/ifconfig -a` output.
    fn tunnel_interface() -> Option<String> {
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("/sbin/ifconfig -a || ifconfig -a")
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut best: Option<String> = None;
        let mut current = String::new();
        for line in text.lines() {
            if line.starts_with(char::is_alphabetic) {
                current = line.split(':').next().unwrap_or("").trim().to_string();
            }
            if line.contains("inet ")
                && (line.contains(" 138.80.55.") || line.contains(" 138.80.1"))
            {
                best = Some(current.clone());
                break;
            }
        }
        best
    }

    pub fn add_extra_routes() {
        let list = route_list();
        if list.is_empty() {
            return;
        }
        let Some(ifname) = tunnel_interface() else {
            tracing::warn!("[extra-routes] could not identify tunnel interface; skipping routes");
            return;
        };
        for entry in list {
            // Interpret "arg1 arg2 ..." as route command arguments. For "net X" style
            // entries we don't specify a gateway (interface-routed).
            let mut args: Vec<String> = entry.split_whitespace().map(ToString::to_string).collect();
            args.push("-interface".to_string());
            args.push(ifname.clone());
            match std::process::Command::new("/usr/sbin/route")
                .args(args.iter().map(String::as_str))
                .output()
            {
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr);
                    if combined.contains("add host") || combined.contains("add net") {
                        tracing::info!("[extra-routes] route {} via {}: ok", entry, ifname);
                    } else {
                        tracing::info!(
                            "[extra-routes] route {} via {}: exit {} ({})",
                            entry,
                            ifname,
                            out.status,
                            combined.trim()
                        );
                    }
                }
                Err(e) => {
                    tracing::error!("[extra-routes] failed to run route for {}: {}", entry, e)
                }
            }
        }
    }
}

// Stub for non-macOS targets: never called there, kept only so the macOS-only
// call sites compile; permitted as dead code on those targets.
#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
mod extra {
    pub fn add_extra_routes() {}
}
