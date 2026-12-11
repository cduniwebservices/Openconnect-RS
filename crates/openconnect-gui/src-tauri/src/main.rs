// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cert_prompt;
mod command;
mod form_prompt;
mod state;
mod system_tray;

use command::*;
use openconnect_core::storage::StoredConfigs;
use state::{AppState, startup_dns_self_heal};
use system_tray::AppSystemTray;
use tauri::{Emitter, Manager, path::BaseDirectory};

// Startup-step marker: both to the log file and to stderr, so a silent-death scenario is
// always diagnosed from the last marker that made it to disk.
macro_rules! startup_step {
    ($step:expr) => {{
        tracing::info!(concat!("startup: ", $step));
        eprintln!(concat!("[startup] ", $step));
    }};
}

fn main() {
    // Initialize logging as the very first action so any later failure leaves a trace in
    // /Library/Logs/openconnect-rs (or the platform equivalent), even when launching via
    // launchd/Finder attaches no terminal.
    //
    // Note: the app may be relaunched elevated below; spawned processes inherit the
    // environment of the osascript parent.
    startup_step!("initializing logger");
    if let Err(e) = openconnect_core::log::Logger::init() {
        eprintln!("failed to init logger: {e}");
    }
    startup_step!("logger ready");
    tracing::info!(
        "startup: version={} exe={:?}",
        env!("CARGO_PKG_VERSION"),
        std::env::current_exe()
            .map(|p| p.display().to_string())
            .ok()
    );
    eprintln!("[startup] binary={:?}", std::env::current_exe().ok());

    #[cfg(target_os = "macos")]
    {
        // Statically-linked OpenSSL openconnect embeds its compile-time OPENSSLDIR (a Homebrew
        // path) as the default trust anchor directory, which does not exist on other machines.
        // Point the trust root at Apple's system-wide trust bundle instead.
        if std::env::var_os("SSL_CERT_FILE").is_none() {
            const SYSTEM_TRUST_PEM: &str = "/etc/ssl/cert.pem";
            if std::fs::metadata(SYSTEM_TRUST_PEM)
                .map(|m| m.len() > 0)
                .unwrap_or(false)
            {
                // SAFETY: called single-threaded at the very start of `main`.
                unsafe {
                    std::env::set_var("SSL_CERT_FILE", SYSTEM_TRUST_PEM);
                }
            }
        }
    }

    startup_step!("loading config file");
    let config_file = StoredConfigs::getorinit_config_file().expect("failed to get config file");
    startup_step!("config file resolved");

    #[cfg(target_os = "linux")]
    {
        // TODO: add support for Polkit/pkexec GUI escalation
        sudo::escalate_if_needed().unwrap();
    }

    #[cfg(target_os = "macos")]
    {
        use openconnect_core::elevator::macos::{elevate, is_elevated};

        startup_step!("checking elevation status");
        if is_elevated() {
            startup_step!("already elevated");
        } else {
            #[cfg(debug_assertions)]
            {
                startup_step!("debug build: escalating via sudo");
                sudo::escalate_if_needed().unwrap();
            }
            #[cfg(not(debug_assertions))]
            {
                startup_step!("requesting elevation (release: osascript)");
                let exe_path =
                    std::env::current_exe().expect("failed to get current executable path");
                let exe_path = exe_path
                    .to_str()
                    .expect("failed to convert exec path to string");
                let command = std::process::Command::new(exe_path);
                match elevate(&command) {
                    Ok(_) => {
                        startup_step!("elevation granted; relaunching elevated");
                    }
                    Err(e) => {
                        tracing::error!("startup: elevation failed: {e}");
                        eprintln!("[startup] elevation failed: {e}");
                        std::process::exit(1);
                    }
                }
                std::process::exit(0);
            }
        }
    }

    // macOS-only: we are elevated by now; drop any leftover
    // State:/Network/Service/utun*/{DNS,IPv4} scutil keys from an abnormal
    // prior exit, otherwise the next connect resolves the gateway through a
    // dead scoped resolver (30s hang, cookie error -5).
    startup_dns_self_heal();

    #[cfg(target_os = "windows")]
    {
        use openconnect_core::elevator::windows::{elevate, is_elevated};
        startup_step!("checking elevation status");
        let exe_path = std::env::current_exe().expect("failed to get current executable path");
        let exe_path = exe_path
            .to_str()
            .expect("failed to convert exec path to string");
        let args = std::env::args().skip(1);
        let mut command = std::process::Command::new(exe_path);
        let command = command.args(args);

        if !is_elevated() {
            #[cfg(debug_assertions)]
            const IS_DEBUG: bool = true;

            #[cfg(not(debug_assertions))]
            const IS_DEBUG: bool = false;

            startup_step!("requesting elevation");
            if let Err(e) = elevate(command, IS_DEBUG) {
                tracing::error!("startup: elevation failed: {e}");
                eprintln!("[startup] elevation failed: {e}");
                std::process::exit(1);
            }
            startup_step!("elevation granted; relaunching elevated");
            std::process::exit(0);
        }
        startup_step!("already elevated");
    }

    let app_system_tray = AppSystemTray::new();
    startup_step!("building tauri application");

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_shell::init())
        .register_uri_scheme_protocol("oidcvpn", |ctx, req| {
            let app = ctx.app_handle();
            let uri = req.uri().to_string();

            // Emit a structured JSON event instead of `window.eval(...)` to prevent JS injection.
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.emit("oidcvpn-uri", uri);
            }

            tauri::http::Response::builder()
                .header("Content-Type", "text/plain; charset=utf-8")
                .status(200)
                .body(b"Authenticated, close this window and return to the application.".to_vec())
                .expect("valid static HTTP response")
        })
        .setup(move |app| {
            // Logging is initialized at the top of `main` (before elevation) so early failures
            // are captured; do not initialize twice here.

            let vpnc_script = {
                #[cfg(target_os = "windows")]
                {
                    let resource_path = app
                        .path()
                        .resolve("vpnc-script-win.js", BaseDirectory::Resource)
                        .expect("failed to resolve vpnc-script-win.js resource");

                    dunce::canonicalize(resource_path)
                        .expect("failed to canonicalize path")
                        .to_string_lossy()
                        .to_string()
                }

                #[cfg(not(target_os = "windows"))]
                {
                    use std::os::unix::fs::PermissionsExt;

                    // Try the standard Tauri resource resolution first; if it fails (e.g. the
                    // bundle layout can't be located after an elevated relaunch), fall back to
                    // resolving relative to the executable: <…>.app/Contents/Resources/vpnc-script
                    // (macOS) or <prefix>/share/<app>/vpnc-script (Linux).
                    let resource_path = app
                        .path()
                        .resolve("vpnc-script", BaseDirectory::Resource)
                        .or_else(|e| {
                            startup_step!("tauri resource resolve failed; trying exe-relative path");
                            tracing::warn!("tauri resource resolve failed: {e}; trying exe-relative");
                            std::env::current_exe()
                                .ok()
                                .and_then(|exe| {
                                    // macOS bundle: <App>.app/Contents/Resources/vpnc-script
                                    #[cfg(target_os = "macos")]
                                    return exe
                                        .ancestors()
                                        .nth(2)
                                        .map(|contents| contents.join("Resources").join("vpnc-script"));

                                    // Linux deb: <prefix>/<...>/openconnect-gui → exe directory is
                                    // the bundle dir used by tauri resource resolution on Linux.
                                    #[cfg(target_os = "linux")]
                                    return exe.parent().and_then(|dir| {
                                        dir.parent().map(|prefix| {
                                            prefix.join("share").join("openconnect-gui").join("vpnc-script")
                                        })
                                    });

                                    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                                    return None::<std::path::PathBuf>;
                                })
                                .ok_or_else(|| {
                                    startup_step!("vpnc-script resource not found in bundle");
                                    tauri::Error::UnknownPath
                                })
                        })
                        .unwrap_or_else(|e| {
                            startup_step!("vpnc-script not found via tauri or exe-relative lookup");
                            panic!(
                                "failed to resolve vpnc-script resource (checked bundle Resources and $RESOURCE_DIR): {e}"
                            )
                        });
                    startup_step!("vpnc-script resource located");

                    let file = std::fs::OpenOptions::new()
                        .write(false)
                        .create(false)
                        .append(false)
                        .read(true)
                        .open(&resource_path)
                        .expect("failed to open vpnc-script");

                    let permissions = file.metadata()?.permissions();
                    if permissions.mode() & 0o111 == 0 {
                        let mut permissions = permissions;
                        permissions.set_mode(0o755);
                        file.set_permissions(permissions)?;
                    }

                    resource_path.to_string_lossy().to_string()
                }
            };

            // Hand libopenconnect a logging shim instead of the raw vpnc-script on macOS.
            // The shim tees every invocation (reason/args, relevant env vars, real script's
            // exit status) to a fixed file, so "did the script run at all" is always provable
            // from disk, independent of libopenconnect's internal logging.
            #[cfg(target_os = "macos")]
            let vpnc_script = {
                let wrapper_path = "/tmp/openconnect-gui-vpnc-wrapper.sh";
                let script_body = format!(
                    "#!/bin/sh\nLOG=/tmp/vpnc-script-exec.log\n{{\necho \"===== $(date '+%F %T') uid=$(id -u) args: $*\"\nenv | sort | grep -E '^(reason|VPNC|CISCO|TUN|INTERNAL|route|split|dns|banner)=' || true\n}} >> \"$LOG\" 2>&1\n\"{vpnc_script}\" \"$@\" >> \"$LOG\" 2>&1\nrc=$?\necho \"===== exit=$rc args: $*\" >> \"$LOG\"\nexit $rc\n"
                );
                if let Err(e) = std::fs::write(wrapper_path, script_body) {
                    tracing::warn!("could not write vpnc-script logging shim: {e}");
                } else {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = std::fs::metadata(wrapper_path) {
                        let mut perms = meta.permissions();
                        perms.set_mode(0o755);
                        let _ = std::fs::set_permissions(wrapper_path, perms);
                    }
                    startup_step!("vpnc-script logging shim installed");
                }
                wrapper_path.to_string()
            };

            let app_handle = app.handle().clone();
            app_system_tray.init_tray(&app_handle)?;

            tauri::async_runtime::block_on(async {
                app_handle.manage(app_system_tray.clone());
                AppState::handle_with_vpnc_script(app, &vpnc_script, config_file).await?;
                app_system_tray.recreate(&app_handle).await?;
                startup_step!("setup complete: state, tray, resources ready");
                Ok::<(), Box<dyn std::error::Error>>(())
            })?;

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            disconnect,
            trigger_state_retrieve,
            get_stored_configs,
            upsert_stored_server,
            set_default_server,
            remove_server,
            connect_with_password,
            connect_with_oidc,
            respond_cert_prompt,
            respond_form_prompt,
            ui_log,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|app, event| {
        if let tauri::RunEvent::WindowEvent {
            label,
            event: tauri::WindowEvent::CloseRequested { api, .. },
            ..
        } = event
            && let Some(win) = app.get_webview_window(label.as_str())
        {
            let _ = win.hide();
            api.prevent_close();
        }
    });
}
