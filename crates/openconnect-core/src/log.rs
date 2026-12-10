use crate::ffi::{c_str_to_option_string, ffi_catch_unwind};
use openconnect_sys::{PRG_DEBUG, PRG_ERR, PRG_INFO, PRG_TRACE};
use tracing::{
    Level, event,
    subscriber::{SetGlobalDefaultError, set_global_default},
};
use tracing_appender::rolling::{RollingFileAppender, Rotation};

pub struct Logger;

impl Logger {
    pub fn get_log_path() -> &'static str {
        #[cfg(target_os = "linux")]
        const LOG_PATH: &str = "/var/log/openconnect-rs";

        #[cfg(target_os = "macos")]
        const LOG_PATH: &str = "/Library/Logs/openconnect-rs";

        #[cfg(target_os = "windows")]
        const LOG_PATH: &str = "C:\\ProgramData\\openconnect-rs";

        LOG_PATH
    }

    /// Best-effort list of log directories, most privileged first. The standard system
    /// location may be unwritable when the app starts unprivileged (e.g. before elevation),
    /// so a writable fallback keeps logging alive instead of panicking.
    fn log_dir_candidates() -> Vec<std::path::PathBuf> {
        Vec::from([
            std::path::PathBuf::from(Self::get_log_path()),
            std::env::temp_dir().join("openconnect-rs"),
        ])
    }

    /// Build a rolling file appender in the first writable candidate directory.
    /// `None` when every candidate is unusable — logging then falls back to stderr.
    fn try_file_appender() -> Option<RollingFileAppender> {
        for dir in Self::log_dir_candidates() {
            if std::fs::create_dir_all(&dir).is_err() {
                continue;
            }
            match RollingFileAppender::builder()
                .max_log_files(5)
                .rotation(Rotation::DAILY)
                .filename_prefix("openconnect-rs.log")
                .build(&dir)
            {
                Ok(appender) => return Some(appender),
                Err(_) => continue,
            }
        }
        None
    }

    pub fn init() -> Result<(), SetGlobalDefaultError> {
        // Never panic here: an unwritable log directory must not kill the app. If no file
        // location is available, fall back to stderr so `[startup]` markers and traces from
        // an unprivileged first run still reach Terminal/launchd logs.
        let file_appender = Self::try_file_appender();
        if file_appender.is_none() {
            eprintln!(
                "[openconnect-rs] no writable log directory (tried {:?}); falling back to stderr",
                Self::log_dir_candidates()
            );
        }

        if let Some(appender) = file_appender {
            let subscriber = tracing_subscriber::fmt()
                .compact()
                .with_level(true)
                .with_target(true)
                .with_max_level(Level::TRACE)
                .with_writer(appender)
                .finish();
            return set_global_default(subscriber);
        }

        let subscriber = tracing_subscriber::fmt()
            .compact()
            .with_level(true)
            .with_target(true)
            .with_max_level(Level::TRACE)
            .with_writer(std::io::stderr)
            .finish();
        set_global_default(subscriber)
    }

    /// C progress log callback invoked by `helper_format_vargs`.
    ///
    /// # Safety
    /// If `buf` is non-null, it must point to a valid NUL-terminated C string for the
    /// duration of this call.
    pub(crate) unsafe extern "C" fn raw_handle_process_log(
        _privdata: *mut ::std::os::raw::c_void,
        level: ::std::os::raw::c_int,
        buf: *const ::std::os::raw::c_char,
    ) {
        ffi_catch_unwind((), || {
            // SAFETY: Caller guarantees `buf`, when non-null, is a valid NUL-terminated C string.
            let Some(message) = (unsafe { c_str_to_option_string(buf) }) else {
                return;
            };

            let level = match level as u32 {
                PRG_ERR => Level::ERROR,
                PRG_INFO => Level::INFO,
                PRG_DEBUG => Level::DEBUG,
                PRG_TRACE => Level::TRACE,
                _ => Level::TRACE,
            };

            Logger::log(level, &message);
        });
    }

    pub fn log(level: Level, message: &str) {
        match level {
            Level::ERROR => event!(Level::ERROR, "{}", message),
            Level::WARN => event!(Level::WARN, "{}", message),
            Level::INFO => event!(Level::INFO, "{}", message),
            Level::DEBUG => event!(Level::DEBUG, "{}", message),
            Level::TRACE => event!(Level::TRACE, "{}", message),
        }
    }
}
