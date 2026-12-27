//! Sensitive activity audit logging for the native MCP server.
//!
//! Records structured JSONL entries (UTC RFC-3339 timestamp with milliseconds,
//! session, pane, tool event, command/text payload for `send_*`, and outcome)
//! to a restricted-permission file (`0700` directory / `0600` file on Unix,
//! best-effort `icacls` user-only ACLs on Windows, symlink refusal on both)
//! without requiring any external crates or `unsafe` code.

use crate::protocol::is_control_or_dangerous_format;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// Environment variable overriding the activity log path (or disabling it with
/// `""`, `"none"`, or `"off"`).
pub const AUDIT_LOG_ENV: &str = "ZELLIJ_YAMCP_LOG";

/// Subdirectory under `$XDG_STATE_HOME`, `$HOME/.local/state`, or `%LOCALAPPDATA%`.
pub const DEFAULT_STATE_SUBDIR: &str = "zellij-yamcp";

/// Default log filename inside the state directory.
pub const DEFAULT_LOG_FILENAME: &str = "activity.jsonl";

/// Target path conventions used to validate and resolve audit log paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathPlatform {
    Unix,
    Windows,
}

impl PathPlatform {
    /// Returns the path platform for the compiled host target.
    pub const fn current() -> Self {
        #[cfg(windows)]
        {
            Self::Windows
        }
        #[cfg(not(windows))]
        {
            Self::Unix
        }
    }
}

/// Errors raised while parsing or resolving audit log configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditConfigError {
    InvalidPath { value: String, detail: &'static str },
    MissingStateDir,
}

impl fmt::Display for AuditConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { value, detail } => {
                write!(f, "Invalid {AUDIT_LOG_ENV} path '{value}': {detail}.")
            }
            Self::MissingStateDir => write!(
                f,
                "Cannot determine default activity log path: none of XDG_STATE_HOME, HOME, or LOCALAPPDATA is set (set {AUDIT_LOG_ENV} or disable with {AUDIT_LOG_ENV}=off)."
            ),
        }
    }
}

impl std::error::Error for AuditConfigError {}

/// Strip a local Windows drive root (`C:\` or `C:/`) and return the remainder.
fn strip_windows_drive_root(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let drive = *bytes.first()?;
    let colon = *bytes.get(1)?;
    let sep = *bytes.get(2)?;
    if drive.is_ascii_alphabetic() && colon == b':' && (sep == b'\\' || sep == b'/') {
        s.get(3..)
    } else {
        None
    }
}

fn join_path_segments(base: &str, segments: &[&str], platform: PathPlatform) -> String {
    let (sep, trimmed_base) = match platform {
        PathPlatform::Unix => ('/', base.trim().trim_end_matches('/')),
        PathPlatform::Windows => ('\\', base.trim().trim_end_matches(['\\', '/'])),
    };
    let mut out = String::from(trimmed_base);
    for seg in segments {
        out.push(sep);
        out.push_str(seg);
    }
    out
}

/// Validated absolute file path for sensitive activity logging.
/// Private field ensures callers cannot bypass validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLogPath(PathBuf);

impl AuditLogPath {
    /// Validate an absolute file path for the current host platform with no
    /// control/format chars, no `..` traversal segments, and a concrete filename.
    pub fn parse(raw: &str) -> Result<Self, AuditConfigError> {
        Self::parse_for(raw, PathPlatform::current())
    }

    /// Validate an absolute file path under explicit [`PathPlatform`] rules
    /// (allowing cross-platform verification of Unix and Windows path rules in tests).
    pub fn parse_for(raw: &str, platform: PathPlatform) -> Result<Self, AuditConfigError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AuditConfigError::InvalidPath {
                value: raw.to_string(),
                detail: "path must not be empty",
            });
        }
        if trimmed.chars().any(is_control_or_dangerous_format) {
            return Err(AuditConfigError::InvalidPath {
                value: raw.to_string(),
                detail: "must not contain NUL, control, or Unicode format characters",
            });
        }

        match platform {
            PathPlatform::Unix => {
                let Some(rest) = trimmed.strip_prefix('/') else {
                    return Err(AuditConfigError::InvalidPath {
                        value: raw.to_string(),
                        detail: "must be an absolute path",
                    });
                };
                if rest.split('/').any(|seg| seg == "..") {
                    return Err(AuditConfigError::InvalidPath {
                        value: raw.to_string(),
                        detail: "must not contain '..' components",
                    });
                }
                let last = rest.rsplit('/').next().unwrap_or("");
                if last.is_empty() || last == "." {
                    return Err(AuditConfigError::InvalidPath {
                        value: raw.to_string(),
                        detail: "must point to a file, not a directory",
                    });
                }
            }
            PathPlatform::Windows => {
                let Some(rest) = strip_windows_drive_root(trimmed) else {
                    return Err(AuditConfigError::InvalidPath {
                        value: raw.to_string(),
                        detail: "must be a Windows absolute path with drive prefix (e.g. C:\\... or C:/...)",
                    });
                };
                if rest.split(['\\', '/']).any(|seg| seg == "..") {
                    return Err(AuditConfigError::InvalidPath {
                        value: raw.to_string(),
                        detail: "must not contain '..' components",
                    });
                }
                let last = rest.rsplit(['\\', '/']).next().unwrap_or("");
                if last.is_empty() || last == "." {
                    return Err(AuditConfigError::InvalidPath {
                        value: raw.to_string(),
                        detail: "must point to a file, not a directory",
                    });
                }
            }
        }

        Ok(Self(PathBuf::from(trimmed)))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Resolved audit logging destination from environment configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditLogTarget {
    Disabled,
    File(AuditLogPath),
}

/// Resolve the activity log target from an environment lookup closure using
/// the current host platform's path rules.
///
/// Precedence:
/// 1. `ZELLIJ_YAMCP_LOG`:
///    - `""`, `"none"`, or `"off"` (case-insensitive) -> [`AuditLogTarget::Disabled`]
///    - otherwise -> validated absolute [`AuditLogPath`]
/// 2. `$XDG_STATE_HOME/zellij-yamcp/activity.jsonl`
/// 3. `$HOME/.local/state/zellij-yamcp/activity.jsonl`
/// 4. `%LOCALAPPDATA%\zellij-yamcp\activity.jsonl`
pub fn resolve_audit_log_target<F>(lookup: F) -> Result<AuditLogTarget, AuditConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    resolve_audit_log_target_for(lookup, PathPlatform::current())
}

/// Resolve the activity log target under explicit [`PathPlatform`] rules.
pub fn resolve_audit_log_target_for<F>(
    lookup: F,
    platform: PathPlatform,
) -> Result<AuditLogTarget, AuditConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = lookup(AUDIT_LOG_ENV) {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
        {
            return Ok(AuditLogTarget::Disabled);
        }
        return Ok(AuditLogTarget::File(AuditLogPath::parse_for(
            trimmed, platform,
        )?));
    }

    if let Some(state_home) = lookup("XDG_STATE_HOME").filter(|s| !s.trim().is_empty()) {
        let joined = join_path_segments(
            &state_home,
            &[DEFAULT_STATE_SUBDIR, DEFAULT_LOG_FILENAME],
            platform,
        );
        return Ok(AuditLogTarget::File(AuditLogPath::parse_for(
            &joined, platform,
        )?));
    }

    if let Some(home) = lookup("HOME").filter(|s| !s.trim().is_empty()) {
        let joined = join_path_segments(
            &home,
            &[".local", "state", DEFAULT_STATE_SUBDIR, DEFAULT_LOG_FILENAME],
            platform,
        );
        return Ok(AuditLogTarget::File(AuditLogPath::parse_for(
            &joined, platform,
        )?));
    }

    if let Some(local_app_data) = lookup("LOCALAPPDATA").filter(|s| !s.trim().is_empty()) {
        let joined = join_path_segments(
            &local_app_data,
            &[DEFAULT_STATE_SUBDIR, DEFAULT_LOG_FILENAME],
            platform,
        );
        return Ok(AuditLogTarget::File(AuditLogPath::parse_for(
            &joined, platform,
        )?));
    }

    Err(AuditConfigError::MissingStateDir)
}

/// Target kind for Windows `icacls` permission rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsAclTarget {
    Directory,
    File,
}

fn is_invalid_windows_principal_part(part: &str) -> bool {
    part.contains(':')
        || part.contains('\\')
        || part.contains('/')
        || part.chars().any(is_control_or_dangerous_format)
}

/// Resolve the current Windows user principal (`USERDOMAIN\USERNAME` or `USERNAME`)
/// suitable for passing to `icacls /grant:r`.
pub fn resolve_windows_principal<F>(lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let user = lookup("USERNAME")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !is_invalid_windows_principal_part(s))?;
    let domain = lookup("USERDOMAIN")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !is_invalid_windows_principal_part(s));
    match domain {
        Some(d) => Some(format!("{d}\\{user}")),
        None => Some(user),
    }
}

/// Build `icacls` CLI arguments restricting a directory or file to `principal`.
pub fn build_icacls_args(
    path: &Path,
    principal: &str,
    target: WindowsAclTarget,
) -> Vec<OsString> {
    let grant = match target {
        WindowsAclTarget::Directory => format!("{principal}:(OI)(CI)F"),
        WindowsAclTarget::File => format!("{principal}:F"),
    };
    vec![
        path.as_os_str().to_os_string(),
        OsString::from("/inheritance:r"),
        OsString::from("/grant:r"),
        OsString::from(grant),
    ]
}

/// Errors returned when opening or writing a [`FileAuditSink`].
#[derive(Debug)]
pub enum AuditIoError {
    SymlinkRefused(PathBuf),
    NotRegularFile(PathBuf),
    Io(io::Error),
    Serialize(String),
    LockPoisoned,
    UnsupportedPlatform,
}

impl fmt::Display for AuditIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SymlinkRefused(p) => {
                write!(
                    f,
                    "Refusing to open symlink for sensitive activity log: {}",
                    p.display()
                )
            }
            Self::NotRegularFile(p) => {
                write!(
                    f,
                    "Refusing to open non-regular file for activity log: {}",
                    p.display()
                )
            }
            Self::Io(err) => write!(f, "Activity log I/O error: {err}"),
            Self::Serialize(err) => write!(f, "Activity log serialization error: {err}"),
            Self::LockPoisoned => write!(f, "Activity log file lock poisoned"),
            Self::UnsupportedPlatform => write!(
                f,
                "File-backed activity logging is unsupported on this target platform (disable with {AUDIT_LOG_ENV}=off)."
            ),
        }
    }
}

impl std::error::Error for AuditIoError {}

impl From<io::Error> for AuditIoError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Format Unix epoch milliseconds as UTC RFC-3339 / ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`)
/// using Howard Hinnant's `civil_from_days` algorithm (pure `std`, zero crates).
pub fn format_utc_rfc3339(epoch_ms: u64) -> String {
    let ms = epoch_ms % 1_000;
    let total_secs = epoch_ms / 1_000;
    let secs_of_day = total_secs % 86_400;
    let days = i128::from(total_secs / 86_400);

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

/// MCP tool event type logged in an [`AuditEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEvent {
    ListSessions,
    ListPanes,
    ReadPane,
    SendCommand,
    SendText,
}

/// Outcome recorded for an MCP tool invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Ok,
    ApprovedManual,
    ApprovedAuto,
    Rejected,
    TimedOut,
    Error,
}

/// One compact JSONL activity record.
///
/// Contains sensitive command/text payloads for `send_command` and `send_text`,
/// while deliberately omitting raw screen dumps from `read_pane` (recording only
/// `full`/`ansi` flags and `byte_len`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub event: AuditEvent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipe_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pane_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub press_enter: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ansi: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    pub outcome: AuditOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_len: Option<usize>,
}

/// Sink abstraction for recording structured MCP activity events.
pub trait AuditSink {
    fn record(&self, entry: &AuditEntry);
}

/// No-op audit sink used when logging is disabled or in tests that do not inspect logs.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAuditSink;

impl AuditSink for NoopAuditSink {
    fn record(&self, _entry: &AuditEntry) {}
}

/// Unix filesystem JSONL audit sink enforcing `0700` parent directory creation,
/// `0600` file permissions, and symlink refusal without `unsafe` code.
#[cfg(unix)]
pub mod unix_file {
    pub use super::AuditIoError;
    use super::{AuditEntry, AuditLogPath, AuditSink};
    use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
    use std::io::{self, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::sync::Mutex;

    /// Append-only `0600` JSONL file sink for sensitive MCP activity records.
    pub struct FileAuditSink {
        file: Mutex<File>,
    }

    impl FileAuditSink {
        /// Open or create the sensitive activity log file securely:
        /// - Creates missing parent directories with mode `0700`.
        /// - Refuses if the target path (or newly targeted leaf parent) is a symlink.
        /// - Opens with `create(true).append(true)` and mode `0600`.
        /// - Tightens existing file permissions to `0600` if group/other bits are set.
        pub fn open(log_path: &AuditLogPath) -> Result<Self, AuditIoError> {
            let target = log_path.as_path();

            if let Some(parent) = target.parent() {
                if !parent.as_os_str().is_empty() {
                    match fs::symlink_metadata(parent) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(AuditIoError::SymlinkRefused(parent.to_path_buf()));
                            }
                            if !meta.file_type().is_dir() {
                                return Err(AuditIoError::NotRegularFile(parent.to_path_buf()));
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            DirBuilder::new()
                                .recursive(true)
                                .mode(0o700)
                                .create(parent)?;
                            // Explicitly tighten leaf directory to 0700 regardless of umask.
                            fs::set_permissions(parent, Permissions::from_mode(0o700))?;
                        }
                        Err(err) => return Err(AuditIoError::Io(err)),
                    }
                }
            }

            match fs::symlink_metadata(target) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(AuditIoError::SymlinkRefused(target.to_path_buf()));
                    }
                    if !meta.file_type().is_file() {
                        return Err(AuditIoError::NotRegularFile(target.to_path_buf()));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(AuditIoError::Io(err)),
            }

            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(target)?;

            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(AuditIoError::NotRegularFile(target.to_path_buf()));
            }
            if meta.permissions().mode() & 0o077 != 0 {
                file.set_permissions(Permissions::from_mode(0o600))?;
            }

            Ok(Self {
                file: Mutex::new(file),
            })
        }

        /// Write a single compact JSONL record and flush.
        pub fn record_checked(&self, entry: &AuditEntry) -> Result<(), AuditIoError> {
            let line = serde_json::to_string(entry)
                .map_err(|e| AuditIoError::Serialize(e.to_string()))?;
            let mut guard = self.file.lock().map_err(|_| AuditIoError::LockPoisoned)?;
            writeln!(guard, "{line}")?;
            guard.flush()?;
            Ok(())
        }
    }

    impl AuditSink for FileAuditSink {
        fn record(&self, entry: &AuditEntry) {
            if let Err(err) = self.record_checked(entry) {
                // Report only non-secret I/O diagnostics to stderr (never payload contents).
                let _ = writeln!(io::stderr(), "{err}");
            }
        }
    }
}

/// Windows filesystem JSONL audit sink enforcing symlink/non-regular-file refusal
/// and best-effort user-only `icacls` ACL hardening using pure safe `std`.
#[cfg(windows)]
pub mod windows_file {
    pub use super::AuditIoError;
    use super::{
        build_icacls_args, resolve_windows_principal, AuditEntry, AuditLogPath, AuditSink,
        WindowsAclTarget,
    };
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Write};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    fn harden_windows_acl(path: &Path, target: WindowsAclTarget) {
        let Some(principal) = resolve_windows_principal(|k| std::env::var(k).ok()) else {
            let _ = writeln!(
                io::stderr(),
                "Warning: could not determine current Windows user to tighten activity log ACLs."
            );
            return;
        };
        let args = build_icacls_args(path, &principal, target);
        match Command::new("icacls")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) if status.success() => {}
            Ok(status) => {
                let _ = writeln!(
                    io::stderr(),
                    "Warning: failed to tighten activity log ACLs via icacls (exit status: {status})."
                );
            }
            Err(err) => {
                let _ = writeln!(
                    io::stderr(),
                    "Warning: failed to run icacls to tighten activity log ACLs: {err}"
                );
            }
        }
    }

    /// Append-only JSONL file sink for sensitive MCP activity records on Windows.
    pub struct FileAuditSink {
        file: Mutex<File>,
    }

    impl FileAuditSink {
        /// Open or create the sensitive activity log file on Windows:
        /// - Creates missing parent directories via `fs::create_dir_all`.
        /// - Refuses if the leaf parent directory or target file is a symlink or non-regular file.
        /// - Opens with `create(true).append(true)`.
        /// - Best-effort hardens newly created parent directory and target file ACLs via `icacls`.
        pub fn open(log_path: &AuditLogPath) -> Result<Self, AuditIoError> {
            let target = log_path.as_path();

            if let Some(parent) = target.parent() {
                if !parent.as_os_str().is_empty() {
                    match fs::symlink_metadata(parent) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(AuditIoError::SymlinkRefused(parent.to_path_buf()));
                            }
                            if !meta.file_type().is_dir() {
                                return Err(AuditIoError::NotRegularFile(parent.to_path_buf()));
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            fs::create_dir_all(parent)?;
                            harden_windows_acl(parent, WindowsAclTarget::Directory);
                        }
                        Err(err) => return Err(AuditIoError::Io(err)),
                    }
                }
            }

            match fs::symlink_metadata(target) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(AuditIoError::SymlinkRefused(target.to_path_buf()));
                    }
                    if !meta.file_type().is_file() {
                        return Err(AuditIoError::NotRegularFile(target.to_path_buf()));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(AuditIoError::Io(err)),
            }

            let file = OpenOptions::new().create(true).append(true).open(target)?;

            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(AuditIoError::NotRegularFile(target.to_path_buf()));
            }

            harden_windows_acl(target, WindowsAclTarget::File);

            Ok(Self {
                file: Mutex::new(file),
            })
        }

        /// Write a single compact JSONL record and flush.
        pub fn record_checked(&self, entry: &AuditEntry) -> Result<(), AuditIoError> {
            let line = serde_json::to_string(entry)
                .map_err(|e| AuditIoError::Serialize(e.to_string()))?;
            let mut guard = self.file.lock().map_err(|_| AuditIoError::LockPoisoned)?;
            writeln!(guard, "{line}")?;
            guard.flush()?;
            Ok(())
        }
    }

    impl AuditSink for FileAuditSink {
        fn record(&self, entry: &AuditEntry) {
            if let Err(err) = self.record_checked(entry) {
                // Report only non-secret I/O diagnostics to stderr (never payload contents).
                let _ = writeln!(io::stderr(), "{err}");
            }
        }
    }
}

/// Explicit fallback for targets other than Unix and Windows (e.g. `wasm32-wasip1`).
#[cfg(not(any(unix, windows)))]
pub mod unsupported_file {
    pub use super::AuditIoError;
    use super::{AuditEntry, AuditLogPath, AuditSink};

    /// Placeholder file audit sink that fails cleanly on targets without native file ACLs.
    #[derive(Debug)]
    pub struct FileAuditSink {
        _private: (),
    }

    impl FileAuditSink {
        pub fn open(_log_path: &AuditLogPath) -> Result<Self, AuditIoError> {
            Err(AuditIoError::UnsupportedPlatform)
        }

        pub fn record_checked(&self, _entry: &AuditEntry) -> Result<(), AuditIoError> {
            Err(AuditIoError::UnsupportedPlatform)
        }
    }

    impl AuditSink for FileAuditSink {
        fn record(&self, _entry: &AuditEntry) {}
    }
}

#[cfg(unix)]
pub use unix_file::FileAuditSink;
#[cfg(not(any(unix, windows)))]
pub use unsupported_file::FileAuditSink;
#[cfg(windows)]
pub use windows_file::FileAuditSink;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn format_utc_rfc3339_boundaries_and_leap_years() {
        assert_eq!(format_utc_rfc3339(0), "1970-01-01T00:00:00.000Z");
        // Leap day: 2024-02-29T00:00:00.000Z (19782 days * 86400s * 1000ms)
        assert_eq!(
            format_utc_rfc3339(19_782 * 86_400 * 1_000),
            "2024-02-29T00:00:00.000Z"
        );
        // Day after 2024-02-29 -> 2024-03-01
        assert_eq!(
            format_utc_rfc3339(19_783 * 86_400 * 1_000),
            "2024-03-01T00:00:00.000Z"
        );
        // Non-leap year: 2023-03-01T00:00:00.000Z (19417 days)
        assert_eq!(
            format_utc_rfc3339(19_417 * 86_400 * 1_000),
            "2023-03-01T00:00:00.000Z"
        );
        // Specific date with hours/minutes/seconds/millis: 2026-12-20T18:45:01.123Z
        // Days from 1970-01-01 to 2026-12-20 = 20807
        let epoch_ms = (20_807 * 86_400 + 18 * 3_600 + 45 * 60 + 1) * 1_000 + 123;
        assert_eq!(format_utc_rfc3339(epoch_ms), "2026-12-20T18:45:01.123Z");
        // End of day milliseconds: 1970-01-01T23:59:59.999Z
        assert_eq!(
            format_utc_rfc3339(86_399 * 1_000 + 999),
            "1970-01-01T23:59:59.999Z"
        );
    }

    #[test]
    fn audit_log_path_validation_and_target_resolution_mcdc() {
        // Explicit disabled values: "", "   ", "none", "NONE", "off", "Off"
        for disabled in ["", "   ", "none", "NONE", "off", "Off"] {
            let t = resolve_audit_log_target(|k| (k == AUDIT_LOG_ENV).then(|| disabled.into()))
                .unwrap();
            assert_eq!(t, AuditLogTarget::Disabled);
        }

        // Unix explicit valid absolute path
        let explicit = resolve_audit_log_target_for(
            |k| (k == AUDIT_LOG_ENV).then(|| "/tmp/custom-audit.jsonl".into()),
            PathPlatform::Unix,
        )
        .unwrap();
        assert_eq!(
            explicit,
            AuditLogTarget::File(
                AuditLogPath::parse_for("/tmp/custom-audit.jsonl", PathPlatform::Unix).unwrap()
            )
        );

        // Invalid Unix paths: empty, relative, '..', root '/', trailing '/', '.', control, NUL, bidi
        for bad in [
            "   ",
            "relative/activity.jsonl",
            "/tmp/../etc/passwd",
            "/",
            "/tmp/",
            "/tmp/.",
            "/tmp/a\nb.jsonl",
            "/tmp/a\0b.jsonl",
            "/tmp/a\u{202E}b.jsonl",
        ] {
            assert!(
                AuditLogPath::parse_for(bad, PathPlatform::Unix).is_err(),
                "expected Unix error for {bad:?}"
            );
        }

        // Unix fallback order: XDG_STATE_HOME > HOME > LOCALAPPDATA > MissingStateDir
        let mut env = HashMap::new();
        env.insert("XDG_STATE_HOME", "/var/state/");
        env.insert("HOME", "/home/alice");
        env.insert("LOCALAPPDATA", "/var/local/");
        let xdg = resolve_audit_log_target_for(
            |k| env.get(k).map(|v| (*v).to_string()),
            PathPlatform::Unix,
        )
        .unwrap();
        assert_eq!(
            xdg,
            AuditLogTarget::File(
                AuditLogPath::parse_for(
                    "/var/state/zellij-yamcp/activity.jsonl",
                    PathPlatform::Unix
                )
                .unwrap()
            )
        );

        // Blank XDG_STATE_HOME falls back to HOME/.local/state/...
        env.insert("XDG_STATE_HOME", "   ");
        let home = resolve_audit_log_target_for(
            |k| env.get(k).map(|v| (*v).to_string()),
            PathPlatform::Unix,
        )
        .unwrap();
        assert_eq!(
            home,
            AuditLogTarget::File(
                AuditLogPath::parse_for(
                    "/home/alice/.local/state/zellij-yamcp/activity.jsonl",
                    PathPlatform::Unix
                )
                .unwrap()
            )
        );

        // Blank HOME falls back to LOCALAPPDATA
        env.insert("HOME", "  ");
        let local = resolve_audit_log_target_for(
            |k| env.get(k).map(|v| (*v).to_string()),
            PathPlatform::Unix,
        )
        .unwrap();
        assert_eq!(
            local,
            AuditLogTarget::File(
                AuditLogPath::parse_for(
                    "/var/local/zellij-yamcp/activity.jsonl",
                    PathPlatform::Unix
                )
                .unwrap()
            )
        );

        // None of XDG_STATE_HOME, HOME, or LOCALAPPDATA set -> MissingStateDir error
        let missing = resolve_audit_log_target(|_| None);
        assert_eq!(missing, Err(AuditConfigError::MissingStateDir));
        assert!(missing.unwrap_err().to_string().contains("LOCALAPPDATA"));
        assert!(!AuditLogPath::parse("rel").unwrap_err().to_string().is_empty());

        // Host-native wrapper smoke test (works on both Unix and Windows CI)
        let host_sample = match PathPlatform::current() {
            PathPlatform::Unix => "/tmp/host-audit.jsonl",
            PathPlatform::Windows => r"C:\Temp\host-audit.jsonl",
        };
        assert_eq!(
            resolve_audit_log_target(|k| (k == AUDIT_LOG_ENV).then(|| host_sample.into())).unwrap(),
            AuditLogTarget::File(AuditLogPath::parse(host_sample).unwrap())
        );

        // NoopAuditSink exercises record safely, including ListSessions serialization
        let sample = AuditEntry {
            timestamp: format_utc_rfc3339(0),
            event: AuditEvent::ListSessions,
            session: None,
            approval_session: None,
            pipe_name: None,
            request_id: None,
            pane_id: None,
            press_enter: None,
            full: None,
            ansi: None,
            payload: None,
            outcome: AuditOutcome::Ok,
            reason: None,
            byte_len: Some(2),
        };
        let encoded = serde_json::to_string(&sample).unwrap();
        assert!(encoded.contains("\"event\":\"list_sessions\""));
        let decoded: AuditEntry = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, sample);
        NoopAuditSink.record(&sample);

        // Cover UnsupportedPlatform Display variant
        assert!(AuditIoError::UnsupportedPlatform
            .to_string()
            .contains(AUDIT_LOG_ENV));
    }

    #[test]
    fn windows_audit_path_resolution_and_icacls_helpers_mcdc() {
        // Valid Windows drive-prefixed paths with backslashes and forward slashes
        for good in [
            r"C:\Users\alice\AppData\Local\zellij-yamcp\activity.jsonl",
            "C:/Users/alice/AppData/Local/zellij-yamcp/activity.jsonl",
            r"d:\logs\activity.jsonl",
            "z:/a/b.jsonl",
        ] {
            let parsed = AuditLogPath::parse_for(good, PathPlatform::Windows).unwrap();
            assert_eq!(parsed.as_path(), Path::new(good));
        }

        // Invalid Windows paths: relative, drive-relative, rooted without drive, Unix path,
        // UNC path, non-alpha drive, '..' with '\' or '/', drive root, trailing sep, '.', control/NUL/bidi
        for bad in [
            "",
            "   ",
            r"relative\activity.jsonl",
            r"C:relative\activity.jsonl",
            r"\rooted\activity.jsonl",
            "/unix/activity.jsonl",
            r"\\server\share\activity.jsonl",
            r"1:\bad\activity.jsonl",
            r"C:\Users\..\Windows\activity.jsonl",
            "C:/Users/../Windows/activity.jsonl",
            r"C:\",
            "C:/",
            r"C:\Users\alice\",
            "C:/Users/alice/",
            r"C:\Users\.",
            "C:\\Users\\a\nb.jsonl",
            "C:\\Users\\a\0b.jsonl",
            "C:\\Users\\a\u{202E}b.jsonl",
        ] {
            assert!(
                AuditLogPath::parse_for(bad, PathPlatform::Windows).is_err(),
                "expected Windows error for {bad:?}"
            );
        }

        // Windows fallback resolution: LOCALAPPDATA default when XDG_STATE_HOME & HOME are absent
        let mut win_env = HashMap::new();
        win_env.insert("LOCALAPPDATA", r"C:\Users\alice\AppData\Local\");
        let win_default = resolve_audit_log_target_for(
            |k| win_env.get(k).map(|v| (*v).to_string()),
            PathPlatform::Windows,
        )
        .unwrap();
        assert_eq!(
            win_default,
            AuditLogTarget::File(
                AuditLogPath::parse_for(
                    r"C:\Users\alice\AppData\Local\zellij-yamcp\activity.jsonl",
                    PathPlatform::Windows,
                )
                .unwrap()
            )
        );

        // Windows HOME takes precedence over LOCALAPPDATA
        win_env.insert("HOME", r"C:\Users\alice");
        let win_home = resolve_audit_log_target_for(
            |k| win_env.get(k).map(|v| (*v).to_string()),
            PathPlatform::Windows,
        )
        .unwrap();
        assert_eq!(
            win_home,
            AuditLogTarget::File(
                AuditLogPath::parse_for(
                    r"C:\Users\alice\.local\state\zellij-yamcp\activity.jsonl",
                    PathPlatform::Windows,
                )
                .unwrap()
            )
        );

        // Windows XDG_STATE_HOME takes precedence over HOME & LOCALAPPDATA
        win_env.insert("XDG_STATE_HOME", "D:/state/");
        let win_xdg = resolve_audit_log_target_for(
            |k| win_env.get(k).map(|v| (*v).to_string()),
            PathPlatform::Windows,
        )
        .unwrap();
        assert_eq!(
            win_xdg,
            AuditLogTarget::File(
                AuditLogPath::parse_for(
                    r"D:/state\zellij-yamcp\activity.jsonl",
                    PathPlatform::Windows,
                )
                .unwrap()
            )
        );

        // Explicit ZELLIJ_YAMCP_LOG takes precedence over all defaults
        win_env.insert(AUDIT_LOG_ENV, "E:/custom/audit.jsonl");
        let win_explicit = resolve_audit_log_target_for(
            |k| win_env.get(k).map(|v| (*v).to_string()),
            PathPlatform::Windows,
        )
        .unwrap();
        assert_eq!(
            win_explicit,
            AuditLogTarget::File(
                AuditLogPath::parse_for("E:/custom/audit.jsonl", PathPlatform::Windows).unwrap()
            )
        );

        // resolve_windows_principal MC/DC
        assert_eq!(
            resolve_windows_principal(|k| match k {
                "USERDOMAIN" => Some("CORP".into()),
                "USERNAME" => Some("alice".into()),
                _ => None,
            }),
            Some(r"CORP\alice".into())
        );
        assert_eq!(
            resolve_windows_principal(|k| match k {
                "USERDOMAIN" => Some("   ".into()),
                "USERNAME" => Some("alice".into()),
                _ => None,
            }),
            Some("alice".into())
        );
        assert_eq!(resolve_windows_principal(|_| None), None);
        // Invalid characters in USERNAME reject principal; invalid USERDOMAIN falls back to USERNAME
        for bad_part in ["a:b", r"a\b", "a/b", "a\nb", "a\u{202E}b"] {
            assert_eq!(
                resolve_windows_principal(|k| match k {
                    "USERNAME" => Some(bad_part.into()),
                    _ => None,
                }),
                None,
                "expected None for bad USERNAME {bad_part:?}"
            );
            assert_eq!(
                resolve_windows_principal(|k| match k {
                    "USERDOMAIN" => Some(bad_part.into()),
                    "USERNAME" => Some("alice".into()),
                    _ => None,
                }),
                Some("alice".into()),
                "expected fallback to USERNAME for bad USERDOMAIN {bad_part:?}"
            );
        }

        // build_icacls_args for Directory and File
        let dir_args = build_icacls_args(
            Path::new(r"C:\Users\alice\AppData\Local\zellij-yamcp"),
            r"CORP\alice",
            WindowsAclTarget::Directory,
        );
        assert_eq!(
            dir_args,
            vec![
                OsString::from(r"C:\Users\alice\AppData\Local\zellij-yamcp"),
                OsString::from("/inheritance:r"),
                OsString::from("/grant:r"),
                OsString::from(r"CORP\alice:(OI)(CI)F"),
            ]
        );
        let file_args = build_icacls_args(
            Path::new(r"C:\Users\alice\AppData\Local\zellij-yamcp\activity.jsonl"),
            "alice",
            WindowsAclTarget::File,
        );
        assert_eq!(
            file_args,
            vec![
                OsString::from(r"C:\Users\alice\AppData\Local\zellij-yamcp\activity.jsonl"),
                OsString::from("/inheritance:r"),
                OsString::from("/grant:r"),
                OsString::from("alice:F"),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_file_audit_sink_permissions_append_tighten_and_symlink_refusal() {
        use super::unix_file::{AuditIoError, FileAuditSink};
        use std::fs::{self, Permissions};
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "zellij-audit-test-{}-{unique}",
            std::process::id()
        ));
        let log_dir = base.join("state");
        let log_file = log_dir.join("activity.jsonl");

        // 1. Fresh creation: parent dir is 0700, file is 0600, appends valid JSONL
        let parsed = AuditLogPath::parse(log_file.to_str().unwrap()).unwrap();
        let sink = FileAuditSink::open(&parsed).unwrap();

        let dir_mode = fs::metadata(&log_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "parent dir mode was {dir_mode:o}");
        let file_mode = fs::metadata(&log_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "log file mode was {file_mode:o}");

        let entry1 = AuditEntry {
            timestamp: format_utc_rfc3339(1_000),
            event: AuditEvent::SendCommand,
            session: Some("demo".into()),
            approval_session: None,
            pipe_name: Some("yamcp".into()),
            request_id: Some("req-1".into()),
            pane_id: Some("terminal_1".into()),
            press_enter: Some(true),
            full: None,
            ansi: None,
            payload: Some("echo secret".into()),
            outcome: AuditOutcome::ApprovedManual,
            reason: None,
            byte_len: None,
        };
        sink.record_checked(&entry1).unwrap();
        sink.record(&entry1);
        drop(sink);

        // 2. Loosen permissions to 0644 -> reopening tightens back to 0600 and appends
        fs::set_permissions(&log_file, Permissions::from_mode(0o644)).unwrap();
        assert_eq!(fs::metadata(&log_file).unwrap().permissions().mode() & 0o777, 0o644);
        let sink2 = FileAuditSink::open(&parsed).unwrap();
        assert_eq!(fs::metadata(&log_file).unwrap().permissions().mode() & 0o777, 0o600);
        let entry2 = AuditEntry {
            timestamp: format_utc_rfc3339(2_000),
            event: AuditEvent::ReadPane,
            session: Some("demo".into()),
            approval_session: None,
            pipe_name: None,
            request_id: None,
            pane_id: Some("terminal_1".into()),
            press_enter: None,
            full: Some(true),
            ansi: Some(false),
            payload: None,
            outcome: AuditOutcome::Ok,
            reason: None,
            byte_len: Some(42),
        };
        sink2.record_checked(&entry2).unwrap();
        drop(sink2);

        let lines: Vec<AuditEntry> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], entry1);
        assert_eq!(lines[2], entry2);

        // 3. Symlink target is strictly refused
        let link_target = base.join("real.txt");
        fs::write(&link_target, b"existing").unwrap();
        let sym_log = log_dir.join("symlink.jsonl");
        symlink(&link_target, &sym_log).unwrap();
        let sym_parsed = AuditLogPath::parse(sym_log.to_str().unwrap()).unwrap();
        let err = FileAuditSink::open(&sym_parsed).err().unwrap();
        assert!(matches!(err, AuditIoError::SymlinkRefused(_)));
        assert!(!err.to_string().is_empty());

        // 4. Symlink parent directory is strictly refused
        let sym_dir = base.join("symdir");
        symlink(&log_dir, &sym_dir).unwrap();
        let under_sym_dir = sym_dir.join("activity.jsonl");
        let under_parsed = AuditLogPath::parse(under_sym_dir.to_str().unwrap()).unwrap();
        assert!(matches!(
            FileAuditSink::open(&under_parsed),
            Err(AuditIoError::SymlinkRefused(_))
        ));

        // 5. Existing directory as log file path is refused as NotRegularFile
        let dir_as_file = AuditLogPath::parse(log_dir.to_str().unwrap()).unwrap();
        let dir_err = FileAuditSink::open(&dir_as_file).err().unwrap();
        assert!(matches!(dir_err, AuditIoError::NotRegularFile(_)));
        assert!(!dir_err.to_string().is_empty());

        // 6. Regular file used as parent directory is refused as NotRegularFile
        let under_file = link_target.join("activity.jsonl");
        let under_file_parsed = AuditLogPath::parse(under_file.to_str().unwrap()).unwrap();
        assert!(matches!(
            FileAuditSink::open(&under_file_parsed),
            Err(AuditIoError::NotRegularFile(_))
        ));

        // Cover remaining Display variants on AuditIoError
        let io_err = AuditIoError::from(std::io::Error::other("disk full"));
        assert!(io_err.to_string().contains("disk full"));
        assert!(!AuditIoError::Serialize("bad".into()).to_string().is_empty());
        assert!(!AuditIoError::LockPoisoned.to_string().is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn windows_file_audit_sink_create_append_and_non_regular_refusal() {
        use super::windows_file::{AuditIoError, FileAuditSink};
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "zellij-audit-win-test-{}-{unique}",
            std::process::id()
        ));
        let log_dir = base.join("state");
        let log_file = log_dir.join("activity.jsonl");

        let parsed = AuditLogPath::parse(log_file.to_str().unwrap()).unwrap();
        let sink = FileAuditSink::open(&parsed).unwrap();

        let entry1 = AuditEntry {
            timestamp: format_utc_rfc3339(1_000),
            event: AuditEvent::SendCommand,
            session: Some("demo".into()),
            approval_session: None,
            pipe_name: Some("yamcp".into()),
            request_id: Some("req-1".into()),
            pane_id: Some("terminal_1".into()),
            press_enter: Some(true),
            full: None,
            ansi: None,
            payload: Some("dir".into()),
            outcome: AuditOutcome::ApprovedManual,
            reason: None,
            byte_len: None,
        };
        sink.record_checked(&entry1).unwrap();
        sink.record(&entry1);
        drop(sink);

        // Reopen appends without truncating
        let sink2 = FileAuditSink::open(&parsed).unwrap();
        sink2.record_checked(&entry1).unwrap();
        drop(sink2);

        let lines: Vec<AuditEntry> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], entry1);

        // Existing directory as log file path is refused as NotRegularFile
        let dir_as_file = AuditLogPath::parse(log_dir.to_str().unwrap()).unwrap();
        assert!(matches!(
            FileAuditSink::open(&dir_as_file),
            Err(AuditIoError::NotRegularFile(_))
        ));

        // Regular file used as parent directory is refused as NotRegularFile
        let regular_parent = base.join("file.txt");
        fs::write(&regular_parent, b"existing").unwrap();
        let under_file = regular_parent.join("activity.jsonl");
        let under_file_parsed = AuditLogPath::parse(under_file.to_str().unwrap()).unwrap();
        assert!(matches!(
            FileAuditSink::open(&under_file_parsed),
            Err(AuditIoError::NotRegularFile(_))
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
