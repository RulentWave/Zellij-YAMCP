//! Self-diagnostic checks (`zellij-yamcp-mcp --check` / `doctor`).
//!
//! Subprocess and filesystem probes sit behind [`ZellijRunner`] and [`DoctorFs`]
//! so every branch and edge case is deterministically testable.

use crate::audit::{resolve_audit_log_target, AuditLogTarget, PathPlatform};
use crate::mcp::{
    build_pipe_args, check_ambiguous_session, is_no_active_sessions_message,
    parse_sessions_output, AmbiguousSessionCheck, CommandOutput, CommandSpec, ExpectedStdout,
    McpConfig, RunnerError, SessionInfo, ZellijRunner,
};
use crate::protocol::{
    ApprovalDecision, PingResponse, PluginTarget, ReadApprovalMode, SanitizedText, SessionName,
    WireApprovalRequest, WirePingRequest, APPROVAL_SESSION_ENV, MAX_ERROR_SNIPPET_CHARS,
    READ_APPROVAL_MODE_ENV,
};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::Duration;

/// Minimum supported Zellij CLI version.
pub const MIN_ZELLIJ_VERSION: (u32, u32, u32) = (0, 44, 0);

/// Timeout for fast metadata CLI checks (`--version`, `list-sessions`).
pub const DOCTOR_CLI_TIMEOUT_SECS: f64 = 5.0;

/// Timeout for the live `ping` pipe probe.
pub const DOCTOR_PIPE_PROBE_TIMEOUT_SECS: f64 = 3.0;

/// Request ID used for the `doctor` live health-check ping probe.
const DOCTOR_PING_ID: &str = "doctor-ping";

/// Result severity for an individual diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

impl CheckStatus {
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// Single diagnostic check outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckItem {
    pub name: &'static str,
    pub status: CheckStatus,
    pub summary: String,
    pub hint: Option<String>,
}

impl CheckItem {
    fn new(
        name: &'static str,
        status: CheckStatus,
        summary: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self {
            name,
            status,
            summary: summary.into(),
            hint,
        }
    }

    fn ok(name: &'static str, summary: impl Into<String>) -> Self {
        Self::new(name, CheckStatus::Ok, summary, None)
    }

    fn ok_with_hint(name: &'static str, summary: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new(name, CheckStatus::Ok, summary, Some(hint.into()))
    }

    fn warn(name: &'static str, summary: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new(name, CheckStatus::Warn, summary, Some(hint.into()))
    }

    fn fail(name: &'static str, summary: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new(name, CheckStatus::Fail, summary, Some(hint.into()))
    }
}

/// Aggregated report produced by [`run_doctor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub checks: Vec<CheckItem>,
}

impl DoctorReport {
    pub fn overall_status(&self) -> CheckStatus {
        let mut status = CheckStatus::Ok;
        for item in &self.checks {
            match item.status {
                CheckStatus::Fail => return CheckStatus::Fail,
                CheckStatus::Warn => status = CheckStatus::Warn,
                CheckStatus::Ok => {}
            }
        }
        status
    }

    pub fn format_human(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "zellij-yamcp-mcp doctor");
        let _ = writeln!(out, "-----------------------");
        for item in &self.checks {
            let _ = writeln!(out, "[{}] {}: {}", item.status.as_tag(), item.name, item.summary);
            if let Some(hint) = &item.hint {
                let _ = writeln!(out, "       Hint: {hint}");
            }
        }
        let _ = writeln!(out, "Overall: {}", self.overall_status().as_tag());
        out
    }
}

/// Outcome of probing a `file:` plugin path on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileProbeResult {
    Missing,
    Regular { literal: String },
    SymlinkMismatch { literal: String, canonical: String },
    Unreadable { literal: String, error: String },
}

/// Compare a literal path against its OS-canonicalized form under `platform` rules.
///
/// On Windows, strips the extended-length verbatim prefix (`\\?\`), normalizes `/`
/// vs `\`, and compares ASCII case-insensitively so valid `file:/C:/...` URIs do not
/// trigger false-positive symlink mismatch warnings.
pub fn classify_canonical_path(
    literal: &str,
    canonical: &str,
    platform: PathPlatform,
) -> FileProbeResult {
    let matches = match platform {
        PathPlatform::Unix => canonical == literal,
        PathPlatform::Windows => {
            let norm = |s: &str| {
                s.strip_prefix(r"\\?\")
                    .unwrap_or(s)
                    .replace('/', "\\")
            };
            norm(canonical).eq_ignore_ascii_case(&norm(literal))
        }
    };
    if matches {
        FileProbeResult::Regular {
            literal: literal.to_string(),
        }
    } else {
        FileProbeResult::SymlinkMismatch {
            literal: literal.to_string(),
            canonical: canonical.to_string(),
        }
    }
}

/// Filesystem probe boundary for [`run_doctor`].
pub trait DoctorFs {
    fn probe_file(&self, path: &str) -> FileProbeResult;
}

/// Production filesystem probe using `std::fs::canonicalize`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdDoctorFs;

impl DoctorFs for StdDoctorFs {
    fn probe_file(&self, path: &str) -> FileProbeResult {
        match fs::canonicalize(Path::new(path)) {
            Ok(canon) => classify_canonical_path(
                path,
                &canon.to_string_lossy(),
                PathPlatform::current(),
            ),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => FileProbeResult::Missing,
            Err(err) => FileProbeResult::Unreadable {
                literal: path.to_string(),
                error: err.to_string(),
            },
        }
    }
}

/// Parse the first `MAJOR.MINOR.PATCH` semantic version tuple from `zellij --version` output.
pub fn parse_zellij_semver(output: &str) -> Option<(u32, u32, u32)> {
    let parse_u32 = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse::<u32>().ok())
            .flatten()
    };
    for raw_token in output.split_whitespace() {
        let token = raw_token.trim_start_matches('v');
        let core = token.split(['-', '+']).next().unwrap_or(token);
        let mut parts = core.split('.');
        let (Some(maj_s), Some(min_s), Some(pat_s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let (Some(maj), Some(min), Some(pat)) =
            (parse_u32(maj_s), parse_u32(min_s), parse_u32(pat_s))
        {
            return Some((maj, min, pat));
        }
    }
    None
}

/// Extract a filesystem path from a `file:` plugin URI (Unix or Windows).
pub fn extract_file_url_path(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if !trimmed.get(..5)?.eq_ignore_ascii_case("file:") {
        return None;
    }
    let rest = trimmed.get(5..)?;
    let path_part = match rest.strip_prefix("//") {
        Some(after) if after.starts_with('/') => after,
        Some(after) => {
            let (authority, _) = after.split_once('/')?;
            if !authority.eq_ignore_ascii_case("localhost") {
                return None;
            }
            after.get(authority.len()..)?
        }
        None => rest,
    };
    if path_part.is_empty() {
        return None;
    }
    if let Some(win_rest) = path_part.strip_prefix('/') {
        let b = win_rest.as_bytes();
        if b.first().is_some_and(u8::is_ascii_alphabetic)
            && b.get(1) == Some(&b':')
            && b.get(2) == Some(&b'/')
        {
            return Some(win_rest.to_string());
        }
    }
    Some(path_part.to_string())
}

enum SessionDiscovery {
    Known(Vec<SessionInfo>),
    Failed(String),
}

enum PipeProbeTarget {
    Session(Option<SessionName>),
    Skip { reason: String, hint: String },
}

fn cli_spec(config: &McpConfig, args: &[&str], timeout_secs: f64) -> CommandSpec {
    CommandSpec {
        program: config.zellij_bin().to_string(),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        stdin: None,
        timeout: Duration::from_secs_f64(timeout_secs),
    }
}

fn check_zellij_version<R: ZellijRunner>(config: &McpConfig, runner: &R) -> CheckItem {
    let bin = config.zellij_bin();
    match runner.run(&cli_spec(config, &["--version"], DOCTOR_CLI_TIMEOUT_SECS)) {
        Err(RunnerError::TimedOut) => CheckItem::fail(
            "zellij_version",
            format!("Timed out running '{bin} --version'."),
            "Ensure Zellij is responsive and ZELLIJ_BIN points to the Zellij binary.",
        ),
        Err(RunnerError::Io(e)) => CheckItem::fail(
            "zellij_version",
            format!(
                "Failed to execute '{bin} --version': {}",
                SanitizedText::from_untrusted_bounded(&e, MAX_ERROR_SNIPPET_CHARS)
            ),
            "Install Zellij 0.44+ or set ZELLIJ_BIN to its path.",
        ),
        Ok(out) if out.exit_code != Some(0) => CheckItem::fail(
            "zellij_version",
            format!("'{bin} --version' exited with {:?}.", out.exit_code),
            "Verify the Zellij binary runs cleanly from your shell.",
        ),
        Ok(out) => {
            let line = out.stdout.trim();
            match parse_zellij_semver(line) {
                Some(v) if v >= MIN_ZELLIJ_VERSION => CheckItem::ok(
                    "zellij_version",
                    format!("{}.{}.{} (compatible with >= 0.44.0)", v.0, v.1, v.2),
                ),
                Some(v) => CheckItem::fail(
                    "zellij_version",
                    format!("{}.{}.{} is older than required 0.44.0.", v.0, v.1, v.2),
                    "Upgrade Zellij to 0.44+ (tested on 0.45.1 and 0.46.2).",
                ),
                None => CheckItem::warn(
                    "zellij_version",
                    format!(
                        "Could not parse version from '{}'.",
                        SanitizedText::from_untrusted_bounded(line, MAX_ERROR_SNIPPET_CHARS)
                    ),
                    "Ensure Zellij 0.44+ is installed.",
                ),
            }
        }
    }
}

fn discover_sessions<R: ZellijRunner>(config: &McpConfig, runner: &R) -> SessionDiscovery {
    let spec = cli_spec(
        config,
        &["list-sessions", "--no-formatting"],
        DOCTOR_CLI_TIMEOUT_SECS,
    );
    match runner.run(&spec) {
        Err(RunnerError::TimedOut) => {
            SessionDiscovery::Failed("Timed out running 'zellij list-sessions'.".into())
        }
        Err(RunnerError::Io(e)) => SessionDiscovery::Failed(format!(
            "Failed to run 'zellij list-sessions': {}",
            SanitizedText::from_untrusted_bounded(&e, MAX_ERROR_SNIPPET_CHARS)
        )),
        Ok(out) if out.exit_code != Some(0) => {
            let combined = format!("{}\n{}", out.stderr, out.stdout);
            if is_no_active_sessions_message(&combined) {
                SessionDiscovery::Known(Vec::new())
            } else {
                SessionDiscovery::Failed(format!(
                    "'zellij list-sessions' exited with {:?}.",
                    out.exit_code
                ))
            }
        }
        Ok(out) => SessionDiscovery::Known(parse_sessions_output(&out.stdout)),
    }
}

fn check_sessions(config: &McpConfig, discovery: &SessionDiscovery) -> (CheckItem, PipeProbeTarget) {
    let skip = |reason: String, hint: String| PipeProbeTarget::Skip { reason, hint };
    let sessions = match discovery {
        SessionDiscovery::Failed(msg) => {
            return (
                CheckItem::fail(
                    "sessions",
                    msg.clone(),
                    "Verify Zellij works in this environment (and XDG_RUNTIME_DIR matches your Zellij server).",
                ),
                skip(
                    "Skipped because session discovery failed.".into(),
                    "Fix the 'sessions' check first.".into(),
                ),
            );
        }
        SessionDiscovery::Known(list) => list,
    };

    let active: Vec<&SessionInfo> = sessions.iter().filter(|s| s.active).collect();
    if active.is_empty() {
        return (
            CheckItem::warn(
                "sessions",
                "No active Zellij sessions found.",
                "Start a session (e.g. `zellij -s main` with `load_plugins` or `zellij -s work -n yamcp`).",
            ),
            skip(
                "Skipped (no active Zellij sessions).".into(),
                "Start a Zellij session with the approval plugin loaded and re-run --check.".into(),
            ),
        );
    }

    let names: String = active
        .iter()
        .map(|s| SanitizedText::from_untrusted(s.name.as_str()).to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let count = active.len();
    let is_active = |name: &str| active.iter().any(|s| s.name == name);

    // Match list_sessions precedence: ZELLIJ_APPROVAL_SESSION > ZELLIJ_SESSION.
    if let Some(appr) = config.approval_session() {
        let a = appr.as_str();
        if !is_active(a) {
            return (
                CheckItem::warn(
                    "sessions",
                    format!("{count} active session(s) [{names}]; {APPROVAL_SESSION_ENV}='{a}' is not active."),
                    format!("Start session '{a}' or update {APPROVAL_SESSION_ENV}."),
                ),
                skip(
                    format!("Skipped ({APPROVAL_SESSION_ENV}='{a}' is not active)."),
                    format!("Start session '{a}' and re-run --check."),
                ),
            );
        }
        if let Some(pinned) = config.session().filter(|p| !is_active(p.as_str())) {
            return (
                CheckItem::warn(
                    "sessions",
                    format!(
                        "{count} active session(s) [{names}]; {APPROVAL_SESSION_ENV}='{a}' is active, but ZELLIJ_SESSION='{}' is not active.",
                        pinned.as_str()
                    ),
                    "Start ZELLIJ_SESSION or update it.",
                ),
                PipeProbeTarget::Session(Some(appr.clone())),
            );
        }
        return (
            CheckItem::ok(
                "sessions",
                format!("{count} active session(s); {APPROVAL_SESSION_ENV}='{a}' is active for list_sessions approval."),
            ),
            PipeProbeTarget::Session(Some(appr.clone())),
        );
    }

    if let Some(pinned) = config.session() {
        let p = pinned.as_str();
        return if is_active(p) {
            (
                CheckItem::ok("sessions", format!("{count} active session(s); ZELLIJ_SESSION='{p}' is active.")),
                PipeProbeTarget::Session(Some(pinned.clone())),
            )
        } else {
            (
                CheckItem::warn(
                    "sessions",
                    format!("{count} active session(s) [{names}]; ZELLIJ_SESSION='{p}' is not active."),
                    "Start that session or update ZELLIJ_SESSION.",
                ),
                skip(
                    format!("Skipped (ZELLIJ_SESSION='{p}' is not active)."),
                    "Start that session and re-run --check.".into(),
                ),
            )
        };
    }

    if let [only] = active.as_slice() {
        let safe = SanitizedText::from_untrusted(only.name.as_str());
        return (
            CheckItem::ok("sessions", format!("1 active session ('{safe}'); routing is unambiguous.")),
            PipeProbeTarget::Session(SessionName::parse(only.name.as_str()).ok()),
        );
    }

    if is_active("main") {
        return (
            CheckItem::ok(
                "sessions",
                format!("{count} active sessions [{names}]; list_sessions will auto-route approvals to 'main'."),
            ),
            PipeProbeTarget::Session(SessionName::parse("main").ok()),
        );
    }

    let mode = config.read_approval_mode();
    let (status, hint) = match mode {
        ReadApprovalMode::Zellij => (
            CheckStatus::Warn,
            Some(format!(
                "Pass 'session' to list_sessions, set {APPROVAL_SESSION_ENV} or ZELLIJ_SESSION, name your primary session 'main', or set {READ_APPROVAL_MODE_ENV}=elicitation|client."
            )),
        ),
        ReadApprovalMode::Elicitation | ReadApprovalMode::Client => (CheckStatus::Ok, None),
    };
    (
        CheckItem::new(
            "sessions",
            status,
            format!("{count} active sessions [{names}] with no ZELLIJ_SESSION, {APPROVAL_SESSION_ENV}, or 'main' session (mode: {mode})."),
            hint,
        ),
        skip(
            "Skipped (multiple active sessions and no default approval session).".into(),
            format!("Set {APPROVAL_SESSION_ENV}, ZELLIJ_SESSION, or name a session 'main' to probe the pipe."),
        ),
    )
}

fn check_plugin_target<F: DoctorFs>(config: &McpConfig, fs: &F) -> CheckItem {
    match config.plugin_target() {
        None => CheckItem::warn(
            "plugin_target",
            "ZELLIJ_PLUGIN_URL is unset; using broadcast pipe mode.",
            "Define a `plugins { yamcp location=\"file:...\" }` alias in config.kdl and set ZELLIJ_PLUGIN_URL=yamcp, or set a literal file:/... URI.",
        ),
        Some(PluginTarget::Alias(alias)) => CheckItem::ok_with_hint(
            "plugin_target",
            format!("Using Zellij plugin alias '{}'.", alias.as_str()),
            format!("Ensure `plugins {{ {} location=\"file:/...\" }}` is defined in your Zellij config.kdl.", alias.as_str()),
        ),
        Some(PluginTarget::Url(url)) => {
            if let Some(path) = extract_file_url_path(url.as_str()) {
                match fs.probe_file(&path) {
                    FileProbeResult::Missing => CheckItem::fail(
                        "plugin_target",
                        format!("Plugin file does not exist: {path}"),
                        "Re-run ./install.sh (or install.ps1) or fix ZELLIJ_PLUGIN_URL.",
                    ),
                    FileProbeResult::SymlinkMismatch { literal, canonical } => CheckItem::warn(
                        "plugin_target",
                        format!(
                            "Symlink path mismatch: literal '{literal}' resolves to '{}'.",
                            SanitizedText::from_untrusted(&canonical)
                        ),
                        "Zellij matches file: URLs literally. Ensure config.kdl/layouts match character-for-character, or switch to a plugins {} alias (e.g. ZELLIJ_PLUGIN_URL=yamcp).",
                    ),
                    FileProbeResult::Regular { literal } => {
                        CheckItem::ok("plugin_target", format!("Plugin file found at {literal}"))
                    }
                    FileProbeResult::Unreadable { literal, error } => CheckItem::warn(
                        "plugin_target",
                        format!(
                            "Could not canonicalize plugin path '{literal}': {}",
                            SanitizedText::from_untrusted_bounded(&error, MAX_ERROR_SNIPPET_CHARS)
                        ),
                        "Check filesystem permissions on the plugin path.",
                    ),
                }
            } else if url.as_str().get(..5).is_some_and(|p| p.eq_ignore_ascii_case("file:")) {
                CheckItem::warn(
                    "plugin_target",
                    format!("Unsupported or non-local file: plugin URL '{}'.", url.as_str()),
                    "Use a local file:/..., file:///..., or file://localhost/... URI, or a plugins {} alias.",
                )
            } else {
                CheckItem::ok("plugin_target", format!("Using plugin URL '{}'.", url.as_str()))
            }
        }
    }
}

fn check_audit_log<L: Fn(&str) -> Option<String>>(env_lookup: L) -> CheckItem {
    match resolve_audit_log_target(env_lookup) {
        Ok(AuditLogTarget::Disabled) => {
            CheckItem::ok("audit_log", "Activity logging is disabled.")
        }
        Ok(AuditLogTarget::File(path)) => CheckItem::ok(
            "audit_log",
            format!("Activity log path: {}", path.as_path().display()),
        ),
        Err(err) => CheckItem::fail(
            "audit_log",
            err.to_string(),
            "Set ZELLIJ_YAMCP_LOG to an absolute file path or 'off'.",
        ),
    }
}

fn check_pipe_probe<R: ZellijRunner>(
    config: &McpConfig,
    runner: &R,
    target: PipeProbeTarget,
) -> CheckItem {
    let session = match target {
        PipeProbeTarget::Skip { reason, hint } => {
            return CheckItem::warn("pipe_probe", reason, hint);
        }
        PipeProbeTarget::Session(s) => s,
    };

    let ping = WireApprovalRequest::Ping(WirePingRequest {
        id: DOCTOR_PING_ID.to_string(),
    });
    let Ok(payload) = serde_json::to_string(&ping) else {
        return CheckItem::new(
            "pipe_probe",
            CheckStatus::Fail,
            "Failed to serialize ping payload.",
            None,
        );
    };

    let spec = CommandSpec {
        program: config.zellij_bin().to_string(),
        args: build_pipe_args(config, session.as_ref()),
        stdin: Some(format!("{payload}\n")),
        timeout: Duration::from_secs_f64(DOCTOR_PIPE_PROBE_TIMEOUT_SECS),
    };

    match runner.run(&spec) {
        Err(RunnerError::TimedOut) => CheckItem::fail(
            "pipe_probe",
            format!(
                "Pipe '{}' did not respond within {:.0}s.",
                config.pipe_name().as_str(),
                DOCTOR_PIPE_PROBE_TIMEOUT_SECS
            ),
            "Ensure zellij-yamcp.wasm is loaded with matching pipe_name/configuration and granted ReadCliPipes permission.",
        ),
        Err(RunnerError::Io(e)) => CheckItem::fail(
            "pipe_probe",
            format!(
                "Failed to run 'zellij pipe': {}",
                SanitizedText::from_untrusted_bounded(&e, MAX_ERROR_SNIPPET_CHARS)
            ),
            "Check ZELLIJ_BIN and session state.",
        ),
        Ok(out) => interpret_ping_output(config, &out, session.as_ref()),
    }
}

fn interpret_ping_output(
    config: &McpConfig,
    out: &CommandOutput,
    session: Option<&SessionName>,
) -> CheckItem {
    if matches!(
        check_ambiguous_session(out, session, ExpectedStdout::Json),
        AmbiguousSessionCheck::Ambiguous { .. }
    ) {
        return CheckItem::warn(
            "pipe_probe",
            "Multiple active sessions prevented unambiguous pipe probe.",
            format!("Set {APPROVAL_SESSION_ENV}, ZELLIJ_SESSION, or name your primary session 'main'."),
        );
    }

    if out.exit_code != Some(0) {
        return CheckItem::fail(
            "pipe_probe",
            format!("'zellij pipe' exited with {:?}.", out.exit_code),
            "Ensure the target session is active and the plugin is loaded.",
        );
    }

    let Some(last_line) = out
        .stdout
        .trim()
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
    else {
        return CheckItem::fail(
            "pipe_probe",
            format!("Pipe '{}' returned empty output.", config.pipe_name().as_str()),
            "Ensure the approval plugin is running and granted ReadCliPipes permission.",
        );
    };

    if let Ok(pong) = serde_json::from_str::<PingResponse>(last_line) {
        if pong.status == "pong" && pong.id == DOCTOR_PING_ID {
            let summary = format!(
                "pipe='{}' perm={} popup={} notify={} mode={} v{}",
                SanitizedText::from_untrusted(&pong.pipe_name),
                SanitizedText::from_untrusted(&pong.permission_status),
                SanitizedText::from_untrusted(&pong.popup_mode),
                SanitizedText::from_untrusted(&pong.notify_mode),
                SanitizedText::from_untrusted(&pong.approval_mode),
                SanitizedText::from_untrusted(&pong.version),
            );
            return match pong.permission_status.as_str() {
                "granted" => CheckItem::ok("pipe_probe", summary),
                "pending" => CheckItem::warn(
                    "pipe_probe",
                    summary,
                    "Grant permissions in the AI Approval Gate pane (press 'y').",
                ),
                "denied" => CheckItem::fail(
                    "pipe_probe",
                    summary,
                    "Plugin permissions were denied; reload the plugin and press 'y' to grant permissions.",
                ),
                _ => CheckItem::fail(
                    "pipe_probe",
                    summary,
                    "Unexpected plugin permission_status; rebuild and reinstall zellij-yamcp.wasm.",
                ),
            };
        }
    }

    if let Ok(ApprovalDecision::Rejected { reason, .. }) =
        serde_json::from_str::<ApprovalDecision>(last_line)
    {
        if reason.contains("Unknown request kind 'ping'") {
            return CheckItem::warn(
                "pipe_probe",
                format!(
                    "Pipe '{}' responded, but the loaded WASM plugin predates 'ping' support.",
                    config.pipe_name().as_str()
                ),
                "Rebuild and reinstall zellij-yamcp.wasm, then restart the Zellij session.",
            );
        }
    }

    CheckItem::fail(
        "pipe_probe",
        format!(
            "Unexpected non-pong response on pipe '{}' ({} byte(s); raw output redacted).",
            config.pipe_name().as_str(),
            out.stdout.trim().len()
        ),
        "Verify ZELLIJ_PIPE_NAME and ZELLIJ_PLUGIN_URL point to zellij-yamcp.wasm.",
    )
}

/// Run all diagnostic checks and return a structured [`DoctorReport`].
pub fn run_doctor<R, F, L>(
    config: &McpConfig,
    runner: &R,
    fs: &F,
    env_lookup: L,
) -> DoctorReport
where
    R: ZellijRunner,
    F: DoctorFs,
    L: Fn(&str) -> Option<String>,
{
    let version = check_zellij_version(config, runner);
    let discovery = discover_sessions(config, runner);
    let (sessions, probe_target) = check_sessions(config, &discovery);
    let plugin_target = check_plugin_target(config, fs);
    let audit_log = check_audit_log(env_lookup);
    let pipe_probe = check_pipe_probe(config, runner, probe_target);

    DoctorReport {
        checks: vec![version, sessions, plugin_target, audit_log, pipe_probe],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    struct FakeRunner(RefCell<VecDeque<Result<CommandOutput, RunnerError>>>);

    impl FakeRunner {
        fn new(replies: Vec<Result<CommandOutput, RunnerError>>) -> Self {
            Self(RefCell::new(VecDeque::from(replies)))
        }
    }

    impl ZellijRunner for FakeRunner {
        fn run(&self, _spec: &CommandSpec) -> Result<CommandOutput, RunnerError> {
            self.0
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Err(RunnerError::Io("unexpected call".into())))
        }
    }

    struct FakeFs(FileProbeResult);

    impl DoctorFs for FakeFs {
        fn probe_file(&self, _path: &str) -> FileProbeResult {
            self.0.clone()
        }
    }

    fn cfg(vars: &[(&str, &str)]) -> McpConfig {
        McpConfig::from_lookup(|k| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).into()))
            .unwrap()
    }

    fn ok(stdout: &str) -> Result<CommandOutput, RunnerError> {
        Ok(CommandOutput {
            exit_code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        })
    }

    fn pong(id: &str, perm: &str) -> String {
        serde_json::to_string(&PingResponse {
            status: "pong".into(),
            id: id.into(),
            pipe_name: "yamcp".into(),
            permission_status: perm.into(),
            popup_mode: "on_request_auto_hide".into(),
            notify_mode: "bell".into(),
            approval_mode: "manual".into(),
            version: "0.2.0".into(),
        })
        .unwrap()
    }

    fn run_with(
        config: &McpConfig,
        replies: Vec<Result<CommandOutput, RunnerError>>,
        fs: FileProbeResult,
    ) -> DoctorReport {
        run_doctor(config, &FakeRunner::new(replies), &FakeFs(fs), |k| {
            (k == "ZELLIJ_YAMCP_LOG").then(|| "off".into())
        })
    }

    #[test]
    fn parse_semver_and_file_url_path() {
        for (input, expected) in [
            ("zellij 0.46.2\n", Some((0, 46, 2))),
            ("zellij v0.45.1-beta.1", Some((0, 45, 1))),
            ("0.44.0+build", Some((0, 44, 0))),
            ("zellij dev", None),
            ("zellij 0.46", None),
            ("zellij 0.46.a", None),
            ("zellij 0..1", None),
        ] {
            assert_eq!(parse_zellij_semver(input), expected, "input={input:?}");
        }

        for (url, expected) in [
            ("file:/home/u/a.wasm", Some("/home/u/a.wasm")),
            ("file:///home/u/a.wasm", Some("/home/u/a.wasm")),
            ("file://localhost/home/u/a.wasm", Some("/home/u/a.wasm")),
            ("file://LOCALHOST/home/u/a.wasm", Some("/home/u/a.wasm")),
            ("FILE:/C:/Users/u/a.wasm", Some("C:/Users/u/a.wasm")),
            ("file:/C:not-slash", Some("/C:not-slash")),
            ("file:/1:/a", Some("/1:/a")),
            ("file://otherhost/home/u/a.wasm", None),
            ("file://localhost", None),
            ("yamcp", None),
            ("http://example.com/a.wasm", None),
            ("file:", None),
        ] {
            assert_eq!(
                extract_file_url_path(url).as_deref(),
                expected,
                "url={url:?}"
            );
        }
    }

    #[test]
    fn doctor_version_and_sessions_checks() {
        let unset = cfg(&[]);
        let reg = FileProbeResult::Regular {
            literal: "/home/u/zellij-yamcp.wasm".into(),
        };

        // Happy path + human output formatting
        let ok_rep = run_with(
            &cfg(&[("ZELLIJ_PLUGIN_URL", "file:/home/u/zellij-yamcp.wasm")]),
            vec![
                ok("zellij 0.46.2\n"),
                ok("main [Created 5s ago]\n"),
                ok(&format!("{}\n", pong(DOCTOR_PING_ID, "granted"))),
            ],
            reg,
        );
        assert_eq!(ok_rep.overall_status(), CheckStatus::Ok);
        let text = ok_rep.format_human();
        for needle in [
            "[OK] zellij_version",
            "[OK] sessions",
            "[OK] plugin_target",
            "[OK] audit_log",
            "[OK] pipe_probe",
            "Overall: OK",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
        }

        // Version boundaries: 0.44.0 ok, 0.43.9 fail, unparseable warn, timeout/IO/non-zero fail
        let cases: Vec<(Result<CommandOutput, RunnerError>, CheckStatus)> = vec![
            (ok("zellij 0.44.0\n"), CheckStatus::Ok),
            (ok("zellij 0.43.9\n"), CheckStatus::Fail),
            (ok("zellij dev-build\n"), CheckStatus::Warn),
            (Err(RunnerError::TimedOut), CheckStatus::Fail),
            (Err(RunnerError::Io("missing".into())), CheckStatus::Fail),
            (
                Ok(CommandOutput {
                    exit_code: Some(1),
                    stdout: "zellij 0.46.2\n".into(),
                    stderr: "boom".into(),
                }),
                CheckStatus::Fail,
            ),
        ];
        for (ver_reply, expected) in cases {
            let rep = run_with(
                &unset,
                vec![ver_reply, Err(RunnerError::TimedOut)],
                FileProbeResult::Missing,
            );
            assert_eq!(rep.checks[0].status, expected);
            assert_eq!(rep.checks[1].status, CheckStatus::Fail);
            assert_eq!(rep.checks[4].status, CheckStatus::Warn);
        }

        // No active sessions message & list-sessions non-zero / IO failure
        let no_sess = run_with(
            &unset,
            vec![
                ok("zellij 0.46.2\n"),
                Ok(CommandOutput {
                    exit_code: Some(1),
                    stdout: String::new(),
                    stderr: "No active zellij sessions found.".into(),
                }),
            ],
            FileProbeResult::Missing,
        );
        assert_eq!(no_sess.checks[1].status, CheckStatus::Warn);
        assert_eq!(no_sess.checks[4].status, CheckStatus::Warn);

        for sess_err in [
            Err(RunnerError::Io("io".into())),
            Ok(CommandOutput {
                exit_code: Some(2),
                stdout: "main [Created 1s ago]\n".into(),
                stderr: "err".into(),
            }),
        ] {
            let rep = run_with(&unset, vec![ok("zellij 0.46.2\n"), sess_err], FileProbeResult::Missing);
            assert_eq!(rep.checks[1].status, CheckStatus::Fail);
        }

        // Multi-session routing matrix: main auto-route, elicitation/client, ambiguous zellij mode
        let main_rep = run_with(
            &unset,
            vec![
                ok("zellij 0.46.2\n"),
                ok("main [Created 5s ago]\nworker [Created 1s ago]\n"),
                ok(&format!("{}\n", pong(DOCTOR_PING_ID, "granted"))),
            ],
            FileProbeResult::Missing,
        );
        assert_eq!(main_rep.checks[1].status, CheckStatus::Ok);
        assert_eq!(main_rep.checks[4].status, CheckStatus::Ok);

        for mode in [ReadApprovalMode::Zellij, ReadApprovalMode::Elicitation, ReadApprovalMode::Client] {
            let c = unset.clone().with_read_approval_mode(mode);
            let rep = run_with(
                &c,
                vec![ok("zellij 0.46.2\n"), ok("alpha [Created 2s ago]\nbeta [Created 1s ago]\n")],
                FileProbeResult::Missing,
            );
            let want = if mode == ReadApprovalMode::Zellij {
                CheckStatus::Warn
            } else {
                CheckStatus::Ok
            };
            assert_eq!(rep.checks[1].status, want, "mode={mode:?}");
            assert_eq!(rep.checks[4].status, CheckStatus::Warn);
        }

        // Pinned ZELLIJ_SESSION & ZELLIJ_APPROVAL_SESSION precedence combos
        let pin = cfg(&[("ZELLIJ_SESSION", "work")]);
        assert_eq!(
            run_with(
                &pin,
                vec![
                    ok("zellij 0.46.2\n"),
                    ok("work [Created 1s ago]\nother [Created 2s ago]\n"),
                    ok(&format!("{}\n", pong(DOCTOR_PING_ID, "granted"))),
                ],
                FileProbeResult::Missing,
            )
            .checks[1]
                .status,
            CheckStatus::Ok
        );
        let pin_miss = run_with(
            &pin,
            vec![ok("zellij 0.46.2\n"), ok("other [Created 2s ago]\n")],
            FileProbeResult::Missing,
        );
        assert_eq!(
            (pin_miss.checks[1].status, pin_miss.checks[4].status),
            (CheckStatus::Warn, CheckStatus::Warn)
        );

        let appr_ok = run_with(
            &cfg(&[("ZELLIJ_APPROVAL_SESSION", "ops")]),
            vec![
                ok("zellij 0.46.2\n"),
                ok("ops [Created 1s ago]\nwork [Created 2s ago]\n"),
                ok(&format!("{}\n", pong(DOCTOR_PING_ID, "granted"))),
            ],
            FileProbeResult::Missing,
        );
        assert_eq!(appr_ok.checks[1].status, CheckStatus::Ok);

        let both_bad_appr = run_with(
            &cfg(&[("ZELLIJ_SESSION", "work"), ("ZELLIJ_APPROVAL_SESSION", "ops")]),
            vec![ok("zellij 0.46.2\n"), ok("work [Created 1s ago]\n")],
            FileProbeResult::Missing,
        );
        assert_eq!(
            (both_bad_appr.checks[1].status, both_bad_appr.checks[4].status),
            (CheckStatus::Warn, CheckStatus::Warn)
        );
        assert!(both_bad_appr.checks[1].summary.contains(APPROVAL_SESSION_ENV));

        let both_bad_pin = run_with(
            &cfg(&[("ZELLIJ_SESSION", "missing"), ("ZELLIJ_APPROVAL_SESSION", "ops")]),
            vec![
                ok("zellij 0.46.2\n"),
                ok("ops [Created 1s ago]\n"),
                ok(&format!("{}\n", pong(DOCTOR_PING_ID, "granted"))),
            ],
            FileProbeResult::Missing,
        );
        assert_eq!(
            (both_bad_pin.checks[1].status, both_bad_pin.checks[4].status),
            (CheckStatus::Warn, CheckStatus::Ok)
        );
        assert!(both_bad_pin.checks[1].summary.contains("ZELLIJ_SESSION"));

        // Control/bidi characters in session names are sanitized
        let (nasty, _) = check_sessions(
            &unset,
            &SessionDiscovery::Known(vec![SessionInfo {
                name: "s1\u{202E}\x07\r".into(),
                active: true,
                raw: "s1".into(),
            }]),
        );
        assert!(!nasty.summary.contains(['\u{202E}', '\x07', '\r']));
    }

    #[test]
    fn doctor_plugin_target_and_fs_checks() {
        assert_eq!(check_plugin_target(&cfg(&[]), &FakeFs(FileProbeResult::Missing)).status, CheckStatus::Warn);
        assert_eq!(
            check_plugin_target(&cfg(&[("ZELLIJ_PLUGIN_URL", "yamcp")]), &FakeFs(FileProbeResult::Missing)).status,
            CheckStatus::Ok
        );
        for url in ["https://example.com/p.wasm", "zellij:tab-bar"] {
            assert_eq!(
                check_plugin_target(&cfg(&[("ZELLIJ_PLUGIN_URL", url)]), &FakeFs(FileProbeResult::Missing)).status,
                CheckStatus::Ok
            );
        }
        assert_eq!(
            check_plugin_target(
                &cfg(&[("ZELLIJ_PLUGIN_URL", "file://otherhost/a.wasm")]),
                &FakeFs(FileProbeResult::Missing),
            )
            .status,
            CheckStatus::Warn
        );

        let file_cfg = cfg(&[("ZELLIJ_PLUGIN_URL", "file:/home/u/p.wasm")]);
        assert_eq!(check_plugin_target(&file_cfg, &FakeFs(FileProbeResult::Missing)).status, CheckStatus::Fail);
        assert_eq!(
            check_plugin_target(&file_cfg, &FakeFs(FileProbeResult::Regular { literal: "/home/u/p.wasm".into() })).status,
            CheckStatus::Ok
        );
        assert_eq!(
            check_plugin_target(
                &file_cfg,
                &FakeFs(FileProbeResult::Unreadable {
                    literal: "/home/u/p.wasm".into(),
                    error: "permission denied".into(),
                }),
            )
            .status,
            CheckStatus::Warn
        );
        let sym = check_plugin_target(
            &file_cfg,
            &FakeFs(FileProbeResult::SymlinkMismatch {
                literal: "/home/u/p.wasm".into(),
                canonical: "/var/home/u/\u{202E}\x07p.wasm".into(),
            }),
        );
        assert_eq!(sym.status, CheckStatus::Warn);
        assert!(!sym.summary.contains(['\u{202E}', '\x07']));

        // Windows extended-length path normalization & Unix mismatch
        assert_eq!(
            classify_canonical_path("C:/Users/u/a.wasm", r"\\?\C:\Users\u\a.wasm", PathPlatform::Windows),
            FileProbeResult::Regular {
                literal: "C:/Users/u/a.wasm".into()
            }
        );
        assert!(matches!(
            classify_canonical_path("C:/Users/u/link.wasm", r"\\?\D:\Real\a.wasm", PathPlatform::Windows),
            FileProbeResult::SymlinkMismatch { .. }
        ));
        assert!(matches!(
            classify_canonical_path("/home/u/a.wasm", "/var/home/u/a.wasm", PathPlatform::Unix),
            FileProbeResult::SymlinkMismatch { .. }
        ));

        // Real StdDoctorFs probes
        let fs = StdDoctorFs;
        assert_eq!(
            fs.probe_file("/nonexistent-zellij-yamcp-doctor-probe-file.wasm"),
            FileProbeResult::Missing
        );
        let tmp = std::env::temp_dir().join(format!("yamcp-doctor-fs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let real = tmp.join("real.wasm");
        fs::write(&real, b"wasm").unwrap();
        let canon = fs::canonicalize(&real).unwrap().to_string_lossy().into_owned();
        assert!(matches!(fs.probe_file(&canon), FileProbeResult::Regular { .. }));
        #[cfg(unix)]
        {
            let link = tmp.join("link.wasm");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(matches!(
                fs.probe_file(&link.to_string_lossy()),
                FileProbeResult::SymlinkMismatch { .. }
            ));
            let enotdir = real.join("child.wasm");
            assert!(matches!(
                fs.probe_file(enotdir.to_str().unwrap()),
                FileProbeResult::Unreadable { .. }
            ));
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn doctor_pipe_probe_and_audit_checks() {
        let unset = cfg(&[]);
        let work = SessionName::parse("work").unwrap();

        // Runner error paths (timeout + IO)
        for (reply, needle) in [
            (Err(RunnerError::TimedOut), "did not respond"),
            (Err(RunnerError::Io("spawn fail".into())), "Failed to run"),
        ] {
            let rep = run_with(
                &unset,
                vec![ok("zellij 0.46.2\n"), ok("work [Created 1s ago]\n"), reply],
                FileProbeResult::Missing,
            );
            assert_eq!(rep.checks[4].status, CheckStatus::Fail);
            assert!(rep.checks[4].summary.contains(needle));
        }

        // interpret_ping_output status matrix
        let legacy_rej = r#"{"status":"rejected","id":"","pane_id":"","reason":"Invalid JSON payload: Unknown request kind 'ping'; expected 'write' or 'read'."}"#;
        let unrelated_rej = r#"{"status":"rejected","id":"doctor-ping","pane_id":"","reason":"other error"}"#;
        let cases = [
            (Some(0), pong(DOCTOR_PING_ID, "granted"), "", None, CheckStatus::Ok),
            (Some(0), pong(DOCTOR_PING_ID, "pending"), "", None, CheckStatus::Warn),
            (Some(0), pong(DOCTOR_PING_ID, "denied"), "", None, CheckStatus::Fail),
            (Some(0), pong(DOCTOR_PING_ID, "bogus"), "", None, CheckStatus::Fail),
            (Some(0), pong("wrong-id", "granted"), "", None, CheckStatus::Fail),
            (Some(0), legacy_rej.into(), "", None, CheckStatus::Warn),
            (Some(0), unrelated_rej.into(), "", None, CheckStatus::Fail),
            (Some(0), String::new(), "", None, CheckStatus::Fail),
            (Some(1), String::new(), "boom", None, CheckStatus::Fail),
            (Some(0), "SECRET_PIPE_LEAK".into(), "", None, CheckStatus::Fail),
            (Some(0), "not json".into(), "The following sessions are active:", None, CheckStatus::Warn),
            (Some(0), "not json".into(), "The following sessions are active:", Some(&work), CheckStatus::Fail),
            (Some(0), "a [Created 1s ago]\nb [Created 2s ago]\n".into(), "", None, CheckStatus::Warn),
        ];
        for (code, stdout, stderr, sess, want) in cases {
            let out = CommandOutput {
                exit_code: code,
                stdout,
                stderr: stderr.into(),
            };
            let item = interpret_ping_output(&unset, &out, sess);
            assert_eq!(item.status, want, "stdout={:?} stderr={:?}", out.stdout, out.stderr);
            assert!(!item.summary.contains("SECRET_PIPE_LEAK"));
        }
        let denied = interpret_ping_output(
            &unset,
            &CommandOutput { exit_code: Some(0), stdout: pong(DOCTOR_PING_ID, "denied"), stderr: String::new() },
            None,
        );
        assert!(denied.hint.as_deref().unwrap().contains("denied"));

        // Audit log checks: disabled, absolute file, invalid relative path
        assert_eq!(
            check_audit_log(|k| (k == "ZELLIJ_YAMCP_LOG").then(|| "off".into())).status,
            CheckStatus::Ok
        );
        let abs_log = if cfg!(windows) { r"C:\tmp\a.jsonl" } else { "/tmp/a.jsonl" };
        assert_eq!(
            check_audit_log(|k| (k == "ZELLIJ_YAMCP_LOG").then(|| abs_log.into())).status,
            CheckStatus::Ok
        );
        assert_eq!(
            check_audit_log(|k| (k == "ZELLIJ_YAMCP_LOG").then(|| "relative/bad.jsonl".into())).status,
            CheckStatus::Fail
        );
    }
}
