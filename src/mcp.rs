//! Pure, testable MCP stdio JSON-RPC 2.0 server bridging AI agents to Zellij `0.45.1`.
//!
//! All subprocess execution is abstracted behind [`ZellijRunner`], and time/ID
//! generation behind closures, enabling deterministic 100% branch and MC/D tests.

use crate::audit::{
    format_utc_rfc3339, AuditEntry, AuditEvent, AuditOutcome, AuditSink, NoopAuditSink,
};
pub use crate::protocol::{
    AnsiMode, ApprovalModeUsed, CaptureDelayMs, PluginTarget, PostActionCapture, ReadApprovalMode,
    ReadPaneOptions, ReadScope, APPROVAL_SESSION_ENV, DEFAULT_POST_ACTION_DELAY_MS,
    MAX_POST_ACTION_DELAY_MS, POST_ACTION_DELAY_ENV, READ_APPROVAL_MODE_ENV,
};
use crate::protocol::{
    parse_bool_flag, AnyPaneId, ApprovalDecision, BoundedPayload, CliArgValue, PipeName,
    PositiveTimeoutSecs, ProtocolError, ReadAction, RequestId, SanitizedText, SendMode,
    SessionName, TerminalPaneId, ValidatedApprovalRequest, MAX_ERROR_SNIPPET_CHARS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::cell::Cell;
use std::io::{BufRead, Write};
use std::time::Duration;

pub const SERVER_NAME: &str = "zellij-yamcp-mcp";
pub const SERVER_VERSION: &str = "0.2.0";
pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const PROTOCOL_VERSION_LEGACY: &str = "2024-11-05";
pub const ALLOW_WITHOUT_ELICITATION_ENV: &str = "ZELLIJ_ALLOW_WITHOUT_ELICITATION";
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: f64 = 120.0;
pub const DEFAULT_ACTION_TIMEOUT_SECS: f64 = 15.0;
pub const MAX_RPC_LINE_BYTES: usize = 262_144;

/// Specification for a single subprocess execution (`shell=false` semantics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
    pub timeout: Duration,
}

/// Captured subprocess completion output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Subprocess execution failure modes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerError {
    TimedOut,
    Io(String),
}

/// Thin I/O boundary for invoking `zellij` CLI commands.
pub trait ZellijRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, RunnerError>;
}

/// Thin sleep boundary used between write approval and post-action screen capture.
pub trait Sleeper {
    fn sleep(&self, duration: Duration);
}

/// Production sleeper delegating to [`std::thread::sleep`].
#[derive(Debug, Default, Clone, Copy)]
pub struct StdSleeper;

impl Sleeper for StdSleeper {
    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// Deterministic no-op sleeper for instant unit tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSleeper;

impl Sleeper for NoopSleeper {
    fn sleep(&self, _duration: Duration) {}
}

/// Outcome of the automatic post-action visible-screen capture following an
/// approved `send_command` or `send_text` tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PostActionObservation {
    Ok {
        pane_id: String,
        output: String,
        byte_len: usize,
    },
    Error {
        pane_id: String,
        message: String,
    },
    Skipped,
}

/// Combined MCP tool response envelope returned by `send_command` and `send_text`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionResponse {
    pub decision: ApprovalDecision,
    pub observation: PostActionObservation,
}

/// Structured Zellij session summary returned by `list_sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub name: String,
    pub active: bool,
    pub raw: String,
}

/// Outcome of a human-in-the-loop MCP `elicitation/create` authorization check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElicitationOutcome {
    Approved,
    Denied(String),
    Error(String),
}

/// Transport channel for server-initiated `elicitation/create` JSON-RPC requests.
pub trait ElicitationChannel {
    fn elicit(&mut self, request_id: &str, message: &str) -> ElicitationOutcome;
}

/// Fallback channel used when `call_tool`/`handle_message` is invoked without an active
/// bidirectional stdio stream.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableElicitationChannel;

impl ElicitationChannel for UnavailableElicitationChannel {
    fn elicit(&mut self, _request_id: &str, _message: &str) -> ElicitationOutcome {
        ElicitationOutcome::Error(
            "Elicitation channel is unavailable in non-interactive call context.".to_string(),
        )
    }
}

/// Negotiate the MCP protocol version.
///
/// Explicitly supports `"2025-06-18"` (preferred) and `"2024-11-05"` (legacy fallback).
/// Requests for `"2024-11-05"` or older ISO-dated revisions fall back to `"2024-11-05"`;
/// `"2025-06-18"`, newer revisions, or omitted/blank versions negotiate `"2025-06-18"`.
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    match requested.map(str::trim) {
        Some(PROTOCOL_VERSION) => PROTOCOL_VERSION,
        Some(PROTOCOL_VERSION_LEGACY) => PROTOCOL_VERSION_LEGACY,
        Some(v) if !v.is_empty() && v < PROTOCOL_VERSION_LEGACY => PROTOCOL_VERSION_LEGACY,
        Some(_) | None => PROTOCOL_VERSION,
    }
}

fn client_advertises_elicitation(params: Option<&Map<String, Value>>) -> bool {
    params
        .and_then(|p| p.get("capabilities"))
        .and_then(Value::as_object)
        .and_then(|caps| caps.get("elicitation"))
        .is_some_and(Value::is_object)
}

/// Build the MCP `2025-06-18` `elicitation/create` JSON-RPC request object.
pub fn build_elicitation_request(request_id: &str, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "elicitation/create",
        "params": {
            "message": message,
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "confirm": {
                        "type": "boolean",
                        "title": "Allow",
                        "default": false
                    }
                },
                "required": ["confirm"]
            }
        }
    })
}

/// Parse a client JSON-RPC 2.0 response to an `elicitation/create` request.
pub fn parse_elicitation_response(value: &Value, expected_id: &str) -> ElicitationOutcome {
    let Some(obj) = value.as_object() else {
        return ElicitationOutcome::Error(
            "Malformed elicitation response: expected JSON object.".to_string(),
        );
    };

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return ElicitationOutcome::Error(
            "Malformed elicitation response: expected \"jsonrpc\": \"2.0\".".to_string(),
        );
    }

    if obj.get("id").and_then(Value::as_str) != Some(expected_id) {
        return ElicitationOutcome::Error(format!(
            "Malformed elicitation response: expected matching id '{expected_id}'."
        ));
    }

    if let Some(err_val) = obj.get("error").filter(|v| !v.is_null()) {
        let msg = err_val
            .as_object()
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .map(|s| SanitizedText::from_untrusted(s).as_str().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown error".to_string());
        return ElicitationOutcome::Error(format!("Client elicitation error: {msg}"));
    }

    let Some(result) = obj.get("result").and_then(Value::as_object) else {
        return ElicitationOutcome::Error(
            "Malformed elicitation response: missing object 'result'.".to_string(),
        );
    };

    match result.get("action").and_then(Value::as_str) {
        Some("accept") => {
            let confirmed = result
                .get("content")
                .and_then(Value::as_object)
                .and_then(|c| c.get("confirm"))
                .and_then(Value::as_bool)
                == Some(true);
            if confirmed {
                ElicitationOutcome::Approved
            } else {
                ElicitationOutcome::Denied(
                    "Elicitation accepted without explicit confirmation (confirm != true)."
                        .to_string(),
                )
            }
        }
        Some("decline") => {
            ElicitationOutcome::Denied("User declined elicitation request.".to_string())
        }
        Some("cancel") => {
            ElicitationOutcome::Denied("User cancelled elicitation request.".to_string())
        }
        Some(other) => ElicitationOutcome::Error(format!(
            "Malformed elicitation response: unknown action '{}'.",
            SanitizedText::from_untrusted(other)
        )),
        None => ElicitationOutcome::Error(
            "Malformed elicitation response: missing string 'result.action'.".to_string(),
        ),
    }
}

/// Strip ANSI CSI (`ESC [ ...`) and OSC (`ESC ] ... BEL/ST`) sequences from CLI output.
pub fn strip_ansi_sequences(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == 0x1b {
            match bytes.get(i + 1).copied() {
                Some(b'[') => {
                    i += 2;
                    while let Some(&cb) = bytes.get(i) {
                        i += 1;
                        if (0x40..=0x7e).contains(&cb) {
                            break;
                        }
                    }
                    continue;
                }
                Some(b']') => {
                    i += 2;
                    while let Some(&ob) = bytes.get(i) {
                        if ob == 0x07 {
                            i += 1;
                            break;
                        }
                        if ob == 0x1b && bytes.get(i + 1) == Some(&b'\\') {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                Some(_) | None => {}
            }
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Detect Zellij's "No active zellij sessions found." output (exit 0 or 1).
pub fn is_no_active_sessions_message(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("no active") && lower.contains("session")
}

/// Parse `zellij list-sessions --no-formatting` stdout into structured [`SessionInfo`] items.
pub fn parse_sessions_output(stdout: &str) -> Vec<SessionInfo> {
    let mut sessions = Vec::new();
    for line in stdout.lines() {
        let cleaned = strip_ansi_sequences(line);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() || is_no_active_sessions_message(trimmed) {
            continue;
        }
        let (name, metadata_suffix) = match trimmed
            .rsplit_once(" [Created ")
            .or_else(|| trimmed.rsplit_once(" ["))
        {
            Some((prefix, suffix)) => (prefix.trim(), suffix),
            None if trimmed.starts_with('[') => ("", ""),
            None => (trimmed.split_whitespace().next().unwrap_or(""), ""),
        };
        if name.is_empty() {
            continue;
        }
        let active = !metadata_suffix.to_ascii_uppercase().contains("(EXITED");
        sessions.push(SessionInfo {
            name: name.to_string(),
            active,
            raw: trimmed.to_string(),
        });
    }
    sessions
}

pub fn is_ambiguous_session_error(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    (lower.contains("multiple") && lower.contains("session"))
        || lower.contains("more than one session")
        || lower.contains("specify a session")
        || lower.contains("specify the session")
        || lower.contains("following sessions are active")
}

/// Expected stdout format for a Zellij CLI invocation, used to restrict
/// ambiguous-session stdout inspection to structured commands (`pipe`, `list-panes`)
/// so free-form terminal text from `dump-screen` is never falsely rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedStdout {
    Json,
    PaneText,
}

/// Returns `true` when CLI stdout looks like Zellij's ANSI/plain session listing
/// (emitted on exit `0` when 2+ sessions exist and `--session` is omitted on `0.46.x`).
pub fn looks_like_session_list(stdout: &str) -> bool {
    let trimmed = stdout.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('{') || trimmed.starts_with('[') {
        return false;
    }
    let mut created_lines = 0usize;
    for line in stdout.lines() {
        let cleaned = strip_ansi_sequences(line);
        if cleaned.contains(" [Created ") {
            created_lines += 1;
        }
    }
    created_lines >= 2
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmbiguousSessionCheck {
    NotAmbiguous,
    Ambiguous { has_active_main: bool },
}

/// Detect ambiguous multi-session responses (including Zellij `0.46.x` exit-`0` output).
/// Checks diagnostic `stderr` for all commands and inspects `stdout` for session-list
/// structure only when `expected == ExpectedStdout::Json` (never matching free-form prose
/// inside `dump-screen` pane output or JSON `ApprovalDecision` payloads).
pub fn check_ambiguous_session(
    out: &CommandOutput,
    session: Option<&SessionName>,
    expected: ExpectedStdout,
) -> AmbiguousSessionCheck {
    if session.is_some() {
        return AmbiguousSessionCheck::NotAmbiguous;
    }
    let stderr_match = is_ambiguous_session_error(&out.stderr);
    let stdout_list_match = match expected {
        ExpectedStdout::Json => looks_like_session_list(&out.stdout),
        ExpectedStdout::PaneText => false,
    };
    if stderr_match || stdout_list_match {
        let has_active_main = looks_like_session_list(&out.stdout)
            && parse_sessions_output(&out.stdout)
                .iter()
                .any(|s| s.active && s.name == "main");
        AmbiguousSessionCheck::Ambiguous { has_active_main }
    } else {
        AmbiguousSessionCheck::NotAmbiguous
    }
}

fn should_retry_on_main(action: &ReadAction, has_active_main: bool) -> bool {
    matches!(action, ReadAction::ListSessions) && has_active_main
}

/// Validated MCP server configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct McpConfig {
    zellij_bin: CliArgValue,
    session: Option<SessionName>,
    approval_session: Option<SessionName>,
    plugin_target: Option<PluginTarget>,
    plugin_configuration: Option<CliArgValue>,
    pipe_name: PipeName,
    approval_timeout: PositiveTimeoutSecs,
    action_timeout: PositiveTimeoutSecs,
    read_approval_mode: ReadApprovalMode,
    allow_without_elicitation: bool,
    post_action_capture: PostActionCapture,
}

impl McpConfig {
    pub fn new(
        zellij_bin: CliArgValue,
        session: Option<SessionName>,
        plugin_url: Option<CliArgValue>,
        plugin_configuration: Option<CliArgValue>,
        pipe_name: PipeName,
        approval_timeout: PositiveTimeoutSecs,
        action_timeout: PositiveTimeoutSecs,
    ) -> Self {
        Self {
            zellij_bin,
            session,
            approval_session: None,
            plugin_target: plugin_url.map(PluginTarget::from_cli_arg),
            plugin_configuration,
            pipe_name,
            approval_timeout,
            action_timeout,
            read_approval_mode: ReadApprovalMode::Zellij,
            allow_without_elicitation: false,
            post_action_capture: PostActionCapture::default_after_delay(),
        }
    }

    pub fn with_approval_session(mut self, approval_session: Option<SessionName>) -> Self {
        self.approval_session = approval_session;
        self
    }

    pub fn with_plugin_target(mut self, target: Option<PluginTarget>) -> Self {
        self.plugin_target = target;
        self
    }

    pub fn with_read_approval_mode(mut self, mode: ReadApprovalMode) -> Self {
        self.read_approval_mode = mode;
        self
    }

    pub fn with_allow_without_elicitation(mut self, allow: bool) -> Self {
        self.allow_without_elicitation = allow;
        self
    }

    pub fn with_post_action_capture(mut self, capture: PostActionCapture) -> Self {
        self.post_action_capture = capture;
        self
    }

    /// Construct validated configuration from an environment-variable lookup closure.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ProtocolError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty_env = |key: &str| -> Option<String> {
            lookup(key).filter(|v| !v.trim().is_empty())
        };

        let zellij_bin = match non_empty_env("ZELLIJ_BIN") {
            Some(raw) => CliArgValue::parse("ZELLIJ_BIN", &raw)?,
            None => CliArgValue::parse("ZELLIJ_BIN", "zellij")?,
        };
        let session = match non_empty_env("ZELLIJ_SESSION") {
            Some(raw) => Some(SessionName::parse(&raw)?),
            None => None,
        };
        let approval_session = match non_empty_env(APPROVAL_SESSION_ENV) {
            Some(raw) => Some(SessionName::parse(&raw)?),
            None => None,
        };
        let plugin_target = match non_empty_env("ZELLIJ_PLUGIN_URL") {
            Some(raw) => Some(PluginTarget::parse(&raw)?),
            None => None,
        };
        let plugin_configuration = match non_empty_env("ZELLIJ_PLUGIN_CONFIGURATION") {
            Some(raw) => Some(CliArgValue::parse("ZELLIJ_PLUGIN_CONFIGURATION", &raw)?),
            None => None,
        };
        let pipe_name = match non_empty_env("ZELLIJ_PIPE_NAME") {
            Some(raw) => PipeName::parse(&raw)?,
            None => PipeName::default_name(),
        };
        let approval_timeout = match non_empty_env("ZELLIJ_APPROVAL_TIMEOUT") {
            Some(raw) => PositiveTimeoutSecs::parse_str(&raw)?,
            None => PositiveTimeoutSecs::parse(DEFAULT_APPROVAL_TIMEOUT_SECS)?,
        };
        let action_timeout = PositiveTimeoutSecs::parse(DEFAULT_ACTION_TIMEOUT_SECS)?;
        let read_approval_mode =
            ReadApprovalMode::parse_env(lookup(READ_APPROVAL_MODE_ENV).as_deref())?;
        let allow_without_elicitation =
            parse_bool_flag(lookup(ALLOW_WITHOUT_ELICITATION_ENV).as_deref());
        let post_action_capture =
            PostActionCapture::parse_env(lookup(POST_ACTION_DELAY_ENV).as_deref())?;

        Ok(Self {
            zellij_bin,
            session,
            approval_session,
            plugin_target,
            plugin_configuration,
            pipe_name,
            approval_timeout,
            action_timeout,
            read_approval_mode,
            allow_without_elicitation,
            post_action_capture,
        })
    }

    pub fn zellij_bin(&self) -> &str {
        self.zellij_bin.as_str()
    }

    pub fn session(&self) -> Option<&SessionName> {
        self.session.as_ref()
    }

    pub fn approval_session(&self) -> Option<&SessionName> {
        self.approval_session.as_ref()
    }

    pub fn plugin_target(&self) -> Option<&PluginTarget> {
        self.plugin_target.as_ref()
    }

    pub fn plugin_url(&self) -> Option<&CliArgValue> {
        self.plugin_target.as_ref().map(PluginTarget::as_cli_arg)
    }

    pub fn plugin_configuration(&self) -> Option<&CliArgValue> {
        self.plugin_configuration.as_ref()
    }

    pub fn pipe_name(&self) -> &PipeName {
        &self.pipe_name
    }

    pub fn approval_timeout(&self) -> PositiveTimeoutSecs {
        self.approval_timeout
    }

    pub fn action_timeout(&self) -> PositiveTimeoutSecs {
        self.action_timeout
    }

    pub fn read_approval_mode(&self) -> ReadApprovalMode {
        self.read_approval_mode
    }

    pub fn allow_without_elicitation(&self) -> bool {
        self.allow_without_elicitation
    }

    pub const fn post_action_capture(&self) -> PostActionCapture {
        self.post_action_capture
    }
}

/// Build the argv passed to `zellij` for `zellij pipe` invocations.
///
/// Shared between [`ZellijMcpServer`] and the `--check`/`doctor` self-diagnostic.
/// For explicit URLs (`file:...`, etc.), auto-supplies `--plugin-configuration pipe_name=<name>`
/// when `ZELLIJ_PLUGIN_CONFIGURATION` is unset so Zellij `0.45.1+` routes to the existing
/// layout instance. For bare `plugins {}` aliases (e.g. `yamcp`), omits `--plugin-configuration`
/// unless explicitly configured so Zellij `0.46.x` matches the alias config block without
/// spawning a duplicate floating pane.
pub fn build_pipe_args(config: &McpConfig, session: Option<&SessionName>) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(s) = session {
        args.push("--session".to_string());
        args.push(s.as_str().to_string());
    }
    args.extend([
        "pipe".to_string(),
        "--name".to_string(),
        config.pipe_name.as_str().to_string(),
    ]);
    match &config.plugin_target {
        Some(PluginTarget::Url(url)) => {
            args.push("--plugin".to_string());
            args.push(url.as_str().to_string());
            let plugin_cfg = match &config.plugin_configuration {
                Some(cfg) => cfg.as_str().to_string(),
                None => format!("pipe_name={}", config.pipe_name.as_str()),
            };
            args.push("--plugin-configuration".to_string());
            args.push(plugin_cfg);
        }
        Some(PluginTarget::Alias(alias)) => {
            args.push("--plugin".to_string());
            args.push(alias.as_str().to_string());
            if let Some(cfg) = &config.plugin_configuration {
                args.push("--plugin-configuration".to_string());
                args.push(cfg.as_str().to_string());
            }
        }
        None => {}
    }
    args
}

/// JSON schema descriptors and MCP annotations for all exposed tools.
pub fn tool_definitions() -> Value {
    let session_schema = json!({
        "type": "string",
        "description": "Optional Zellij session name (overrides ZELLIJ_SESSION; use list_sessions to discover available sessions)."
    });
    let wait_ms_schema = json!({
        "type": "integer",
        "minimum": 0,
        "maximum": MAX_POST_ACTION_DELAY_MS,
        "description": "Optional milliseconds to wait after approval before capturing the target pane's visible plain-text screen (0..=5000; 0 disables post-action capture; overrides ZELLIJ_ACTION_READ_DELAY_MS)."
    });
    json!([
        {
            "name": "list_sessions",
            "description": "List available Zellij sessions on this host as structured JSON ({name, active, raw}). Requires human approval (Zellij AI Approval Gate by default; configurable via ZELLIJ_READ_APPROVAL).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": {
                        "type": "string",
                        "description": "Optional Zellij session name used only to route the approval prompt when ZELLIJ_READ_APPROVAL=zellij and multiple sessions exist (overrides ZELLIJ_APPROVAL_SESSION and ZELLIJ_SESSION)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "list_panes",
            "description": "List all panes in the target Zellij session with tab, command, state, and geometry details. Requires human approval (Zellij AI Approval Gate by default; configurable via ZELLIJ_READ_APPROVAL).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": session_schema
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "read_pane",
            "description": "Read the current screen content (and optionally full scrollback) of a Zellij pane. Requires human approval (Zellij AI Approval Gate by default; configurable via ZELLIJ_READ_APPROVAL).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": session_schema,
                    "pane_id": {
                        "type": "string",
                        "description": "Pane ID such as 'terminal_1', 'plugin_1', or '1'."
                    },
                    "full": {
                        "type": "boolean",
                        "description": "Include full scrollback buffer if true.",
                        "default": false
                    },
                    "ansi": {
                        "type": "boolean",
                        "description": "Preserve ANSI styling escape codes if true.",
                        "default": false
                    }
                },
                "required": ["pane_id"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "send_command",
            "description": "Queue a shell command for human approval in the Zellij AI Approval Gate plugin pane. On approval, writes the command, appends Enter, waits briefly (default 250ms; configurable via wait_ms or ZELLIJ_ACTION_READ_DELAY_MS), and returns both the approval decision and the target pane's visible plain-text screen.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": session_schema,
                    "pane_id": {
                        "type": "string",
                        "description": "Target terminal pane ID such as 'terminal_1' or '1'."
                    },
                    "command": {
                        "type": "string",
                        "description": "Command text to send if approved (Enter will be appended)."
                    },
                    "wait_ms": wait_ms_schema
                },
                "required": ["pane_id", "command"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "send_text",
            "description": "Queue raw text for human approval in the Zellij AI Approval Gate plugin pane. On approval, writes the text without appending Enter, waits briefly (default 250ms; configurable via wait_ms or ZELLIJ_ACTION_READ_DELAY_MS), and returns both the approval decision and the target pane's visible plain-text screen.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": session_schema,
                    "pane_id": {
                        "type": "string",
                        "description": "Target terminal pane ID such as 'terminal_1' or '1'."
                    },
                    "text": {
                        "type": "string",
                        "description": "Raw text to send if approved (no Enter appended)."
                    },
                    "wait_ms": wait_ms_schema
                },
                "required": ["pane_id", "text"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "openWorldHint": false
            }
        }
    ])
}

fn pane_exists_in_list_json(raw_json: &str, target: AnyPaneId) -> Result<bool, String> {
    let parsed: Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("Failed to parse zellij list-panes JSON: {e}"))?;
    let Some(panes) = parsed.as_array() else {
        return Err("Unexpected non-array JSON from zellij list-panes.".to_string());
    };
    let (want_plugin, want_id) = match target {
        AnyPaneId::Terminal(t) => (false, u64::from(t.id())),
        AnyPaneId::Plugin(id) => (true, u64::from(id)),
    };
    Ok(panes.iter().any(|entry| {
        entry.get("is_plugin").and_then(Value::as_bool) == Some(want_plugin)
            && entry.get("id").and_then(Value::as_u64) == Some(want_id)
    }))
}

fn tool_text(text: impl Into<String>, is_error: bool) -> Value {
    json!({
        "content": [{"type": "text", "text": text.into()}],
        "isError": is_error
    })
}

fn rpc_error(id: Value, code: i32, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn format_failure_detail(out: &CommandOutput) -> String {
    let stderr = out.stderr.trim();
    if !stderr.is_empty() {
        return stderr.to_string();
    }
    let stdout = out.stdout.trim();
    if !stdout.is_empty() {
        return stdout.to_string();
    }
    match out.exit_code {
        Some(code) => format!("exit code {code}"),
        None => "terminated by signal".to_string(),
    }
}

fn format_zellij_failure(
    action: &str,
    out: &CommandOutput,
    session: Option<&SessionName>,
    expected: ExpectedStdout,
) -> String {
    if matches!(
        check_ambiguous_session(out, session, expected),
        AmbiguousSessionCheck::Ambiguous { .. }
    ) {
        return format!(
            "{action} failed: multiple active Zellij sessions exist (Hint: call 'list_sessions' and pass the target name via the 'session' parameter, or set ZELLIJ_SESSION.)"
        );
    }
    let detail = format_failure_detail(out);
    format!("{action} failed: {detail}")
}

fn format_list_sessions_ambiguous_hint() -> String {
    format!(
        "zellij pipe failed: multiple active Zellij sessions exist and no approval session was specified. Pass 'session' to 'list_sessions', set {APPROVAL_SESSION_ENV} or ZELLIJ_SESSION, name your primary session 'main', or set {READ_APPROVAL_MODE_ENV}=elicitation|client."
    )
}

fn format_pipe_ambiguous_hint() -> String {
    "zellij pipe failed: multiple active Zellij sessions exist; call 'list_sessions' and pass the target name via the 'session' parameter, or set ZELLIJ_SESSION."
        .to_string()
}

fn format_list_sessions_elicitation_message() -> String {
    "Allow MCP tool 'list_sessions' to list Zellij sessions on this host?".to_string()
}

fn format_list_panes_elicitation_message(session: Option<&SessionName>) -> String {
    match session {
        Some(s) => format!(
            "Allow MCP tool 'list_panes' to list panes in Zellij session '{}'?",
            SanitizedText::from_untrusted(s.as_str())
        ),
        None => "Allow MCP tool 'list_panes' to list panes in the default Zellij session?"
            .to_string(),
    }
}

fn format_read_pane_elicitation_message(
    session: Option<&SessionName>,
    pane_id: AnyPaneId,
    options: ReadPaneOptions,
) -> String {
    let session_part = match session {
        Some(s) => format!(
            " in session '{}'",
            SanitizedText::from_untrusted(s.as_str())
        ),
        None => " in the default session".to_string(),
    };
    let scope = match options.scope {
        ReadScope::FullScrollback => "full scrollback buffer (full=true)",
        ReadScope::VisibleScreen => "visible screen (full=false)",
    };
    let ansi_part = match options.ansi {
        AnsiMode::PreserveAnsi => ", with ANSI codes",
        AnsiMode::Plain => "",
    };
    format!(
        "Allow MCP tool 'read_pane' to read {scope}{ansi_part} of pane '{}'{session_part}?",
        pane_id.canonical()
    )
}

#[derive(Debug, Default, Clone)]
struct ReadAuditMeta {
    pipe_name: Option<String>,
    request_id: Option<String>,
    approval_session: Option<String>,
}

struct ReadPaneAudit<'a> {
    session: Option<&'a SessionName>,
    meta: ReadAuditMeta,
    pane_id: Option<String>,
    scope: Option<ReadScope>,
    ansi: Option<AnsiMode>,
    outcome: AuditOutcome,
    reason: Option<String>,
    byte_len: Option<usize>,
}

enum PipeApprovalOutcome {
    Approved {
        decision: ApprovalDecision,
        mode: ApprovalModeUsed,
    },
    Rejected {
        decision: ApprovalDecision,
        reason: String,
    },
    TimedOut {
        decision: ApprovalDecision,
        reason: String,
    },
    AmbiguousSession {
        has_active_main: bool,
    },
    Error(String),
}

enum ReadAuthOutcome {
    Approved(ReadAuditMeta),
    Rejected { meta: ReadAuditMeta, message: String },
    TimedOut { meta: ReadAuditMeta, message: String },
    Error { meta: ReadAuditMeta, message: String },
}

struct SendAudit<'a> {
    session: Option<&'a SessionName>,
    mode: SendMode,
    request_id: Option<String>,
    pane_id: Option<String>,
    payload: Option<String>,
    outcome: AuditOutcome,
    reason: Option<String>,
}

/// Core MCP JSON-RPC 2.0 server logic.
pub struct ZellijMcpServer<R, C, I, A = NoopAuditSink, S = StdSleeper> {
    config: McpConfig,
    runner: R,
    clock_ms: C,
    id_factory: I,
    audit: A,
    sleeper: S,
    client_supports_elicitation: Cell<bool>,
    next_elicitation_id: Cell<u64>,
}

impl<R, C, I> ZellijMcpServer<R, C, I, NoopAuditSink, StdSleeper>
where
    R: ZellijRunner,
    C: Fn() -> u64,
    I: Fn() -> RequestId,
{
    pub fn new(config: McpConfig, runner: R, clock_ms: C, id_factory: I) -> Self {
        Self::with_audit_sink(config, runner, clock_ms, id_factory, NoopAuditSink)
    }
}

impl<R, C, I, A> ZellijMcpServer<R, C, I, A, StdSleeper>
where
    R: ZellijRunner,
    C: Fn() -> u64,
    I: Fn() -> RequestId,
    A: AuditSink,
{
    pub fn with_audit_sink(
        config: McpConfig,
        runner: R,
        clock_ms: C,
        id_factory: I,
        audit: A,
    ) -> Self {
        Self {
            config,
            runner,
            clock_ms,
            id_factory,
            audit,
            sleeper: StdSleeper,
            client_supports_elicitation: Cell::new(false),
            next_elicitation_id: Cell::new(1),
        }
    }
}

impl<R, C, I, A, S> ZellijMcpServer<R, C, I, A, S>
where
    R: ZellijRunner,
    C: Fn() -> u64,
    I: Fn() -> RequestId,
    A: AuditSink,
    S: Sleeper,
{
    /// Replace the sleep implementation (e.g. inject [`NoopSleeper`] or a
    /// recording sleeper in tests).
    pub fn with_sleeper<S2: Sleeper>(self, sleeper: S2) -> ZellijMcpServer<R, C, I, A, S2> {
        ZellijMcpServer {
            config: self.config,
            runner: self.runner,
            clock_ms: self.clock_ms,
            id_factory: self.id_factory,
            audit: self.audit,
            sleeper,
            client_supports_elicitation: self.client_supports_elicitation,
            next_elicitation_id: self.next_elicitation_id,
        }
    }

    pub fn config(&self) -> &McpConfig {
        &self.config
    }

    pub fn client_supports_elicitation(&self) -> bool {
        self.client_supports_elicitation.get()
    }

    fn timestamp_now(&self) -> String {
        format_utc_rfc3339((self.clock_ms)())
    }

    fn resolve_session(&self, arguments: &Map<String, Value>) -> Result<Option<SessionName>, String> {
        match arguments.get("session") {
            None | Some(Value::Null) => Ok(self.config.session.clone()),
            Some(Value::String(raw)) => SessionName::parse(raw)
                .map(Some)
                .map_err(|e| e.to_string()),
            Some(_) => Err("Invalid string parameter 'session'.".to_string()),
        }
    }

    fn resolve_list_sessions_approval_session(
        &self,
        arguments: &Map<String, Value>,
    ) -> Result<Option<SessionName>, String> {
        match arguments.get("session") {
            None | Some(Value::Null) => Ok(self
                .config
                .approval_session
                .clone()
                .or_else(|| self.config.session.clone())),
            Some(Value::String(raw)) => SessionName::parse(raw)
                .map(Some)
                .map_err(|e| e.to_string()),
            Some(_) => Err("Invalid string parameter 'session'.".to_string()),
        }
    }

    fn base_args_for(session: Option<&SessionName>) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(s) = session {
            args.push("--session".to_string());
            args.push(s.as_str().to_string());
        }
        args
    }

    fn request_plugin_approval(
        &self,
        session: Option<&SessionName>,
        request: &ValidatedApprovalRequest,
    ) -> PipeApprovalOutcome {
        let Ok(json_payload) = serde_json::to_string(&request.to_wire()) else {
            return PipeApprovalOutcome::Error("Failed to serialize approval request.".to_string());
        };

        let args = build_pipe_args(&self.config, session);

        // Transport JSON payload via stdin (NOT argv) to prevent /proc/<pid>/cmdline
        // secret leaks and ARG_MAX limits.
        let spec = CommandSpec {
            program: self.config.zellij_bin.as_str().to_string(),
            args,
            stdin: Some(format!("{json_payload}\n")),
            timeout: self.config.approval_timeout.as_duration(),
        };

        let out = match self.runner.run(&spec) {
            Err(RunnerError::TimedOut) => {
                let reason = format!(
                    "Timed out after {:.0}s waiting for user approval in Zellij.",
                    self.config.approval_timeout.as_secs_f64()
                );
                let decision = ApprovalDecision::Expired {
                    id: request.id().as_str().to_string(),
                    pane_id: request.decision_pane_id(),
                    reason: reason.clone(),
                };
                return PipeApprovalOutcome::TimedOut { decision, reason };
            }
            Err(RunnerError::Io(e)) => {
                return PipeApprovalOutcome::Error(format!("Failed to execute zellij pipe: {e}"));
            }
            Ok(out) => out,
        };

        // Check ambiguous multi-session output BEFORE inspecting exit_code or JSON:
        // Zellij 0.46.x exits 0 and prints the ANSI session list on stdout.
        if let AmbiguousSessionCheck::Ambiguous { has_active_main } =
            check_ambiguous_session(&out, session, ExpectedStdout::Json)
        {
            return PipeApprovalOutcome::AmbiguousSession { has_active_main };
        }

        if out.exit_code != Some(0) {
            return PipeApprovalOutcome::Error(format_zellij_failure(
                "zellij pipe",
                &out,
                session,
                ExpectedStdout::Json,
            ));
        }

        let trimmed = out.stdout.trim();
        let Some(last_line) = trimmed
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
        else {
            return PipeApprovalOutcome::Error(
                "zellij pipe returned empty output; ensure the approval plugin is running and granted ReadCliPipes permission."
                    .to_string(),
            );
        };

        match serde_json::from_str::<ApprovalDecision>(last_line) {
            Ok(decision) => {
                if decision.id() != request.id().as_str() {
                    return PipeApprovalOutcome::Error(format!(
                        "Mismatched decision id from approval plugin: expected '{}', got '{}'.",
                        request.id().as_str(),
                        SanitizedText::from_untrusted(decision.id())
                    ));
                }
                match &decision {
                    ApprovalDecision::Approved { mode, .. } => PipeApprovalOutcome::Approved {
                        mode: *mode,
                        decision,
                    },
                    ApprovalDecision::Rejected { reason, .. } => {
                        let reason = reason.clone();
                        PipeApprovalOutcome::Rejected { decision, reason }
                    }
                    ApprovalDecision::Expired { reason, .. } => {
                        let reason = reason.clone();
                        PipeApprovalOutcome::TimedOut { decision, reason }
                    }
                }
            }
            Err(err) => PipeApprovalOutcome::Error(format!(
                "Invalid JSON decision from approval plugin: {err} (received {} non-JSON byte(s) on stdout; raw output redacted).",
                trimmed.len()
            )),
        }
    }

    fn authorize_read_tool<E: ElicitationChannel>(
        &self,
        message: &str,
        elicitor: &mut E,
    ) -> ElicitationOutcome {
        if self.client_supports_elicitation.get() {
            let seq = self.next_elicitation_id.get();
            self.next_elicitation_id.set(seq.saturating_add(1));
            let req_id = format!("elicit-{seq}");
            elicitor.elicit(&req_id, message)
        } else if self.config.allow_without_elicitation {
            ElicitationOutcome::Approved
        } else {
            ElicitationOutcome::Denied(format!(
                "MCP client does not advertise 'elicitation' capability; read-only tools are blocked by default (fail-closed). Set {ALLOW_WITHOUT_ELICITATION_ENV}=true only if your MCP client provides its own tool-approval dialogs."
            ))
        }
    }

    fn authorize_read_action<E: ElicitationChannel>(
        &self,
        action: ReadAction,
        pipe_session: Option<&SessionName>,
        elicitation_message: &str,
        elicitor: &mut E,
    ) -> ReadAuthOutcome {
        match self.config.read_approval_mode {
            ReadApprovalMode::Zellij => {
                let req_id = (self.id_factory)();
                let now_ms = (self.clock_ms)();
                let expires_at =
                    now_ms.saturating_add(self.config.approval_timeout.as_millis_u64());
                let mut meta = ReadAuditMeta {
                    pipe_name: Some(self.config.pipe_name.as_str().to_string()),
                    request_id: Some(req_id.as_str().to_string()),
                    approval_session: pipe_session.map(|s| s.as_str().to_string()),
                };
                let is_list_sessions = matches!(action, ReadAction::ListSessions);
                let retry_action_is_list_sessions = should_retry_on_main(&action, true);
                let request = ValidatedApprovalRequest::new_read(
                    req_id,
                    action,
                    Some(SanitizedText::from_untrusted(SERVER_NAME)),
                    Some(expires_at),
                );
                let outcome = match self.request_plugin_approval(pipe_session, &request) {
                    PipeApprovalOutcome::AmbiguousSession { has_active_main }
                        if retry_action_is_list_sessions && has_active_main =>
                    {
                        match SessionName::parse("main") {
                            Ok(main_session) => {
                                meta.approval_session = Some(main_session.as_str().to_string());
                                self.request_plugin_approval(Some(&main_session), &request)
                            }
                            Err(_) => PipeApprovalOutcome::Error(format_list_sessions_ambiguous_hint()),
                        }
                    }
                    other @ (PipeApprovalOutcome::Approved { .. }
                    | PipeApprovalOutcome::Rejected { .. }
                    | PipeApprovalOutcome::TimedOut { .. }
                    | PipeApprovalOutcome::AmbiguousSession { .. }
                    | PipeApprovalOutcome::Error(_)) => other,
                };
                match outcome {
                    PipeApprovalOutcome::Approved { .. } => ReadAuthOutcome::Approved(meta),
                    PipeApprovalOutcome::Rejected { reason, .. } => ReadAuthOutcome::Rejected {
                        meta,
                        message: reason,
                    },
                    PipeApprovalOutcome::TimedOut { reason, .. } => ReadAuthOutcome::TimedOut {
                        meta,
                        message: reason,
                    },
                    PipeApprovalOutcome::AmbiguousSession { .. } => ReadAuthOutcome::Error {
                        meta,
                        message: if is_list_sessions {
                            format_list_sessions_ambiguous_hint()
                        } else {
                            format_pipe_ambiguous_hint()
                        },
                    },
                    PipeApprovalOutcome::Error(message) => ReadAuthOutcome::Error { meta, message },
                }
            }
            ReadApprovalMode::Elicitation => {
                match self.authorize_read_tool(elicitation_message, elicitor) {
                    ElicitationOutcome::Approved => {
                        ReadAuthOutcome::Approved(ReadAuditMeta::default())
                    }
                    ElicitationOutcome::Denied(message) => ReadAuthOutcome::Rejected {
                        meta: ReadAuditMeta::default(),
                        message,
                    },
                    ElicitationOutcome::Error(message) => ReadAuthOutcome::Error {
                        meta: ReadAuditMeta::default(),
                        message,
                    },
                }
            }
            ReadApprovalMode::Client => ReadAuthOutcome::Approved(ReadAuditMeta::default()),
        }
    }

    fn record_list_sessions(
        &self,
        meta: ReadAuditMeta,
        outcome: AuditOutcome,
        reason: Option<String>,
        byte_len: Option<usize>,
    ) {
        self.audit.record(&AuditEntry {
            timestamp: self.timestamp_now(),
            event: AuditEvent::ListSessions,
            session: None,
            approval_session: meta.approval_session,
            pipe_name: meta.pipe_name,
            request_id: meta.request_id,
            pane_id: None,
            press_enter: None,
            full: None,
            ansi: None,
            payload: None,
            outcome,
            reason,
            byte_len,
        });
    }

    fn tool_list_sessions<E: ElicitationChannel>(
        &self,
        arguments: &Map<String, Value>,
        elicitor: &mut E,
    ) -> Value {
        let pipe_session = match self.resolve_list_sessions_approval_session(arguments) {
            Ok(s) => s,
            Err(msg) => {
                self.record_list_sessions(
                    ReadAuditMeta::default(),
                    AuditOutcome::Error,
                    Some(msg.clone()),
                    None,
                );
                return tool_text(msg, true);
            }
        };
        let prompt = format_list_sessions_elicitation_message();
        let meta = match self.authorize_read_action(
            ReadAction::ListSessions,
            pipe_session.as_ref(),
            &prompt,
            elicitor,
        ) {
            ReadAuthOutcome::Approved(meta) => meta,
            ReadAuthOutcome::Rejected { meta, message } => {
                self.record_list_sessions(meta, AuditOutcome::Rejected, Some(message.clone()), None);
                return tool_text(message, true);
            }
            ReadAuthOutcome::TimedOut { meta, message } => {
                self.record_list_sessions(meta, AuditOutcome::TimedOut, Some(message.clone()), None);
                return tool_text(message, true);
            }
            ReadAuthOutcome::Error { meta, message } => {
                self.record_list_sessions(meta, AuditOutcome::Error, Some(message.clone()), None);
                return tool_text(message, true);
            }
        };

        let spec = CommandSpec {
            program: self.config.zellij_bin.as_str().to_string(),
            args: vec!["list-sessions".to_string(), "--no-formatting".to_string()],
            stdin: None,
            timeout: self.config.action_timeout.as_duration(),
        };

        let (outcome, reason, byte_len, resp) = match self.runner.run(&spec) {
            Err(RunnerError::TimedOut) => {
                let msg = "Timed out executing zellij list-sessions.".to_string();
                (AuditOutcome::TimedOut, Some(msg.clone()), None, tool_text(msg, true))
            }
            Err(RunnerError::Io(e)) => {
                let msg = format!("Failed to execute zellij list-sessions: {e}");
                (AuditOutcome::Error, Some(msg.clone()), None, tool_text(msg, true))
            }
            Ok(out) if out.exit_code != Some(0) => {
                let combined = format!("{}\n{}", out.stderr, out.stdout);
                if is_no_active_sessions_message(&combined) {
                    let body = "[]".to_string();
                    let len = body.len();
                    (AuditOutcome::Ok, None, Some(len), tool_text(body, false))
                } else {
                    let msg = format!(
                        "zellij list-sessions failed: {}",
                        format_failure_detail(&out)
                    );
                    (AuditOutcome::Error, Some(msg.clone()), None, tool_text(msg, true))
                }
            }
            Ok(out) => {
                let sessions = parse_sessions_output(&out.stdout);
                let body = serde_json::to_string(&sessions).unwrap_or_else(|_| "[]".to_string());
                let len = body.len();
                (AuditOutcome::Ok, None, Some(len), tool_text(body, false))
            }
        };

        self.record_list_sessions(meta, outcome, reason, byte_len);
        resp
    }

    fn record_list_panes(
        &self,
        session: Option<&SessionName>,
        meta: ReadAuditMeta,
        outcome: AuditOutcome,
        reason: Option<String>,
        byte_len: Option<usize>,
    ) {
        self.audit.record(&AuditEntry {
            timestamp: self.timestamp_now(),
            event: AuditEvent::ListPanes,
            session: session.map(|s| s.as_str().to_string()),
            approval_session: meta.approval_session,
            pipe_name: meta.pipe_name,
            request_id: meta.request_id,
            pane_id: None,
            press_enter: None,
            full: None,
            ansi: None,
            payload: None,
            outcome,
            reason,
            byte_len,
        });
    }

    fn tool_list_panes<E: ElicitationChannel>(
        &self,
        arguments: &Map<String, Value>,
        elicitor: &mut E,
    ) -> Value {
        let session = match self.resolve_session(arguments) {
            Ok(s) => s,
            Err(msg) => {
                self.record_list_panes(
                    None,
                    ReadAuditMeta::default(),
                    AuditOutcome::Error,
                    Some(msg.clone()),
                    None,
                );
                return tool_text(msg, true);
            }
        };

        let prompt = format_list_panes_elicitation_message(session.as_ref());
        let meta = match self.authorize_read_action(
            ReadAction::ListPanes {
                session: session.clone(),
            },
            session.as_ref(),
            &prompt,
            elicitor,
        ) {
            ReadAuthOutcome::Approved(meta) => meta,
            ReadAuthOutcome::Rejected { meta, message } => {
                self.record_list_panes(
                    session.as_ref(),
                    meta,
                    AuditOutcome::Rejected,
                    Some(message.clone()),
                    None,
                );
                return tool_text(message, true);
            }
            ReadAuthOutcome::TimedOut { meta, message } => {
                self.record_list_panes(
                    session.as_ref(),
                    meta,
                    AuditOutcome::TimedOut,
                    Some(message.clone()),
                    None,
                );
                return tool_text(message, true);
            }
            ReadAuthOutcome::Error { meta, message } => {
                self.record_list_panes(
                    session.as_ref(),
                    meta,
                    AuditOutcome::Error,
                    Some(message.clone()),
                    None,
                );
                return tool_text(message, true);
            }
        };

        let mut args = Self::base_args_for(session.as_ref());
        args.extend([
            "action".to_string(),
            "list-panes".to_string(),
            "--all".to_string(),
            "--json".to_string(),
        ]);
        let spec = CommandSpec {
            program: self.config.zellij_bin.as_str().to_string(),
            args,
            stdin: None,
            timeout: self.config.action_timeout.as_duration(),
        };
        let (outcome, reason, byte_len, resp) = match self.runner.run(&spec) {
            Err(RunnerError::TimedOut) => {
                let msg = "Timed out executing zellij list-panes.".to_string();
                (AuditOutcome::TimedOut, Some(msg.clone()), None, tool_text(msg, true))
            }
            Err(RunnerError::Io(e)) => {
                let msg = format!("Failed to execute zellij list-panes: {e}");
                (AuditOutcome::Error, Some(msg.clone()), None, tool_text(msg, true))
            }
            Ok(out) if out.exit_code != Some(0) => {
                let msg = format_zellij_failure(
                    "zellij action list-panes",
                    &out,
                    session.as_ref(),
                    ExpectedStdout::Json,
                );
                (AuditOutcome::Error, Some(msg.clone()), None, tool_text(msg, true))
            }
            Ok(out) => {
                if matches!(
                    check_ambiguous_session(&out, session.as_ref(), ExpectedStdout::Json),
                    AmbiguousSessionCheck::Ambiguous { .. }
                ) {
                    let msg = format_zellij_failure(
                        "zellij action list-panes",
                        &out,
                        session.as_ref(),
                        ExpectedStdout::Json,
                    );
                    (AuditOutcome::Error, Some(msg.clone()), None, tool_text(msg, true))
                } else {
                    let body = out.stdout.trim().to_string();
                    let len = body.len();
                    (AuditOutcome::Ok, None, Some(len), tool_text(body, false))
                }
            }
        };

        self.record_list_panes(session.as_ref(), meta, outcome, reason, byte_len);
        resp
    }

    fn record_read_pane(&self, record: ReadPaneAudit<'_>) {
        // Deliberately NEVER log raw pane screen dumps into the activity log.
        self.audit.record(&AuditEntry {
            timestamp: self.timestamp_now(),
            event: AuditEvent::ReadPane,
            session: record.session.map(|s| s.as_str().to_string()),
            approval_session: record.meta.approval_session,
            pipe_name: record.meta.pipe_name,
            request_id: record.meta.request_id,
            pane_id: record.pane_id,
            press_enter: None,
            full: record.scope.map(ReadScope::is_full),
            ansi: record.ansi.map(AnsiMode::preserve_ansi),
            payload: None,
            outcome: record.outcome,
            reason: record.reason,
            byte_len: record.byte_len,
        });
    }

    fn tool_read_pane<E: ElicitationChannel>(
        &self,
        arguments: &Map<String, Value>,
        elicitor: &mut E,
    ) -> Value {
        let session = match self.resolve_session(arguments) {
            Ok(s) => s,
            Err(msg) => {
                self.record_read_pane(ReadPaneAudit {
                    session: None,
                    meta: ReadAuditMeta::default(),
                    pane_id: None,
                    scope: None,
                    ansi: None,
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                return tool_text(msg, true);
            }
        };

        let Some(raw_pane) = arguments.get("pane_id").and_then(Value::as_str) else {
            let msg = "Missing or invalid string parameter 'pane_id'.".to_string();
            self.record_read_pane(ReadPaneAudit {
                session: session.as_ref(),
                meta: ReadAuditMeta::default(),
                pane_id: None,
                scope: None,
                ansi: None,
                outcome: AuditOutcome::Error,
                reason: Some(msg.clone()),
                byte_len: None,
            });
            return tool_text(msg, true);
        };
        let pane_id = match AnyPaneId::parse(raw_pane) {
            Ok(p) => p,
            Err(err) => {
                let msg = err.to_string();
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta: ReadAuditMeta::default(),
                    pane_id: Some(
                        SanitizedText::from_untrusted_bounded(raw_pane, MAX_ERROR_SNIPPET_CHARS)
                            .as_str()
                            .to_string(),
                    ),
                    scope: None,
                    ansi: None,
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                return tool_text(msg, true);
            }
        };
        let canonical = pane_id.canonical();

        let scope = match arguments.get("full") {
            None | Some(Value::Null) => ReadScope::VisibleScreen,
            Some(Value::Bool(b)) => ReadScope::from_bool(*b),
            Some(_) => {
                let msg = "Invalid boolean parameter 'full'.".to_string();
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta: ReadAuditMeta::default(),
                    pane_id: Some(canonical),
                    scope: None,
                    ansi: None,
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                return tool_text(msg, true);
            }
        };
        let ansi = match arguments.get("ansi") {
            None | Some(Value::Null) => AnsiMode::Plain,
            Some(Value::Bool(b)) => AnsiMode::from_bool(*b),
            Some(_) => {
                let msg = "Invalid boolean parameter 'ansi'.".to_string();
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta: ReadAuditMeta::default(),
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: None,
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                return tool_text(msg, true);
            }
        };
        let options = ReadPaneOptions { scope, ansi };

        let prompt = format_read_pane_elicitation_message(session.as_ref(), pane_id, options);
        let meta = match self.authorize_read_action(
            ReadAction::ReadPane {
                session: session.clone(),
                pane_id,
                options,
            },
            session.as_ref(),
            &prompt,
            elicitor,
        ) {
            ReadAuthOutcome::Approved(meta) => meta,
            ReadAuthOutcome::Rejected { meta, message } => {
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::Rejected,
                    reason: Some(message.clone()),
                    byte_len: None,
                });
                return tool_text(message, true);
            }
            ReadAuthOutcome::TimedOut { meta, message } => {
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::TimedOut,
                    reason: Some(message.clone()),
                    byte_len: None,
                });
                return tool_text(message, true);
            }
            ReadAuthOutcome::Error { meta, message } => {
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::Error,
                    reason: Some(message.clone()),
                    byte_len: None,
                });
                return tool_text(message, true);
            }
        };

        let list_args = {
            let mut a = Self::base_args_for(session.as_ref());
            a.extend([
                "action".to_string(),
                "list-panes".to_string(),
                "--all".to_string(),
                "--json".to_string(),
            ]);
            a
        };
        let list_spec = CommandSpec {
            program: self.config.zellij_bin.as_str().to_string(),
            args: list_args,
            stdin: None,
            timeout: self.config.action_timeout.as_duration(),
        };
        let list_out = match self.runner.run(&list_spec) {
            Err(RunnerError::TimedOut) => {
                let msg = "Timed out verifying pane existence via list-panes.".to_string();
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::TimedOut,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                return tool_text(msg, true);
            }
            Err(RunnerError::Io(e)) => {
                let msg = format!("Failed to execute zellij list-panes: {e}");
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                return tool_text(msg, true);
            }
            Ok(out) if out.exit_code != Some(0) => {
                let msg = format_zellij_failure(
                    "zellij action list-panes",
                    &out,
                    session.as_ref(),
                    ExpectedStdout::Json,
                );
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                return tool_text(msg, true);
            }
            Ok(out) => {
                if matches!(
                    check_ambiguous_session(&out, session.as_ref(), ExpectedStdout::Json),
                    AmbiguousSessionCheck::Ambiguous { .. }
                ) {
                    let msg = format_zellij_failure(
                        "zellij action list-panes",
                        &out,
                        session.as_ref(),
                        ExpectedStdout::Json,
                    );
                    self.record_read_pane(ReadPaneAudit {
                        session: session.as_ref(),
                        meta,
                        pane_id: Some(canonical),
                        scope: Some(scope),
                        ansi: Some(ansi),
                        outcome: AuditOutcome::Error,
                        reason: Some(msg.clone()),
                        byte_len: None,
                    });
                    return tool_text(msg, true);
                }
                out
            }
        };
        match pane_exists_in_list_json(&list_out.stdout, pane_id) {
            Ok(true) => {}
            Ok(false) => {
                let msg = format!("Pane '{canonical}' not found in session.");
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                return tool_text(msg, true);
            }
            Err(err) => {
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::Error,
                    reason: Some(err.clone()),
                    byte_len: None,
                });
                return tool_text(err, true);
            }
        }

        let mut args = Self::base_args_for(session.as_ref());
        args.extend([
            "action".to_string(),
            "dump-screen".to_string(),
            "--pane-id".to_string(),
            canonical.clone(),
        ]);
        if options.scope.is_full() {
            args.push("--full".to_string());
        }
        if options.ansi.preserve_ansi() {
            args.push("--ansi".to_string());
        }

        let spec = CommandSpec {
            program: self.config.zellij_bin.as_str().to_string(),
            args,
            stdin: None,
            timeout: self.config.action_timeout.as_duration(),
        };

        match self.runner.run(&spec) {
            Err(RunnerError::TimedOut) => {
                let msg = "Timed out executing zellij dump-screen.".to_string();
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::TimedOut,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                tool_text(msg, true)
            }
            Err(RunnerError::Io(e)) => {
                let msg = format!("Failed to execute zellij dump-screen: {e}");
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                tool_text(msg, true)
            }
            Ok(out) if out.exit_code != Some(0) => {
                let msg = format_zellij_failure(
                    "zellij action dump-screen",
                    &out,
                    session.as_ref(),
                    ExpectedStdout::PaneText,
                );
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                    byte_len: None,
                });
                tool_text(msg, true)
            }
            Ok(out) => {
                if matches!(
                    check_ambiguous_session(&out, session.as_ref(), ExpectedStdout::PaneText),
                    AmbiguousSessionCheck::Ambiguous { .. }
                ) {
                    let msg = format_zellij_failure(
                        "zellij action dump-screen",
                        &out,
                        session.as_ref(),
                        ExpectedStdout::PaneText,
                    );
                    self.record_read_pane(ReadPaneAudit {
                        session: session.as_ref(),
                        meta,
                        pane_id: Some(canonical),
                        scope: Some(scope),
                        ansi: Some(ansi),
                        outcome: AuditOutcome::Error,
                        reason: Some(msg.clone()),
                        byte_len: None,
                    });
                    return tool_text(msg, true);
                }
                let byte_len = out.stdout.len();
                self.record_read_pane(ReadPaneAudit {
                    session: session.as_ref(),
                    meta,
                    pane_id: Some(canonical),
                    scope: Some(scope),
                    ansi: Some(ansi),
                    outcome: AuditOutcome::Ok,
                    reason: None,
                    byte_len: Some(byte_len),
                });
                tool_text(out.stdout, false)
            }
        }
    }

    fn record_send(&self, record: SendAudit<'_>) {
        let event = match record.mode {
            SendMode::Command => AuditEvent::SendCommand,
            SendMode::Text => AuditEvent::SendText,
        };
        self.audit.record(&AuditEntry {
            timestamp: self.timestamp_now(),
            event,
            session: record.session.map(|s| s.as_str().to_string()),
            approval_session: None,
            pipe_name: Some(self.config.pipe_name.as_str().to_string()),
            request_id: record.request_id,
            pane_id: record.pane_id,
            press_enter: Some(record.mode.press_enter()),
            full: None,
            ansi: None,
            payload: record.payload,
            outcome: record.outcome,
            reason: record.reason,
            byte_len: None,
        });
    }

    fn resolve_post_action_capture(
        &self,
        arguments: &Map<String, Value>,
    ) -> Result<PostActionCapture, String> {
        match arguments.get("wait_ms") {
            None | Some(Value::Null) => Ok(self.config.post_action_capture),
            Some(Value::Number(num)) => match num.as_u64() {
                Some(ms) => PostActionCapture::parse_delay_ms(ms).map_err(|e| e.to_string()),
                None => Err(ProtocolError::InvalidCaptureDelay(num.to_string()).to_string()),
            },
            Some(_) => Err(format!(
                "Invalid integer parameter 'wait_ms'. Expected an integer in 0..={MAX_POST_ACTION_DELAY_MS} (0 disables post-action screen capture)."
            )),
        }
    }

    fn capture_post_action_screen(
        &self,
        session: Option<&SessionName>,
        pane_id: TerminalPaneId,
        delay_ms: CaptureDelayMs,
        request_id: &str,
    ) -> PostActionObservation {
        self.sleeper.sleep(delay_ms.as_duration());

        let canonical = pane_id.canonical();
        let mut args = Self::base_args_for(session);
        args.extend([
            "action".to_string(),
            "dump-screen".to_string(),
            "--pane-id".to_string(),
            canonical.clone(),
        ]);

        let spec = CommandSpec {
            program: self.config.zellij_bin.as_str().to_string(),
            args,
            stdin: None,
            timeout: self.config.action_timeout.as_duration(),
        };

        let meta = ReadAuditMeta {
            pipe_name: Some(self.config.pipe_name.as_str().to_string()),
            request_id: Some(request_id.to_string()),
            approval_session: None,
        };

        match self.runner.run(&spec) {
            Err(RunnerError::TimedOut) => {
                let message = "Timed out executing zellij dump-screen.".to_string();
                self.record_read_pane(ReadPaneAudit {
                    session,
                    meta,
                    pane_id: Some(canonical.clone()),
                    scope: Some(ReadScope::VisibleScreen),
                    ansi: Some(AnsiMode::Plain),
                    outcome: AuditOutcome::TimedOut,
                    reason: Some(message.clone()),
                    byte_len: None,
                });
                PostActionObservation::Error {
                    pane_id: canonical,
                    message,
                }
            }
            Err(RunnerError::Io(e)) => {
                let message = format!("Failed to execute zellij dump-screen: {e}");
                self.record_read_pane(ReadPaneAudit {
                    session,
                    meta,
                    pane_id: Some(canonical.clone()),
                    scope: Some(ReadScope::VisibleScreen),
                    ansi: Some(AnsiMode::Plain),
                    outcome: AuditOutcome::Error,
                    reason: Some(message.clone()),
                    byte_len: None,
                });
                PostActionObservation::Error {
                    pane_id: canonical,
                    message,
                }
            }
            Ok(out) if out.exit_code != Some(0) => {
                let message = format_zellij_failure(
                    "zellij action dump-screen",
                    &out,
                    session,
                    ExpectedStdout::PaneText,
                );
                self.record_read_pane(ReadPaneAudit {
                    session,
                    meta,
                    pane_id: Some(canonical.clone()),
                    scope: Some(ReadScope::VisibleScreen),
                    ansi: Some(AnsiMode::Plain),
                    outcome: AuditOutcome::Error,
                    reason: Some(message.clone()),
                    byte_len: None,
                });
                PostActionObservation::Error {
                    pane_id: canonical,
                    message,
                }
            }
            Ok(out) => {
                if matches!(
                    check_ambiguous_session(&out, session, ExpectedStdout::PaneText),
                    AmbiguousSessionCheck::Ambiguous { .. }
                ) {
                    let message = format_zellij_failure(
                        "zellij action dump-screen",
                        &out,
                        session,
                        ExpectedStdout::PaneText,
                    );
                    self.record_read_pane(ReadPaneAudit {
                        session,
                        meta,
                        pane_id: Some(canonical.clone()),
                        scope: Some(ReadScope::VisibleScreen),
                        ansi: Some(AnsiMode::Plain),
                        outcome: AuditOutcome::Error,
                        reason: Some(message.clone()),
                        byte_len: None,
                    });
                    return PostActionObservation::Error {
                        pane_id: canonical,
                        message,
                    };
                }
                let byte_len = out.stdout.len();
                self.record_read_pane(ReadPaneAudit {
                    session,
                    meta,
                    pane_id: Some(canonical.clone()),
                    scope: Some(ReadScope::VisibleScreen),
                    ansi: Some(AnsiMode::Plain),
                    outcome: AuditOutcome::Ok,
                    reason: None,
                    byte_len: Some(byte_len),
                });
                PostActionObservation::Ok {
                    pane_id: canonical,
                    output: out.stdout,
                    byte_len,
                }
            }
        }
    }

    fn send_with_approval(&self, arguments: &Map<String, Value>, mode: SendMode) -> Value {
        let session = match self.resolve_session(arguments) {
            Ok(s) => s,
            Err(msg) => {
                self.record_send(SendAudit {
                    session: None,
                    mode,
                    request_id: None,
                    pane_id: None,
                    payload: None,
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                });
                return tool_text(msg, true);
            }
        };

        let text_key = match mode {
            SendMode::Command => "command",
            SendMode::Text => "text",
        };
        let Some(raw_pane) = arguments.get("pane_id").and_then(Value::as_str) else {
            let msg = "Missing or invalid string parameter 'pane_id'.".to_string();
            self.record_send(SendAudit {
                session: session.as_ref(),
                mode,
                request_id: None,
                pane_id: None,
                payload: None,
                outcome: AuditOutcome::Error,
                reason: Some(msg.clone()),
            });
            return tool_text(msg, true);
        };
        let Some(raw_text) = arguments.get(text_key).and_then(Value::as_str) else {
            let msg = format!("Missing or invalid string parameter '{text_key}'.");
            self.record_send(SendAudit {
                session: session.as_ref(),
                mode,
                request_id: None,
                pane_id: Some(
                    SanitizedText::from_untrusted_bounded(raw_pane, MAX_ERROR_SNIPPET_CHARS)
                        .as_str()
                        .to_string(),
                ),
                payload: None,
                outcome: AuditOutcome::Error,
                reason: Some(msg.clone()),
            });
            return tool_text(msg, true);
        };

        let pane_id = match TerminalPaneId::parse(raw_pane) {
            Ok(p) => p,
            Err(err) => {
                let msg = err.to_string();
                let logged_payload = BoundedPayload::new(raw_text.to_string())
                    .ok()
                    .map(|p| p.as_str().to_string());
                self.record_send(SendAudit {
                    session: session.as_ref(),
                    mode,
                    request_id: None,
                    pane_id: Some(
                        SanitizedText::from_untrusted_bounded(raw_pane, MAX_ERROR_SNIPPET_CHARS)
                            .as_str()
                            .to_string(),
                    ),
                    payload: logged_payload,
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                });
                return tool_text(msg, true);
            }
        };
        let payload = match BoundedPayload::new_non_empty(text_key, raw_text.to_string()) {
            Ok(p) => p,
            Err(err) => {
                let msg = err.to_string();
                self.record_send(SendAudit {
                    session: session.as_ref(),
                    mode,
                    request_id: None,
                    pane_id: Some(pane_id.canonical()),
                    payload: None,
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                });
                return tool_text(msg, true);
            }
        };

        let capture_after = match self.resolve_post_action_capture(arguments) {
            Ok(policy) => policy,
            Err(msg) => {
                self.record_send(SendAudit {
                    session: session.as_ref(),
                    mode,
                    request_id: None,
                    pane_id: Some(pane_id.canonical()),
                    payload: Some(payload.as_str().to_string()),
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                });
                return tool_text(msg, true);
            }
        };

        let req_id = (self.id_factory)();
        let now_ms = (self.clock_ms)();
        let expires_at = now_ms.saturating_add(self.config.approval_timeout.as_millis_u64());
        let logged_payload = Some(payload.as_str().to_string());
        let logged_req_id = Some(req_id.as_str().to_string());
        let logged_pane = Some(pane_id.canonical());

        let request = ValidatedApprovalRequest::new(
            req_id.clone(),
            pane_id,
            payload,
            mode,
            capture_after,
            Some(SanitizedText::from_untrusted(SERVER_NAME)),
            Some(expires_at),
        );

        match self.request_plugin_approval(session.as_ref(), &request) {
            PipeApprovalOutcome::Approved {
                decision,
                mode: approved_mode,
            } => {
                let outcome = match approved_mode {
                    ApprovalModeUsed::Manual => AuditOutcome::ApprovedManual,
                    ApprovalModeUsed::Auto => AuditOutcome::ApprovedAuto,
                    ApprovalModeUsed::Session => {
                        let msg =
                            "Unexpected session-grant approval mode for write request.".to_string();
                        self.record_send(SendAudit {
                            session: session.as_ref(),
                            mode,
                            request_id: logged_req_id,
                            pane_id: logged_pane,
                            payload: logged_payload,
                            outcome: AuditOutcome::Error,
                            reason: Some(msg.clone()),
                        });
                        return tool_text(msg, true);
                    }
                };
                self.record_send(SendAudit {
                    session: session.as_ref(),
                    mode,
                    request_id: logged_req_id,
                    pane_id: logged_pane,
                    payload: logged_payload,
                    outcome,
                    reason: None,
                });
                let observation = match capture_after {
                    PostActionCapture::Disabled => PostActionObservation::Skipped,
                    PostActionCapture::AfterDelay { delay_ms } => self.capture_post_action_screen(
                        session.as_ref(),
                        pane_id,
                        delay_ms,
                        req_id.as_str(),
                    ),
                };
                let envelope = ActionResponse {
                    decision,
                    observation,
                };
                let body = serde_json::to_string(&envelope).unwrap_or_default();
                tool_text(body, false)
            }
            PipeApprovalOutcome::Rejected { decision, reason } => {
                self.record_send(SendAudit {
                    session: session.as_ref(),
                    mode,
                    request_id: logged_req_id,
                    pane_id: logged_pane,
                    payload: logged_payload,
                    outcome: AuditOutcome::Rejected,
                    reason: Some(reason),
                });
                let envelope = ActionResponse {
                    decision,
                    observation: PostActionObservation::Skipped,
                };
                let body = serde_json::to_string(&envelope).unwrap_or_default();
                tool_text(body, false)
            }
            PipeApprovalOutcome::TimedOut { decision, reason } => {
                self.record_send(SendAudit {
                    session: session.as_ref(),
                    mode,
                    request_id: logged_req_id,
                    pane_id: logged_pane,
                    payload: logged_payload,
                    outcome: AuditOutcome::TimedOut,
                    reason: Some(reason),
                });
                let envelope = ActionResponse {
                    decision,
                    observation: PostActionObservation::Skipped,
                };
                let body = serde_json::to_string(&envelope).unwrap_or_default();
                tool_text(body, true)
            }
            PipeApprovalOutcome::AmbiguousSession { .. } => {
                let msg = format_pipe_ambiguous_hint();
                self.record_send(SendAudit {
                    session: session.as_ref(),
                    mode,
                    request_id: logged_req_id,
                    pane_id: logged_pane,
                    payload: logged_payload,
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                });
                tool_text(msg, true)
            }
            PipeApprovalOutcome::Error(msg) => {
                self.record_send(SendAudit {
                    session: session.as_ref(),
                    mode,
                    request_id: logged_req_id,
                    pane_id: logged_pane,
                    payload: logged_payload,
                    outcome: AuditOutcome::Error,
                    reason: Some(msg.clone()),
                });
                tool_text(msg, true)
            }
        }
    }

    /// Invoke one of the registered MCP tools using an explicit [`ElicitationChannel`].
    pub fn call_tool_with_elicitor<E: ElicitationChannel>(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
        elicitor: &mut E,
    ) -> Result<Value, String> {
        match name {
            "list_sessions" => Ok(self.tool_list_sessions(arguments, elicitor)),
            "list_panes" => Ok(self.tool_list_panes(arguments, elicitor)),
            "read_pane" => Ok(self.tool_read_pane(arguments, elicitor)),
            "send_command" => Ok(self.send_with_approval(arguments, SendMode::Command)),
            "send_text" => Ok(self.send_with_approval(arguments, SendMode::Text)),
            _ => Err(format!("Unknown tool: {name}")),
        }
    }

    /// Invoke one of the registered MCP tools without an interactive elicitation stream.
    pub fn call_tool(&self, name: &str, arguments: &Map<String, Value>) -> Result<Value, String> {
        self.call_tool_with_elicitor(name, arguments, &mut UnavailableElicitationChannel)
    }

    /// Handle a single parsed JSON-RPC 2.0 message object with an elicitation channel.
    /// Returns `None` for notifications (messages with no non-null `id`).
    pub fn handle_message_with_elicitor<E: ElicitationChannel>(
        &self,
        message: Value,
        elicitor: &mut E,
    ) -> Option<Value> {
        let Some(obj) = message.as_object() else {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: expected JSON object",
            ));
        };

        let msg_id = match obj.get("id") {
            None | Some(Value::Null) => return None,
            Some(id) => id.clone(),
        };

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(rpc_error(
                msg_id,
                -32600,
                "Invalid Request: missing string 'method'",
            ));
        };

        match method {
            "initialize" => {
                let params = obj.get("params").and_then(Value::as_object);
                let requested = params
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str);
                let negotiated = negotiate_protocol_version(requested);
                self.client_supports_elicitation
                    .set(client_advertises_elicitation(params));
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": {"tools": {}},
                        "serverInfo": {
                            "name": SERVER_NAME,
                            "version": SERVER_VERSION
                        }
                    }
                }))
            }
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {}
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": tool_definitions()
                }
            })),
            "tools/call" => {
                let Some(params) = obj.get("params").and_then(Value::as_object) else {
                    return Some(rpc_error(
                        msg_id,
                        -32602,
                        "Invalid params: expected JSON object",
                    ));
                };
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return Some(rpc_error(msg_id, -32602, "Missing string tool 'name'"));
                };
                let empty_args = Map::new();
                let args = match params.get("arguments") {
                    None | Some(Value::Null) => &empty_args,
                    Some(Value::Object(map)) => map,
                    Some(_) => {
                        return Some(rpc_error(
                            msg_id,
                            -32602,
                            "Invalid params: 'arguments' must be a JSON object",
                        ));
                    }
                };
                match self.call_tool_with_elicitor(tool_name, args, elicitor) {
                    Ok(result) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": result
                    })),
                    Err(msg) => Some(rpc_error(msg_id, -32602, msg)),
                }
            }
            other => Some(rpc_error(
                msg_id,
                -32601,
                format!("Method not found: {other}"),
            )),
        }
    }

    /// Handle a single parsed JSON-RPC 2.0 message object without an elicitation stream.
    pub fn handle_message(&self, message: Value) -> Option<Value> {
        self.handle_message_with_elicitor(message, &mut UnavailableElicitationChannel)
    }
}

enum BoundedLine {
    Eof,
    Line(String),
    TooLong,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut exceeded = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if exceeded {
                return Ok(BoundedLine::TooLong);
            }
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line(
                String::from_utf8_lossy(&buf).into_owned(),
            ));
        }

        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take_len = newline_pos.map_or(available.len(), |pos| pos + 1);

        if !exceeded {
            if buf.len() + take_len > max_bytes {
                exceeded = true;
                buf.clear();
            } else if let Some(slice) = available.get(..take_len) {
                buf.extend_from_slice(slice);
            }
        }
        reader.consume(take_len);

        if newline_pos.is_some() {
            if exceeded {
                return Ok(BoundedLine::TooLong);
            }
            return Ok(BoundedLine::Line(
                String::from_utf8_lossy(&buf).into_owned(),
            ));
        }
    }
}

struct StdioElicitationChannel<'a, Rd, Wr> {
    reader: &'a mut Rd,
    writer: &'a mut Wr,
    max_line_bytes: usize,
}

impl<Rd: BufRead, Wr: Write> ElicitationChannel for StdioElicitationChannel<'_, Rd, Wr> {
    fn elicit(&mut self, request_id: &str, message: &str) -> ElicitationOutcome {
        let req = build_elicitation_request(request_id, message);
        if let Err(err) = writeln!(self.writer, "{req}").and_then(|()| self.writer.flush()) {
            return ElicitationOutcome::Error(format!(
                "Failed to write elicitation/create request: {err}"
            ));
        }

        loop {
            let line = match read_bounded_line(self.reader, self.max_line_bytes) {
                Ok(BoundedLine::Eof) => {
                    return ElicitationOutcome::Error(
                        "MCP client closed stdin (EOF) while waiting for elicitation response."
                            .to_string(),
                    );
                }
                Ok(BoundedLine::TooLong) => {
                    return ElicitationOutcome::Error(format!(
                        "Elicitation response exceeded maximum line size ({} bytes).",
                        self.max_line_bytes
                    ));
                }
                Ok(BoundedLine::Line(l)) => l,
                Err(err) => {
                    return ElicitationOutcome::Error(format!(
                        "Failed to read elicitation response: {err}"
                    ));
                }
            };

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let val = match serde_json::from_str::<Value>(trimmed) {
                Ok(v) => v,
                Err(err) => {
                    return ElicitationOutcome::Error(format!(
                        "Malformed JSON elicitation response: {err}"
                    ));
                }
            };

            // Handle interleaved client notifications and requests without desyncing stdin.
            if let Some(obj) = val.as_object() {
                if let Some(method) = obj.get("method").and_then(Value::as_str) {
                    match obj.get("id") {
                        None | Some(Value::Null) => {
                            if method == "notifications/cancelled" {
                                return ElicitationOutcome::Denied(
                                    "Elicitation cancelled by client notification.".to_string(),
                                );
                            }
                            continue;
                        }
                        Some(client_req_id) => {
                            let inline_reply = if method == "ping" {
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": client_req_id,
                                    "result": {}
                                })
                            } else {
                                rpc_error(
                                    client_req_id.clone(),
                                    -32000,
                                    format!(
                                        "Server busy awaiting elicitation response for '{request_id}'; concurrent '{method}' request rejected."
                                    ),
                                )
                            };
                            if let Err(err) = writeln!(self.writer, "{inline_reply}")
                                .and_then(|()| self.writer.flush())
                            {
                                return ElicitationOutcome::Error(format!(
                                    "Failed to write interleaved response during elicitation: {err}"
                                ));
                            }
                            continue;
                        }
                    }
                }
            }

            return parse_elicitation_response(&val, request_id);
        }
    }
}

/// Serve newline-delimited JSON-RPC 2.0 requests from `reader` and write responses to `writer`.
pub fn serve_stdio<Rd, Wr, R, C, I, A, S>(
    mut reader: Rd,
    mut writer: Wr,
    server: &ZellijMcpServer<R, C, I, A, S>,
) -> std::io::Result<()>
where
    Rd: BufRead,
    Wr: Write,
    R: ZellijRunner,
    C: Fn() -> u64,
    I: Fn() -> RequestId,
    A: AuditSink,
    S: Sleeper,
{
    serve_stdio_with_limit(&mut reader, &mut writer, server, MAX_RPC_LINE_BYTES)
}

pub fn serve_stdio_with_limit<Rd, Wr, R, C, I, A, S>(
    reader: &mut Rd,
    writer: &mut Wr,
    server: &ZellijMcpServer<R, C, I, A, S>,
    max_line_bytes: usize,
) -> std::io::Result<()>
where
    Rd: BufRead,
    Wr: Write,
    R: ZellijRunner,
    C: Fn() -> u64,
    I: Fn() -> RequestId,
    A: AuditSink,
    S: Sleeper,
{
    loop {
        let line = match read_bounded_line(reader, max_line_bytes)? {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                let err = rpc_error(
                    Value::Null,
                    -32600,
                    format!("Invalid Request: line exceeds {max_line_bytes} bytes"),
                );
                writeln!(writer, "{err}")?;
                writer.flush()?;
                continue;
            }
            BoundedLine::Line(l) => l,
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(val) => {
                let mut channel = StdioElicitationChannel {
                    reader: &mut *reader,
                    writer: &mut *writer,
                    max_line_bytes,
                };
                server.handle_message_with_elicitor(val, &mut channel)
            }
            Err(err) => Some(rpc_error(Value::Null, -32700, format!("Parse error: {err}"))),
        };

        if let Some(resp) = response {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{WireApprovalRequest, WireReadRequest, WireWriteRequest, DEFAULT_MAX_PAYLOAD_BYTES};
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};
    use std::io::Cursor;

    struct FakeRunner {
        responses: RefCell<VecDeque<Result<CommandOutput, RunnerError>>>,
        calls: RefCell<Vec<CommandSpec>>,
    }

    impl FakeRunner {
        fn new(responses: Vec<Result<CommandOutput, RunnerError>>) -> Self {
            Self {
                responses: RefCell::new(responses.into()),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<CommandSpec> {
            self.calls.borrow().clone()
        }
    }

    impl ZellijRunner for FakeRunner {
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, RunnerError> {
            self.calls.borrow_mut().push(spec.clone());
            self.responses
                .borrow_mut()
                .pop_front()
                .expect("unexpected runner invocation")
        }
    }

    fn ok_out(stdout: &str) -> Result<CommandOutput, RunnerError> {
        Ok(CommandOutput {
            exit_code: Some(0),
            stdout: stdout.to_string(),
            stderr: String::new(),
        })
    }

    fn fail_out(code: Option<i32>, stdout: &str, stderr: &str) -> Result<CommandOutput, RunnerError> {
        Ok(CommandOutput {
            exit_code: code,
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
        })
    }

    fn test_config() -> McpConfig {
        McpConfig::new(
            CliArgValue::parse("bin", "zellij").unwrap(),
            Some(SessionName::parse("work").unwrap()),
            Some(CliArgValue::parse("url", "file:/opt/plugin.wasm").unwrap()),
            None,
            PipeName::parse("yamcp").unwrap(),
            PositiveTimeoutSecs::parse(45.0).unwrap(),
            PositiveTimeoutSecs::parse(15.0).unwrap(),
        )
        .with_read_approval_mode(ReadApprovalMode::Client)
    }

    fn test_config_strict() -> McpConfig {
        McpConfig::new(
            CliArgValue::parse("bin", "zellij").unwrap(),
            Some(SessionName::parse("work").unwrap()),
            Some(CliArgValue::parse("url", "file:/opt/plugin.wasm").unwrap()),
            None,
            PipeName::parse("yamcp").unwrap(),
            PositiveTimeoutSecs::parse(45.0).unwrap(),
            PositiveTimeoutSecs::parse(15.0).unwrap(),
        )
        .with_read_approval_mode(ReadApprovalMode::Elicitation)
    }

    #[derive(Default)]
    struct RecordingSleeper {
        durations: RefCell<Vec<Duration>>,
    }

    impl RecordingSleeper {
        fn durations(&self) -> Vec<Duration> {
            self.durations.borrow().clone()
        }
    }

    impl Sleeper for RecordingSleeper {
        fn sleep(&self, duration: Duration) {
            self.durations.borrow_mut().push(duration);
        }
    }

    fn make_server(
        cfg: McpConfig,
        responses: Vec<Result<CommandOutput, RunnerError>>,
    ) -> ZellijMcpServer<FakeRunner, impl Fn() -> u64, impl Fn() -> RequestId, NoopAuditSink, NoopSleeper>
    {
        ZellijMcpServer::new(
            cfg,
            FakeRunner::new(responses),
            || 1_000_000,
            || RequestId::parse("req-abc").unwrap(),
        )
        .with_sleeper(NoopSleeper)
    }

    fn approved_json(id: &str, pane_id: &str, mode: &str) -> String {
        json!({"status": "approved", "id": id, "pane_id": pane_id, "mode": mode}).to_string()
    }

    fn rejected_json(id: &str, pane_id: &str, reason: &str) -> String {
        json!({"status": "rejected", "id": id, "pane_id": pane_id, "reason": reason}).to_string()
    }

    fn expired_json(id: &str, pane_id: &str, reason: &str) -> String {
        json!({"status": "expired", "id": id, "pane_id": pane_id, "reason": reason}).to_string()
    }

    #[test]
    fn config_from_lookup_defaults_overrides_and_errors() {
        // Defaults when env is empty
        let empty = McpConfig::from_lookup(|_| None).unwrap();
        assert_eq!(empty.zellij_bin(), "zellij");
        assert!(empty.session().is_none());
        assert!(empty.plugin_url().is_none());
        assert!(empty.plugin_configuration().is_none());
        assert_eq!(empty.pipe_name().as_str(), "yamcp");
        assert_eq!(empty.approval_timeout().as_secs_f64(), 120.0);
        assert_eq!(empty.action_timeout().as_secs_f64(), 15.0);
        assert_eq!(empty.read_approval_mode(), ReadApprovalMode::Zellij);
        assert!(!empty.allow_without_elicitation());
        assert_eq!(
            empty.post_action_capture(),
            PostActionCapture::default_after_delay()
        );

        // All env vars populated
        let mut env = HashMap::new();
        env.insert("ZELLIJ_BIN", "/usr/bin/zellij");
        env.insert("ZELLIJ_SESSION", "demo-1");
        env.insert("ZELLIJ_PLUGIN_URL", "file:/tmp/p.wasm");
        env.insert("ZELLIJ_PLUGIN_CONFIGURATION", "pipe_name=custom,auto_approve=true");
        env.insert("ZELLIJ_PIPE_NAME", "custom");
        env.insert("ZELLIJ_APPROVAL_TIMEOUT", "30");
        env.insert("ZELLIJ_READ_APPROVAL", " Elicitation ");
        env.insert("ZELLIJ_ALLOW_WITHOUT_ELICITATION", "true");
        env.insert("ZELLIJ_ACTION_READ_DELAY_MS", "750");
        let full = McpConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(full.zellij_bin(), "/usr/bin/zellij");
        assert_eq!(full.session().unwrap().as_str(), "demo-1");
        assert_eq!(full.plugin_url().unwrap().as_str(), "file:/tmp/p.wasm");
        assert_eq!(
            full.plugin_configuration().unwrap().as_str(),
            "pipe_name=custom,auto_approve=true"
        );
        assert_eq!(full.pipe_name().as_str(), "custom");
        assert_eq!(full.approval_timeout().as_secs_f64(), 30.0);
        assert_eq!(full.read_approval_mode(), ReadApprovalMode::Elicitation);
        assert!(full.allow_without_elicitation());
        assert_eq!(
            full.post_action_capture(),
            PostActionCapture::AfterDelay {
                delay_ms: CaptureDelayMs::new(750).unwrap()
            }
        );

        // ZELLIJ_ACTION_READ_DELAY_MS=0 disables post-action capture
        let dis_cap =
            McpConfig::from_lookup(|k| (k == POST_ACTION_DELAY_ENV).then(|| "0".into())).unwrap();
        assert_eq!(dis_cap.post_action_capture(), PostActionCapture::Disabled);

        // Client mode and explicit zellij mode
        let cli_cfg =
            McpConfig::from_lookup(|k| (k == READ_APPROVAL_MODE_ENV).then(|| "CLIENT".into()))
                .unwrap();
        assert_eq!(cli_cfg.read_approval_mode(), ReadApprovalMode::Client);
        let zj_cfg =
            McpConfig::from_lookup(|k| (k == READ_APPROVAL_MODE_ENV).then(|| "zellij".into()))
                .unwrap();
        assert_eq!(zj_cfg.read_approval_mode(), ReadApprovalMode::Zellij);

        // Blank env values fall back cleanly (ZELLIJ_READ_APPROVAL defaults to Zellij, delay defaults to 250ms)
        let blank = McpConfig::from_lookup(|_| Some("   ".into())).unwrap();
        assert_eq!(blank.zellij_bin(), "zellij");
        assert!(blank.session().is_none());
        assert_eq!(blank.read_approval_mode(), ReadApprovalMode::Zellij);
        assert!(!blank.allow_without_elicitation());
        assert_eq!(
            blank.post_action_capture(),
            PostActionCapture::default_after_delay()
        );

        // Invalid timeout / pipe_name / session / bin / plugin_url / plugin_configuration / read_approval / delay rejected
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_APPROVAL_TIMEOUT").then(|| "0".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_APPROVAL_TIMEOUT").then(|| "NaN".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_APPROVAL_TIMEOUT").then(|| "inf".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_PIPE_NAME").then(|| "-bad".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_SESSION").then(|| "-bad".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_BIN").then(|| "-bad".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_PLUGIN_URL").then(|| "--inject".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_PLUGIN_CONFIGURATION").then(|| "a\nb".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == READ_APPROVAL_MODE_ENV).then(|| "bogus".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == POST_ACTION_DELAY_ENV).then(|| "5001".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == POST_ACTION_DELAY_ENV).then(|| "-1".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == POST_ACTION_DELAY_ENV).then(|| "abc".into())).is_err());
    }

    #[test]
    fn jsonrpc_methods_annotations_and_error_paths_mcdc() {
        let srv = make_server(test_config(), vec![]);
        assert_eq!(srv.config().pipe_name().as_str(), "yamcp");

        // Non-object JSON -> -32600
        let non_obj = srv.handle_message(json!([1, 2])).unwrap();
        assert_eq!(non_obj["error"]["code"], -32600);

        // Notifications (absent id or null id) -> None
        assert!(srv
            .handle_message(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .is_none());
        assert!(srv
            .handle_message(json!({"jsonrpc": "2.0", "id": null, "method": "ping"}))
            .is_none());

        // Missing or non-string method -> -32600
        assert_eq!(
            srv.handle_message(json!({"jsonrpc": "2.0", "id": 1})).unwrap()["error"]["code"],
            -32600
        );

        // initialize defaults to 2025-06-18
        let init = srv
            .handle_message(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
            .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], SERVER_NAME);
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert!(!srv.client_supports_elicitation());

        // ping
        let ping = srv
            .handle_message(json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
            .unwrap();
        assert_eq!(ping["result"], json!({}));

        // tools/list returns all 5 tools with exact annotations and session schema
        let list = srv
            .handle_message(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
            .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "list_sessions",
                "list_panes",
                "read_pane",
                "send_command",
                "send_text"
            ]
        );
        let ro_ann = json!({"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false});
        let rw_ann = json!({"readOnlyHint": false, "destructiveHint": true, "openWorldHint": false});
        assert_eq!(tools[0]["annotations"], ro_ann);
        assert_eq!(tools[1]["annotations"], ro_ann);
        assert_eq!(tools[2]["annotations"], ro_ann);
        assert_eq!(tools[3]["annotations"], rw_ann);
        assert_eq!(tools[4]["annotations"], rw_ann);
        for t in &tools[1..] {
            assert_eq!(t["inputSchema"]["properties"]["session"]["type"], "string");
        }
        for t in &tools[3..] {
            assert_eq!(t["inputSchema"]["properties"]["wait_ms"]["type"], "integer");
            assert_eq!(t["inputSchema"]["properties"]["wait_ms"]["minimum"], 0);
            assert_eq!(
                t["inputSchema"]["properties"]["wait_ms"]["maximum"],
                MAX_POST_ACTION_DELAY_MS
            );
            assert!(t["description"]
                .as_str()
                .unwrap()
                .contains("visible plain-text screen"));
        }

        // tools/call error branches: non-object params, missing name, non-object arguments, unknown tool
        assert_eq!(
            srv.handle_message(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": []}))
                .unwrap()["error"]["code"],
            -32602
        );
        assert_eq!(
            srv.handle_message(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {}}))
                .unwrap()["error"]["code"],
            -32602
        );
        for bad_args in [json!([]), json!("str"), json!(42), json!(true)] {
            let resp = srv
                .handle_message(json!({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "list_panes", "arguments": bad_args}
                }))
                .unwrap();
            assert_eq!(resp["error"]["code"], -32602);
        }
        assert_eq!(
            srv.handle_message(json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "nonexistent", "arguments": null}
            }))
            .unwrap()["error"]["code"],
            -32602
        );

        // Unknown method -> -32601
        assert_eq!(
            srv.handle_message(json!({"jsonrpc": "2.0", "id": 8, "method": "nope"}))
                .unwrap()["error"]["code"],
            -32601
        );
    }

    #[test]
    fn list_panes_success_and_all_failure_modes() {
        let srv = make_server(
            test_config(),
            vec![
                ok_out("[{\"id\":1}]\n"),
                Err(RunnerError::TimedOut),
                Err(RunnerError::Io("spawn failed".into())),
                fail_out(Some(1), "", "no session"),
                fail_out(Some(2), "stdout err", ""),
                fail_out(Some(3), "", ""),
                fail_out(None, "", ""),
            ],
        );

        let r1 = srv.call_tool("list_panes", &Map::new()).unwrap();
        assert_eq!(r1["isError"], false);
        assert_eq!(r1["content"][0]["text"], "[{\"id\":1}]");
        assert_eq!(
            srv.runner.calls()[0],
            CommandSpec {
                program: "zellij".into(),
                args: vec![
                    "--session".into(),
                    "work".into(),
                    "action".into(),
                    "list-panes".into(),
                    "--all".into(),
                    "--json".into(),
                ],
                stdin: None,
                timeout: Duration::from_secs(15),
            }
        );

        for expected in [
            "Timed out",
            "spawn failed",
            "no session",
            "stdout err",
            "exit code 3",
            "terminated by signal",
        ] {
            let r = srv.call_tool("list_panes", &Map::new()).unwrap();
            assert_eq!(r["isError"], true);
            assert!(
                r["content"][0]["text"].as_str().unwrap().contains(expected),
                "expected {expected:?} in {:?}",
                r["content"][0]["text"]
            );
        }
    }

    #[test]
    fn read_pane_validation_flags_and_errors() {
        let panes_json = r#"[{"id":3,"is_plugin":false},{"id":2,"is_plugin":true}]"#;
        let srv = make_server(
            test_config(),
            vec![
                // Valid terminal_3 (exists -> dump-screen)
                ok_out(panes_json),
                ok_out("screen\n"),
                // Valid plugin_2 (exists -> dump-screen)
                ok_out(panes_json),
                ok_out("plugin screen\n"),
                // Nonexistent terminal_999 (does NOT call dump-screen)
                ok_out(panes_json),
                // Type mismatch plugin_3 (id=3 exists as terminal, not plugin)
                ok_out(panes_json),
                // list-panes failures
                Err(RunnerError::TimedOut),
                Err(RunnerError::Io("list io".into())),
                fail_out(Some(1), "", "no session"),
                ok_out("not-json"),
                ok_out("{}"),
                // dump-screen failure modes (after list-panes succeeds)
                ok_out(panes_json),
                Err(RunnerError::TimedOut),
                ok_out(panes_json),
                Err(RunnerError::Io("io boom".into())),
                ok_out(panes_json),
                fail_out(Some(1), "", "pane missing"),
            ],
        );

        // Missing pane_id, invalid pane_id, invalid full, invalid ansi
        assert_eq!(srv.call_tool("read_pane", &Map::new()).unwrap()["isError"], true);
        let bad_id = json!({"pane_id": "terminal_١"}).as_object().unwrap().clone();
        assert_eq!(srv.call_tool("read_pane", &bad_id).unwrap()["isError"], true);
        let bad_full = json!({"pane_id": "1", "full": "yes"}).as_object().unwrap().clone();
        assert_eq!(srv.call_tool("read_pane", &bad_full).unwrap()["isError"], true);
        let bad_ansi = json!({"pane_id": "1", "ansi": 1}).as_object().unwrap().clone();
        assert_eq!(srv.call_tool("read_pane", &bad_ansi).unwrap()["isError"], true);

        // Valid bare id with full=true, ansi=true
        let args = json!({"pane_id": "3", "full": true, "ansi": true})
            .as_object()
            .unwrap()
            .clone();
        let res = srv.call_tool("read_pane", &args).unwrap();
        assert_eq!(res["isError"], false);
        assert_eq!(res["content"][0]["text"], "screen\n");
        assert_eq!(
            srv.runner.calls()[0].args,
            vec!["--session", "work", "action", "list-panes", "--all", "--json"]
        );
        assert_eq!(
            srv.runner.calls()[1].args,
            vec![
                "--session",
                "work",
                "action",
                "dump-screen",
                "--pane-id",
                "terminal_3",
                "--full",
                "--ansi",
            ]
        );

        // Valid plugin_2 id with default/null flags
        let p_args = json!({"pane_id": "plugin_2", "full": null, "ansi": null})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("read_pane", &p_args).unwrap()["isError"], false);
        assert_eq!(
            srv.runner.calls()[3].args,
            vec!["--session", "work", "action", "dump-screen", "--pane-id", "plugin_2"]
        );

        // Nonexistent terminal_999 returns error without calling dump-screen
        let missing_args = json!({"pane_id": "terminal_999"}).as_object().unwrap().clone();
        let missing_res = srv.call_tool("read_pane", &missing_args).unwrap();
        assert_eq!(missing_res["isError"], true);
        assert!(
            missing_res["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("terminal_999")
        );

        // Mismatched kind (plugin_3 when id=3 is terminal) returns error
        let mismatch_args = json!({"pane_id": "plugin_3"}).as_object().unwrap().clone();
        let mismatch_res = srv.call_tool("read_pane", &mismatch_args).unwrap();
        assert_eq!(mismatch_res["isError"], true);
        assert!(
            mismatch_res["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("plugin_3")
        );

        // list-panes failure modes (5) + dump-screen failure modes (3)
        for _ in 0..8 {
            let r = srv.call_tool("read_pane", &p_args).unwrap();
            assert_eq!(r["isError"], true);
        }
    }

    #[test]
    fn send_command_and_send_text_use_stdin_and_plugin_config() {
        let decision_str = approved_json("req-abc", "terminal_2", "manual");
        let srv = make_server(
            test_config(),
            vec![
                ok_out(&format!("{decision_str}\n")),
                ok_out("pytest passed\n"),
                ok_out(&format!("{}\n", rejected_json("req-abc", "terminal_1", "no"))),
            ],
        );

        let cmd_args = json!({"pane_id": "2", "command": "pytest -q"})
            .as_object()
            .unwrap()
            .clone();
        let res = srv.call_tool("send_command", &cmd_args).unwrap();
        assert_eq!(res["isError"], false);
        let env: ActionResponse =
            serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            env,
            ActionResponse {
                decision: ApprovalDecision::Approved {
                    id: "req-abc".into(),
                    pane_id: "terminal_2".into(),
                    mode: ApprovalModeUsed::Manual,
                },
                observation: PostActionObservation::Ok {
                    pane_id: "terminal_2".into(),
                    output: "pytest passed\n".into(),
                    byte_len: "pytest passed\n".len(),
                },
            }
        );

        // Verify payload is delivered via stdin, NOT argv, and --plugin-configuration is set
        let call = &srv.runner.calls()[0];
        assert_eq!(
            call.args,
            vec![
                "--session",
                "work",
                "pipe",
                "--name",
                "yamcp",
                "--plugin",
                "file:/opt/plugin.wasm",
                "--plugin-configuration",
                "pipe_name=yamcp",
            ]
        );
        let stdin_raw = call.stdin.as_deref().unwrap();
        assert!(stdin_raw.ends_with('\n'));
        let wire: WireWriteRequest = serde_json::from_str(stdin_raw.trim()).unwrap();
        assert_eq!(wire.id, "req-abc");
        assert_eq!(wire.pane_id, "terminal_2");
        assert_eq!(wire.text, "pytest -q");
        assert!(wire.press_enter);
        assert_eq!(wire.capture_after, PostActionCapture::default_after_delay());
        assert_eq!(wire.expires_at_epoch_ms, Some(1_045_000));

        // Verify post-action dump-screen invocation (no list-panes, plain visible screen)
        assert_eq!(
            srv.runner.calls()[1],
            CommandSpec {
                program: "zellij".into(),
                args: vec![
                    "--session".into(),
                    "work".into(),
                    "action".into(),
                    "dump-screen".into(),
                    "--pane-id".into(),
                    "terminal_2".into(),
                ],
                stdin: None,
                timeout: Duration::from_secs(15),
            }
        );

        // send_text rejected sets press_enter=false and skips dump-screen
        let txt_args = json!({"pane_id": "terminal_1", "text": "hello"})
            .as_object()
            .unwrap()
            .clone();
        let res2 = srv.call_tool("send_text", &txt_args).unwrap();
        assert_eq!(res2["isError"], false);
        let env2: ActionResponse =
            serde_json::from_str(res2["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(env2.observation, PostActionObservation::Skipped);
        assert!(!env2.decision.is_approved());
        assert_eq!(srv.runner.calls().len(), 3);
        let wire2: WireWriteRequest =
            serde_json::from_str(srv.runner.calls()[2].stdin.as_deref().unwrap().trim()).unwrap();
        assert!(!wire2.press_enter);
    }

    #[test]
    fn send_with_custom_plugin_cfg_and_without_plugin_url_or_session() {
        // Custom plugin_configuration
        let cfg1 = McpConfig::new(
            CliArgValue::parse("bin", "zellij").unwrap(),
            None,
            Some(CliArgValue::parse("url", "file:/p.wasm").unwrap()),
            Some(CliArgValue::parse("cfg", "pipe_name=custom,auto_approve=true").unwrap()),
            PipeName::parse("custom").unwrap(),
            PositiveTimeoutSecs::parse(10.0).unwrap(),
            PositiveTimeoutSecs::parse(15.0).unwrap(),
        );
        let srv1 = make_server(
            cfg1,
            vec![
                ok_out(&format!("{}\n", approved_json("req-abc", "terminal_1", "auto"))),
                ok_out("screen\n"),
            ],
        );
        let args = json!({"pane_id": "terminal_1", "command": "ls"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv1.call_tool("send_command", &args).unwrap()["isError"], false);
        assert_eq!(
            srv1.runner.calls()[0].args,
            vec![
                "pipe",
                "--name",
                "custom",
                "--plugin",
                "file:/p.wasm",
                "--plugin-configuration",
                "pipe_name=custom,auto_approve=true",
            ]
        );
        // No --session on post-action dump-screen when session is None
        assert_eq!(
            srv1.runner.calls()[1].args,
            vec!["action", "dump-screen", "--pane-id", "terminal_1"]
        );

        // No plugin_url omits --plugin and --plugin-configuration
        let cfg2 = McpConfig::from_lookup(|_| None).unwrap();
        let srv2 = make_server(
            cfg2,
            vec![
                ok_out(&format!("{}\n", approved_json("req-abc", "terminal_1", "manual"))),
                ok_out("screen\n"),
            ],
        );
        assert_eq!(srv2.call_tool("send_command", &args).unwrap()["isError"], false);
        assert_eq!(srv2.runner.calls()[0].args, vec!["pipe", "--name", "yamcp"]);
    }

    #[test]
    fn send_validation_and_runner_error_paths() {
        let srv = make_server(
            test_config(),
            vec![
                Err(RunnerError::TimedOut),
                ok_out(&format!(
                    "{}\n",
                    expired_json("req-abc", "terminal_1", "Request expired before approval.")
                )),
                Err(RunnerError::Io("not found".into())),
                fail_out(Some(1), "", "pipe error"),
                ok_out("   \n"),
                ok_out("not valid json\x1b[31m\n"),
                ok_out(&format!("{}\n", approved_json("req-other", "terminal_1", "manual"))),
            ],
        );

        // Input validation errors (never spawn zellij)
        assert_eq!(srv.call_tool("send_command", &Map::new()).unwrap()["isError"], true);
        let missing_cmd = json!({"pane_id": "1"}).as_object().unwrap().clone();
        assert_eq!(srv.call_tool("send_command", &missing_cmd).unwrap()["isError"], true);
        let plugin_target = json!({"pane_id": "plugin_4", "command": "ls"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("send_command", &plugin_target).unwrap()["isError"], true);
        let empty_text = json!({"pane_id": "1", "text": ""}).as_object().unwrap().clone();
        assert_eq!(srv.call_tool("send_text", &empty_text).unwrap()["isError"], true);
        let oversized = json!({"pane_id": "1", "command": "x".repeat(DEFAULT_MAX_PAYLOAD_BYTES + 1)})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("send_command", &oversized).unwrap()["isError"], true);
        for bad_wait in [
            json!(-1),
            json!(5001),
            json!(u64::MAX),
            json!(1.5),
            json!(100.0),
            json!("250"),
            json!("untrusted\u{202E}secret_injection"),
            json!(true),
            json!(false),
            json!([]),
            json!({}),
        ] {
            let args = json!({"pane_id": "1", "command": "ls", "wait_ms": bad_wait})
                .as_object()
                .unwrap()
                .clone();
            let err_res = srv.call_tool("send_command", &args).unwrap();
            assert_eq!(
                err_res["isError"], true,
                "expected invalid wait_ms error for {bad_wait}"
            );
            let err_text = err_res["content"][0]["text"].as_str().unwrap();
            assert!(
                !err_text.contains("secret_injection") && !err_text.contains('\u{202E}'),
                "invalid wait_ms error must not echo untrusted string/bidi: {err_text:?}"
            );
        }
        assert!(srv.runner.calls().is_empty());

        let valid = json!({"pane_id": "terminal_1", "command": "ls"})
            .as_object()
            .unwrap()
            .clone();

        // Client timeout -> ActionResponse { decision: Expired, observation: Skipped }, isError: true
        let t = srv.call_tool("send_command", &valid).unwrap();
        assert_eq!(t["isError"], true);
        let t_env: ActionResponse =
            serde_json::from_str(t["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(matches!(t_env.decision, ApprovalDecision::Expired { .. }));
        assert!(t_env.decision.reason().unwrap().contains("Timed out"));
        assert_eq!(t_env.observation, PostActionObservation::Skipped);

        // Plugin-returned Expired decision -> ActionResponse { decision: Expired, observation: Skipped }, isError: true
        let exp = srv.call_tool("send_command", &valid).unwrap();
        assert_eq!(exp["isError"], true);
        let exp_env: ActionResponse =
            serde_json::from_str(exp["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(matches!(exp_env.decision, ApprovalDecision::Expired { .. }));
        assert!(exp_env.decision.reason().unwrap().contains("expired"));
        assert_eq!(exp_env.observation, PostActionObservation::Skipped);

        // IO error, non-zero exit, empty output, invalid JSON decision, mismatched decision id
        for expected in [
            "not found",
            "pipe error",
            "empty output",
            "Invalid JSON decision",
            "Mismatched decision id",
        ] {
            let r = srv.call_tool("send_command", &valid).unwrap();
            assert_eq!(r["isError"], true);
            assert!(r["content"][0]["text"].as_str().unwrap().contains(expected));
        }
    }

    #[test]
    fn serve_stdio_handles_roundtrip_blank_parse_error_and_oversized_lines() {
        let srv = make_server(test_config(), vec![ok_out("[{\"id\":1}]\n")]);
        let input = [
            "",
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{not json"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_panes"}}"#,
        ]
        .join("\n")
            + "\n";

        let mut out = Vec::new();
        serve_stdio(Cursor::new(input), &mut out, &srv).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[1]["error"]["code"], -32700);
        assert_eq!(lines[2]["id"], 2);
        assert_eq!(lines[2]["result"]["isError"], false);

        // Oversized line (with and without trailing newline) + trailing line without newline
        let srv2 = make_server(test_config(), vec![]);
        let mut cursor = Cursor::new(format!(
            "{}\n{}\n{}",
            "x".repeat(64),
            r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#,
            "y".repeat(64)
        ));
        let mut out2 = Vec::new();
        serve_stdio_with_limit(&mut cursor, &mut out2, &srv2, 48).unwrap();
        let lines2: Vec<Value> = String::from_utf8(out2)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines2.len(), 3);
        assert_eq!(lines2[0]["error"]["code"], -32600);
        assert_eq!(lines2[1]["id"], 9);
        assert_eq!(lines2[2]["error"]["code"], -32600);

        // Valid single line without trailing newline
        let mut cursor3 = Cursor::new(r#"{"jsonrpc":"2.0","id":10,"method":"ping"}"#);
        let mut out3 = Vec::new();
        serve_stdio_with_limit(&mut cursor3, &mut out3, &srv2, 128).unwrap();
        let line3: Value = serde_json::from_str(std::str::from_utf8(&out3).unwrap().trim()).unwrap();
        assert_eq!(line3["id"], 10);

        // Multi-chunk read_bounded_line via small 16-byte BufReader (both valid & oversized)
        let chunked_input = format!(
            "{}\n{}\n",
            r#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#,
            "z".repeat(80)
        );
        let mut small_buf = std::io::BufReader::with_capacity(16, Cursor::new(chunked_input));
        let mut out4 = Vec::new();
        serve_stdio_with_limit(&mut small_buf, &mut out4, &srv2, 60).unwrap();
        let lines4: Vec<Value> = String::from_utf8(out4)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines4.len(), 2);
        assert_eq!(lines4[0]["id"], 11);
        assert_eq!(lines4[1]["error"]["code"], -32600);
    }

    #[derive(Default)]
    struct RecordingAuditSink {
        entries: RefCell<Vec<AuditEntry>>,
    }

    impl RecordingAuditSink {
        fn entries(&self) -> Vec<AuditEntry> {
            self.entries.borrow().clone()
        }
    }

    impl AuditSink for RecordingAuditSink {
        fn record(&self, entry: &AuditEntry) {
            self.entries.borrow_mut().push(entry.clone());
        }
    }

    #[test]
    fn mcp_server_records_audit_entries_without_leaking_read_pane_contents() {
        let sink = RecordingAuditSink::default();
        let list_json = r#"[{"id":1,"is_plugin":false}]"#;
        let secret_screen = "SUPER_SECRET_SCROLLBACK_TOKEN_XYZ\n";
        let srv = ZellijMcpServer::with_audit_sink(
            test_config(),
            FakeRunner::new(vec![
                // 1. list_panes ok
                ok_out(list_json),
                // 2. read_pane ok (list-panes + dump-screen)
                ok_out(list_json),
                ok_out(secret_screen),
                // 3. read_pane nonexistent pane (list-panes only)
                ok_out(list_json),
                // 4. send_command manual approve + post-action dump-screen
                ok_out(&approved_json("req-abc", "terminal_1", "manual")),
                ok_out(secret_screen),
                // 5. send_command auto approve + post-action dump-screen
                ok_out(&approved_json("req-abc", "terminal_1", "auto")),
                ok_out("auto screen\n"),
                // 6. send_command reject (no dump-screen)
                ok_out(&rejected_json("req-abc", "terminal_1", "user said no")),
                // 7. send_command timeout (no dump-screen)
                Err(RunnerError::TimedOut),
                // 8. send_text manual approve + post-action dump-screen
                ok_out(&approved_json("req-abc", "terminal_1", "manual")),
                ok_out("typed text\n"),
            ]),
            || 1_797_792_301_123, // 2026-12-20T18:45:01.123Z
            || RequestId::parse("req-abc").unwrap(),
            sink,
        )
        .with_sleeper(NoopSleeper);

        // 1. list_panes
        assert_eq!(srv.call_tool("list_panes", &Map::new()).unwrap()["isError"], false);

        // 2. read_pane ok
        let rp_args = json!({"pane_id": "1", "full": true, "ansi": false})
            .as_object()
            .unwrap()
            .clone();
        let rp = srv.call_tool("read_pane", &rp_args).unwrap();
        assert_eq!(rp["isError"], false);

        // 3. read_pane nonexistent pane
        let rp_miss = json!({"pane_id": "terminal_99"}).as_object().unwrap().clone();
        assert_eq!(srv.call_tool("read_pane", &rp_miss).unwrap()["isError"], true);

        // 4-7. send_command: manual, auto, reject, timeout
        let sc_args = json!({"pane_id": "terminal_1", "command": "echo hi"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("send_command", &sc_args).unwrap()["isError"], false);
        assert_eq!(srv.call_tool("send_command", &sc_args).unwrap()["isError"], false);
        assert_eq!(srv.call_tool("send_command", &sc_args).unwrap()["isError"], false);
        assert_eq!(srv.call_tool("send_command", &sc_args).unwrap()["isError"], true);

        // 8. send_text manual approve
        let st_args = json!({"pane_id": "terminal_1", "text": "raw input"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("send_text", &st_args).unwrap()["isError"], false);

        // 9. send_command invalid plugin target (validation error still logged)
        let bad_args = json!({"pane_id": "plugin_2", "command": "nope"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("send_command", &bad_args).unwrap()["isError"], true);

        let entries = srv.audit.entries();
        assert_eq!(entries.len(), 12);
        assert!(entries.iter().all(|e| e.timestamp == "2026-12-20T18:45:01.123Z"));
        assert!(entries.iter().all(|e| e.session.as_deref() == Some("work")));

        // Verify list_panes entry
        assert_eq!(entries[0].event, AuditEvent::ListPanes);
        assert_eq!(entries[0].outcome, AuditOutcome::Ok);
        assert_eq!(entries[0].byte_len, Some(list_json.len()));

        // Verify read_pane entry NEVER contains raw screen contents
        assert_eq!(entries[1].event, AuditEvent::ReadPane);
        assert_eq!(entries[1].pane_id.as_deref(), Some("terminal_1"));
        assert_eq!(entries[1].full, Some(true));
        assert_eq!(entries[1].ansi, Some(false));
        assert_eq!(entries[1].payload, None);
        assert_eq!(entries[1].byte_len, Some(secret_screen.len()));
        let serialized_rp = serde_json::to_string(&entries[1]).unwrap();
        assert!(!serialized_rp.contains("SUPER_SECRET_SCROLLBACK_TOKEN_XYZ"));

        // Verify read_pane nonexistent entry
        assert_eq!(entries[2].event, AuditEvent::ReadPane);
        assert_eq!(entries[2].outcome, AuditOutcome::Error);
        assert!(entries[2].reason.as_deref().unwrap().contains("not found"));

        // Verify send_command manual + post-action read_pane entry (never logs screen!)
        assert_eq!(entries[3].event, AuditEvent::SendCommand);
        assert_eq!(entries[3].outcome, AuditOutcome::ApprovedManual);
        assert_eq!(entries[3].payload.as_deref(), Some("echo hi"));
        assert_eq!(entries[3].press_enter, Some(true));
        assert_eq!(entries[3].request_id.as_deref(), Some("req-abc"));
        assert_eq!(entries[3].pipe_name.as_deref(), Some("yamcp"));

        assert_eq!(entries[4].event, AuditEvent::ReadPane);
        assert_eq!(entries[4].outcome, AuditOutcome::Ok);
        assert_eq!(entries[4].request_id.as_deref(), Some("req-abc"));
        assert_eq!(entries[4].pane_id.as_deref(), Some("terminal_1"));
        assert_eq!(entries[4].full, Some(false));
        assert_eq!(entries[4].ansi, Some(false));
        assert_eq!(entries[4].payload, None);
        assert_eq!(entries[4].byte_len, Some(secret_screen.len()));
        assert!(!serde_json::to_string(&entries[4])
            .unwrap()
            .contains("SUPER_SECRET_SCROLLBACK_TOKEN_XYZ"));

        // Verify auto-approve + post-action read_pane
        assert_eq!(entries[5].event, AuditEvent::SendCommand);
        assert_eq!(entries[5].outcome, AuditOutcome::ApprovedAuto);
        assert_eq!(entries[6].event, AuditEvent::ReadPane);
        assert_eq!(entries[6].outcome, AuditOutcome::Ok);

        // Verify reject and timeout (no ReadPane entries)
        assert_eq!(entries[7].outcome, AuditOutcome::Rejected);
        assert_eq!(entries[7].reason.as_deref(), Some("user said no"));
        assert_eq!(entries[8].outcome, AuditOutcome::TimedOut);

        // Verify send_text entry + post-action read_pane
        assert_eq!(entries[9].event, AuditEvent::SendText);
        assert_eq!(entries[9].press_enter, Some(false));
        assert_eq!(entries[9].payload.as_deref(), Some("raw input"));
        assert_eq!(entries[9].outcome, AuditOutcome::ApprovedManual);
        assert_eq!(entries[10].event, AuditEvent::ReadPane);
        assert_eq!(entries[10].outcome, AuditOutcome::Ok);

        // Verify validation error entry
        assert_eq!(entries[11].event, AuditEvent::SendCommand);
        assert_eq!(entries[11].outcome, AuditOutcome::Error);
        assert_eq!(entries[11].pane_id.as_deref(), Some("plugin_2"));
    }

    #[test]
    fn list_sessions_parsing_ansi_stripping_empty_and_errors_mcdc() {
        // strip_ansi_sequences: CSI, OSC (BEL & ST), stray ESC inside OSC, lone ESC, trailing ESC at EOF
        assert_eq!(
            strip_ansi_sequences("\x1b[32mwork\x1b[0m \x1b]0;title\x07\x1b]8;;url\x1b\\ok\x1bX"),
            "work ok\x1bX"
        );
        // Stray ESC (not ST) inside OSC continues scanning until BEL
        assert_eq!(
            strip_ansi_sequences("pre\x1b]0;a\x1bXstill\x07post"),
            "prepost"
        );
        // Trailing lone ESC at EOF preserved cleanly without panic
        assert_eq!(strip_ansi_sequences("abc\x1b"), "abc\x1b");
        // Unterminated CSI and OSC do not panic
        assert_eq!(strip_ansi_sequences("a\x1b[31"), "a");
        assert_eq!(strip_ansi_sequences("b\x1b]0;unterminated"), "b");

        // is_no_active_sessions_message MC/D: (T,T), (T,F), (F,T), (F,F)
        assert!(is_no_active_sessions_message("No active zellij sessions found."));
        assert!(!is_no_active_sessions_message("No active panes found."));
        assert!(!is_no_active_sessions_message("Multiple sessions found."));
        assert!(!is_no_active_sessions_message("unrelated error"));

        // parse_sessions_output: active, current, exited, spaced name, session name containing
        // ` [prod]` and `(exited)` (must remain active when `(EXITED` is NOT in metadata suffix!),
        // bare name, blank, ANSI, no-active msg, metadata-only line
        let raw = "\n\
            \x1b[32malpha\x1b[0m [Created 1m ago] (current)\n\
            boxen root [Created 5days ago] (EXITED - attach to resurrect)\n\
            app [prod] (exited) [Created 2m ago]\n\
            app [prod] [Created 2h ago] (EXITED - attach to resurrect)\n\
            custom [meta] (EXITED)\n\
            plain-session\n\
            No active zellij sessions found.\n\
             [Created 1s ago]\n";
        let parsed = parse_sessions_output(raw);
        assert_eq!(
            parsed,
            vec![
                SessionInfo {
                    name: "alpha".into(),
                    active: true,
                    raw: "alpha [Created 1m ago] (current)".into(),
                },
                SessionInfo {
                    name: "boxen root".into(),
                    active: false,
                    raw: "boxen root [Created 5days ago] (EXITED - attach to resurrect)".into(),
                },
                SessionInfo {
                    name: "app [prod] (exited)".into(),
                    active: true,
                    raw: "app [prod] (exited) [Created 2m ago]".into(),
                },
                SessionInfo {
                    name: "app [prod]".into(),
                    active: false,
                    raw: "app [prod] [Created 2h ago] (EXITED - attach to resurrect)".into(),
                },
                SessionInfo {
                    name: "custom".into(),
                    active: false,
                    raw: "custom [meta] (EXITED)".into(),
                },
                SessionInfo {
                    name: "plain-session".into(),
                    active: true,
                    raw: "plain-session".into(),
                },
            ]
        );

        let sink = RecordingAuditSink::default();
        let srv = ZellijMcpServer::with_audit_sink(
            test_config(),
            FakeRunner::new(vec![
                ok_out("work [Created 1m ago]\nold [Created 2h ago] (EXITED - attach to resurrect)\n"),
                ok_out(""),
                fail_out(Some(1), "", "No active zellij sessions found.\n"),
                fail_out(Some(1), "", "permission denied"),
                Err(RunnerError::TimedOut),
                Err(RunnerError::Io("not found".into())),
            ]),
            || 1_797_792_301_123,
            || RequestId::parse("req-abc").unwrap(),
            sink,
        );

        // 1. Active + exited sessions
        let r1 = srv.call_tool("list_sessions", &Map::new()).unwrap();
        assert_eq!(r1["isError"], false);
        let list: Vec<SessionInfo> =
            serde_json::from_str(r1["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].active);
        assert_eq!(list[0].name, "work");
        assert!(!list[1].active);
        assert_eq!(list[1].name, "old");
        assert_eq!(
            srv.runner.calls()[0].args,
            vec!["list-sessions", "--no-formatting"]
        );

        // 2. Empty stdout (exit 0) -> []
        let r2 = srv.call_tool("list_sessions", &Map::new()).unwrap();
        assert_eq!(r2["isError"], false);
        assert_eq!(r2["content"][0]["text"], "[]");

        // 3. Exit 1 with "No active zellij sessions found." -> [] (not an error)
        let r3 = srv.call_tool("list_sessions", &Map::new()).unwrap();
        assert_eq!(r3["isError"], false);
        assert_eq!(r3["content"][0]["text"], "[]");

        // 4. Non-zero real failure -> isError: true
        let r4 = srv.call_tool("list_sessions", &Map::new()).unwrap();
        assert_eq!(r4["isError"], true);
        assert!(r4["content"][0]["text"].as_str().unwrap().contains("permission denied"));

        // 5. Timeout -> isError: true
        let r5 = srv.call_tool("list_sessions", &Map::new()).unwrap();
        assert_eq!(r5["isError"], true);
        assert!(r5["content"][0]["text"].as_str().unwrap().contains("Timed out"));

        // 6. IO error -> isError: true
        let r6 = srv.call_tool("list_sessions", &Map::new()).unwrap();
        assert_eq!(r6["isError"], true);
        assert!(r6["content"][0]["text"].as_str().unwrap().contains("not found"));

        let entries = srv.audit.entries();
        assert_eq!(entries.len(), 6);
        assert!(entries.iter().all(|e| e.event == AuditEvent::ListSessions));
        assert_eq!(entries[0].outcome, AuditOutcome::Ok);
        assert_eq!(entries[1].outcome, AuditOutcome::Ok);
        assert_eq!(entries[2].outcome, AuditOutcome::Ok);
        assert_eq!(entries[3].outcome, AuditOutcome::Error);
        assert_eq!(entries[4].outcome, AuditOutcome::TimedOut);
        assert_eq!(entries[5].outcome, AuditOutcome::Error);
    }

    #[test]
    fn optional_session_param_override_precedence_and_ambiguous_session_hint_mcdc() {
        let panes_json = r#"[{"id":1,"is_plugin":false}]"#;

        // Direct MC/D on is_ambiguous_session_error:
        // isolate (contains("multiple"), contains("session")) = (T,T), (T,F), (F,T), (F,F)
        assert!(is_ambiguous_session_error("multiple active sessions"));
        assert!(!is_ambiguous_session_error("multiple errors occurred"));
        assert!(!is_ambiguous_session_error("session not found"));
        assert!(!is_ambiguous_session_error("unrelated error"));
        assert!(is_ambiguous_session_error("more than one session"));
        assert!(is_ambiguous_session_error("please specify a session"));
        assert!(is_ambiguous_session_error("please specify the session"));

        // Server configured with ZELLIJ_SESSION="work"
        let sink = RecordingAuditSink::default();
        let srv = ZellijMcpServer::with_audit_sink(
            test_config(),
            FakeRunner::new(vec![
                // Explicit session overrides ZELLIJ_SESSION on list_panes
                ok_out(panes_json),
                // Explicit session overrides ZELLIJ_SESSION on read_pane (list-panes + dump-screen)
                ok_out(panes_json),
                ok_out("hello"),
                // Explicit session overrides ZELLIJ_SESSION on send_command (pipe + dump-screen)
                ok_out(&approved_json("req-abc", "terminal_1", "manual")),
                ok_out("cmd screen"),
                // Null session falls back to ZELLIJ_SESSION="work" on send_text (pipe + dump-screen)
                ok_out(&approved_json("req-abc", "terminal_1", "manual")),
                ok_out("txt screen"),
                // Error WITH explicit session does NOT append ambiguous-session hint
                fail_out(Some(1), "", "There are multiple sessions running"),
            ]),
            || 1_797_792_301_123,
            || RequestId::parse("req-abc").unwrap(),
            sink,
        )
        .with_sleeper(NoopSleeper);

        let override_lp = json!({"session": "other-sess"}).as_object().unwrap().clone();
        assert_eq!(srv.call_tool("list_panes", &override_lp).unwrap()["isError"], false);
        assert_eq!(
            srv.runner.calls()[0].args[..2],
            ["--session", "other-sess"]
        );

        let override_rp = json!({"session": "other-sess", "pane_id": "terminal_1"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("read_pane", &override_rp).unwrap()["isError"], false);
        assert_eq!(srv.runner.calls()[1].args[..2], ["--session", "other-sess"]);
        assert_eq!(srv.runner.calls()[2].args[..2], ["--session", "other-sess"]);

        let override_sc = json!({"session": "other-sess", "pane_id": "1", "command": "ls"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("send_command", &override_sc).unwrap()["isError"], false);
        assert_eq!(srv.runner.calls()[3].args[..2], ["--session", "other-sess"]);
        assert_eq!(srv.runner.calls()[4].args[..2], ["--session", "other-sess"]);

        let null_st = json!({"session": null, "pane_id": "1", "text": "hi"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("send_text", &null_st).unwrap()["isError"], false);
        assert_eq!(srv.runner.calls()[5].args[..2], ["--session", "work"]);
        assert_eq!(srv.runner.calls()[6].args[..2], ["--session", "work"]);

        // Error with session=Some(...) does not append ambiguous hint
        let no_hint = srv.call_tool("list_panes", &override_lp).unwrap();
        assert_eq!(no_hint["isError"], true);
        assert!(!no_hint["content"][0]["text"].as_str().unwrap().contains("Hint:"));

        // Invalid session types & leading '-' rejected across list_panes, read_pane, send_command
        let bad_type = json!({"session": 123}).as_object().unwrap().clone();
        let bad_dash = json!({"session": "-inject", "pane_id": "1", "command": "ls"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("list_panes", &bad_type).unwrap()["isError"], true);
        assert_eq!(srv.call_tool("read_pane", &bad_dash).unwrap()["isError"], true);
        assert_eq!(srv.call_tool("send_command", &bad_dash).unwrap()["isError"], true);

        // Audit log records resolved session name ("other-sess", then "work")
        let entries = srv.audit.entries();
        assert_eq!(entries[0].session.as_deref(), Some("other-sess"));
        assert_eq!(entries[1].session.as_deref(), Some("other-sess"));
        assert_eq!(entries[2].session.as_deref(), Some("other-sess"));
        assert_eq!(entries[3].session.as_deref(), Some("other-sess"));
        assert_eq!(entries[4].session.as_deref(), Some("work"));
        assert_eq!(entries[5].session.as_deref(), Some("work"));

        // Server with NO configured ZELLIJ_SESSION omits --session and adds hint on ambiguous-session errors
        let no_sess_cfg = McpConfig::from_lookup(|_| None)
            .unwrap()
            .with_read_approval_mode(ReadApprovalMode::Client);
        let srv_none = make_server(
            no_sess_cfg,
            vec![
                fail_out(Some(1), "", "There are multiple active sessions, please specify one"),
                fail_out(Some(1), "", "Found more than one session"),
                fail_out(Some(1), "", "Please specify a session name"),
                fail_out(Some(1), "", "Please specify the session with --session"),
                fail_out(Some(1), "", "unrelated failure"),
            ],
        );
        for _ in 0..4 {
            let r = srv_none.call_tool("list_panes", &Map::new()).unwrap();
            assert_eq!(r["isError"], true);
            let txt = r["content"][0]["text"].as_str().unwrap();
            assert!(txt.contains("list_sessions") && txt.contains("'session'"), "missing hint: {txt}");
        }
        assert_eq!(
            srv_none.runner.calls()[0].args,
            vec!["action", "list-panes", "--all", "--json"]
        );
        // Unrelated failure with session=None does NOT append hint
        let unrelated = srv_none.call_tool("list_panes", &Map::new()).unwrap();
        assert!(!unrelated["content"][0]["text"].as_str().unwrap().contains("Hint:"));
    }

    #[test]
    fn protocol_version_negotiation_and_elicitation_capability_detection_mcdc() {
        // negotiate_protocol_version MC/D: None, empty, legacy, older, latest, newer
        assert_eq!(negotiate_protocol_version(None), PROTOCOL_VERSION);
        assert_eq!(negotiate_protocol_version(Some("")), PROTOCOL_VERSION);
        assert_eq!(negotiate_protocol_version(Some("   ")), PROTOCOL_VERSION);
        assert_eq!(negotiate_protocol_version(Some("2025-06-18")), "2025-06-18");
        assert_eq!(negotiate_protocol_version(Some("2025-11-25")), "2025-06-18");
        assert_eq!(negotiate_protocol_version(Some("2024-11-05")), "2024-11-05");
        assert_eq!(negotiate_protocol_version(Some("2024-10-07")), "2024-11-05");

        let srv = make_server(test_config_strict(), vec![]);

        // Client requests 2024-11-05 without elicitation
        let r1 = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}}
            }))
            .unwrap();
        assert_eq!(r1["result"]["protocolVersion"], "2024-11-05");
        assert!(!srv.client_supports_elicitation());

        // Non-object elicitation capabilities (true, null, array, string) -> false
        for bad in [json!(true), json!(null), json!([]), json!("yes")] {
            srv.handle_message(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": bad}}
            }));
            assert!(!srv.client_supports_elicitation(), "expected false for {bad}");
        }

        // Object elicitation capability -> true + negotiated 2025-06-18
        let r3 = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}}}
            }))
            .unwrap();
        assert_eq!(r3["result"]["protocolVersion"], "2025-06-18");
        assert!(srv.client_supports_elicitation());
    }

    #[test]
    fn authorize_read_tool_exhaustive_2x2_matrix() {
        struct RecordingElicitor {
            calls: Vec<(String, String)>,
            outcome: ElicitationOutcome,
        }
        impl ElicitationChannel for RecordingElicitor {
            fn elicit(&mut self, request_id: &str, message: &str) -> ElicitationOutcome {
                self.calls.push((request_id.to_string(), message.to_string()));
                self.outcome.clone()
            }
        }

        // (client_supports_elicitation, allow_without_elicitation) -> (elicitor_called, approved)
        let matrix = [
            (false, false, false, false),
            (false, true, false, true),
            (true, false, true, true),
            (true, true, true, true), // Even with allow_without_elicitation=true, capable clients MUST elicit!
        ];

        for (supports_elicit, allow_without, exp_elicit_called, exp_approved) in matrix {
            let cfg = test_config_strict().with_allow_without_elicitation(allow_without);
            let srv = make_server(cfg, vec![]);
            if supports_elicit {
                srv.handle_message(json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}}}
                }));
            }
            let mut elicitor = RecordingElicitor {
                calls: Vec::new(),
                outcome: ElicitationOutcome::Approved,
            };
            let outcome = srv.authorize_read_tool("test prompt", &mut elicitor);
            assert_eq!(
                !elicitor.calls.is_empty(),
                exp_elicit_called,
                "elicitor call mismatch for ({supports_elicit}, {allow_without})"
            );
            assert_eq!(
                outcome == ElicitationOutcome::Approved,
                exp_approved,
                "approval mismatch for ({supports_elicit}, {allow_without})"
            );
            if exp_elicit_called {
                assert_eq!(elicitor.calls[0].0, "elicit-1");
            }
        }
    }

    #[test]
    fn parse_elicitation_response_covers_all_outcomes_and_malformed_cases() {
        assert_eq!(
            parse_elicitation_response(
                &json!({"jsonrpc":"2.0","id":"elicit-7","result":{"action":"accept","content":{"confirm":true}}}),
                "elicit-7"
            ),
            ElicitationOutcome::Approved
        );
        // Explicit "error": null alongside valid "result" must still succeed
        assert_eq!(
            parse_elicitation_response(
                &json!({"jsonrpc":"2.0","id":"elicit-7","error":null,"result":{"action":"accept","content":{"confirm":true}}}),
                "elicit-7"
            ),
            ElicitationOutcome::Approved
        );
        assert!(matches!(
            parse_elicitation_response(
                &json!({"jsonrpc":"2.0","id":"elicit-7","result":{"action":"accept","content":{"confirm":false}}}),
                "elicit-7"
            ),
            ElicitationOutcome::Denied(_)
        ));
        assert!(matches!(
            parse_elicitation_response(
                &json!({"jsonrpc":"2.0","id":"elicit-7","result":{"action":"accept","content":{}}}),
                "elicit-7"
            ),
            ElicitationOutcome::Denied(_)
        ));
        assert!(matches!(
            parse_elicitation_response(
                &json!({"jsonrpc":"2.0","id":"elicit-7","result":{"action":"accept"}}),
                "elicit-7"
            ),
            ElicitationOutcome::Denied(_)
        ));
        assert!(matches!(
            parse_elicitation_response(
                &json!({"jsonrpc":"2.0","id":"elicit-7","result":{"action":"decline"}}),
                "elicit-7"
            ),
            ElicitationOutcome::Denied(_)
        ));
        assert!(matches!(
            parse_elicitation_response(
                &json!({"jsonrpc":"2.0","id":"elicit-7","result":{"action":"cancel"}}),
                "elicit-7"
            ),
            ElicitationOutcome::Denied(_)
        ));
        // JSON-RPC error (with message & without message)
        assert_eq!(
            parse_elicitation_response(
                &json!({"jsonrpc":"2.0","id":"elicit-7","error":{"code":-32601,"message":"not supported"}}),
                "elicit-7"
            ),
            ElicitationOutcome::Error("Client elicitation error: not supported".into())
        );
        assert_eq!(
            parse_elicitation_response(
                &json!({"jsonrpc":"2.0","id":"elicit-7","error":{"code":-32000}}),
                "elicit-7"
            ),
            ElicitationOutcome::Error("Client elicitation error: unknown error".into())
        );
        // Malformed responses: non-object, missing/wrong jsonrpc, numeric/mismatched id, missing result, missing action, unknown action
        assert!(matches!(
            parse_elicitation_response(&json!([1, 2]), "elicit-7"),
            ElicitationOutcome::Error(_)
        ));
        assert!(matches!(
            parse_elicitation_response(
                &json!({"id":"elicit-7","result":{"action":"accept","content":{"confirm":true}}}),
                "elicit-7"
            ),
            ElicitationOutcome::Error(_)
        ));
        assert!(matches!(
            parse_elicitation_response(
                &json!({"jsonrpc":"1.0","id":"elicit-7","result":{"action":"accept","content":{"confirm":true}}}),
                "elicit-7"
            ),
            ElicitationOutcome::Error(_)
        ));
        assert!(matches!(
            parse_elicitation_response(&json!({"jsonrpc":"2.0","id":7,"result":{"action":"accept"}}), "elicit-7"),
            ElicitationOutcome::Error(_)
        ));
        assert!(matches!(
            parse_elicitation_response(&json!({"jsonrpc":"2.0","id":"elicit-99","result":{"action":"accept"}}), "elicit-7"),
            ElicitationOutcome::Error(_)
        ));
        assert!(matches!(
            parse_elicitation_response(&json!({"jsonrpc":"2.0","id":"elicit-7"}), "elicit-7"),
            ElicitationOutcome::Error(_)
        ));
        assert!(matches!(
            parse_elicitation_response(&json!({"jsonrpc":"2.0","id":"elicit-7","result":{}}), "elicit-7"),
            ElicitationOutcome::Error(_)
        ));
        assert!(matches!(
            parse_elicitation_response(&json!({"jsonrpc":"2.0","id":"elicit-7","result":{"action":"weird"}}), "elicit-7"),
            ElicitationOutcome::Error(_)
        ));
    }

    #[test]
    fn elicitation_stdio_roundtrip_all_tools_interleaved_ping_and_fail_closed() {
        let panes_json = r#"[{"id":1,"is_plugin":false}]"#;

        // 1. Fail-closed when client does NOT advertise elicitation and env opt-in is false
        let sink_fc = RecordingAuditSink::default();
        let srv_fc = ZellijMcpServer::with_audit_sink(
            test_config_strict(),
            FakeRunner::new(vec![]),
            || 1_797_792_301_123,
            || RequestId::parse("req-abc").unwrap(),
            sink_fc,
        );
        let fc_in = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_sessions","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_panes","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_pane","arguments":{"pane_id":"terminal_1","full":true}}}"#,
        ]
        .join("\n")
            + "\n";
        let mut fc_out = Vec::new();
        serve_stdio(Cursor::new(fc_in), &mut fc_out, &srv_fc).unwrap();
        let fc_msgs: Vec<Value> = String::from_utf8(fc_out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(fc_msgs.len(), 4);
        for msg in &fc_msgs[1..] {
            assert_eq!(msg["result"]["isError"], true);
            let txt = msg["result"]["content"][0]["text"].as_str().unwrap();
            assert!(txt.contains("elicitation") && txt.contains(ALLOW_WITHOUT_ELICITATION_ENV));
        }
        assert!(srv_fc.runner.calls().is_empty());
        let fc_audit = srv_fc.audit.entries();
        assert_eq!(fc_audit.len(), 3);
        assert_eq!(fc_audit[0].event, AuditEvent::ListSessions);
        assert_eq!(fc_audit[0].outcome, AuditOutcome::Rejected);
        assert_eq!(fc_audit[1].event, AuditEvent::ListPanes);
        assert_eq!(fc_audit[1].outcome, AuditOutcome::Rejected);
        assert_eq!(fc_audit[2].event, AuditEvent::ReadPane);
        assert_eq!(fc_audit[2].outcome, AuditOutcome::Rejected);

        // 2. Full bidirectional stdio elicitation/create round-trip:
        //    - list_sessions: blank line + interleaved progress notification + interleaved ping
        //      heartbeat (answered inline!) + concurrent tools/call (rejected with -32000!) + accept confirm:true
        //    - list_panes: decline -> AuditOutcome::Rejected
        //    - read_pane (full=true, ansi=true): accept + confirm:true -> executes dump-screen
        //    - read_pane: accept + confirm:false -> AuditOutcome::Rejected
        //    - list_panes: cancel -> AuditOutcome::Rejected
        //    - list_sessions: JSON-RPC error -> AuditOutcome::Error
        //    - list_panes: malformed JSON -> AuditOutcome::Error
        //    - read_pane: notifications/cancelled -> AuditOutcome::Rejected
        //    - send_command: does NOT emit elicitation/create!
        //    - list_sessions: EOF waiting for elicitation response -> AuditOutcome::Error
        let sink_el = RecordingAuditSink::default();
        let srv_el = ZellijMcpServer::with_audit_sink(
            test_config_strict(),
            FakeRunner::new(vec![
                ok_out("work [Created 1m ago]\n"),
                ok_out(panes_json),
                ok_out("secret screen"),
                ok_out(&approved_json("req-abc", "terminal_1", "manual")),
                ok_out("after echo ok\n"),
            ]),
            || 1_797_792_301_123,
            || RequestId::parse("req-abc").unwrap(),
            sink_el,
        )
        .with_sleeper(NoopSleeper);

        let stream = [
            // Initialize advertising elicitation
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{}}}}"#,
            // Call 2: list_sessions -> elicitation "elicit-1" -> blank + progress notif + interleaved ping + concurrent tools/call + accept confirm:true
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_sessions","arguments":{}}}"#,
            "",
            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":900,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":901,"method":"tools/call","params":{"name":"list_panes","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":"elicit-1","result":{"action":"accept","content":{"confirm":true}}}"#,
            // Call 3: list_panes -> elicitation "elicit-2" -> decline
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_panes","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":"elicit-2","result":{"action":"decline"}}"#,
            // Call 4: read_pane (full=true, ansi=true) -> elicitation "elicit-3" -> accept confirm:true
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_pane","arguments":{"pane_id":"terminal_1","full":true,"ansi":true}}}"#,
            r#"{"jsonrpc":"2.0","id":"elicit-3","result":{"action":"accept","content":{"confirm":true}}}"#,
            // Call 5: read_pane -> elicitation "elicit-4" -> accept confirm:false
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_pane","arguments":{"pane_id":"terminal_1"}}}"#,
            r#"{"jsonrpc":"2.0","id":"elicit-4","result":{"action":"accept","content":{"confirm":false}}}"#,
            // Call 6: list_panes -> elicitation "elicit-5" -> cancel
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_panes","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":"elicit-5","result":{"action":"cancel"}}"#,
            // Call 7: list_sessions -> elicitation "elicit-6" -> JSON-RPC error
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_sessions","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":"elicit-6","error":{"code":-32000,"message":"denied by policy"}}"#,
            // Call 8: list_panes -> elicitation "elicit-7" -> malformed JSON
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"list_panes","arguments":{}}}"#,
            r#"{not-json"#,
            // Call 9: read_pane -> elicitation "elicit-8" -> notifications/cancelled
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_pane","arguments":{"pane_id":"terminal_1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"elicit-8"}}"#,
            // Call 10: send_command -> NO elicitation prompt, goes straight to zellij pipe
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"send_command","arguments":{"pane_id":"terminal_1","command":"echo ok"}}}"#,
            // Call 11: list_sessions -> elicitation "elicit-9" -> EOF!
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"list_sessions","arguments":{}}}"#,
        ]
        .join("\n")
            + "\n";

        let mut el_out = Vec::new();
        serve_stdio(Cursor::new(stream), &mut el_out, &srv_el).unwrap();
        let msgs: Vec<Value> = String::from_utf8(el_out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        // Separate server-initiated elicitation/create requests from responses
        let elicit_reqs: Vec<&Value> = msgs
            .iter()
            .filter(|m| m.get("method").and_then(Value::as_str) == Some("elicitation/create"))
            .collect();
        assert_eq!(elicit_reqs.len(), 9);
        // Verify prefixed string IDs, schema, and clear messages
        assert_eq!(elicit_reqs[0]["id"], "elicit-1");
        assert!(elicit_reqs[0]["params"]["message"].as_str().unwrap().contains("list_sessions"));
        assert_eq!(
            elicit_reqs[0]["params"]["requestedSchema"]["properties"]["confirm"]["default"],
            false
        );
        assert_eq!(elicit_reqs[1]["id"], "elicit-2");
        assert!(elicit_reqs[1]["params"]["message"].as_str().unwrap().contains("list_panes"));
        assert!(elicit_reqs[1]["params"]["message"].as_str().unwrap().contains("work"));
        assert_eq!(elicit_reqs[2]["id"], "elicit-3");
        let rp_msg = elicit_reqs[2]["params"]["message"].as_str().unwrap();
        assert!(rp_msg.contains("read_pane"));
        assert!(rp_msg.contains("terminal_1"));
        assert!(rp_msg.contains("full=true"));
        assert!(rp_msg.contains("ANSI"));
        assert!(rp_msg.contains("work"));

        // Verify responses by id (including inline interleaved ping=900 and busy tools/call=901)
        let by_id = |id: u64| -> &Value {
            msgs.iter()
                .find(|m| m.get("method").is_none() && m.get("id").and_then(Value::as_u64) == Some(id))
                .unwrap()
        };
        assert_eq!(by_id(900)["result"], json!({}));
        assert_eq!(by_id(901)["error"]["code"], -32000);
        assert!(by_id(901)["error"]["message"].as_str().unwrap().contains("elicit-1"));
        assert_eq!(by_id(2)["result"]["isError"], false);
        assert_eq!(by_id(3)["result"]["isError"], true);
        assert_eq!(by_id(4)["result"]["isError"], false);
        assert_eq!(by_id(4)["result"]["content"][0]["text"], "secret screen");
        assert_eq!(by_id(5)["result"]["isError"], true);
        assert_eq!(by_id(6)["result"]["isError"], true);
        assert_eq!(by_id(7)["result"]["isError"], true);
        assert_eq!(by_id(8)["result"]["isError"], true);
        assert_eq!(by_id(9)["result"]["isError"], true);
        assert_eq!(by_id(10)["result"]["isError"], false); // send_command succeeded without elicitation!
        assert_eq!(by_id(11)["result"]["isError"], true);
        assert!(by_id(11)["result"]["content"][0]["text"].as_str().unwrap().contains("EOF"));

        // Verify audit outcomes (10 tool invocations + 1 post-action read_pane recorded)
        let audit = srv_el.audit.entries();
        assert_eq!(audit.len(), 11);
        assert_eq!((audit[0].event, audit[0].outcome), (AuditEvent::ListSessions, AuditOutcome::Ok));
        assert_eq!((audit[1].event, audit[1].outcome), (AuditEvent::ListPanes, AuditOutcome::Rejected));
        assert_eq!((audit[2].event, audit[2].outcome), (AuditEvent::ReadPane, AuditOutcome::Ok));
        assert_eq!(audit[2].payload, None); // never log screen contents
        assert_eq!((audit[3].event, audit[3].outcome), (AuditEvent::ReadPane, AuditOutcome::Rejected));
        assert_eq!((audit[4].event, audit[4].outcome), (AuditEvent::ListPanes, AuditOutcome::Rejected));
        assert_eq!((audit[5].event, audit[5].outcome), (AuditEvent::ListSessions, AuditOutcome::Error));
        assert_eq!((audit[6].event, audit[6].outcome), (AuditEvent::ListPanes, AuditOutcome::Error));
        assert_eq!((audit[7].event, audit[7].outcome), (AuditEvent::ReadPane, AuditOutcome::Rejected));
        assert_eq!((audit[8].event, audit[8].outcome), (AuditEvent::SendCommand, AuditOutcome::ApprovedManual));
        assert_eq!((audit[9].event, audit[9].outcome), (AuditEvent::ReadPane, AuditOutcome::Ok));
        assert_eq!((audit[10].event, audit[10].outcome), (AuditEvent::ListSessions, AuditOutcome::Error));

        // 3. Test elicitation response TooLong, UnavailableElicitationChannel, and default-session prompts
        let no_sess = McpConfig::from_lookup(|_| None)
            .unwrap()
            .with_read_approval_mode(ReadApprovalMode::Elicitation);
        let srv_lim = make_server(no_sess, vec![]);
        let too_long_in = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"elicitation":{}}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_panes"}}"#,
            &format!("{{\"jsonrpc\":\"2.0\",\"id\":\"elicit-1\",\"pad\":\"{}\"}}", "x".repeat(200)),
        ]
        .join("\n")
            + "\n";
        let mut lim_out = Vec::new();
        let mut cur = Cursor::new(too_long_in);
        serve_stdio_with_limit(&mut cur, &mut lim_out, &srv_lim, 128).unwrap();
        let lim_msgs: Vec<Value> = String::from_utf8(lim_out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let elicit_msg = lim_msgs[1]["params"]["message"].as_str().unwrap();
        assert!(elicit_msg.contains("default Zellij session"));
        assert_eq!(lim_msgs[2]["result"]["isError"], true);
        assert!(lim_msgs[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("exceeded maximum line size"));

        // Non-interactive call_tool when client_supports_elicitation == true hits UnavailableElicitationChannel
        let unavail_rp = srv_lim
            .call_tool("read_pane", json!({"pane_id": "1"}).as_object().unwrap())
            .unwrap();
        assert_eq!(unavail_rp["isError"], true);
        assert!(unavail_rp["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unavailable"));

        // Also cover default-session read_pane prompt formatting
        let def_rp_msg = format_read_pane_elicitation_message(
            None,
            AnyPaneId::Terminal(TerminalPaneId::new(4)),
            ReadPaneOptions {
                scope: ReadScope::VisibleScreen,
                ansi: AnsiMode::Plain,
            },
        );
        assert!(def_rp_msg.contains("default session") && def_rp_msg.contains("full=false"));

        // Cover StdioElicitationChannel write, interleaved-reply write, & read I/O error branches
        struct FailingWriter {
            fail_on_flush: usize,
            flushes: usize,
        }
        impl Write for FailingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.flushes += 1;
                if self.flushes >= self.fail_on_flush {
                    return Err(std::io::Error::other("broken pipe"));
                }
                Ok(())
            }
        }
        struct FailingReader;
        impl std::io::Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("read failed"))
            }
        }
        impl BufRead for FailingReader {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                Err(std::io::Error::other("read failed"))
            }
            fn consume(&mut self, _amt: usize) {}
        }

        let mut ok_reader = Cursor::new(b"" as &[u8]);
        let mut bad_writer = FailingWriter { fail_on_flush: 1, flushes: 0 };
        let mut ch_w = StdioElicitationChannel {
            reader: &mut ok_reader,
            writer: &mut bad_writer,
            max_line_bytes: 1024,
        };
        assert!(matches!(ch_w.elicit("elicit-1", "msg"), ElicitationOutcome::Error(s) if s.contains("broken pipe")));

        // Interleaved ping reply write/flush error (1st flush succeeds for elicitation/create; 2nd flush fails for ping reply)
        let mut ping_reader = Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n" as &[u8]);
        let mut bad_writer2 = FailingWriter { fail_on_flush: 2, flushes: 0 };
        let mut ch_w2 = StdioElicitationChannel {
            reader: &mut ping_reader,
            writer: &mut bad_writer2,
            max_line_bytes: 1024,
        };
        assert!(matches!(ch_w2.elicit("elicit-1", "msg"), ElicitationOutcome::Error(s) if s.contains("interleaved")));

        let mut bad_reader = FailingReader;
        let mut ok_writer = Vec::new();
        let mut ch_r = StdioElicitationChannel {
            reader: &mut bad_reader,
            writer: &mut ok_writer,
            max_line_bytes: 1024,
        };
        assert!(matches!(ch_r.elicit("elicit-1", "msg"), ElicitationOutcome::Error(s) if s.contains("read failed")));
    }

    #[test]
    fn read_approval_modes_zellij_elicitation_and_client_mcdc() {
        let panes_json = r#"[{"id":1,"is_plugin":false},{"id":2,"is_plugin":true}]"#;

        // 1. Default mode: ReadApprovalMode::Zellij routes list_sessions, list_panes, read_pane
        //    through `zellij pipe` stdin and only proceeds when approved==true && id==req_id.
        let default_cfg = McpConfig::new(
            CliArgValue::parse("bin", "zellij").unwrap(),
            Some(SessionName::parse("work").unwrap()),
            Some(CliArgValue::parse("url", "file:/opt/plugin.wasm").unwrap()),
            None,
            PipeName::parse("yamcp").unwrap(),
            PositiveTimeoutSecs::parse(30.0).unwrap(),
            PositiveTimeoutSecs::parse(15.0).unwrap(),
        );
        assert_eq!(default_cfg.read_approval_mode(), ReadApprovalMode::Zellij);

        let sink_z = RecordingAuditSink::default();
        let srv_z = ZellijMcpServer::with_audit_sink(
            default_cfg,
            FakeRunner::new(vec![
                // (a) list_sessions: pipe approved -> runs list-sessions
                ok_out(&approved_json("req-abc", "", "manual")),
                ok_out("work [Created 1m ago]\n"),
                // (b) list_sessions: pipe rejected -> does NOT run list-sessions
                ok_out(&rejected_json("req-abc", "", "user said no")),
                // (c) list_sessions: pipe timed out -> AuditOutcome::TimedOut
                Err(RunnerError::TimedOut),
                // (d) list_sessions: pipe mismatched id -> AuditOutcome::Error
                ok_out(&approved_json("req-wrong", "", "manual")),
                // (e) list_panes (explicit session override): pipe auto-approved -> runs list-panes
                ok_out(&approved_json("req-abc", "", "auto")),
                ok_out(panes_json),
                // (f) list_panes: pipe rejected
                ok_out(&rejected_json("req-abc", "", "no")),
                // (g) list_panes: pipe timed out
                Err(RunnerError::TimedOut),
                // (h) list_panes: pipe error
                Err(RunnerError::Io("pipe io fail".into())),
                // (i) read_pane (plugin_2, full=true, ansi=true): pipe approved -> list-panes + dump-screen
                ok_out(&approved_json("req-abc", "plugin_2", "session")),
                ok_out(panes_json),
                ok_out("plugin output"),
                // (j) read_pane: pipe rejected -> does NOT run list-panes or dump-screen
                ok_out(&rejected_json("req-abc", "terminal_1", "nope")),
                // (k) read_pane: pipe timed out
                Err(RunnerError::TimedOut),
                // (l) read_pane: pipe error (empty stdout)
                ok_out("   \n"),
            ]),
            || 1_797_792_301_000,
            || RequestId::parse("req-abc").unwrap(),
            sink_z,
        )
        .with_sleeper(NoopSleeper);

        // (a) list_sessions approved
        let ls_ok = srv_z.call_tool("list_sessions", &Map::new()).unwrap();
        assert_eq!(ls_ok["isError"], false);
        assert!(ls_ok["content"][0]["text"].as_str().unwrap().contains("\"work\""));
        let ls_pipe = &srv_z.runner.calls()[0];
        assert_eq!(
            ls_pipe.args,
            vec![
                "--session",
                "work",
                "pipe",
                "--name",
                "yamcp",
                "--plugin",
                "file:/opt/plugin.wasm",
                "--plugin-configuration",
                "pipe_name=yamcp",
            ]
        );
        let ls_wire: WireApprovalRequest =
            serde_json::from_str(ls_pipe.stdin.as_deref().unwrap().trim()).unwrap();
        assert_eq!(
            ls_wire,
            WireApprovalRequest::Read(WireReadRequest {
                id: "req-abc".into(),
                action: "list_sessions".into(),
                session: None,
                pane_id: None,
                full: None,
                ansi: None,
                source: Some(SERVER_NAME.into()),
                expires_at_epoch_ms: Some(1_797_792_331_000),
                timeout_secs: None,
            })
        );

        // (b, c, d) list_sessions reject / timeout / mismatched id
        let ls_rej = srv_z.call_tool("list_sessions", &Map::new()).unwrap();
        assert_eq!(ls_rej["isError"], true);
        assert!(ls_rej["content"][0]["text"].as_str().unwrap().contains("user said no"));
        let ls_to = srv_z.call_tool("list_sessions", &Map::new()).unwrap();
        assert_eq!(ls_to["isError"], true);
        assert!(ls_to["content"][0]["text"].as_str().unwrap().contains("Timed out"));
        let ls_mis = srv_z.call_tool("list_sessions", &Map::new()).unwrap();
        assert_eq!(ls_mis["isError"], true);
        assert!(ls_mis["content"][0]["text"].as_str().unwrap().contains("Mismatched"));

        // (e) list_panes with explicit session override routes pipe to that session
        let lp_override = json!({"session": "other"}).as_object().unwrap().clone();
        let lp_ok = srv_z.call_tool("list_panes", &lp_override).unwrap();
        assert_eq!(lp_ok["isError"], false);
        assert_eq!(lp_ok["content"][0]["text"], panes_json);
        let lp_pipe = &srv_z.runner.calls()[5];
        assert_eq!(&lp_pipe.args[..2], &["--session", "other"]);
        let lp_wire: WireApprovalRequest =
            serde_json::from_str(lp_pipe.stdin.as_deref().unwrap().trim()).unwrap();
        assert_eq!(
            lp_wire,
            WireApprovalRequest::Read(WireReadRequest {
                id: "req-abc".into(),
                action: "list_panes".into(),
                session: Some("other".into()),
                pane_id: None,
                full: None,
                ansi: None,
                source: Some(SERVER_NAME.into()),
                expires_at_epoch_ms: Some(1_797_792_331_000),
                timeout_secs: None,
            })
        );

        // (f, g, h) list_panes reject / timeout / error
        assert_eq!(srv_z.call_tool("list_panes", &Map::new()).unwrap()["isError"], true);
        assert_eq!(srv_z.call_tool("list_panes", &Map::new()).unwrap()["isError"], true);
        assert_eq!(srv_z.call_tool("list_panes", &Map::new()).unwrap()["isError"], true);

        // (i) read_pane approved (plugin_2, full=true, ansi=true)
        let rp_args = json!({"pane_id": "plugin_2", "full": true, "ansi": true})
            .as_object()
            .unwrap()
            .clone();
        let rp_ok = srv_z.call_tool("read_pane", &rp_args).unwrap();
        assert_eq!(rp_ok["isError"], false);
        assert_eq!(rp_ok["content"][0]["text"], "plugin output");
        let rp_pipe = &srv_z.runner.calls()[10];
        let rp_wire: WireApprovalRequest =
            serde_json::from_str(rp_pipe.stdin.as_deref().unwrap().trim()).unwrap();
        assert_eq!(
            rp_wire,
            WireApprovalRequest::Read(WireReadRequest {
                id: "req-abc".into(),
                action: "read_pane".into(),
                session: Some("work".into()),
                pane_id: Some("plugin_2".into()),
                full: Some(true),
                ansi: Some(true),
                source: Some(SERVER_NAME.into()),
                expires_at_epoch_ms: Some(1_797_792_331_000),
                timeout_secs: None,
            })
        );

        // (j, k, l) read_pane reject / timeout / error
        let rp_t1 = json!({"pane_id": "terminal_1"}).as_object().unwrap().clone();
        assert_eq!(srv_z.call_tool("read_pane", &rp_t1).unwrap()["isError"], true);
        assert_eq!(srv_z.call_tool("read_pane", &rp_t1).unwrap()["isError"], true);
        assert_eq!(srv_z.call_tool("read_pane", &rp_t1).unwrap()["isError"], true);

        // Audit outcomes for all 12 Zellij-mode read calls
        let audit_z = srv_z.audit.entries();
        assert_eq!(audit_z.len(), 12);
        let expected_z = [
            (AuditEvent::ListSessions, AuditOutcome::Ok),
            (AuditEvent::ListSessions, AuditOutcome::Rejected),
            (AuditEvent::ListSessions, AuditOutcome::TimedOut),
            (AuditEvent::ListSessions, AuditOutcome::Error),
            (AuditEvent::ListPanes, AuditOutcome::Ok),
            (AuditEvent::ListPanes, AuditOutcome::Rejected),
            (AuditEvent::ListPanes, AuditOutcome::TimedOut),
            (AuditEvent::ListPanes, AuditOutcome::Error),
            (AuditEvent::ReadPane, AuditOutcome::Ok),
            (AuditEvent::ReadPane, AuditOutcome::Rejected),
            (AuditEvent::ReadPane, AuditOutcome::TimedOut),
            (AuditEvent::ReadPane, AuditOutcome::Error),
        ];
        for (idx, (ev, out)) in expected_z.iter().enumerate() {
            assert_eq!((audit_z[idx].event, audit_z[idx].outcome), (*ev, *out), "mismatch at {idx}");
            assert_eq!(audit_z[idx].pipe_name.as_deref(), Some("yamcp"));
            assert_eq!(audit_z[idx].request_id.as_deref(), Some("req-abc"));
        }

        // 2. ReadApprovalMode::Client proceeds directly for all 3 read tools WITHOUT pipe or
        //    elicitation — even when the client advertises capabilities.elicitation!
        struct PanicElicitor;
        impl ElicitationChannel for PanicElicitor {
            fn elicit(&mut self, _id: &str, _msg: &str) -> ElicitationOutcome {
                panic!("Client mode must never emit elicitation/create");
            }
        }
        let srv_c = make_server(
            test_config(), // ReadApprovalMode::Client, allow_without_elicitation == false
            vec![
                ok_out("work [Created 1m ago]\n"),
                ok_out(panes_json),
                ok_out(panes_json),
                ok_out("hello screen"),
            ],
        );
        srv_c.handle_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}}}
        }));
        assert!(srv_c.client_supports_elicitation());

        let mut no_elicit = PanicElicitor;
        assert_eq!(
            srv_c
                .call_tool_with_elicitor("list_sessions", &Map::new(), &mut no_elicit)
                .unwrap()["isError"],
            false
        );
        assert_eq!(
            srv_c
                .call_tool_with_elicitor("list_panes", &Map::new(), &mut no_elicit)
                .unwrap()["isError"],
            false
        );
        assert_eq!(
            srv_c
                .call_tool_with_elicitor("read_pane", &rp_t1, &mut no_elicit)
                .unwrap()["isError"],
            false
        );
        // Zero `zellij pipe` invocations occurred in Client mode
        assert!(srv_c.runner.calls().iter().all(|c| !c.args.contains(&"pipe".to_string())));

        // 3. ReadApprovalMode::Elicitation uses elicitation/create (no pipe) for all 3 read tools
        struct CountingElicitor(usize);
        impl ElicitationChannel for CountingElicitor {
            fn elicit(&mut self, _id: &str, _msg: &str) -> ElicitationOutcome {
                self.0 += 1;
                ElicitationOutcome::Approved
            }
        }
        let srv_e = make_server(
            test_config_strict(), // ReadApprovalMode::Elicitation
            vec![
                ok_out("work [Created 1m ago]\n"),
                ok_out(panes_json),
                ok_out(panes_json),
                ok_out("hello screen"),
            ],
        );
        srv_e.handle_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}}}
        }));
        let mut counter = CountingElicitor(0);
        assert_eq!(
            srv_e
                .call_tool_with_elicitor("list_sessions", &Map::new(), &mut counter)
                .unwrap()["isError"],
            false
        );
        assert_eq!(
            srv_e
                .call_tool_with_elicitor("list_panes", &Map::new(), &mut counter)
                .unwrap()["isError"],
            false
        );
        assert_eq!(
            srv_e
                .call_tool_with_elicitor("read_pane", &rp_t1, &mut counter)
                .unwrap()["isError"],
            false
        );
        assert_eq!(counter.0, 3);
        assert!(srv_e.runner.calls().iter().all(|c| !c.args.contains(&"pipe".to_string())));
    }

    #[test]
    fn windows_plugin_uri_exe_bin_and_crlf_output_handling() {
        // 1. McpConfig accepts Windows file:/C:/... plugin URI and zellij.exe / full .exe path
        let win_uri =
            "file:/C:/Users/alice/AppData/Roaming/Zellij/config/plugins/zellij-yamcp.wasm";
        let cfg = McpConfig::from_lookup(|k| match k {
            "ZELLIJ_BIN" => Some(r"C:\Program Files\Zellij\zellij.exe".into()),
            "ZELLIJ_PLUGIN_URL" => Some(win_uri.into()),
            "ZELLIJ_PIPE_NAME" => Some("yamcp".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.zellij_bin(), r"C:\Program Files\Zellij\zellij.exe");
        assert_eq!(cfg.plugin_url().map(CliArgValue::as_str), Some(win_uri));

        // Verify CommandSpec passes exact Windows binary and literal file:/C:/... URI
        let srv = make_server(
            cfg,
            vec![
                ok_out(&format!("{}\r\n", approved_json("req-abc", "terminal_1", "manual"))),
                ok_out("dir output\r\n"),
            ],
        );
        let cmd_args = json!({"pane_id": "terminal_1", "command": "dir"})
            .as_object()
            .unwrap()
            .clone();
        let res = srv.call_tool("send_command", &cmd_args).unwrap();
        assert_eq!(res["isError"], false);
        let call = &srv.runner.calls()[0];
        assert_eq!(call.program, r"C:\Program Files\Zellij\zellij.exe");
        assert_eq!(
            call.args,
            vec![
                "pipe",
                "--name",
                "yamcp",
                "--plugin",
                win_uri,
                "--plugin-configuration",
                "pipe_name=yamcp",
            ]
        );

        // Also verify bare zellij.exe via ZELLIJ_BIN
        let cfg_exe = McpConfig::from_lookup(|k| (k == "ZELLIJ_BIN").then(|| "zellij.exe".into()))
            .unwrap();
        assert_eq!(cfg_exe.zellij_bin(), "zellij.exe");

        // 2. parse_sessions_output handles CRLF (\r\n) cleanly with no trailing '\r'
        let crlf_sessions = "\r\n\
            \x1b[32mwin-work\x1b[0m [Created 2m ago] (current)\r\n\
            old-box [Created 1d ago] (EXITED - attach to resurrect)\r\n\
            bare-win\r\n\
            No active zellij sessions found.\r\n";
        let parsed = parse_sessions_output(crlf_sessions);
        assert_eq!(
            parsed,
            vec![
                SessionInfo {
                    name: "win-work".into(),
                    active: true,
                    raw: "win-work [Created 2m ago] (current)".into(),
                },
                SessionInfo {
                    name: "old-box".into(),
                    active: false,
                    raw: "old-box [Created 1d ago] (EXITED - attach to resurrect)".into(),
                },
                SessionInfo {
                    name: "bare-win".into(),
                    active: true,
                    raw: "bare-win".into(),
                },
            ]
        );
        assert!(parsed
            .iter()
            .all(|s| !s.name.contains('\r') && !s.raw.contains('\r')));

        // 3. serve_stdio handles CRLF-delimited JSON-RPC 2.0 frames cleanly
        let srv_crlf = make_server(test_config(), vec![]);
        let crlf_rpc = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n\r\n";
        let mut out = Vec::new();
        serve_stdio(Cursor::new(crlf_rpc), &mut out, &srv_crlf).unwrap();
        let reply: Value = serde_json::from_str(std::str::from_utf8(&out).unwrap().trim()).unwrap();
        assert_eq!(reply["id"], 1);
        assert_eq!(reply["result"], json!({}));
    }

    #[test]
    fn post_action_observation_complete_outcome_matrix_sleeper_and_audit_mcdc() {
        // 1. Approved + capture Ok, TimedOut, non-zero exit, IO error, and Disabled (via wait_ms=0),
        //    plus explicit wait_ms override (1ms, 5000ms, null) and Rejected / TimedOut / Error.
        let secret_output = "POST_ACTION_SECRET_ENV_VALUE=supersecret123\n$ ";
        let sink = RecordingAuditSink::default();
        let srv = ZellijMcpServer::with_audit_sink(
            test_config(), // default post_action_capture = 250ms, session = "work"
            FakeRunner::new(vec![
                // Case 1: send_command Approved(manual) + default 250ms -> dump-screen Ok
                ok_out(&approved_json("req-1", "terminal_1", "manual")),
                ok_out(secret_output),
                // Case 2: send_command Approved(auto) + wait_ms=1 -> dump-screen TimedOut
                ok_out(&approved_json("req-2", "terminal_1", "auto")),
                Err(RunnerError::TimedOut),
                // Case 3: send_command Approved(manual) + wait_ms=5000 -> dump-screen non-zero exit
                ok_out(&approved_json("req-3", "terminal_1", "manual")),
                fail_out(Some(1), "", "pane closed"),
                // Case 4: send_text Approved(manual) + wait_ms=null (uses config 250ms) -> dump-screen IO error
                ok_out(&approved_json("req-4", "terminal_2", "manual")),
                Err(RunnerError::Io("broken pipe".into())),
                // Case 4b: send_text Approved(manual) + capture Ok
                ok_out(&approved_json("req-5", "terminal_2", "manual")),
                ok_out("typed_ok_prompt> "),
                // Case 5: send_command Approved(manual) + wait_ms=0 (Disabled) -> NO dump-screen!
                ok_out(&approved_json("req-6", "terminal_1", "manual")),
                // Case 6: send_command Rejected -> NO sleep, NO dump-screen
                ok_out(&rejected_json("req-7", "terminal_1", "denied")),
                // Case 7: send_command client TimedOut -> NO sleep, NO dump-screen
                Err(RunnerError::TimedOut),
                // Case 7b: send_command plugin-returned Expired -> NO sleep, NO dump-screen
                ok_out(&expired_json("req-9", "terminal_1", "Request expired before approval.")),
                // Case 8: send_command runner IO Error -> NO sleep, NO dump-screen
                Err(RunnerError::Io("spawn fail".into())),
                // Case 8b: send_command unexpected Session mode -> defense-in-depth Error, NO sleep, NO dump-screen
                ok_out(&approved_json("req-11", "terminal_1", "session")),
            ]),
            || 1_797_792_301_123,
            {
                let seq = Cell::new(0u64);
                move || {
                    let n = seq.get() + 1;
                    seq.set(n);
                    RequestId::parse(&format!("req-{n}")).unwrap()
                }
            },
            sink,
        )
        .with_sleeper(RecordingSleeper::default());

        // Case 1: Approved + capture Ok
        let c1 = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "env"}).as_object().unwrap(),
            )
            .unwrap();
        assert_eq!(c1["isError"], false);
        let env1: ActionResponse =
            serde_json::from_str(c1["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            env1,
            ActionResponse {
                decision: ApprovalDecision::Approved {
                    id: "req-1".into(),
                    pane_id: "terminal_1".into(),
                    mode: ApprovalModeUsed::Manual,
                },
                observation: PostActionObservation::Ok {
                    pane_id: "terminal_1".into(),
                    output: secret_output.into(),
                    byte_len: secret_output.len(),
                },
            }
        );

        // Case 2: Approved + capture TimedOut -> isError MUST STILL BE false!
        let c2 = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "sleep 99", "wait_ms": 1})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(c2["isError"], false);
        let env2: ActionResponse =
            serde_json::from_str(c2["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(env2.decision.approval_mode(), Some(ApprovalModeUsed::Auto));
        assert!(matches!(
            env2.observation,
            PostActionObservation::Error { ref pane_id, ref message }
                if pane_id == "terminal_1" && message.contains("Timed out")
        ));

        // Case 3: Approved + capture non-zero exit -> isError MUST STILL BE false!
        let c3 = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "exit", "wait_ms": 5000})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(c3["isError"], false);
        let env3: ActionResponse =
            serde_json::from_str(c3["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(matches!(
            env3.observation,
            PostActionObservation::Error { ref pane_id, ref message }
                if pane_id == "terminal_1" && message.contains("pane closed")
        ));

        // Case 4: send_text Approved + wait_ms=null -> capture IO error, isError MUST STILL BE false!
        let c4 = srv
            .call_tool(
                "send_text",
                json!({"pane_id": "terminal_2", "text": "abc", "wait_ms": null})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(c4["isError"], false);
        let env4: ActionResponse =
            serde_json::from_str(c4["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(matches!(
            env4.observation,
            PostActionObservation::Error { ref pane_id, ref message }
                if pane_id == "terminal_2" && message.contains("broken pipe")
        ));

        // Case 4b: send_text Approved + capture Ok
        let c4b = srv
            .call_tool(
                "send_text",
                json!({"pane_id": "terminal_2", "text": "hello", "wait_ms": 100})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(c4b["isError"], false);
        let env4b: ActionResponse =
            serde_json::from_str(c4b["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            env4b,
            ActionResponse {
                decision: ApprovalDecision::Approved {
                    id: "req-5".into(),
                    pane_id: "terminal_2".into(),
                    mode: ApprovalModeUsed::Manual,
                },
                observation: PostActionObservation::Ok {
                    pane_id: "terminal_2".into(),
                    output: "typed_ok_prompt> ".into(),
                    byte_len: "typed_ok_prompt> ".len(),
                },
            }
        );

        // Case 5: Approved + wait_ms=0 overrides config -> Disabled, NO sleep, NO dump-screen
        let c5 = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "echo quiet", "wait_ms": 0})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(c5["isError"], false);
        let env5: ActionResponse =
            serde_json::from_str(c5["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(env5.decision.is_approved());
        assert_eq!(env5.observation, PostActionObservation::Skipped);
        // Verify wire request for Case 5 carried capture_after=Disabled (omitted in JSON)
        let calls = srv.runner.calls();
        let call5_stdin = calls[10].stdin.as_deref().unwrap();
        let wire5: WireWriteRequest = serde_json::from_str(call5_stdin.trim()).unwrap();
        assert_eq!(wire5.capture_after, PostActionCapture::Disabled);

        // Case 6: Rejected -> Skipped, isError: false
        let c6 = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "rm -rf /tmp/x"})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(c6["isError"], false);
        let env6: ActionResponse =
            serde_json::from_str(c6["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(!env6.decision.is_approved());
        assert_eq!(env6.observation, PostActionObservation::Skipped);

        // Case 7: Client Approval TimedOut -> Expired + Skipped, isError: true
        let c7 = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "ls"}).as_object().unwrap(),
            )
            .unwrap();
        assert_eq!(c7["isError"], true);
        let env7: ActionResponse =
            serde_json::from_str(c7["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(matches!(env7.decision, ApprovalDecision::Expired { .. }));
        assert_eq!(env7.observation, PostActionObservation::Skipped);

        // Case 7b: Plugin-returned Expired -> Expired + Skipped, isError: true, NO sleep, NO dump-screen
        let c7b = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "ls"}).as_object().unwrap(),
            )
            .unwrap();
        assert_eq!(c7b["isError"], true);
        let env7b: ActionResponse =
            serde_json::from_str(c7b["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(matches!(env7b.decision, ApprovalDecision::Expired { .. }));
        assert_eq!(env7b.observation, PostActionObservation::Skipped);

        // Case 8: Pipe IO Error -> plain error text, isError: true
        let c8 = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "ls"}).as_object().unwrap(),
            )
            .unwrap();
        assert_eq!(c8["isError"], true);
        assert!(c8["content"][0]["text"].as_str().unwrap().contains("spawn fail"));

        // Case 8b: Unexpected Session approval mode on write -> defense-in-depth Error, NO sleep, NO dump-screen
        let c8b = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "ls"}).as_object().unwrap(),
            )
            .unwrap();
        assert_eq!(c8b["isError"], true);
        assert!(c8b["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("session-grant"));

        // Case 9: Invalid wait_ms (numeric out-of-range + non-number with bidi) -> rejected before pipe, audited as Error without echoing untrusted string
        let c9 = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "ls", "wait_ms": 5001})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(c9["isError"], true);
        let c9b = srv
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "ls", "wait_ms": "HUGE_UNTRUSTED_\u{202E}"})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(c9b["isError"], true);

        // Verify exact sleeper durations (ONLY Cases 1, 2, 3, 4, 4b slept!)
        assert_eq!(
            srv.sleeper.durations(),
            vec![
                Duration::from_millis(250),
                Duration::from_millis(1),
                Duration::from_millis(5_000),
                Duration::from_millis(250),
                Duration::from_millis(100),
            ]
        );

        // Verify exact audit log sequence and that raw screen text & untrusted wait_ms strings NEVER appear in audit!
        let entries = srv.audit.entries();
        assert_eq!(entries.len(), 18);
        for entry in &entries {
            let line = serde_json::to_string(entry).unwrap();
            assert!(
                !line.contains("POST_ACTION_SECRET_ENV_VALUE"),
                "Raw screen output leaked to audit log: {line}"
            );
            assert!(
                !line.contains("HUGE_UNTRUSTED_") && !line.contains('\u{202E}'),
                "Untrusted wait_ms payload leaked to audit log: {line}"
            );
        }
        assert_eq!((entries[0].event, entries[0].outcome, entries[0].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::ApprovedManual, Some("req-1")));
        assert_eq!((entries[1].event, entries[1].outcome, entries[1].request_id.as_deref()), (AuditEvent::ReadPane, AuditOutcome::Ok, Some("req-1")));
        assert_eq!((entries[1].full, entries[1].ansi, entries[1].payload.as_deref(), entries[1].byte_len), (Some(false), Some(false), None, Some(secret_output.len())));

        assert_eq!((entries[2].event, entries[2].outcome, entries[2].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::ApprovedAuto, Some("req-2")));
        assert_eq!((entries[3].event, entries[3].outcome, entries[3].request_id.as_deref()), (AuditEvent::ReadPane, AuditOutcome::TimedOut, Some("req-2")));

        assert_eq!((entries[4].event, entries[4].outcome, entries[4].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::ApprovedManual, Some("req-3")));
        assert_eq!((entries[5].event, entries[5].outcome, entries[5].request_id.as_deref()), (AuditEvent::ReadPane, AuditOutcome::Error, Some("req-3")));

        assert_eq!((entries[6].event, entries[6].outcome, entries[6].request_id.as_deref()), (AuditEvent::SendText, AuditOutcome::ApprovedManual, Some("req-4")));
        assert_eq!((entries[7].event, entries[7].outcome, entries[7].request_id.as_deref()), (AuditEvent::ReadPane, AuditOutcome::Error, Some("req-4")));

        assert_eq!((entries[8].event, entries[8].outcome, entries[8].request_id.as_deref()), (AuditEvent::SendText, AuditOutcome::ApprovedManual, Some("req-5")));
        assert_eq!((entries[9].event, entries[9].outcome, entries[9].request_id.as_deref()), (AuditEvent::ReadPane, AuditOutcome::Ok, Some("req-5")));

        assert_eq!((entries[10].event, entries[10].outcome, entries[10].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::ApprovedManual, Some("req-6")));
        assert_eq!((entries[11].event, entries[11].outcome, entries[11].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::Rejected, Some("req-7")));
        assert_eq!((entries[12].event, entries[12].outcome, entries[12].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::TimedOut, Some("req-8")));
        assert_eq!((entries[13].event, entries[13].outcome, entries[13].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::TimedOut, Some("req-9")));
        assert_eq!((entries[14].event, entries[14].outcome, entries[14].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::Error, Some("req-10")));
        assert_eq!((entries[15].event, entries[15].outcome, entries[15].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::Error, Some("req-11")));
        assert_eq!((entries[16].event, entries[16].outcome, entries[16].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::Error, None));
        assert_eq!((entries[17].event, entries[17].outcome, entries[17].request_id.as_deref()), (AuditEvent::SendCommand, AuditOutcome::Error, None));

        // 2. Config with post_action_capture = Disabled:
        //    - Default call skips capture (no sleep, no dump-screen)
        //    - Explicit wait_ms=150 overrides Disabled -> sleeps 150ms and runs dump-screen
        let dis_cfg = test_config().with_post_action_capture(PostActionCapture::Disabled);
        let srv_dis = ZellijMcpServer::new(
            dis_cfg,
            FakeRunner::new(vec![
                ok_out(&approved_json("req-abc", "terminal_1", "manual")),
                ok_out(&approved_json("req-abc", "terminal_1", "manual")),
                ok_out("captured!\n"),
            ]),
            || 1_000_000,
            || RequestId::parse("req-abc").unwrap(),
        )
        .with_sleeper(RecordingSleeper::default());

        let r_skip = srv_dis
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "ls"}).as_object().unwrap(),
            )
            .unwrap();
        let env_skip: ActionResponse =
            serde_json::from_str(r_skip["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(env_skip.observation, PostActionObservation::Skipped);
        assert!(srv_dis.sleeper.durations().is_empty());

        let r_ovr = srv_dis
            .call_tool(
                "send_command",
                json!({"pane_id": "terminal_1", "command": "ls", "wait_ms": 150})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        let env_ovr: ActionResponse =
            serde_json::from_str(r_ovr["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            env_ovr.observation,
            PostActionObservation::Ok {
                pane_id: "terminal_1".into(),
                output: "captured!\n".into(),
                byte_len: "captured!\n".len(),
            }
        );
        assert_eq!(srv_dis.sleeper.durations(), vec![Duration::from_millis(150)]);
        // Verify wire request carried capture_after=AfterDelay(150ms)
        let ovr_wire: WireWriteRequest =
            serde_json::from_str(srv_dis.runner.calls()[1].stdin.as_deref().unwrap().trim())
                .unwrap();
        assert_eq!(
            ovr_wire.capture_after,
            PostActionCapture::AfterDelay {
                delay_ms: CaptureDelayMs::new(150).unwrap()
            }
        );

        // StdSleeper zero-duration smoke check
        StdSleeper.sleep(Duration::ZERO);
    }

    #[test]
    fn adversarial_mcp_parameters_bounded_and_sanitized_in_errors_and_audit() {
        use crate::protocol::{contains_control_or_bidi, is_control_or_dangerous_format};

        const MAX_ERR_BYTES: usize = 512;

        let huge_50k = "x".repeat(50_000);
        let huge_plugin_50k = format!("plugin_{huge_50k}");
        let ansi_bidi = "bad\x1b[31mred\u{202E}spoof\u{200B}\r\n".to_string();
        let plugin_ansi_bidi = format!("plugin_{ansi_bidi}");

        let invalid_common: Vec<Value> = vec![
            json!(huge_50k),
            json!(ansi_bidi),
            json!({"nested": "obj"}),
            json!([1, 2, 3]),
            json!(true),
            json!(false),
            json!(100.0),
            json!(u64::MAX),
            json!(-1),
        ];

        let mut invalid_pane_ids = invalid_common.clone();
        invalid_pane_ids.push(json!(huge_plugin_50k));
        invalid_pane_ids.push(json!(plugin_ansi_bidi));

        let invalid_bools: Vec<Value> = vec![
            json!(huge_50k),
            json!(ansi_bidi),
            json!({"nested": "obj"}),
            json!([1, 2]),
            json!(100.0),
            json!(u64::MAX),
            json!(-1),
            json!(0),
            json!(1),
        ];

        let invalid_payloads: Vec<Value> = vec![
            json!(""),
            json!("x".repeat(DEFAULT_MAX_PAYLOAD_BYTES + 1)),
            json!({"nested": "obj"}),
            json!([1, 2]),
            json!(true),
            json!(false),
            json!(100.0),
            json!(u64::MAX),
            json!(-1),
        ];

        let assert_adversarial = |tool: &str, base: Value, param: &str, values: &[Value]| {
            let sink = RecordingAuditSink::default();
            let srv = ZellijMcpServer::with_audit_sink(
                test_config(),
                FakeRunner::new(vec![]), // must NEVER invoke runner
                || 1_797_792_301_123,
                || RequestId::parse("req-adv").unwrap(),
                sink,
            )
            .with_sleeper(RecordingSleeper::default());

            for (idx, val) in values.iter().enumerate() {
                let mut args = base.as_object().unwrap().clone();
                args.insert(param.to_string(), val.clone());

                let res = srv.call_tool(tool, &args).unwrap();
                assert_eq!(
                    res["isError"], true,
                    "expected isError=true for {tool}.{param} case #{idx}"
                );

                let err_text = res["content"][0]["text"].as_str().unwrap();
                assert!(
                    err_text.len() <= MAX_ERR_BYTES,
                    "{tool}.{param} case #{idx} error text too large ({} > {MAX_ERR_BYTES}): {:?}",
                    err_text.len(),
                    &err_text[..err_text.len().min(120)]
                );
                assert!(
                    !contains_control_or_bidi(err_text)
                        && !err_text.chars().any(is_control_or_dangerous_format),
                    "{tool}.{param} case #{idx} leaked control/ANSI/bidi in error text: {err_text:?}"
                );

                let entries = srv.audit.entries();
                let last = entries.last().expect("expected audit entry");
                assert_eq!(last.outcome, AuditOutcome::Error);
                let reason = last.reason.as_deref().expect("expected audit reason");
                assert!(
                    reason.len() <= MAX_ERR_BYTES,
                    "{tool}.{param} case #{idx} audit reason too large ({} > {MAX_ERR_BYTES})",
                    reason.len()
                );
                assert!(
                    !contains_control_or_bidi(reason)
                        && !reason.chars().any(is_control_or_dangerous_format),
                    "{tool}.{param} case #{idx} leaked control/ANSI/bidi in audit reason: {reason:?}"
                );
                if let Some(pane_logged) = last.pane_id.as_deref() {
                    assert!(
                        pane_logged.len() <= MAX_ERR_BYTES,
                        "{tool}.{param} case #{idx} audit pane_id too large ({} > {MAX_ERR_BYTES})",
                        pane_logged.len()
                    );
                    assert!(
                        !contains_control_or_bidi(pane_logged)
                            && !pane_logged.chars().any(is_control_or_dangerous_format),
                        "{tool}.{param} case #{idx} leaked control/ANSI/bidi in audit pane_id: {pane_logged:?}"
                    );
                }
            }

            assert!(
                srv.runner.calls().is_empty(),
                "{tool}.{param} must never spawn zellij on invalid input"
            );
            assert!(
                srv.sleeper.durations().is_empty(),
                "{tool}.{param} must never sleep on invalid input"
            );
        };

        // list_panes: session
        assert_adversarial("list_panes", json!({}), "session", &invalid_common);

        // read_pane: session, pane_id (excluding valid plugin_N), full, ansi
        let rp_base = json!({"pane_id": "terminal_1"});
        assert_adversarial("read_pane", rp_base.clone(), "session", &invalid_common);
        assert_adversarial("read_pane", rp_base.clone(), "pane_id", &invalid_pane_ids);
        assert_adversarial("read_pane", rp_base.clone(), "full", &invalid_bools);
        assert_adversarial("read_pane", rp_base, "ansi", &invalid_bools);

        // send_command: session, pane_id, command, wait_ms
        let sc_base = json!({"pane_id": "terminal_1", "command": "echo hi"});
        assert_adversarial("send_command", sc_base.clone(), "session", &invalid_common);
        assert_adversarial("send_command", sc_base.clone(), "pane_id", &invalid_pane_ids);
        assert_adversarial("send_command", sc_base.clone(), "command", &invalid_payloads);
        assert_adversarial("send_command", sc_base, "wait_ms", &invalid_common);

        // send_text: session, pane_id, text, wait_ms
        let st_base = json!({"pane_id": "terminal_1", "text": "hello"});
        assert_adversarial("send_text", st_base.clone(), "session", &invalid_common);
        assert_adversarial("send_text", st_base.clone(), "pane_id", &invalid_pane_ids);
        assert_adversarial("send_text", st_base.clone(), "text", &invalid_payloads);
        assert_adversarial("send_text", st_base, "wait_ms", &invalid_common);
    }

    fn cfg_env(pairs: &[(&str, &str)]) -> McpConfig {
        McpConfig::from_lookup(|k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).into()))
            .unwrap()
    }

    fn ambig_out(stdout: &str, stderr: &str) -> Result<CommandOutput, RunnerError> {
        Ok(CommandOutput {
            exit_code: Some(0),
            stdout: stdout.into(),
            stderr: stderr.into(),
        })
    }

    #[test]
    fn build_pipe_args_url_vs_alias_vs_broadcast() {
        let base = cfg_env(&[]);
        let sess = SessionName::parse("dev").unwrap();
        assert_eq!(build_pipe_args(&base, None), vec!["pipe", "--name", "yamcp"]);
        assert_eq!(build_pipe_args(&base, Some(&sess)), vec!["--session", "dev", "pipe", "--name", "yamcp"]);

        let url_cfg = base.clone().with_plugin_target(Some(PluginTarget::parse("file:/tmp/p.wasm").unwrap()));
        assert_eq!(
            build_pipe_args(&url_cfg, Some(&sess)),
            vec!["--session", "dev", "pipe", "--name", "yamcp", "--plugin", "file:/tmp/p.wasm", "--plugin-configuration", "pipe_name=yamcp"]
        );

        let alias_cfg = base.with_plugin_target(Some(PluginTarget::parse("yamcp").unwrap()));
        assert_eq!(build_pipe_args(&alias_cfg, None), vec!["pipe", "--name", "yamcp", "--plugin", "yamcp"]);

        let alias_explicit = cfg_env(&[("ZELLIJ_PLUGIN_URL", "yamcp"), ("ZELLIJ_PLUGIN_CONFIGURATION", "pipe_name=custom")]);
        assert_eq!(
            build_pipe_args(&alias_explicit, None),
            vec!["pipe", "--name", "yamcp", "--plugin", "yamcp", "--plugin-configuration", "pipe_name=custom"]
        );
    }

    #[test]
    fn multi_session_exit_zero_redaction_main_fallback_and_approval_session() {
        let ambig_stdout = "\x1b[32;1msecret-alpha\x1b[m [Created \x1b[35;1m2s\x1b[m ago]\n\x1b[32;1msecret-beta\x1b[m [Created \x1b[35;1m1s\x1b[m ago]\n";
        let ambig_with_main = "\x1b[32;1mmain\x1b[m [Created \x1b[35;1m5s\x1b[m ago]\n\x1b[32;1mworker\x1b[m [Created \x1b[35;1m1s\x1b[m ago]\n";
        let ambig_stderr = "Please specify the session name to send actions to. The following sessions are active:\n";
        let approved = r#"{"status":"approved","id":"req-abc","pane_id":"","mode":"manual"}"#;
        let unset = cfg_env(&[]);
        let client_cfg = cfg_env(&[("ZELLIJ_READ_APPROVAL", "client")]);

        // 1. Ambiguous exit 0 without "main" -> redacted error with hint
        let srv_ambig = make_server(unset.clone(), vec![ambig_out(ambig_stdout, ambig_stderr)]);
        let res = srv_ambig.call_tool("list_sessions", &Map::new()).unwrap();
        let msg = res["content"][0]["text"].as_str().unwrap();
        assert_eq!(res["isError"], true);
        assert!(msg.contains("ZELLIJ_APPROVAL_SESSION") && !msg.contains("secret-alpha") && !msg.contains("secret-beta"));

        // 2. Ambiguous exit 0 with active "main" -> auto-retries on --session main & records audit.approval_session
        let srv_main = ZellijMcpServer::with_audit_sink(
            unset.clone(),
            FakeRunner::new(vec![
                ambig_out(ambig_with_main, ambig_stderr),
                ok_out(&format!("{approved}\n")),
                ok_out("main [Created 5s ago]\nworker [Created 1s ago]\n"),
            ]),
            || 1_000,
            || RequestId::parse("req-abc").unwrap(),
            RecordingAuditSink::default(),
        );
        assert_eq!(srv_main.call_tool("list_sessions", &Map::new()).unwrap()["isError"], false);
        let calls = srv_main.runner.calls();
        assert_eq!(calls.len(), 3);
        assert!(!calls[0].args.contains(&"--session".to_string()));
        assert_eq!(&calls[1].args[..2], ["--session", "main"]);
        assert_eq!(srv_main.audit.entries()[0].session, None);
        assert_eq!(srv_main.audit.entries()[0].approval_session.as_deref(), Some("main"));

        // 3. Invalid JSON stdout is redacted
        let srv_bad_json = make_server(unset.clone(), vec![ok_out("SECRET_SESSION_TOKEN_XYZ\nnot json at all")]);
        let bad_res = srv_bad_json.call_tool("list_sessions", &Map::new()).unwrap();
        let bad_msg = bad_res["content"][0]["text"].as_str().unwrap();
        assert_eq!(bad_res["isError"], true);
        assert!(bad_msg.contains("Invalid JSON decision") && bad_msg.contains("redacted") && !bad_msg.contains("SECRET_SESSION_TOKEN_XYZ"));

        // 4. ZELLIJ_APPROVAL_SESSION routes list_sessions, explicit session arg overrides it, audit records both
        assert!(!looks_like_session_list(""));
        assert!(!looks_like_session_list("{ \"a\": \"x [Created 1s ago]\ny [Created 2s ago]\" }"));
        assert!(!looks_like_session_list("[\"x [Created 1s ago]\",\n\"y [Created 2s ago]\"]"));
        assert!(looks_like_session_list("a [Created 1s ago]\nb [Created 2s ago]\n"));
        let cfg_appr = cfg_env(&[("ZELLIJ_APPROVAL_SESSION", "ops")]);
        assert_eq!(cfg_appr.approval_session().map(SessionName::as_str), Some("ops"));
        let srv_appr = ZellijMcpServer::with_audit_sink(
            cfg_appr,
            FakeRunner::new(vec![
                ok_out(&format!("{approved}\n")),
                ok_out("ops [Created 1s ago]\nwork [Created 2s ago]\n"),
                ok_out(&format!("{approved}\n")),
                ok_out("custom [Created 1s ago]\nwork [Created 2s ago]\n"),
            ]),
            || 1_000,
            || RequestId::parse("req-abc").unwrap(),
            RecordingAuditSink::default(),
        );
        let _ = srv_appr.call_tool("list_sessions", &Map::new()).unwrap();
        let mut override_args = Map::new();
        override_args.insert("session".into(), json!("custom"));
        let _ = srv_appr.call_tool("list_sessions", &override_args).unwrap();
        let acalls = srv_appr.runner.calls();
        assert_eq!(&acalls[0].args[..2], ["--session", "ops"]);
        assert_eq!(&acalls[2].args[..2], ["--session", "custom"]);
        let logged = srv_appr.audit.entries();
        assert_eq!((logged[0].session.as_ref(), logged[0].approval_session.as_deref()), (None, Some("ops")));
        assert_eq!((logged[1].session.as_ref(), logged[1].approval_session.as_deref()), (None, Some("custom")));

        // 5. Invalid session param fails without spawning zellij
        let mut bad_args = Map::new();
        bad_args.insert("session".into(), json!("../evil"));
        assert_eq!(srv_appr.call_tool("list_sessions", &bad_args).unwrap()["isError"], true);
        assert_eq!(srv_appr.runner.calls().len(), 4);

        // 6. list_panes & read_pane reject exit-0 ambiguous stdout cleanly
        let srv_lp = make_server(client_cfg.clone(), vec![ambig_out(ambig_stdout, "")]);
        let lp_res = srv_lp.call_tool("list_panes", &Map::new()).unwrap();
        assert_eq!(lp_res["isError"], true);
        assert!(!lp_res["content"][0]["text"].as_str().unwrap().contains("secret-alpha"));

        let mut rp_args = Map::new();
        rp_args.insert("pane_id".into(), json!("terminal_1"));
        let srv_rp = make_server(
            client_cfg.clone(),
            vec![ok_out(r#"[{"id":1,"is_plugin":false}]"#), ambig_out(ambig_stdout, ambig_stderr)],
        );
        let rp_res = srv_rp.call_tool("read_pane", &rp_args).unwrap();
        assert_eq!(rp_res["isError"], true);
        assert!(!rp_res["content"][0]["text"].as_str().unwrap().contains("secret-alpha"));

        // 7-8. send_command pipe & post-action capture reject exit-0 ambiguous output cleanly
        let mut sc_args = Map::new();
        sc_args.insert("pane_id".into(), json!("terminal_1"));
        sc_args.insert("command".into(), json!("echo hi"));
        let srv_sc = make_server(unset.clone(), vec![ambig_out(ambig_stdout, ambig_stderr)]);
        let sc_res = srv_sc.call_tool("send_command", &sc_args).unwrap();
        let sc_msg = sc_res["content"][0]["text"].as_str().unwrap();
        assert_eq!(sc_res["isError"], true);
        assert!(sc_msg.contains("multiple active Zellij sessions") && !sc_msg.contains("secret-alpha"));

        let srv_obs = make_server(
            unset.clone(),
            vec![
                ok_out(r#"{"status":"approved","id":"req-abc","pane_id":"terminal_1","mode":"manual"}"#),
                ambig_out(ambig_stdout, ambig_stderr),
            ],
        );
        let obs_res = srv_obs.call_tool("send_command", &sc_args).unwrap();
        assert_eq!(obs_res["isError"], false);
        let env: ActionResponse = serde_json::from_str(obs_res["content"][0]["text"].as_str().unwrap()).unwrap();
        match env.observation {
            PostActionObservation::Error { message, .. } => {
                assert!(!message.contains("secret-alpha") && message.contains("multiple active Zellij sessions"));
            }
            other => panic!("expected Error observation, got {other:?}"),
        }

        // 9-11. No false positives on dump-screen prose, JSON Rejected prose, or single-line "main"
        let prose = "Error: multiple active Zellij sessions exist; please specify a session.\n";
        let srv_prose = make_server(client_cfg.clone(), vec![ok_out(r#"[{"id":1,"is_plugin":false}]"#), ok_out(prose)]);
        let prose_res = srv_prose.call_tool("read_pane", &rp_args).unwrap();
        assert_eq!((prose_res["isError"].clone(), prose_res["content"][0]["text"].as_str()), (json!(false), Some(prose)));

        let rej_prose = r#"{"status":"rejected","id":"req-abc","pane_id":"","reason":"please specify a session"}"#;
        let rej_res = make_server(unset.clone(), vec![ok_out(&format!("{rej_prose}\n"))])
            .call_tool("list_sessions", &Map::new())
            .unwrap();
        assert_eq!((rej_res["isError"].clone(), rej_res["content"][0]["text"].as_str()), (json!(true), Some("please specify a session")));

        let bad_main = CommandOutput { exit_code: Some(0), stdout: "main".into(), stderr: ambig_stderr.into() };
        assert_eq!(
            check_ambiguous_session(&bad_main, None, ExpectedStdout::Json),
            AmbiguousSessionCheck::Ambiguous { has_active_main: false }
        );

        // 13-14. list_panes does not auto-route to "main"; read_pane propagates list-panes failure
        let srv_lp_no_main = make_server(unset, vec![ambig_out(ambig_with_main, ambig_stderr)]);
        assert_eq!(srv_lp_no_main.call_tool("list_panes", &Map::new()).unwrap()["isError"], true);
        assert_eq!(srv_lp_no_main.runner.calls().len(), 1);

        let srv_rp_fail = make_server(
            client_cfg,
            vec![Ok(CommandOutput { exit_code: Some(1), stdout: String::new(), stderr: "list-panes boom".into() })],
        );
        let rp_fail = srv_rp_fail.call_tool("read_pane", &rp_args).unwrap();
        assert_eq!(rp_fail["isError"], true);
        assert!(rp_fail["content"][0]["text"].as_str().unwrap().contains("list-panes boom"));
    }
}
