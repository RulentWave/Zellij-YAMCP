//! Pure, testable MCP stdio JSON-RPC 2.0 server bridging AI agents to Zellij `0.45.1`.
//!
//! All subprocess execution is abstracted behind [`ZellijRunner`], and time/ID
//! generation behind closures, enabling deterministic 100% branch and MC/D tests.

use crate::audit::{
    format_utc_rfc3339, AuditEntry, AuditEvent, AuditOutcome, AuditSink, NoopAuditSink,
};
pub use crate::protocol::{
    AnsiMode, ReadApprovalMode, ReadPaneOptions, ReadScope, READ_APPROVAL_MODE_ENV,
};
use crate::protocol::{
    parse_bool_flag, AnyPaneId, ApprovalDecision, BoundedPayload, CliArgValue, PipeName,
    PositiveTimeoutSecs, ProtocolError, ReadAction, RequestId, SanitizedText, SendMode,
    SessionName, TerminalPaneId, ValidatedApprovalRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::cell::Cell;
use std::io::{BufRead, Write};
use std::time::Duration;

pub const SERVER_NAME: &str = "zellij-ai-approval-mcp";
pub const SERVER_VERSION: &str = "0.1.0";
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

fn is_ambiguous_session_error(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    (lower.contains("multiple") && lower.contains("session"))
        || lower.contains("more than one session")
        || lower.contains("specify a session")
        || lower.contains("specify the session")
}

/// Validated MCP server configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct McpConfig {
    zellij_bin: CliArgValue,
    session: Option<SessionName>,
    plugin_url: Option<CliArgValue>,
    plugin_configuration: Option<CliArgValue>,
    pipe_name: PipeName,
    approval_timeout: PositiveTimeoutSecs,
    action_timeout: PositiveTimeoutSecs,
    read_approval_mode: ReadApprovalMode,
    allow_without_elicitation: bool,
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
            plugin_url,
            plugin_configuration,
            pipe_name,
            approval_timeout,
            action_timeout,
            read_approval_mode: ReadApprovalMode::Zellij,
            allow_without_elicitation: false,
        }
    }

    pub fn with_read_approval_mode(mut self, mode: ReadApprovalMode) -> Self {
        self.read_approval_mode = mode;
        self
    }

    pub fn with_allow_without_elicitation(mut self, allow: bool) -> Self {
        self.allow_without_elicitation = allow;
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
        let plugin_url = match non_empty_env("ZELLIJ_PLUGIN_URL") {
            Some(raw) => Some(CliArgValue::parse("ZELLIJ_PLUGIN_URL", &raw)?),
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

        Ok(Self {
            zellij_bin,
            session,
            plugin_url,
            plugin_configuration,
            pipe_name,
            approval_timeout,
            action_timeout,
            read_approval_mode,
            allow_without_elicitation,
        })
    }

    pub fn zellij_bin(&self) -> &str {
        self.zellij_bin.as_str()
    }

    pub fn session(&self) -> Option<&SessionName> {
        self.session.as_ref()
    }

    pub fn plugin_url(&self) -> Option<&CliArgValue> {
        self.plugin_url.as_ref()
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
}

/// JSON schema descriptors and MCP annotations for all exposed tools.
pub fn tool_definitions() -> Value {
    let session_schema = json!({
        "type": "string",
        "description": "Optional Zellij session name (overrides ZELLIJ_SESSION; use list_sessions to discover available sessions)."
    });
    json!([
        {
            "name": "list_sessions",
            "description": "List available Zellij sessions on this host as structured JSON ({name, active, raw}). Requires human approval (Zellij AI Approval Gate by default; configurable via ZELLIJ_READ_APPROVAL).",
            "inputSchema": {
                "type": "object",
                "properties": {},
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
            "description": "Queue a shell command for human approval in the Zellij AI Approval Gate plugin pane. On approval, writes the command and appends Enter.",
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
                    }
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
            "description": "Queue raw text for human approval in the Zellij AI Approval Gate plugin pane. On approval, writes the text without appending Enter.",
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
                    }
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
) -> String {
    let detail = format_failure_detail(out);
    if session.is_none() && is_ambiguous_session_error(&detail) {
        format!(
            "{action} failed: {detail} (Hint: multiple Zellij sessions exist; call 'list_sessions' and pass the target name via the 'session' parameter, or set ZELLIJ_SESSION.)"
        )
    } else {
        format!("{action} failed: {detail}")
    }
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
        auto_approved: bool,
    },
    Rejected {
        decision: ApprovalDecision,
        reason: String,
    },
    TimedOut {
        decision: ApprovalDecision,
        reason: String,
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
pub struct ZellijMcpServer<R, C, I, A = NoopAuditSink> {
    config: McpConfig,
    runner: R,
    clock_ms: C,
    id_factory: I,
    audit: A,
    client_supports_elicitation: Cell<bool>,
    next_elicitation_id: Cell<u64>,
}

impl<R, C, I> ZellijMcpServer<R, C, I, NoopAuditSink>
where
    R: ZellijRunner,
    C: Fn() -> u64,
    I: Fn() -> RequestId,
{
    pub fn new(config: McpConfig, runner: R, clock_ms: C, id_factory: I) -> Self {
        Self::with_audit_sink(config, runner, clock_ms, id_factory, NoopAuditSink)
    }
}

impl<R, C, I, A> ZellijMcpServer<R, C, I, A>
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
            client_supports_elicitation: Cell::new(false),
            next_elicitation_id: Cell::new(1),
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

        let mut args = Self::base_args_for(session);
        args.extend([
            "pipe".to_string(),
            "--name".to_string(),
            self.config.pipe_name.as_str().to_string(),
        ]);
        if let Some(plugin_url) = &self.config.plugin_url {
            args.push("--plugin".to_string());
            args.push(plugin_url.as_str().to_string());
            let plugin_cfg = match &self.config.plugin_configuration {
                Some(cfg) => cfg.as_str().to_string(),
                None => format!("pipe_name={}", self.config.pipe_name.as_str()),
            };
            args.push("--plugin-configuration".to_string());
            args.push(plugin_cfg);
        }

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
                let decision = ApprovalDecision {
                    id: request.id().as_str().to_string(),
                    approved: false,
                    pane_id: request.decision_pane_id(),
                    reason: Some(reason.clone()),
                    auto_approved: None,
                };
                return PipeApprovalOutcome::TimedOut { decision, reason };
            }
            Err(RunnerError::Io(e)) => {
                return PipeApprovalOutcome::Error(format!("Failed to execute zellij pipe: {e}"));
            }
            Ok(out) => out,
        };

        if out.exit_code != Some(0) {
            return PipeApprovalOutcome::Error(format_zellij_failure("zellij pipe", &out, session));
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
                if decision.id != request.id().as_str() {
                    return PipeApprovalOutcome::Error(format!(
                        "Mismatched decision id from approval plugin: expected '{}', got '{}'.",
                        request.id().as_str(),
                        SanitizedText::from_untrusted(&decision.id)
                    ));
                }
                if decision.approved {
                    PipeApprovalOutcome::Approved {
                        auto_approved: decision.auto_approved == Some(true),
                        decision,
                    }
                } else {
                    let reason = decision
                        .reason
                        .clone()
                        .unwrap_or_else(|| "Rejected by user in Zellij approval UI.".to_string());
                    PipeApprovalOutcome::Rejected { decision, reason }
                }
            }
            Err(err) => PipeApprovalOutcome::Error(format!(
                "Invalid JSON decision from approval plugin: {err} (raw: {})",
                SanitizedText::from_untrusted(trimmed)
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
                let meta = ReadAuditMeta {
                    pipe_name: Some(self.config.pipe_name.as_str().to_string()),
                    request_id: Some(req_id.as_str().to_string()),
                };
                let request = ValidatedApprovalRequest::new_read(
                    req_id,
                    action,
                    Some(SanitizedText::from_untrusted(SERVER_NAME)),
                    Some(expires_at),
                );
                match self.request_plugin_approval(pipe_session, &request) {
                    PipeApprovalOutcome::Approved { .. } => ReadAuthOutcome::Approved(meta),
                    PipeApprovalOutcome::Rejected { reason, .. } => ReadAuthOutcome::Rejected {
                        meta,
                        message: reason,
                    },
                    PipeApprovalOutcome::TimedOut { reason, .. } => ReadAuthOutcome::TimedOut {
                        meta,
                        message: reason,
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

    fn tool_list_sessions<E: ElicitationChannel>(&self, elicitor: &mut E) -> Value {
        let prompt = format_list_sessions_elicitation_message();
        let meta = match self.authorize_read_action(
            ReadAction::ListSessions,
            self.config.session.as_ref(),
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
                let msg = format_zellij_failure("zellij action list-panes", &out, session.as_ref());
                (AuditOutcome::Error, Some(msg.clone()), None, tool_text(msg, true))
            }
            Ok(out) => {
                let body = out.stdout.trim().to_string();
                let len = body.len();
                (AuditOutcome::Ok, None, Some(len), tool_text(body, false))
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
                    pane_id: Some(SanitizedText::from_untrusted(raw_pane).as_str().to_string()),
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
                let msg = format_zellij_failure("zellij action list-panes", &out, session.as_ref());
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
            Ok(out) => out,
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
                let msg =
                    format_zellij_failure("zellij action dump-screen", &out, session.as_ref());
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
                pane_id: Some(SanitizedText::from_untrusted(raw_pane).as_str().to_string()),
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
                    pane_id: Some(SanitizedText::from_untrusted(raw_pane).as_str().to_string()),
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

        let req_id = (self.id_factory)();
        let now_ms = (self.clock_ms)();
        let expires_at = now_ms.saturating_add(self.config.approval_timeout.as_millis_u64());
        let logged_payload = Some(payload.as_str().to_string());
        let logged_req_id = Some(req_id.as_str().to_string());
        let logged_pane = Some(pane_id.canonical());

        let request = ValidatedApprovalRequest::new(
            req_id,
            pane_id,
            payload,
            mode,
            Some(SanitizedText::from_untrusted(SERVER_NAME)),
            Some(expires_at),
        );

        match self.request_plugin_approval(session.as_ref(), &request) {
            PipeApprovalOutcome::Approved {
                decision,
                auto_approved,
            } => {
                let outcome = if auto_approved {
                    AuditOutcome::ApprovedAuto
                } else {
                    AuditOutcome::ApprovedManual
                };
                self.record_send(SendAudit {
                    session: session.as_ref(),
                    mode,
                    request_id: logged_req_id,
                    pane_id: logged_pane,
                    payload: logged_payload,
                    outcome,
                    reason: decision.reason.clone(),
                });
                let body = serde_json::to_string(&decision).unwrap_or_default();
                tool_text(body, false)
            }
            PipeApprovalOutcome::Rejected { decision, .. } => {
                self.record_send(SendAudit {
                    session: session.as_ref(),
                    mode,
                    request_id: logged_req_id,
                    pane_id: logged_pane,
                    payload: logged_payload,
                    outcome: AuditOutcome::Rejected,
                    reason: decision.reason.clone(),
                });
                let body = serde_json::to_string(&decision).unwrap_or_default();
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
                let body = serde_json::to_string(&decision).unwrap_or_default();
                tool_text(body, true)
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
            "list_sessions" => Ok(self.tool_list_sessions(elicitor)),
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
pub fn serve_stdio<Rd, Wr, R, C, I, A>(
    mut reader: Rd,
    mut writer: Wr,
    server: &ZellijMcpServer<R, C, I, A>,
) -> std::io::Result<()>
where
    Rd: BufRead,
    Wr: Write,
    R: ZellijRunner,
    C: Fn() -> u64,
    I: Fn() -> RequestId,
    A: AuditSink,
{
    serve_stdio_with_limit(&mut reader, &mut writer, server, MAX_RPC_LINE_BYTES)
}

pub fn serve_stdio_with_limit<Rd, Wr, R, C, I, A>(
    reader: &mut Rd,
    writer: &mut Wr,
    server: &ZellijMcpServer<R, C, I, A>,
    max_line_bytes: usize,
) -> std::io::Result<()>
where
    Rd: BufRead,
    Wr: Write,
    R: ZellijRunner,
    C: Fn() -> u64,
    I: Fn() -> RequestId,
    A: AuditSink,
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
            PipeName::parse("ai_approval").unwrap(),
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
            PipeName::parse("ai_approval").unwrap(),
            PositiveTimeoutSecs::parse(45.0).unwrap(),
            PositiveTimeoutSecs::parse(15.0).unwrap(),
        )
        .with_read_approval_mode(ReadApprovalMode::Elicitation)
    }

    fn make_server(
        cfg: McpConfig,
        responses: Vec<Result<CommandOutput, RunnerError>>,
    ) -> ZellijMcpServer<FakeRunner, impl Fn() -> u64, impl Fn() -> RequestId> {
        ZellijMcpServer::new(
            cfg,
            FakeRunner::new(responses),
            || 1_000_000,
            || RequestId::parse("req-abc").unwrap(),
        )
    }

    #[test]
    fn config_from_lookup_defaults_overrides_and_errors() {
        // Defaults when env is empty
        let empty = McpConfig::from_lookup(|_| None).unwrap();
        assert_eq!(empty.zellij_bin(), "zellij");
        assert!(empty.session().is_none());
        assert!(empty.plugin_url().is_none());
        assert!(empty.plugin_configuration().is_none());
        assert_eq!(empty.pipe_name().as_str(), "ai_approval");
        assert_eq!(empty.approval_timeout().as_secs_f64(), 120.0);
        assert_eq!(empty.action_timeout().as_secs_f64(), 15.0);
        assert_eq!(empty.read_approval_mode(), ReadApprovalMode::Zellij);
        assert!(!empty.allow_without_elicitation());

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

        // Client mode and explicit zellij mode
        let cli_cfg =
            McpConfig::from_lookup(|k| (k == READ_APPROVAL_MODE_ENV).then(|| "CLIENT".into()))
                .unwrap();
        assert_eq!(cli_cfg.read_approval_mode(), ReadApprovalMode::Client);
        let zj_cfg =
            McpConfig::from_lookup(|k| (k == READ_APPROVAL_MODE_ENV).then(|| "zellij".into()))
                .unwrap();
        assert_eq!(zj_cfg.read_approval_mode(), ReadApprovalMode::Zellij);

        // Blank env values fall back cleanly (ZELLIJ_READ_APPROVAL defaults to Zellij)
        let blank = McpConfig::from_lookup(|_| Some("   ".into())).unwrap();
        assert_eq!(blank.zellij_bin(), "zellij");
        assert!(blank.session().is_none());
        assert_eq!(blank.read_approval_mode(), ReadApprovalMode::Zellij);
        assert!(!blank.allow_without_elicitation());

        // Invalid timeout / pipe_name / session / bin / plugin_url / plugin_configuration / read_approval rejected
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_APPROVAL_TIMEOUT").then(|| "0".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_APPROVAL_TIMEOUT").then(|| "NaN".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_APPROVAL_TIMEOUT").then(|| "inf".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_PIPE_NAME").then(|| "-bad".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_SESSION").then(|| "-bad".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_BIN").then(|| "-bad".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_PLUGIN_URL").then(|| "--inject".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == "ZELLIJ_PLUGIN_CONFIGURATION").then(|| "a\nb".into())).is_err());
        assert!(McpConfig::from_lookup(|k| (k == READ_APPROVAL_MODE_ENV).then(|| "bogus".into())).is_err());
    }

    #[test]
    fn jsonrpc_methods_annotations_and_error_paths_mcdc() {
        let srv = make_server(test_config(), vec![]);
        assert_eq!(srv.config().pipe_name().as_str(), "ai_approval");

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
        let decision = json!({"id": "req-abc", "approved": true, "pane_id": "terminal_2"});
        let srv = make_server(
            test_config(),
            vec![
                ok_out(&format!("{decision}\n")),
                ok_out("{\"id\":\"req-abc\",\"approved\":false,\"pane_id\":\"terminal_1\",\"reason\":\"no\"}\n"),
            ],
        );

        let cmd_args = json!({"pane_id": "2", "command": "pytest -q"})
            .as_object()
            .unwrap()
            .clone();
        let res = srv.call_tool("send_command", &cmd_args).unwrap();
        assert_eq!(res["isError"], false);
        assert_eq!(
            serde_json::from_str::<Value>(res["content"][0]["text"].as_str().unwrap()).unwrap(),
            decision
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
                "ai_approval",
                "--plugin",
                "file:/opt/plugin.wasm",
                "--plugin-configuration",
                "pipe_name=ai_approval",
            ]
        );
        let stdin_raw = call.stdin.as_deref().unwrap();
        assert!(stdin_raw.ends_with('\n'));
        let wire: WireWriteRequest = serde_json::from_str(stdin_raw.trim()).unwrap();
        assert_eq!(wire.id, "req-abc");
        assert_eq!(wire.pane_id, "terminal_2");
        assert_eq!(wire.text, "pytest -q");
        assert!(wire.press_enter);
        assert_eq!(wire.expires_at_epoch_ms, Some(1_045_000));

        // send_text sets press_enter=false
        let txt_args = json!({"pane_id": "terminal_1", "text": "hello"})
            .as_object()
            .unwrap()
            .clone();
        let res2 = srv.call_tool("send_text", &txt_args).unwrap();
        assert_eq!(res2["isError"], false);
        let wire2: WireWriteRequest =
            serde_json::from_str(srv.runner.calls()[1].stdin.as_deref().unwrap().trim()).unwrap();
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
            vec![ok_out(
                "{\"id\":\"req-abc\",\"approved\":true,\"pane_id\":\"terminal_1\"}\n",
            )],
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

        // No plugin_url omits --plugin and --plugin-configuration
        let cfg2 = McpConfig::from_lookup(|_| None).unwrap();
        let srv2 = make_server(
            cfg2,
            vec![ok_out(
                "{\"id\":\"req-abc\",\"approved\":true,\"pane_id\":\"terminal_1\"}\n",
            )],
        );
        assert_eq!(srv2.call_tool("send_command", &args).unwrap()["isError"], false);
        assert_eq!(srv2.runner.calls()[0].args, vec!["pipe", "--name", "ai_approval"]);
    }

    #[test]
    fn send_validation_and_runner_error_paths() {
        let srv = make_server(
            test_config(),
            vec![
                Err(RunnerError::TimedOut),
                Err(RunnerError::Io("not found".into())),
                fail_out(Some(1), "", "pipe error"),
                ok_out("   \n"),
                ok_out("not valid json\x1b[31m\n"),
                ok_out("{\"id\":\"req-other\",\"approved\":true,\"pane_id\":\"terminal_1\"}\n"),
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
        assert!(srv.runner.calls().is_empty());

        let valid = json!({"pane_id": "terminal_1", "command": "ls"})
            .as_object()
            .unwrap()
            .clone();

        // Timeout
        let t = srv.call_tool("send_command", &valid).unwrap();
        assert_eq!(t["isError"], true);
        let t_json: Value = serde_json::from_str(t["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(t_json["approved"], false);
        assert!(t_json["reason"].as_str().unwrap().contains("Timed out"));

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
                // 4. send_command manual approve
                ok_out(r#"{"id":"req-abc","approved":true,"pane_id":"terminal_1"}"#),
                // 5. send_command auto approve
                ok_out(r#"{"id":"req-abc","approved":true,"auto_approved":true,"pane_id":"terminal_1"}"#),
                // 6. send_command reject
                ok_out(r#"{"id":"req-abc","approved":false,"pane_id":"terminal_1","reason":"user said no"}"#),
                // 7. send_command timeout
                Err(RunnerError::TimedOut),
                // 8. send_text manual approve
                ok_out(r#"{"id":"req-abc","approved":true,"pane_id":"terminal_1"}"#),
            ]),
            || 1_797_792_301_123, // 2026-12-20T18:45:01.123Z
            || RequestId::parse("req-abc").unwrap(),
            sink,
        );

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
        assert_eq!(entries.len(), 9);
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

        // Verify send_command outcomes
        assert_eq!(entries[3].event, AuditEvent::SendCommand);
        assert_eq!(entries[3].outcome, AuditOutcome::ApprovedManual);
        assert_eq!(entries[3].payload.as_deref(), Some("echo hi"));
        assert_eq!(entries[3].press_enter, Some(true));
        assert_eq!(entries[3].request_id.as_deref(), Some("req-abc"));
        assert_eq!(entries[3].pipe_name.as_deref(), Some("ai_approval"));

        assert_eq!(entries[4].outcome, AuditOutcome::ApprovedAuto);
        assert_eq!(entries[5].outcome, AuditOutcome::Rejected);
        assert_eq!(entries[5].reason.as_deref(), Some("user said no"));
        assert_eq!(entries[6].outcome, AuditOutcome::TimedOut);

        // Verify send_text entry
        assert_eq!(entries[7].event, AuditEvent::SendText);
        assert_eq!(entries[7].press_enter, Some(false));
        assert_eq!(entries[7].payload.as_deref(), Some("raw input"));
        assert_eq!(entries[7].outcome, AuditOutcome::ApprovedManual);

        // Verify validation error entry
        assert_eq!(entries[8].event, AuditEvent::SendCommand);
        assert_eq!(entries[8].outcome, AuditOutcome::Error);
        assert_eq!(entries[8].pane_id.as_deref(), Some("plugin_2"));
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
                // Explicit session overrides ZELLIJ_SESSION on send_command
                ok_out(r#"{"id":"req-abc","approved":true,"pane_id":"terminal_1"}"#),
                // Null session falls back to ZELLIJ_SESSION="work" on send_text
                ok_out(r#"{"id":"req-abc","approved":true,"pane_id":"terminal_1"}"#),
                // Error WITH explicit session does NOT append ambiguous-session hint
                fail_out(Some(1), "", "There are multiple sessions running"),
            ]),
            || 1_797_792_301_123,
            || RequestId::parse("req-abc").unwrap(),
            sink,
        );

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

        let null_st = json!({"session": null, "pane_id": "1", "text": "hi"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(srv.call_tool("send_text", &null_st).unwrap()["isError"], false);
        assert_eq!(srv.runner.calls()[4].args[..2], ["--session", "work"]);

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
        assert_eq!(entries[3].session.as_deref(), Some("work"));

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
                ok_out(r#"{"id":"req-abc","approved":true,"pane_id":"terminal_1"}"#),
            ]),
            || 1_797_792_301_123,
            || RequestId::parse("req-abc").unwrap(),
            sink_el,
        );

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

        // Verify audit outcomes (10 tool invocations recorded)
        let audit = srv_el.audit.entries();
        assert_eq!(audit.len(), 10);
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
        assert_eq!((audit[9].event, audit[9].outcome), (AuditEvent::ListSessions, AuditOutcome::Error));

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
            PipeName::parse("ai_approval").unwrap(),
            PositiveTimeoutSecs::parse(30.0).unwrap(),
            PositiveTimeoutSecs::parse(15.0).unwrap(),
        );
        assert_eq!(default_cfg.read_approval_mode(), ReadApprovalMode::Zellij);

        let sink_z = RecordingAuditSink::default();
        let srv_z = ZellijMcpServer::with_audit_sink(
            default_cfg,
            FakeRunner::new(vec![
                // (a) list_sessions: pipe approved -> runs list-sessions
                ok_out(r#"{"id":"req-abc","approved":true,"pane_id":""}"#),
                ok_out("work [Created 1m ago]\n"),
                // (b) list_sessions: pipe rejected -> does NOT run list-sessions
                ok_out(r#"{"id":"req-abc","approved":false,"pane_id":"","reason":"user said no"}"#),
                // (c) list_sessions: pipe timed out -> AuditOutcome::TimedOut
                Err(RunnerError::TimedOut),
                // (d) list_sessions: pipe mismatched id -> AuditOutcome::Error
                ok_out(r#"{"id":"req-wrong","approved":true,"pane_id":""}"#),
                // (e) list_panes (explicit session override): pipe auto-approved -> runs list-panes
                ok_out(r#"{"id":"req-abc","approved":true,"auto_approved":true,"pane_id":""}"#),
                ok_out(panes_json),
                // (f) list_panes: pipe rejected
                ok_out(r#"{"id":"req-abc","approved":false,"pane_id":""}"#),
                // (g) list_panes: pipe timed out
                Err(RunnerError::TimedOut),
                // (h) list_panes: pipe error
                Err(RunnerError::Io("pipe io fail".into())),
                // (i) read_pane (plugin_2, full=true, ansi=true): pipe approved -> list-panes + dump-screen
                ok_out(r#"{"id":"req-abc","approved":true,"pane_id":"plugin_2"}"#),
                ok_out(panes_json),
                ok_out("plugin output"),
                // (j) read_pane: pipe rejected -> does NOT run list-panes or dump-screen
                ok_out(r#"{"id":"req-abc","approved":false,"pane_id":"terminal_1","reason":"nope"}"#),
                // (k) read_pane: pipe timed out
                Err(RunnerError::TimedOut),
                // (l) read_pane: pipe error (empty stdout)
                ok_out("   \n"),
            ]),
            || 1_797_792_301_000,
            || RequestId::parse("req-abc").unwrap(),
            sink_z,
        );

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
                "ai_approval",
                "--plugin",
                "file:/opt/plugin.wasm",
                "--plugin-configuration",
                "pipe_name=ai_approval",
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
            assert_eq!(audit_z[idx].pipe_name.as_deref(), Some("ai_approval"));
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
            "file:/C:/Users/alice/AppData/Roaming/Zellij/config/plugins/zellij-ai-approval.wasm";
        let cfg = McpConfig::from_lookup(|k| match k {
            "ZELLIJ_BIN" => Some(r"C:\Program Files\Zellij\zellij.exe".into()),
            "ZELLIJ_PLUGIN_URL" => Some(win_uri.into()),
            "ZELLIJ_PIPE_NAME" => Some("ai_approval".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.zellij_bin(), r"C:\Program Files\Zellij\zellij.exe");
        assert_eq!(cfg.plugin_url().map(CliArgValue::as_str), Some(win_uri));

        // Verify CommandSpec passes exact Windows binary and literal file:/C:/... URI
        let srv = make_server(
            cfg,
            vec![ok_out(
                "{\"id\":\"req-abc\",\"approved\":true,\"pane_id\":\"terminal_1\"}\r\n",
            )],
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
                "ai_approval",
                "--plugin",
                win_uri,
                "--plugin-configuration",
                "pipe_name=ai_approval",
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
}
