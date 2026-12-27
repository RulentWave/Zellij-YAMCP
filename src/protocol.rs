//! Shared wire/protocol types, type-system invariants, sanitization, and
//! bounded approval queue with TTL expiry.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::time::Duration;

/// Maximum allowed command/text payload size in bytes (64 KiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 65_536;

/// Maximum allowed raw JSON wire message size in bytes (128 KiB).
pub const MAX_WIRE_MESSAGE_BYTES: usize = 131_072;

/// Maximum length of a request identifier in bytes.
pub const MAX_REQUEST_ID_LEN: usize = 128;

/// Maximum length of a Zellij pipe name in bytes.
pub const MAX_PIPE_NAME_LEN: usize = 64;

/// Maximum length of a Zellij session name in bytes.
pub const MAX_SESSION_NAME_LEN: usize = 128;

/// Maximum allowed timeout in seconds (24 hours).
pub const MAX_TIMEOUT_SECS: f64 = 86_400.0;

/// Default maximum number of concurrently pending approval requests.
pub const DEFAULT_QUEUE_LIMIT: usize = 64;

/// Upper bound on configurable queue limits.
pub const MAX_QUEUE_LIMIT: usize = 1_024;

/// Default number of history entries retained in memory.
pub const MAX_HISTORY: usize = 20;

/// Default Zellij pipe name.
pub const DEFAULT_PIPE_NAME: &str = "yamcp";

/// Maximum character length for untrusted input snippets echoed in error
/// messages or audit metadata.
pub const MAX_ERROR_SNIPPET_CHARS: usize = 64;

/// Environment variable selecting how read-only MCP tools (`list_sessions`,
/// `list_panes`, `read_pane`) request human approval.
pub const READ_APPROVAL_MODE_ENV: &str = "ZELLIJ_READ_APPROVAL";

/// Default delay (milliseconds) before capturing the target pane's visible screen
/// after an approved `send_command` or `send_text` action.
pub const DEFAULT_POST_ACTION_DELAY_MS: u64 = 250;

/// Maximum allowed post-action screen capture delay in milliseconds (5 seconds).
pub const MAX_POST_ACTION_DELAY_MS: u64 = 5_000;

/// Environment variable configuring the post-action screen capture delay in
/// milliseconds (`0` disables post-action capture; `1..=5000` enables capture
/// after that delay; unset/blank defaults to `250`).
pub const POST_ACTION_DELAY_ENV: &str = "ZELLIJ_ACTION_READ_DELAY_MS";

/// Environment variable specifying which Zellij session hosts the approval
/// gate plugin for `list_sessions` when `ZELLIJ_SESSION` is unset.
pub const APPROVAL_SESSION_ENV: &str = "ZELLIJ_APPROVAL_SESSION";

/// Typed validation and protocol errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    PluginPaneForbidden(String),
    InvalidPaneId(String),
    EmptyValue(&'static str),
    MissingField(&'static str),
    ValueTooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    InvalidCharacters {
        field: &'static str,
        detail: &'static str,
    },
    InvalidTimeout(String),
    InvalidQueueLimit {
        value: usize,
        max: usize,
    },
    QueueFull {
        limit: usize,
    },
    InvalidReadApprovalMode(String),
    InvalidReadAction(String),
    InvalidCaptureDelay(String),
    InvalidPopupMode(String),
    InvalidNotifyMode(String),
    UnexpectedControlRequest(&'static str),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PluginPaneForbidden(raw) => write!(
                f,
                "Refused to write to plugin pane '{}'; only terminal panes are allowed.",
                SanitizedText::from_untrusted_bounded(raw, MAX_ERROR_SNIPPET_CHARS)
            ),
            Self::InvalidPaneId(raw) => write!(
                f,
                "Invalid pane_id '{}'. Expected 'terminal_<n>', 'plugin_<n>', or '<n>' with ASCII digits.",
                SanitizedText::from_untrusted_bounded(raw, MAX_ERROR_SNIPPET_CHARS)
            ),
            Self::EmptyValue(field) => write!(f, "Parameter '{field}' must not be empty."),
            Self::MissingField(field) => write!(f, "Missing required parameter '{field}'."),
            Self::ValueTooLong { field, len, max } => {
                write!(f, "Parameter '{field}' is too large ({len} bytes > max {max} bytes).")
            }
            Self::InvalidCharacters { field, detail } => {
                write!(f, "Parameter '{field}' contains invalid characters: {detail}.")
            }
            Self::InvalidTimeout(raw) => write!(
                f,
                "Invalid timeout '{}'. Expected a finite number > 0 and <= {MAX_TIMEOUT_SECS}.",
                SanitizedText::from_untrusted_bounded(raw, MAX_ERROR_SNIPPET_CHARS)
            ),
            Self::InvalidQueueLimit { value, max } => {
                write!(f, "Invalid queue limit {value}. Expected 1..={max}.")
            }
            Self::QueueFull { limit } => {
                write!(f, "Approval queue is full (limit {limit}); request rejected.")
            }
            Self::InvalidReadApprovalMode(raw) => write!(
                f,
                "Invalid {READ_APPROVAL_MODE_ENV} '{}'. Expected 'zellij', 'elicitation', or 'client'.",
                SanitizedText::from_untrusted_bounded(raw, MAX_ERROR_SNIPPET_CHARS)
            ),
            Self::InvalidReadAction(raw) => write!(
                f,
                "Invalid read action '{}'. Expected 'list_sessions', 'list_panes', or 'read_pane'.",
                SanitizedText::from_untrusted_bounded(raw, MAX_ERROR_SNIPPET_CHARS)
            ),
            Self::InvalidCaptureDelay(raw) => write!(
                f,
                "Invalid post-action capture delay '{}'. Expected an integer in 0..={MAX_POST_ACTION_DELAY_MS} (0 disables post-action screen capture).",
                SanitizedText::from_untrusted_bounded(raw, MAX_ERROR_SNIPPET_CHARS)
            ),
            Self::InvalidPopupMode(raw) => write!(
                f,
                "Invalid popup_mode '{}'. Expected 'disabled', 'on_request', or 'on_request_auto_hide'.",
                SanitizedText::from_untrusted_bounded(raw, MAX_ERROR_SNIPPET_CHARS)
            ),
            Self::InvalidNotifyMode(raw) => write!(
                f,
                "Invalid notify mode '{}'. Expected 'off' or 'bell'.",
                SanitizedText::from_untrusted_bounded(raw, MAX_ERROR_SNIPPET_CHARS)
            ),
            Self::UnexpectedControlRequest(kind) => write!(
                f,
                "Control request '{kind}' cannot be converted into an approval request."
            ),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Parse strictly non-empty ASCII decimal digits into `u32`.
/// Rejects `+1`, `-1`, Unicode digits, whitespace, empty strings, and `u32` overflow.
fn parse_ascii_u32(digits: &str, raw: &str) -> Result<u32, ProtocolError> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::InvalidPaneId(raw.to_string()));
    }
    digits
        .parse::<u32>()
        .map_err(|_| ProtocolError::InvalidPaneId(raw.to_string()))
}

/// Validated terminal pane ID (`terminal_<u32>`).
/// By construction, cannot represent `plugin_<id>` or non-ASCII digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TerminalPaneId(u32);

impl TerminalPaneId {
    /// Construct directly from a known terminal pane numeric ID.
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// Parse `"terminal_<ascii-digits>"` or bare `"<ascii-digits>"`.
    /// Explicitly rejects `"plugin_..."`.
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("terminal_") {
            Ok(Self(parse_ascii_u32(rest, raw)?))
        } else if trimmed.starts_with("plugin_") {
            Err(ProtocolError::PluginPaneForbidden(trimmed.to_string()))
        } else {
            Ok(Self(parse_ascii_u32(trimmed, raw)?))
        }
    }

    /// Underlying Zellij numeric terminal pane ID.
    pub const fn id(self) -> u32 {
        self.0
    }

    /// Canonical Zellij string form (`"terminal_<id>"`).
    pub fn canonical(self) -> String {
        format!("terminal_{}", self.0)
    }
}

impl fmt::Display for TerminalPaneId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "terminal_{}", self.0)
    }
}

impl std::str::FromStr for TerminalPaneId {
    type Err = ProtocolError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for TerminalPaneId {
    type Error = ProtocolError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for TerminalPaneId {
    type Error = ProtocolError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl Serialize for TerminalPaneId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical())
    }
}

impl<'de> Deserialize<'de> for TerminalPaneId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Any readable Zellij pane target (terminal or plugin), used by `read_pane`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnyPaneId {
    Terminal(TerminalPaneId),
    Plugin(u32),
}

impl AnyPaneId {
    /// Parse `"terminal_<ascii-digits>"`, `"plugin_<ascii-digits>"`, or bare `"<ascii-digits>"`.
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("terminal_") {
            Ok(Self::Terminal(TerminalPaneId(parse_ascii_u32(rest, raw)?)))
        } else if let Some(rest) = trimmed.strip_prefix("plugin_") {
            Ok(Self::Plugin(parse_ascii_u32(rest, raw)?))
        } else {
            Ok(Self::Terminal(TerminalPaneId(parse_ascii_u32(trimmed, raw)?)))
        }
    }

    /// Canonical Zellij string form (`"terminal_<id>"` or `"plugin_<id>"`).
    pub fn canonical(self) -> String {
        match self {
            Self::Terminal(t) => t.canonical(),
            Self::Plugin(id) => format!("plugin_{id}"),
        }
    }

    /// Narrow to a writable terminal pane, refusing plugin panes.
    pub fn into_terminal(self) -> Result<TerminalPaneId, ProtocolError> {
        match self {
            Self::Terminal(t) => Ok(t),
            Self::Plugin(id) => Err(ProtocolError::PluginPaneForbidden(format!("plugin_{id}"))),
        }
    }
}

impl fmt::Display for AnyPaneId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

/// Whether an approved payload appends carriage return (`\r`) or sends raw text only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendMode {
    Command,
    Text,
}

impl SendMode {
    pub const fn press_enter(self) -> bool {
        match self {
            Self::Command => true,
            Self::Text => false,
        }
    }

    pub const fn from_press_enter(press_enter: bool) -> Self {
        if press_enter {
            Self::Command
        } else {
            Self::Text
        }
    }
}

/// Validated strictly positive post-action screen capture delay in milliseconds
/// (`1..=MAX_POST_ACTION_DELAY_MS`).
///
/// By construction, cannot represent `0` or values above `5_000` ms, making
/// `PostActionCapture::AfterDelay { delay_ms: 0 }` unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CaptureDelayMs(u64);

impl CaptureDelayMs {
    /// Default capture delay (`250` ms).
    pub const DEFAULT: Self = Self(DEFAULT_POST_ACTION_DELAY_MS);

    /// Construct a validated delay in `1..=MAX_POST_ACTION_DELAY_MS`.
    pub fn new(ms: u64) -> Result<Self, ProtocolError> {
        if ms == 0 || ms > MAX_POST_ACTION_DELAY_MS {
            return Err(ProtocolError::InvalidCaptureDelay(ms.to_string()));
        }
        Ok(Self(ms))
    }

    /// Underlying delay in milliseconds (`1..=5_000`).
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Lossless `Duration` conversion.
    pub const fn as_duration(self) -> Duration {
        Duration::from_millis(self.0)
    }
}

impl fmt::Display for CaptureDelayMs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}ms", self.0)
    }
}

impl Serialize for CaptureDelayMs {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0)
    }
}

impl<'de> Deserialize<'de> for CaptureDelayMs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u64::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Policy controlling whether an approved write (`send_command` / `send_text`)
/// automatically captures the target pane's visible screen after a short delay.
///
/// Defaults to [`Self::Disabled`] when omitted on the raw wire (e.g. direct
/// `zellij pipe` callers), while [`Self::default_after_delay`] (`250` ms) is the
/// default for the MCP server and unset/blank `ZELLIJ_ACTION_READ_DELAY_MS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PostActionCapture {
    #[default]
    Disabled,
    AfterDelay {
        delay_ms: CaptureDelayMs,
    },
}

impl PostActionCapture {
    /// Default enabled capture policy (`AfterDelay { delay_ms: 250ms }`).
    pub const fn default_after_delay() -> Self {
        Self::AfterDelay {
            delay_ms: CaptureDelayMs::DEFAULT,
        }
    }

    /// Returns `true` if post-action screen capture is disabled.
    pub const fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    /// Returns the validated delay if enabled, or `None` when disabled.
    pub const fn delay_ms(self) -> Option<CaptureDelayMs> {
        match self {
            Self::Disabled => None,
            Self::AfterDelay { delay_ms } => Some(delay_ms),
        }
    }

    /// Parse a numeric millisecond delay (`0` => `Disabled`, `1..=5000` => `AfterDelay`,
    /// `> 5000` => error).
    pub fn parse_delay_ms(ms: u64) -> Result<Self, ProtocolError> {
        if ms == 0 {
            Ok(Self::Disabled)
        } else {
            Ok(Self::AfterDelay {
                delay_ms: CaptureDelayMs::new(ms)?,
            })
        }
    }

    /// Parse an ASCII non-negative integer string into a [`PostActionCapture`].
    /// Rejects empty strings, signs (`+`/`-`), decimals, Unicode digits, and values > 5000.
    pub fn parse_str(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ProtocolError::InvalidCaptureDelay(raw.to_string()));
        }
        let parsed = trimmed
            .parse::<u64>()
            .map_err(|_| ProtocolError::InvalidCaptureDelay(raw.to_string()))?;
        Self::parse_delay_ms(parsed)
    }

    /// Parse an optional environment variable value (`ZELLIJ_ACTION_READ_DELAY_MS`),
    /// defaulting to [`Self::default_after_delay`] (`250` ms) when unset or blank.
    pub fn parse_env(value: Option<&str>) -> Result<Self, ProtocolError> {
        match value.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::default_after_delay()),
            Some(raw) => Self::parse_str(raw),
        }
    }
}

/// Approval mechanism used for read-only MCP tools (`list_sessions`, `list_panes`, `read_pane`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadApprovalMode {
    /// Route read approvals through the in-terminal `AI Approval Gate` Zellij plugin pane.
    #[default]
    Zellij,
    /// Use MCP `2025-06-18` `elicitation/create` prompts.
    Elicitation,
    /// Rely on the MCP client's own tool-approval prompt (skip pipe/elicitation gate).
    Client,
}

impl ReadApprovalMode {
    /// Parse a `ZELLIJ_READ_APPROVAL` value (`"zellij"`, `"elicitation"`, `"client"`,
    /// case-insensitive, trimmed).
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zellij" => Ok(Self::Zellij),
            "elicitation" => Ok(Self::Elicitation),
            "client" => Ok(Self::Client),
            _ => Err(ProtocolError::InvalidReadApprovalMode(raw.to_string())),
        }
    }

    /// Parse an optional environment variable value, defaulting to [`Self::Zellij`]
    /// when unset or blank.
    pub fn parse_env(value: Option<&str>) -> Result<Self, ProtocolError> {
        match value.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::Zellij),
            Some(raw) => Self::parse(raw),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zellij => "zellij",
            Self::Elicitation => "elicitation",
            Self::Client => "client",
        }
    }
}

impl fmt::Display for ReadApprovalMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Controls whether the approval plugin surfaces itself as a floating pane on
/// incoming manual-review requests and auto-hides once the queue empties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PopupMode {
    #[default]
    Disabled,
    OnRequest,
    OnRequestAutoHide,
}

impl PopupMode {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" | "false" | "none" => Ok(Self::Disabled),
            "on_request" | "on-request" | "show" => Ok(Self::OnRequest),
            "on_request_auto_hide" | "on-request-auto-hide" | "auto_hide" | "auto-hide" => {
                Ok(Self::OnRequestAutoHide)
            }
            _ => Err(ProtocolError::InvalidPopupMode(raw.to_string())),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::OnRequest => "on_request",
            Self::OnRequestAutoHide => "on_request_auto_hide",
        }
    }

    pub const fn shows_on_request(self) -> bool {
        matches!(self, Self::OnRequest | Self::OnRequestAutoHide)
    }

    pub const fn auto_hides_when_empty(self) -> bool {
        matches!(self, Self::OnRequestAutoHide)
    }

    pub const fn allows_manual_hide(self) -> bool {
        matches!(self, Self::OnRequest | Self::OnRequestAutoHide)
    }
}

impl fmt::Display for PopupMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Controls whether the plugin emits a notification when a request enters manual review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NotifyMode {
    #[default]
    Off,
    Bell,
}

impl NotifyMode {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "false" | "disabled" | "0" | "no" => Ok(Self::Off),
            "bell" | "true" | "1" | "yes" => Ok(Self::Bell),
            _ => Err(ProtocolError::InvalidNotifyMode(raw.to_string())),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Bell => "bell",
        }
    }

    pub const fn rings_bell(self) -> bool {
        matches!(self, Self::Bell)
    }
}

impl fmt::Display for NotifyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Scope of terminal buffer returned by `read_pane`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadScope {
    VisibleScreen,
    FullScrollback,
}

impl ReadScope {
    pub const fn from_bool(full: bool) -> Self {
        if full {
            Self::FullScrollback
        } else {
            Self::VisibleScreen
        }
    }

    pub const fn is_full(self) -> bool {
        matches!(self, Self::FullScrollback)
    }
}

/// Whether `read_pane` preserves ANSI styling escape codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnsiMode {
    Plain,
    PreserveAnsi,
}

impl AnsiMode {
    pub const fn from_bool(ansi: bool) -> Self {
        if ansi {
            Self::PreserveAnsi
        } else {
            Self::Plain
        }
    }

    pub const fn preserve_ansi(self) -> bool {
        matches!(self, Self::PreserveAnsi)
    }
}

/// Validated `read_pane` capture options (eliminates boolean blindness).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadPaneOptions {
    pub scope: ReadScope,
    pub ansi: AnsiMode,
}

/// Approval policy mode inside the plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalMode {
    #[default]
    Manual,
    Auto,
}

impl ApprovalMode {
    pub const fn is_auto(self) -> bool {
        matches!(self, Self::Auto)
    }

    pub const fn toggled(self) -> Self {
        match self {
            Self::Manual => Self::Auto,
            Self::Auto => Self::Manual,
        }
    }

    /// Parse a boolean plugin configuration flag (`"true"`, `"1"`, `"yes"`, case-insensitive).
    pub fn parse_config(value: Option<&str>) -> Self {
        if parse_bool_config(value) {
            Self::Auto
        } else {
            Self::Manual
        }
    }
}

/// Parse a boolean configuration or environment flag (`"true"`, `"1"`, `"yes"`, case-insensitive).
pub fn parse_bool_flag(value: Option<&str>) -> bool {
    matches!(
        value.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("true" | "1" | "yes")
    )
}

/// Alias for [`parse_bool_flag`] used by plugin KDL configuration options.
pub fn parse_bool_config(value: Option<&str>) -> bool {
    parse_bool_flag(value)
}

/// Validated non-empty CLI argument value (trimmed, must not start with `-` or
/// contain control/dangerous Unicode format characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CliArgValue(String);

impl CliArgValue {
    pub fn parse(field: &'static str, raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ProtocolError::EmptyValue(field));
        }
        if trimmed.starts_with('-') || trimmed.chars().any(is_control_or_dangerous_format) {
            return Err(ProtocolError::InvalidCharacters {
                field,
                detail: "must not start with '-' or contain control/format characters",
            });
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CliArgValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated target passed to `zellij pipe --plugin <target>`.
///
/// Distinguishes explicit plugin URLs (`file:...`, `http:...`, `https:...`, `zellij:...`)
/// from bare `plugins {}` aliases (e.g. `yamcp`) defined in Zellij's `config.kdl`.
/// On Zellij `0.46.2`, omitting `--plugin-configuration` for bare aliases avoids
/// spawning a duplicate floating instance when the alias block defines extra options.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PluginTarget {
    Url(CliArgValue),
    Alias(CliArgValue),
}

impl PluginTarget {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let val = CliArgValue::parse("ZELLIJ_PLUGIN_URL", raw)?;
        Ok(Self::from_cli_arg(val))
    }

    pub fn from_cli_arg(val: CliArgValue) -> Self {
        let lower = val.as_str().to_ascii_lowercase();
        if lower.starts_with("file:")
            || lower.starts_with("http:")
            || lower.starts_with("https:")
            || lower.starts_with("zellij:")
        {
            Self::Url(val)
        } else {
            Self::Alias(val)
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Url(v) | Self::Alias(v) => v.as_str(),
        }
    }

    pub fn as_cli_arg(&self) -> &CliArgValue {
        match self {
            Self::Url(v) | Self::Alias(v) => v,
        }
    }

    pub const fn is_alias(&self) -> bool {
        matches!(self, Self::Alias(_))
    }
}

impl fmt::Display for PluginTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated non-empty string (trimmed).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NonEmptyString(String);

impl NonEmptyString {
    pub fn parse(field: &'static str, raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ProtocolError::EmptyValue(field));
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NonEmptyString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Zellij session name (non-empty, `<= 128` bytes, cannot be `.`/`..`,
/// start with `-`, contain path separators `/` or `\`, or contain control/bidi chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionName(String);

impl SessionName {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ProtocolError::EmptyValue("session"));
        }
        if trimmed.len() > MAX_SESSION_NAME_LEN {
            return Err(ProtocolError::ValueTooLong {
                field: "session",
                len: trimmed.len(),
                max: MAX_SESSION_NAME_LEN,
            });
        }
        if is_invalid_session_name(trimmed) {
            return Err(ProtocolError::InvalidCharacters {
                field: "session",
                detail: "must not be '.', '..', start with '-', contain '/' or '\\', or contain control/format characters",
            });
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_invalid_session_name(trimmed: &str) -> bool {
    trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('-')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(is_control_or_dangerous_format)
}

impl fmt::Display for SessionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Zellij pipe name (ASCII `[A-Za-z0-9._-]`, non-empty, <= 64 bytes, no leading `-`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PipeName(String);

impl PipeName {
    pub fn default_name() -> Self {
        Self(DEFAULT_PIPE_NAME.to_string())
    }

    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ProtocolError::EmptyValue("pipe_name"));
        }
        if trimmed.len() > MAX_PIPE_NAME_LEN {
            return Err(ProtocolError::ValueTooLong {
                field: "pipe_name",
                len: trimmed.len(),
                max: MAX_PIPE_NAME_LEN,
            });
        }
        if trimmed.starts_with('-') || !trimmed.bytes().all(is_valid_pipe_name_byte) {
            return Err(ProtocolError::InvalidCharacters {
                field: "pipe_name",
                detail: "allowed [A-Za-z0-9._-], must not start with '-'",
            });
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_valid_pipe_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
}

impl Default for PipeName {
    fn default() -> Self {
        Self::default_name()
    }
}

impl fmt::Display for PipeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated request identifier (non-empty, <= 128 bytes, no control or dangerous format chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RequestId(String);

impl RequestId {
    /// Infallible constructor from 64-bit random entropy (`"req-<16 hex digits>"`).
    pub fn from_u64(val: u64) -> Self {
        Self(format!("req-{val:016x}"))
    }

    /// Infallible fallback constructor when `/dev/urandom` is unavailable.
    pub fn from_fallback(pid: u32, epoch_ms: u64, seq: u64) -> Self {
        Self(format!("req-{pid:x}-{epoch_ms:x}-{seq:x}"))
    }

    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ProtocolError::EmptyValue("id"));
        }
        if trimmed.len() > MAX_REQUEST_ID_LEN {
            return Err(ProtocolError::ValueTooLong {
                field: "id",
                len: trimmed.len(),
                max: MAX_REQUEST_ID_LEN,
            });
        }
        if trimmed.chars().any(is_control_or_dangerous_format) {
            return Err(ProtocolError::InvalidCharacters {
                field: "id",
                detail: "must not contain control or Unicode format characters",
            });
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for RequestId {
    type Err = ProtocolError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for RequestId {
    type Error = ProtocolError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl Serialize for RequestId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated strictly positive, finite timeout in seconds (`0 < secs <= 86400`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PositiveTimeoutSecs(f64);

impl PositiveTimeoutSecs {
    pub fn parse(secs: f64) -> Result<Self, ProtocolError> {
        if !secs.is_finite() || secs <= 0.0 || secs > MAX_TIMEOUT_SECS {
            return Err(ProtocolError::InvalidTimeout(secs.to_string()));
        }
        Ok(Self(secs))
    }

    pub fn parse_str(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        let parsed = trimmed
            .parse::<f64>()
            .map_err(|_| ProtocolError::InvalidTimeout(raw.to_string()))?;
        Self::parse(parsed)
    }

    pub const fn as_secs_f64(self) -> f64 {
        self.0
    }

    /// Guaranteed panic-free `Duration` conversion (finite, positive, <= 86,400s).
    pub fn as_duration(self) -> Duration {
        Duration::from_secs_f64(self.0)
    }

    /// Whole milliseconds (ceiling-rounded, clamped at least 1 ms, lossless).
    pub fn as_millis_u64(self) -> u64 {
        let dur = self.as_duration();
        let whole_ms = dur.as_secs().saturating_mul(1_000);
        let sub_ms = u64::from(dur.subsec_nanos()).div_ceil(1_000_000);
        whole_ms.saturating_add(sub_ms).max(1)
    }
}

/// Validated bounded payload text (<= 64 KiB by default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedPayload(String);

impl BoundedPayload {
    pub fn new(raw: String) -> Result<Self, ProtocolError> {
        Self::new_with_limit(raw, DEFAULT_MAX_PAYLOAD_BYTES)
    }

    pub fn new_non_empty(field: &'static str, raw: String) -> Result<Self, ProtocolError> {
        if raw.is_empty() {
            return Err(ProtocolError::EmptyValue(field));
        }
        Self::new_with_limit(raw, DEFAULT_MAX_PAYLOAD_BYTES)
    }

    pub fn new_with_limit(raw: String, max_bytes: usize) -> Result<Self, ProtocolError> {
        if raw.len() > max_bytes {
            return Err(ProtocolError::ValueTooLong {
                field: "text",
                len: raw.len(),
                max: max_bytes,
            });
        }
        Ok(Self(raw))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated pending queue capacity (`1..=1024`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueLimit(usize);

impl QueueLimit {
    pub const fn default_limit() -> Self {
        Self(DEFAULT_QUEUE_LIMIT)
    }

    pub fn new(limit: usize) -> Result<Self, ProtocolError> {
        if limit == 0 || limit > MAX_QUEUE_LIMIT {
            return Err(ProtocolError::InvalidQueueLimit {
                value: limit,
                max: MAX_QUEUE_LIMIT,
            });
        }
        Ok(Self(limit))
    }

    pub const fn get(self) -> usize {
        self.0
    }
}

impl Default for QueueLimit {
    fn default() -> Self {
        Self::default_limit()
    }
}

/// Returns true if `ch` is a Unicode bidi control, zero-width, line/paragraph
/// separator, or invisible tag format character that could spoof terminal UI text.
pub fn is_dangerous_unicode_format(ch: char) -> bool {
    matches!(
        u32::from(ch),
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0xE0000..=0xE007F
    )
}

/// Returns true if `ch` is a C0/C1/DEL control character or dangerous Unicode format character.
pub fn is_control_or_dangerous_format(ch: char) -> bool {
    ch.is_control() || is_dangerous_unicode_format(ch)
}

/// Returns true if `raw` contains `\n` or `\r`.
pub fn contains_newline_or_cr(raw: &str) -> bool {
    raw.bytes().any(|b| b == b'\n' || b == b'\r')
}

/// Returns true if `raw` contains any non-whitespace control byte (ESC, C0, C1, DEL)
/// or dangerous Unicode bidi/zero-width format character.
pub fn contains_control_or_bidi(raw: &str) -> bool {
    raw.chars().any(|ch| {
        let non_ws_control = ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t';
        non_ws_control || is_dangerous_unicode_format(ch)
    })
}

/// Display-safe string wrapper that guarantees every untrusted byte has passed
/// through ANSI/C0/C1/DEL/bidi/zero-width escaping before reaching a terminal.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SanitizedText(String);

impl SanitizedText {
    /// Sanitize untrusted single-line text, escaping `\r`, `\n`, `\t`, all other
    /// C0/C1/DEL control characters (including ESC `\x1b`), and Unicode bidi/zero-width chars.
    pub fn from_untrusted(raw: &str) -> Self {
        Self(sanitize_impl(raw, false))
    }

    /// Sanitize untrusted command/display text, expanding `\t` to two printable
    /// spaces while escaping every other C0/C1/DEL/ESC/bidi/zero-width character.
    pub fn from_untrusted_tab_spaces(raw: &str) -> Self {
        Self(sanitize_impl(raw, true))
    }

    /// Sanitize untrusted single-line text and bound the output to at most
    /// `max_chars` characters (appending `"..."` when truncated), preventing
    /// unbounded error/audit log amplification in O(`max_chars`) time/memory.
    pub fn from_untrusted_bounded(raw: &str, max_chars: usize) -> Self {
        let mut out = String::with_capacity(raw.len().min(max_chars));
        let mut count = 0usize;
        let mut truncated = false;
        let mut scratch = String::with_capacity(16);

        for ch in raw.chars() {
            scratch.clear();
            push_sanitized_char(&mut scratch, ch, false);
            let piece_len = scratch.chars().count();
            if count + piece_len > max_chars {
                truncated = true;
                break;
            }
            out.push_str(&scratch);
            count += piece_len;
        }

        if truncated {
            if max_chars <= 3 {
                return Self(out.chars().take(max_chars).collect());
            }
            let keep = max_chars - 3;
            let mut prefix: String = out.chars().take(keep).collect();
            prefix.push_str("...");
            return Self(prefix);
        }
        Self(out)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn push_sanitized_char(out: &mut String, ch: char, tab_as_spaces: bool) {
    match ch {
        '\r' => out.push_str("\\r"),
        '\n' => out.push_str("\\n"),
        '\t' if tab_as_spaces => out.push_str("  "),
        '\t' => out.push_str("\\t"),
        c if c.is_control() => {
            let code = u32::from(c);
            out.push_str(&format!("\\x{code:02x}"));
        }
        c if is_dangerous_unicode_format(c) => {
            let code = u32::from(c);
            out.push_str(&format!("\\u{{{code:04X}}}"));
        }
        c => out.push(c),
    }
}

fn sanitize_impl(raw: &str, tab_as_spaces: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        push_sanitized_char(&mut out, ch, tab_as_spaces);
    }
    out
}

impl fmt::Display for SanitizedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Build a single-line sanitized preview for queue rows and history entries.
/// If the first line is empty/whitespace (e.g. a leading-newline payload like
/// `"\nrm -rf /"`), sanitizes the whole string so hidden commands remain visible.
pub fn preview_line(raw: &str) -> SanitizedText {
    let first = raw.lines().next().unwrap_or("");
    if first.trim().is_empty() {
        SanitizedText::from_untrusted(raw)
    } else {
        SanitizedText::from_untrusted(first)
    }
}

/// High-level request category (`Write` vs `Read`) used for history badges and policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestCategory {
    Write,
    Read,
}

/// Validated read-only action awaiting human approval inside the Zellij plugin pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadAction {
    ListSessions,
    ListPanes {
        session: Option<SessionName>,
    },
    ReadPane {
        session: Option<SessionName>,
        pane_id: AnyPaneId,
        options: ReadPaneOptions,
    },
}

impl ReadAction {
    pub const fn action_name(&self) -> &'static str {
        match self {
            Self::ListSessions => "list_sessions",
            Self::ListPanes { .. } => "list_panes",
            Self::ReadPane { .. } => "read_pane",
        }
    }

    pub fn session(&self) -> Option<&SessionName> {
        match self {
            Self::ListSessions => None,
            Self::ListPanes { session } | Self::ReadPane { session, .. } => session.as_ref(),
        }
    }

    pub const fn pane_id(&self) -> Option<AnyPaneId> {
        match self {
            Self::ListSessions | Self::ListPanes { .. } => None,
            Self::ReadPane { pane_id, .. } => Some(*pane_id),
        }
    }

    /// Human-readable cyan action badge rendered in the plugin UI.
    pub fn action_badge(&self) -> String {
        match self {
            Self::ListSessions => "read_only (list_sessions)".to_string(),
            Self::ListPanes { .. } => "read_only (list_panes)".to_string(),
            Self::ReadPane { options, .. } => match (options.scope, options.ansi) {
                (ReadScope::VisibleScreen, AnsiMode::Plain) => "read_only (read_pane)".to_string(),
                (ReadScope::FullScrollback, AnsiMode::Plain) => {
                    "read_only (read_pane full=true)".to_string()
                }
                (ReadScope::VisibleScreen, AnsiMode::PreserveAnsi) => {
                    "read_only (read_pane ansi=true)".to_string()
                }
                (ReadScope::FullScrollback, AnsiMode::PreserveAnsi) => {
                    "read_only (read_pane full=true, ansi=true)".to_string()
                }
            },
        }
    }

    /// Single-line sanitized summary for queue list rows and Recent Decisions.
    pub fn preview_summary(&self) -> SanitizedText {
        match self {
            Self::ListSessions => SanitizedText::from_untrusted("list_sessions"),
            Self::ListPanes { session: Some(s) } => {
                SanitizedText::from_untrusted(&format!("list_panes ({})", s.as_str()))
            }
            Self::ListPanes { session: None } => SanitizedText::from_untrusted("list_panes"),
            Self::ReadPane {
                pane_id, options, ..
            } => {
                let suffix = match (options.scope, options.ansi) {
                    (ReadScope::VisibleScreen, AnsiMode::Plain) => "",
                    (ReadScope::FullScrollback, AnsiMode::Plain) => " (full=true)",
                    (ReadScope::VisibleScreen, AnsiMode::PreserveAnsi) => " (ansi=true)",
                    (ReadScope::FullScrollback, AnsiMode::PreserveAnsi) => {
                        " (full=true, ansi=true)"
                    }
                };
                SanitizedText::from_untrusted(&format!(
                    "read_pane {}{suffix}",
                    pane_id.canonical()
                ))
            }
        }
    }
}

/// Strongly typed approval request kind (`Write` vs `Read`), making illegal
/// combinations (e.g. writing to a plugin pane or read requests executing
/// terminal writes) unrepresentable by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestKind {
    Write {
        pane_id: TerminalPaneId,
        payload: BoundedPayload,
        mode: SendMode,
        capture_after: PostActionCapture,
    },
    Read(ReadAction),
}

/// Persistent per-session read approval grant remembered by the plugin UI.
///
/// Intentionally covers only read-only actions (`list_sessions`, `list_panes`,
/// `read_pane`) — write actions (`send_command`, `send_text`) cannot be
/// represented by this type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReadGrant {
    ListSessions,
    ListPanes {
        session: Option<SessionName>,
    },
    ReadPane {
        session: Option<SessionName>,
        pane_id: AnyPaneId,
    },
}

impl ReadGrant {
    /// Derive the session-scoped read grant matching `action`.
    ///
    /// For `ReadAction::ReadPane`, `full` and `ansi` options are intentionally
    /// omitted so granting a pane covers subsequent visible/scrollback and
    /// plain/ANSI reads on the same `(session, pane_id)`.
    pub fn from_read_action(action: &ReadAction) -> Self {
        match action {
            ReadAction::ListSessions => Self::ListSessions,
            ReadAction::ListPanes { session } => Self::ListPanes {
                session: session.clone(),
            },
            ReadAction::ReadPane {
                session, pane_id, ..
            } => Self::ReadPane {
                session: session.clone(),
                pane_id: *pane_id,
            },
        }
    }

    /// Concise, sanitized label for UI status messages.
    pub fn display_label(&self) -> SanitizedText {
        match self {
            Self::ListSessions => SanitizedText::from_untrusted("list_sessions"),
            Self::ListPanes { session: Some(s) } => {
                SanitizedText::from_untrusted(&format!("list_panes ({})", s.as_str()))
            }
            Self::ListPanes { session: None } => SanitizedText::from_untrusted("list_panes"),
            Self::ReadPane {
                session: Some(s),
                pane_id,
            } => SanitizedText::from_untrusted(&format!(
                "read_pane {} ({})",
                pane_id.canonical(),
                s.as_str()
            )),
            Self::ReadPane {
                session: None,
                pane_id,
            } => SanitizedText::from_untrusted(&format!("read_pane {}", pane_id.canonical())),
        }
    }
}

/// In-memory set of persistent per-session read approval grants.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionReadGrants {
    grants: HashSet<ReadGrant>,
}

impl SessionReadGrants {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, grant: ReadGrant) -> bool {
        self.grants.insert(grant)
    }

    pub fn contains(&self, grant: &ReadGrant) -> bool {
        self.grants.contains(grant)
    }

    pub fn matches_action(&self, action: &ReadAction) -> bool {
        self.grants.contains(&ReadGrant::from_read_action(action))
    }

    pub fn len(&self) -> usize {
        self.grants.len()
    }

    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    pub fn clear(&mut self) -> usize {
        let count = self.grants.len();
        self.grants.clear();
        count
    }
}

/// Untrusted JSON wire DTO for write approval requests (`send_command` / `send_text`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WireWriteRequest {
    pub id: String,
    pub pane_id: String,
    pub text: String,
    #[serde(default)]
    pub press_enter: bool,
    #[serde(default, skip_serializing_if = "PostActionCapture::is_disabled")]
    pub capture_after: PostActionCapture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<f64>,
}

/// Untrusted JSON wire DTO for read-only approval requests (`kind: "read"`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WireReadRequest {
    pub id: String,
    #[serde(default)]
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pane_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ansi: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<f64>,
}

/// Untrusted JSON wire DTO for health-check ping requests (`kind: "ping"`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WirePingRequest {
    pub id: String,
}

/// Health-check response emitted by the plugin in reply to `WireApprovalRequest::Ping`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PingResponse {
    pub status: String,
    pub id: String,
    pub pipe_name: String,
    pub permission_status: String,
    pub popup_mode: String,
    pub notify_mode: String,
    pub approval_mode: String,
    pub version: String,
}

/// Untrusted JSON wire DTO sent from the MCP server to the Zellij plugin over `zellij pipe`.
///
/// Write requests omit `"kind"` (or set `"kind": "write"`) for full wire backward
/// compatibility; read requests set `"kind": "read"`; health-check pings set `"kind": "ping"`.
#[derive(Debug, Clone, PartialEq)]
pub enum WireApprovalRequest {
    Write(WireWriteRequest),
    Read(WireReadRequest),
    Ping(WirePingRequest),
}

impl WireApprovalRequest {
    pub fn id(&self) -> &str {
        match self {
            Self::Write(w) => &w.id,
            Self::Read(r) => &r.id,
            Self::Ping(p) => &p.id,
        }
    }

    pub fn pane_id_for_error(&self) -> &str {
        match self {
            Self::Write(w) => &w.pane_id,
            Self::Read(r) => r.pane_id.as_deref().unwrap_or(""),
            Self::Ping(_) => "",
        }
    }

    pub fn preview_for_error(&self) -> &str {
        match self {
            Self::Write(w) => &w.text,
            Self::Read(r) => &r.action,
            Self::Ping(_) => "ping",
        }
    }

    /// Category for queued approval requests (`Ping` is a non-mutating control
    /// frame short-circuited in `PluginState::handle_incoming_pipe` before queueing
    /// or history recording).
    pub const fn category(&self) -> RequestCategory {
        match self {
            Self::Write(_) => RequestCategory::Write,
            Self::Read(_) | Self::Ping(_) => RequestCategory::Read,
        }
    }
}

impl Serialize for WireApprovalRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Write(w) => w.serialize(serializer),
            Self::Read(r) => {
                #[derive(Serialize)]
                struct TaggedRead<'a> {
                    kind: &'static str,
                    #[serde(flatten)]
                    inner: &'a WireReadRequest,
                }
                TaggedRead {
                    kind: "read",
                    inner: r,
                }
                .serialize(serializer)
            }
            Self::Ping(p) => {
                #[derive(Serialize)]
                struct TaggedPing<'a> {
                    kind: &'static str,
                    #[serde(flatten)]
                    inner: &'a WirePingRequest,
                }
                TaggedPing {
                    kind: "ping",
                    inner: p,
                }
                .serialize(serializer)
            }
        }
    }
}

impl<'de> Deserialize<'de> for WireApprovalRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let kind_field = value.as_object().and_then(|obj| obj.get("kind"));
        match kind_field {
            None | Some(serde_json::Value::Null) => serde_json::from_value::<WireWriteRequest>(value)
                .map(Self::Write)
                .map_err(serde::de::Error::custom),
            Some(serde_json::Value::String(s)) if s == "write" => {
                serde_json::from_value::<WireWriteRequest>(value)
                    .map(Self::Write)
                    .map_err(serde::de::Error::custom)
            }
            Some(serde_json::Value::String(s)) if s == "read" => {
                serde_json::from_value::<WireReadRequest>(value)
                    .map(Self::Read)
                    .map_err(serde::de::Error::custom)
            }
            Some(serde_json::Value::String(s)) if s == "ping" => {
                serde_json::from_value::<WirePingRequest>(value)
                    .map(Self::Ping)
                    .map_err(serde::de::Error::custom)
            }
            Some(serde_json::Value::String(other)) => Err(serde::de::Error::custom(format!(
                "Unknown request kind '{}'; expected 'write', 'read', or 'ping'.",
                SanitizedText::from_untrusted_bounded(other, MAX_ERROR_SNIPPET_CHARS)
            ))),
            Some(_) => Err(serde::de::Error::custom(
                "Invalid 'kind' field; expected string 'write', 'read', or 'ping'.",
            )),
        }
    }
}

fn resolve_wire_expiry(
    expires_at_epoch_ms: Option<u64>,
    timeout_secs: Option<f64>,
    now_ms: Option<u64>,
) -> Result<Option<u64>, ProtocolError> {
    match expires_at_epoch_ms {
        Some(ts) => Ok(Some(ts)),
        None => match timeout_secs {
            Some(raw_secs) => {
                let timeout = PositiveTimeoutSecs::parse(raw_secs)?;
                Ok(now_ms.map(|now| now.saturating_add(timeout.as_millis_u64())))
            }
            None => Ok(None),
        },
    }
}

fn parse_wire_source(source: Option<&str>) -> Option<SanitizedText> {
    source
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SanitizedText::from_untrusted)
}

/// Validated approval request with enforced type-system invariants.
/// Write requests cannot hold a `plugin_<id>` target or oversized payload;
/// Read requests carry explicit [`ReadAction`] variants and never write to panes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedApprovalRequest {
    id: RequestId,
    kind: RequestKind,
    source: Option<SanitizedText>,
    expires_at_epoch_ms: Option<u64>,
}

impl ValidatedApprovalRequest {
    /// Construct a validated write approval request (`send_command` / `send_text`).
    pub fn new(
        id: RequestId,
        pane_id: TerminalPaneId,
        payload: BoundedPayload,
        mode: SendMode,
        capture_after: PostActionCapture,
        source: Option<SanitizedText>,
        expires_at_epoch_ms: Option<u64>,
    ) -> Self {
        Self {
            id,
            kind: RequestKind::Write {
                pane_id,
                payload,
                mode,
                capture_after,
            },
            source,
            expires_at_epoch_ms,
        }
    }

    /// Construct a validated read-only approval request (`list_sessions` / `list_panes` / `read_pane`).
    pub fn new_read(
        id: RequestId,
        action: ReadAction,
        source: Option<SanitizedText>,
        expires_at_epoch_ms: Option<u64>,
    ) -> Self {
        Self {
            id,
            kind: RequestKind::Read(action),
            source,
            expires_at_epoch_ms,
        }
    }

    /// Validate an untrusted wire DTO into a strongly typed domain request.
    /// Enforces non-empty bounded payload (`1..=65536` bytes) for write requests
    /// and strict action/target invariants for read requests.
    pub fn from_wire(
        wire: WireApprovalRequest,
        now_ms: Option<u64>,
    ) -> Result<Self, ProtocolError> {
        match wire {
            WireApprovalRequest::Write(w) => {
                let id = RequestId::parse(&w.id)?;
                let pane_id = TerminalPaneId::parse(&w.pane_id)?;
                let payload = BoundedPayload::new_non_empty("text", w.text)?;
                let mode = SendMode::from_press_enter(w.press_enter);
                let source = parse_wire_source(w.source.as_deref());
                let expires_at_epoch_ms =
                    resolve_wire_expiry(w.expires_at_epoch_ms, w.timeout_secs, now_ms)?;
                Ok(Self {
                    id,
                    kind: RequestKind::Write {
                        pane_id,
                        payload,
                        mode,
                        capture_after: w.capture_after,
                    },
                    source,
                    expires_at_epoch_ms,
                })
            }
            WireApprovalRequest::Read(r) => {
                let id = RequestId::parse(&r.id)?;
                let source = parse_wire_source(r.source.as_deref());
                let expires_at_epoch_ms =
                    resolve_wire_expiry(r.expires_at_epoch_ms, r.timeout_secs, now_ms)?;
                let action = match r.action.trim() {
                    "list_sessions" => ReadAction::ListSessions,
                    "list_panes" => {
                        let session = match r.session.as_deref() {
                            Some(raw) => Some(SessionName::parse(raw)?),
                            None => None,
                        };
                        ReadAction::ListPanes { session }
                    }
                    "read_pane" => {
                        let session = match r.session.as_deref() {
                            Some(raw) => Some(SessionName::parse(raw)?),
                            None => None,
                        };
                        let raw_pane = r
                            .pane_id
                            .as_deref()
                            .ok_or(ProtocolError::MissingField("pane_id"))?;
                        let pane_id = AnyPaneId::parse(raw_pane)?;
                        let options = ReadPaneOptions {
                            scope: ReadScope::from_bool(r.full.unwrap_or(false)),
                            ansi: AnsiMode::from_bool(r.ansi.unwrap_or(false)),
                        };
                        ReadAction::ReadPane {
                            session,
                            pane_id,
                            options,
                        }
                    }
                    other => return Err(ProtocolError::InvalidReadAction(other.to_string())),
                };
                Ok(Self {
                    id,
                    kind: RequestKind::Read(action),
                    source,
                    expires_at_epoch_ms,
                })
            }
            WireApprovalRequest::Ping(_) => Err(ProtocolError::UnexpectedControlRequest("ping")),
        }
    }

    /// Convert into the JSON wire representation.
    pub fn to_wire(&self) -> WireApprovalRequest {
        let source = self.source.as_ref().map(|s| s.as_str().to_string());
        match &self.kind {
            RequestKind::Write {
                pane_id,
                payload,
                mode,
                capture_after,
            } => WireApprovalRequest::Write(WireWriteRequest {
                id: self.id.as_str().to_string(),
                pane_id: pane_id.canonical(),
                text: payload.as_str().to_string(),
                press_enter: mode.press_enter(),
                capture_after: *capture_after,
                source,
                expires_at_epoch_ms: self.expires_at_epoch_ms,
                timeout_secs: None,
            }),
            RequestKind::Read(action) => match action {
                ReadAction::ListSessions => WireApprovalRequest::Read(WireReadRequest {
                    id: self.id.as_str().to_string(),
                    action: "list_sessions".to_string(),
                    session: None,
                    pane_id: None,
                    full: None,
                    ansi: None,
                    source,
                    expires_at_epoch_ms: self.expires_at_epoch_ms,
                    timeout_secs: None,
                }),
                ReadAction::ListPanes { session } => WireApprovalRequest::Read(WireReadRequest {
                    id: self.id.as_str().to_string(),
                    action: "list_panes".to_string(),
                    session: session.as_ref().map(|s| s.as_str().to_string()),
                    pane_id: None,
                    full: None,
                    ansi: None,
                    source,
                    expires_at_epoch_ms: self.expires_at_epoch_ms,
                    timeout_secs: None,
                }),
                ReadAction::ReadPane {
                    session,
                    pane_id,
                    options,
                } => WireApprovalRequest::Read(WireReadRequest {
                    id: self.id.as_str().to_string(),
                    action: "read_pane".to_string(),
                    session: session.as_ref().map(|s| s.as_str().to_string()),
                    pane_id: Some(pane_id.canonical()),
                    full: Some(options.scope.is_full()),
                    ansi: Some(options.ansi.preserve_ansi()),
                    source,
                    expires_at_epoch_ms: self.expires_at_epoch_ms,
                    timeout_secs: None,
                }),
            },
        }
    }

    pub fn id(&self) -> &RequestId {
        &self.id
    }

    pub fn kind(&self) -> &RequestKind {
        &self.kind
    }

    pub const fn category(&self) -> RequestCategory {
        match self.kind {
            RequestKind::Write { .. } => RequestCategory::Write,
            RequestKind::Read(_) => RequestCategory::Read,
        }
    }

    /// Canonical pane ID placed in [`ApprovalDecision::pane_id`] (empty for
    /// session/host-wide read actions that do not target a specific pane).
    pub fn decision_pane_id(&self) -> String {
        match &self.kind {
            RequestKind::Write { pane_id, .. } => pane_id.canonical(),
            RequestKind::Read(action) => action
                .pane_id()
                .map(AnyPaneId::canonical)
                .unwrap_or_default(),
        }
    }

    /// Short target label recorded in plugin history entries.
    pub fn history_target(&self) -> String {
        match &self.kind {
            RequestKind::Write { pane_id, .. } => pane_id.canonical(),
            RequestKind::Read(ReadAction::ListSessions) => "host".to_string(),
            RequestKind::Read(ReadAction::ListPanes { session }) => session
                .as_ref()
                .map(|s| s.as_str().to_string())
                .unwrap_or_else(|| "default".to_string()),
            RequestKind::Read(ReadAction::ReadPane { pane_id, .. }) => pane_id.canonical(),
        }
    }

    /// Single-line sanitized summary for queue list rows and history previews.
    pub fn preview_summary(&self) -> SanitizedText {
        match &self.kind {
            RequestKind::Write { payload, .. } => preview_line(payload.as_str()),
            RequestKind::Read(action) => action.preview_summary(),
        }
    }

    pub fn source(&self) -> Option<&SanitizedText> {
        self.source.as_ref()
    }

    pub fn expires_at_epoch_ms(&self) -> Option<u64> {
        self.expires_at_epoch_ms
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_epoch_ms.is_some_and(|exp| now_ms >= exp)
    }
}

/// Strongly typed decision outcome (replaces loose `(approved, auto_approved)` boolean pairs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionOutcome {
    ApprovedManual,
    ApprovedAuto,
    ApprovedSession,
    Rejected { reason: String },
    Expired,
}

/// How an approved request was authorized inside the Zellij approval gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalModeUsed {
    Manual,
    Auto,
    Session,
}

/// Wire decision returned from the Zellij plugin to the waiting MCP server
/// via `cli_pipe_output`.
///
/// Tagged enum eliminating illegal combinations (such as an approved decision
/// carrying a rejection reason, or a rejected decision carrying an approval mode).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approved {
        id: String,
        pane_id: String,
        mode: ApprovalModeUsed,
    },
    Rejected {
        id: String,
        pane_id: String,
        reason: String,
    },
    Expired {
        id: String,
        pane_id: String,
        reason: String,
    },
}

impl ApprovalDecision {
    pub fn id(&self) -> &str {
        match self {
            Self::Approved { id, .. } | Self::Rejected { id, .. } | Self::Expired { id, .. } => id,
        }
    }

    pub fn pane_id(&self) -> &str {
        match self {
            Self::Approved { pane_id, .. }
            | Self::Rejected { pane_id, .. }
            | Self::Expired { pane_id, .. } => pane_id,
        }
    }

    pub const fn is_approved(&self) -> bool {
        matches!(self, Self::Approved { .. })
    }

    pub const fn approval_mode(&self) -> Option<ApprovalModeUsed> {
        match self {
            Self::Approved { mode, .. } => Some(*mode),
            Self::Rejected { .. } | Self::Expired { .. } => None,
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Approved { .. } => None,
            Self::Rejected { reason, .. } | Self::Expired { reason, .. } => Some(reason.as_str()),
        }
    }

    pub fn from_outcome(
        id: impl Into<String>,
        pane_id: impl Into<String>,
        outcome: &DecisionOutcome,
    ) -> Self {
        let id = id.into();
        let pane_id = pane_id.into();
        match outcome {
            DecisionOutcome::ApprovedManual => Self::Approved {
                id,
                pane_id,
                mode: ApprovalModeUsed::Manual,
            },
            DecisionOutcome::ApprovedAuto => Self::Approved {
                id,
                pane_id,
                mode: ApprovalModeUsed::Auto,
            },
            DecisionOutcome::ApprovedSession => Self::Approved {
                id,
                pane_id,
                mode: ApprovalModeUsed::Session,
            },
            DecisionOutcome::Rejected { reason } => Self::Rejected {
                id,
                pane_id,
                reason: reason.clone(),
            },
            DecisionOutcome::Expired => Self::Expired {
                id,
                pane_id,
                reason: "Request expired before approval.".to_string(),
            },
        }
    }
}

/// A validated pending request tracked inside the plugin UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingItem {
    pub request: ValidatedApprovalRequest,
    /// CLI pipe ID from `PipeSource::Cli(pipe_id)` when invoked via `zellij pipe`.
    pub cli_pipe_id: String,
}

impl PendingItem {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.request.is_expired(now_ms)
    }
}

/// Outcome recorded in the plugin's recent history list (all display strings pre-sanitized).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub id: SanitizedText,
    pub pane_id: SanitizedText,
    pub preview: SanitizedText,
    pub category: RequestCategory,
    pub outcome: DecisionOutcome,
}

/// Bounded in-memory queue and selection state for pending approvals.
#[derive(Debug)]
pub struct ApprovalQueue {
    pending: VecDeque<PendingItem>,
    selected: usize,
    history: VecDeque<HistoryEntry>,
    limit: QueueLimit,
}

impl Default for ApprovalQueue {
    fn default() -> Self {
        Self::new(QueueLimit::default_limit())
    }
}

impl ApprovalQueue {
    pub fn new(limit: QueueLimit) -> Self {
        Self {
            pending: VecDeque::new(),
            selected: 0,
            history: VecDeque::new(),
            limit,
        }
    }

    pub fn limit(&self) -> QueueLimit {
        self.limit
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn selected_index(&self) -> usize {
        self.selected
    }

    pub fn pending(&self) -> &VecDeque<PendingItem> {
        &self.pending
    }

    pub fn has_pending_pipe(&self, pipe_id: &str) -> bool {
        self.pending.iter().any(|item| item.cli_pipe_id == pipe_id)
    }

    pub fn history(&self) -> &VecDeque<HistoryEntry> {
        &self.history
    }

    pub fn try_push(&mut self, item: PendingItem) -> Result<(), ProtocolError> {
        if self.pending.len() >= self.limit.get() {
            return Err(ProtocolError::QueueFull {
                limit: self.limit.get(),
            });
        }
        self.pending.push_back(item);
        if self.pending.len() == 1 {
            self.selected = 0;
        }
        Ok(())
    }

    pub fn select_next(&mut self) {
        if !self.pending.is_empty() {
            self.selected = (self.selected + 1) % self.pending.len();
        }
    }

    pub fn select_prev(&mut self) {
        if !self.pending.is_empty() {
            self.selected = if self.selected == 0 {
                self.pending.len() - 1
            } else {
                self.selected - 1
            };
        }
    }

    pub fn current(&self) -> Option<&PendingItem> {
        self.pending.get(self.selected)
    }

    pub fn take_selected(&mut self) -> Option<PendingItem> {
        if self.pending.is_empty() {
            return None;
        }
        let idx = self.selected.min(self.pending.len() - 1);
        let item = self.pending.remove(idx)?;
        self.clamp_selected();
        Some(item)
    }

    /// Remove and return all expired pending items as of `now_ms`, preserving order
    /// and keeping the selection index pointing at the same surviving item.
    pub fn drain_expired(&mut self, now_ms: u64) -> Vec<PendingItem> {
        let orig_selected = self.selected;
        let mut removed_before = 0usize;
        let mut expired = Vec::new();
        let mut kept = VecDeque::with_capacity(self.pending.len());
        let mut idx = 0usize;
        while let Some(item) = self.pending.pop_front() {
            if item.is_expired(now_ms) {
                if idx < orig_selected {
                    removed_before += 1;
                }
                expired.push(item);
            } else {
                kept.push_back(item);
            }
            idx += 1;
        }
        self.selected = orig_selected.saturating_sub(removed_before);
        self.pending = kept;
        self.clamp_selected();
        expired
    }

    fn clamp_selected(&mut self) {
        if self.pending.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.pending.len() {
            self.selected = self.pending.len() - 1;
        }
    }

    pub fn record_history_fields(
        &mut self,
        id: &str,
        pane_id: &str,
        text: &str,
        category: RequestCategory,
        outcome: DecisionOutcome,
    ) {
        let sanitized_first = preview_line(text);
        let preview_raw = if sanitized_first.as_str().chars().count() > 48 {
            let truncated: String = sanitized_first.as_str().chars().take(45).collect();
            format!("{truncated}...")
        } else {
            sanitized_first.as_str().to_string()
        };
        self.history.push_front(HistoryEntry {
            id: SanitizedText::from_untrusted(id),
            pane_id: SanitizedText::from_untrusted(pane_id),
            preview: SanitizedText(preview_raw),
            category,
            outcome,
        });
        while self.history.len() > MAX_HISTORY {
            self.history.pop_back();
        }
    }

    pub fn record_history(&mut self, item: &PendingItem, outcome: DecisionOutcome) {
        let summary = item.request.preview_summary();
        let target = item.request.history_target();
        self.record_history_fields(
            item.request.id().as_str(),
            &target,
            summary.as_str(),
            item.request.category(),
            outcome,
        );
    }

    pub fn clear_history(&mut self) {
        self.history.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_item(id: &str, pane: u32, text: &str, expires_at: Option<u64>) -> PendingItem {
        PendingItem {
            request: ValidatedApprovalRequest::new(
                RequestId::parse(id).unwrap(),
                TerminalPaneId::new(pane),
                BoundedPayload::new(text.to_string()).unwrap(),
                SendMode::Command,
                PostActionCapture::default_after_delay(),
                Some(SanitizedText::from_untrusted("mcp")),
                expires_at,
            ),
            cli_pipe_id: format!("pipe-{id}"),
        }
    }

    #[test]
    fn terminal_pane_id_valid_and_invalid_mcdc() {
        // Valid variants
        assert_eq!(TerminalPaneId::parse("terminal_7"), Ok(TerminalPaneId::new(7)));
        assert_eq!(TerminalPaneId::parse("  terminal_0  "), Ok(TerminalPaneId::new(0)));
        assert_eq!(TerminalPaneId::parse("42"), Ok(TerminalPaneId::new(42)));
        assert_eq!(TerminalPaneId::try_from("terminal_9").unwrap().id(), 9);
        assert_eq!(TerminalPaneId::try_from("9".to_string()).unwrap().canonical(), "terminal_9");
        assert_eq!(TerminalPaneId::new(5).to_string(), "terminal_5");

        // Plugin rejected explicitly
        assert_eq!(
            TerminalPaneId::parse("plugin_2"),
            Err(ProtocolError::PluginPaneForbidden("plugin_2".into()))
        );

        // parse_ascii_u32 MC/D:
        //   D: digits.is_empty() || !digits.bytes().all(is_ascii_digit)
        //   (T, _) -> "" / "terminal_"
        //   (F, T) -> "+1", "-1", "١" (Arabic-Indic digit), "abc"
        //   (F, F) -> "123" (valid), "99999999999999" (u32 overflow)
        assert!(matches!(TerminalPaneId::parse(""), Err(ProtocolError::InvalidPaneId(_))));
        assert!(matches!(TerminalPaneId::parse("terminal_"), Err(ProtocolError::InvalidPaneId(_))));
        assert!(matches!(TerminalPaneId::parse("+1"), Err(ProtocolError::InvalidPaneId(_))));
        assert!(matches!(TerminalPaneId::parse("-1"), Err(ProtocolError::InvalidPaneId(_))));
        assert!(matches!(TerminalPaneId::parse("terminal_+1"), Err(ProtocolError::InvalidPaneId(_))));
        assert!(matches!(TerminalPaneId::parse("١"), Err(ProtocolError::InvalidPaneId(_))));
        assert!(matches!(TerminalPaneId::parse("terminal_abc"), Err(ProtocolError::InvalidPaneId(_))));
        assert!(matches!(
            TerminalPaneId::parse("99999999999999"),
            Err(ProtocolError::InvalidPaneId(_))
        ));

        // Serde round-trip
        let json = serde_json::to_string(&TerminalPaneId::new(3)).unwrap();
        assert_eq!(json, "\"terminal_3\"");
        let back: TerminalPaneId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, TerminalPaneId::new(3));
        assert!(serde_json::from_str::<TerminalPaneId>("\"plugin_3\"").is_err());
    }

    #[test]
    fn any_pane_id_variants_and_narrowing() {
        let t = AnyPaneId::parse("terminal_3").unwrap();
        assert_eq!(t, AnyPaneId::Terminal(TerminalPaneId::new(3)));
        assert_eq!(t.canonical(), "terminal_3");
        assert_eq!(t.to_string(), "terminal_3");
        assert_eq!(t.into_terminal(), Ok(TerminalPaneId::new(3)));

        let bare = AnyPaneId::parse("8").unwrap();
        assert_eq!(bare, AnyPaneId::Terminal(TerminalPaneId::new(8)));

        let p = AnyPaneId::parse("plugin_2").unwrap();
        assert_eq!(p, AnyPaneId::Plugin(2));
        assert_eq!(p.canonical(), "plugin_2");
        assert_eq!(p.to_string(), "plugin_2");
        assert_eq!(
            p.into_terminal(),
            Err(ProtocolError::PluginPaneForbidden("plugin_2".into()))
        );

        assert!(AnyPaneId::parse("plugin_").is_err());
        assert!(AnyPaneId::parse("plugin_abc").is_err());
        assert!(AnyPaneId::parse("terminal_xyz").is_err());
        assert!(AnyPaneId::parse("bad").is_err());
    }

    #[test]
    fn send_mode_and_approval_mode_and_bool_config() {
        assert!(SendMode::Command.press_enter());
        assert!(!SendMode::Text.press_enter());
        assert_eq!(SendMode::from_press_enter(true), SendMode::Command);
        assert_eq!(SendMode::from_press_enter(false), SendMode::Text);

        assert!(!ApprovalMode::default().is_auto());
        assert_eq!(ApprovalMode::Manual.toggled(), ApprovalMode::Auto);
        assert!(ApprovalMode::Auto.is_auto());
        assert_eq!(ApprovalMode::Auto.toggled(), ApprovalMode::Manual);

        assert_eq!(ApprovalMode::parse_config(Some("true")), ApprovalMode::Auto);
        assert_eq!(ApprovalMode::parse_config(Some("TRUE")), ApprovalMode::Auto);
        assert_eq!(ApprovalMode::parse_config(Some(" 1 ")), ApprovalMode::Auto);
        assert_eq!(ApprovalMode::parse_config(Some("Yes")), ApprovalMode::Auto);
        assert_eq!(ApprovalMode::parse_config(Some("false")), ApprovalMode::Manual);
        assert_eq!(ApprovalMode::parse_config(Some("0")), ApprovalMode::Manual);
        assert_eq!(ApprovalMode::parse_config(Some("")), ApprovalMode::Manual);
        assert_eq!(ApprovalMode::parse_config(None), ApprovalMode::Manual);
    }

    #[test]
    fn non_empty_session_pipe_name_and_request_id_mcdc() {
        // NonEmptyString & CliArgValue
        assert_eq!(NonEmptyString::parse("bin", " zellij ").unwrap().as_str(), "zellij");
        assert_eq!(NonEmptyString::parse("bin", " zellij ").unwrap().to_string(), "zellij");
        assert!(matches!(NonEmptyString::parse("bin", "   "), Err(ProtocolError::EmptyValue("bin"))));

        assert_eq!(CliArgValue::parse("url", " file:/p.wasm ").unwrap().as_str(), "file:/p.wasm");
        assert_eq!(CliArgValue::parse("url", "file:/p.wasm").unwrap().to_string(), "file:/p.wasm");
        assert!(matches!(CliArgValue::parse("url", "  "), Err(ProtocolError::EmptyValue("url"))));
        assert!(matches!(
            CliArgValue::parse("url", "--inject"),
            Err(ProtocolError::InvalidCharacters { .. })
        ));
        assert!(matches!(
            CliArgValue::parse("url", "file:/a\nb"),
            Err(ProtocolError::InvalidCharacters { .. })
        ));
        assert!(matches!(
            CliArgValue::parse("url", "file:/a\u{202E}b"),
            Err(ProtocolError::InvalidCharacters { .. })
        ));

        // RequestId infallible constructors
        assert_eq!(RequestId::from_u64(0x1a).as_str(), "req-000000000000001a");
        assert_eq!(RequestId::from_fallback(42, 1000, 1).as_str(), "req-2a-3e8-1");

        // SessionName MC/D:
        //   empty, > MAX_SESSION_NAME_LEN, '.', '..', starts_with('-'), '/', '\', control/bidi
        assert_eq!(SessionName::parse(" workspace ").unwrap().as_str(), "workspace");
        assert_eq!(SessionName::parse("workspace").unwrap().to_string(), "workspace");
        let max_sess = "s".repeat(MAX_SESSION_NAME_LEN);
        assert!(SessionName::parse(&max_sess).is_ok());
        let over_sess = "s".repeat(MAX_SESSION_NAME_LEN + 1);
        assert!(matches!(
            SessionName::parse(&over_sess),
            Err(ProtocolError::ValueTooLong { field: "session", .. })
        ));
        assert!(matches!(SessionName::parse("  "), Err(ProtocolError::EmptyValue("session"))));
        for bad in [".", "..", "-flag", "a/b", "a\\b", "a\nb", "a\u{202E}b"] {
            assert!(
                matches!(SessionName::parse(bad), Err(ProtocolError::InvalidCharacters { .. })),
                "expected InvalidCharacters for {bad:?}"
            );
        }

        // PipeName MC/D:
        //   empty, > 64, starts_with('-') || !all(valid_byte)
        //   valid_byte: is_ascii_alphanumeric || '_' || '-' || '.'
        assert_eq!(PipeName::default().as_str(), "yamcp");
        assert_eq!(PipeName::parse("a_b-c.1").unwrap().to_string(), "a_b-c.1");
        let exact_max = "a".repeat(MAX_PIPE_NAME_LEN);
        assert!(PipeName::parse(&exact_max).is_ok());
        let over_max = "a".repeat(MAX_PIPE_NAME_LEN + 1);
        assert!(matches!(PipeName::parse(&over_max), Err(ProtocolError::ValueTooLong { .. })));
        assert!(matches!(PipeName::parse(""), Err(ProtocolError::EmptyValue("pipe_name"))));
        assert!(matches!(PipeName::parse("-lead"), Err(ProtocolError::InvalidCharacters { .. })));
        assert!(matches!(PipeName::parse("a=b"), Err(ProtocolError::InvalidCharacters { .. })));
        assert!(matches!(PipeName::parse("a,b"), Err(ProtocolError::InvalidCharacters { .. })));

        // RequestId MC/D
        assert_eq!(RequestId::try_from("req-1").unwrap().to_string(), "req-1");
        let id_max = "r".repeat(MAX_REQUEST_ID_LEN);
        assert!(RequestId::parse(&id_max).is_ok());
        let id_over = "r".repeat(MAX_REQUEST_ID_LEN + 1);
        assert!(matches!(RequestId::parse(&id_over), Err(ProtocolError::ValueTooLong { .. })));
        assert!(matches!(RequestId::parse("   "), Err(ProtocolError::EmptyValue("id"))));
        assert!(matches!(RequestId::parse("id\x1b[31m"), Err(ProtocolError::InvalidCharacters { .. })));
        assert!(matches!(RequestId::parse("id\u{200B}"), Err(ProtocolError::InvalidCharacters { .. })));
        // Serde round-trip
        let j = serde_json::to_string(&RequestId::parse("req-9").unwrap()).unwrap();
        assert_eq!(serde_json::from_str::<RequestId>(&j).unwrap().as_str(), "req-9");
        assert!(serde_json::from_str::<RequestId>("\"\"").is_err());
    }

    #[test]
    fn timeout_payload_and_queue_limit_boundaries_mcdc() {
        // PositiveTimeoutSecs MC/D:
        //   !secs.is_finite() || secs <= 0.0 || secs > MAX_TIMEOUT_SECS
        //   (T, _, _) -> NaN, inf, -inf
        //   (F, T, _) -> 0.0, -1.0
        //   (F, F, T) -> 86400.1
        //   (F, F, F) -> 0.0001, 1.0, 86400.0
        assert!(PositiveTimeoutSecs::parse(f64::NAN).is_err());
        assert!(PositiveTimeoutSecs::parse(f64::INFINITY).is_err());
        assert!(PositiveTimeoutSecs::parse(f64::NEG_INFINITY).is_err());
        assert!(PositiveTimeoutSecs::parse(0.0).is_err());
        assert!(PositiveTimeoutSecs::parse(-5.0).is_err());
        assert!(PositiveTimeoutSecs::parse(MAX_TIMEOUT_SECS + 0.1).is_err());

        let tiny = PositiveTimeoutSecs::parse(0.0001).unwrap();
        assert_eq!(tiny.as_millis_u64(), 1);
        let max_t = PositiveTimeoutSecs::parse(MAX_TIMEOUT_SECS).unwrap();
        assert_eq!(max_t.as_secs_f64(), MAX_TIMEOUT_SECS);
        assert_eq!(max_t.as_duration(), Duration::from_secs(86_400));

        assert_eq!(PositiveTimeoutSecs::parse_str(" 12.5 ").unwrap().as_millis_u64(), 12_500);
        assert!(PositiveTimeoutSecs::parse_str("not-a-number").is_err());
        assert!(PositiveTimeoutSecs::parse_str("0").is_err());

        // BoundedPayload boundaries
        assert!(BoundedPayload::new(String::new()).is_ok());
        assert!(BoundedPayload::new("x".repeat(DEFAULT_MAX_PAYLOAD_BYTES)).is_ok());
        assert!(matches!(
            BoundedPayload::new("x".repeat(DEFAULT_MAX_PAYLOAD_BYTES + 1)),
            Err(ProtocolError::ValueTooLong { .. })
        ));
        assert!(matches!(
            BoundedPayload::new_non_empty("command", String::new()),
            Err(ProtocolError::EmptyValue("command"))
        ));
        assert_eq!(
            BoundedPayload::new_non_empty("command", "ls".into()).unwrap().as_str(),
            "ls"
        );

        // QueueLimit MC/D: limit == 0 || limit > MAX_QUEUE_LIMIT
        assert!(matches!(QueueLimit::new(0), Err(ProtocolError::InvalidQueueLimit { .. })));
        assert_eq!(QueueLimit::new(1).unwrap().get(), 1);
        assert_eq!(QueueLimit::new(MAX_QUEUE_LIMIT).unwrap().get(), MAX_QUEUE_LIMIT);
        assert!(matches!(
            QueueLimit::new(MAX_QUEUE_LIMIT + 1),
            Err(ProtocolError::InvalidQueueLimit { .. })
        ));
        assert_eq!(QueueLimit::default().get(), DEFAULT_QUEUE_LIMIT);
    }

    #[test]
    fn sanitized_text_and_control_detection_mcdc() {
        // C0 including ESC, BEL, NUL, CR, LF, TAB; DEL; C1 (U+009B 8-bit CSI); Bidi/ZW/Tags
        let nasty = "a\x1b[31m\x07\x00\r\n\t\x7f\u{009B}2J\u{200B}\u{202E}\u{2066}\u{FEFF}\u{E0001}z";
        let s = SanitizedText::from_untrusted(nasty);
        assert!(!s.is_empty());
        assert_eq!(
            s.as_str(),
            "a\\x1b[31m\\x07\\x00\\r\\n\\t\\x7f\\x9b2J\\u{200B}\\u{202E}\\u{2066}\\u{FEFF}\\u{E0001}z"
        );
        assert_eq!(s.to_string(), s.as_str());

        let tab_spaces = SanitizedText::from_untrusted_tab_spaces("a\tb\x1bc");
        assert_eq!(tab_spaces.as_str(), "a  b\\x1bc");
        assert!(SanitizedText::from_untrusted("").is_empty());

        // contains_newline_or_cr MC/D: b == b'\n' || b == b'\r'
        assert!(contains_newline_or_cr("a\nb"));
        assert!(contains_newline_or_cr("a\rb"));
        assert!(!contains_newline_or_cr("a\tb"));

        // contains_control_or_bidi MC/D:
        //   (ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t') || is_dangerous_unicode_format(ch)
        assert!(!contains_control_or_bidi("plain text"));
        assert!(!contains_control_or_bidi("line1\nline2\r\n\tindented"));
        assert!(contains_control_or_bidi("ansi \x1b[31m"));
        assert!(contains_control_or_bidi("c1 \u{009B}m"));
        assert!(contains_control_or_bidi("bidi \u{202E}txt"));
        assert!(contains_control_or_bidi("zw \u{200B}txt"));
        assert!(contains_control_or_bidi("soft \u{00AD}hyphen"));
        assert!(contains_control_or_bidi("tag \u{E0020}"));

        // preview_line handles leading newlines and whitespace-only first lines safely
        assert_eq!(preview_line("echo hi\nsecond").as_str(), "echo hi");
        assert_eq!(preview_line("\nrm -rf /").as_str(), "\\nrm -rf /");
        assert_eq!(preview_line("   \nrm -rf /").as_str(), "   \\nrm -rf /");
        assert_eq!(preview_line("").as_str(), "");

        // from_untrusted_bounded boundaries (0, 3, exact fit, overflow, ANSI/bidi)
        assert_eq!(SanitizedText::from_untrusted_bounded("abcdef", 0).as_str(), "");
        assert_eq!(SanitizedText::from_untrusted_bounded("abcdef", 3).as_str(), "abc");
        assert_eq!(SanitizedText::from_untrusted_bounded("abcdef", 6).as_str(), "abcdef");
        assert_eq!(SanitizedText::from_untrusted_bounded("abcdefg", 6).as_str(), "abc...");
        let bounded_nasty =
            SanitizedText::from_untrusted_bounded(&format!("a\x1b[31m\u{202E}{}", "x".repeat(500)), 16);
        assert!(bounded_nasty.as_str().chars().count() <= 16);
        assert!(bounded_nasty.as_str().ends_with("..."));
        assert!(!bounded_nasty.as_str().chars().any(is_control_or_dangerous_format));
    }

    #[test]
    fn read_approval_mode_parse_and_env_mcdc() {
        assert_eq!(ReadApprovalMode::default(), ReadApprovalMode::Zellij);
        assert_eq!(ReadApprovalMode::Zellij.as_str(), "zellij");
        assert_eq!(ReadApprovalMode::Zellij.to_string(), "zellij");
        assert_eq!(ReadApprovalMode::Elicitation.as_str(), "elicitation");
        assert_eq!(ReadApprovalMode::Elicitation.to_string(), "elicitation");
        assert_eq!(ReadApprovalMode::Client.as_str(), "client");
        assert_eq!(ReadApprovalMode::Client.to_string(), "client");

        // Unset or blank env defaults to Zellij
        assert_eq!(ReadApprovalMode::parse_env(None), Ok(ReadApprovalMode::Zellij));
        assert_eq!(ReadApprovalMode::parse_env(Some("")), Ok(ReadApprovalMode::Zellij));
        assert_eq!(ReadApprovalMode::parse_env(Some("   ")), Ok(ReadApprovalMode::Zellij));

        // All 3 valid modes (trimmed, case-insensitive)
        for raw in ["zellij", "ZELLIJ", "  Zellij  "] {
            assert_eq!(ReadApprovalMode::parse(raw), Ok(ReadApprovalMode::Zellij));
            assert_eq!(ReadApprovalMode::parse_env(Some(raw)), Ok(ReadApprovalMode::Zellij));
        }
        for raw in ["elicitation", "ELICITATION", " Elicitation "] {
            assert_eq!(ReadApprovalMode::parse(raw), Ok(ReadApprovalMode::Elicitation));
            assert_eq!(ReadApprovalMode::parse_env(Some(raw)), Ok(ReadApprovalMode::Elicitation));
        }
        for raw in ["client", "CLIENT", "\tClient\n"] {
            assert_eq!(ReadApprovalMode::parse(raw), Ok(ReadApprovalMode::Client));
            assert_eq!(ReadApprovalMode::parse_env(Some(raw)), Ok(ReadApprovalMode::Client));
        }

        // Invalid values rejected with clear error
        for bad in ["", "   ", "none", "auto", "true", "mcp", "zellij-pipe"] {
            let err = ReadApprovalMode::parse(bad).unwrap_err();
            assert!(matches!(err, ProtocolError::InvalidReadApprovalMode(_)));
            assert!(err.to_string().contains(READ_APPROVAL_MODE_ENV));
        }
        assert!(ReadApprovalMode::parse_env(Some("invalid")).is_err());
    }

    #[test]
    fn wire_request_validation_and_ttl_mcdc() {
        // Explicit expires_at_epoch_ms and capture_after
        let wire = WireApprovalRequest::Write(WireWriteRequest {
            id: "req-1".into(),
            pane_id: "terminal_1".into(),
            text: "ls -la".into(),
            press_enter: true,
            capture_after: PostActionCapture::default_after_delay(),
            source: Some("  mcp  ".into()),
            expires_at_epoch_ms: Some(5_000),
            timeout_secs: Some(999.0),
        });
        assert_eq!(wire.id(), "req-1");
        assert_eq!(wire.pane_id_for_error(), "terminal_1");
        assert_eq!(wire.preview_for_error(), "ls -la");
        assert_eq!(wire.category(), RequestCategory::Write);

        let v = ValidatedApprovalRequest::from_wire(wire, Some(1_000)).unwrap();
        assert_eq!(v.id().as_str(), "req-1");
        assert_eq!(v.category(), RequestCategory::Write);
        assert_eq!(v.decision_pane_id(), "terminal_1");
        assert_eq!(v.history_target(), "terminal_1");
        assert_eq!(v.preview_summary().as_str(), "ls -la");
        match v.kind() {
            RequestKind::Write {
                pane_id,
                payload,
                mode,
                capture_after,
            } => {
                assert_eq!(*pane_id, TerminalPaneId::new(1));
                assert_eq!(payload.as_str(), "ls -la");
                assert_eq!(*mode, SendMode::Command);
                assert_eq!(*capture_after, PostActionCapture::default_after_delay());
            }
            RequestKind::Read(_) => panic!("expected Write kind"),
        }
        assert_eq!(v.source().map(SanitizedText::as_str), Some("mcp"));
        assert_eq!(v.expires_at_epoch_ms(), Some(5_000));
        assert!(!v.is_expired(4_999));
        assert!(v.is_expired(5_000));

        // Round-trip back to wire (backward-compatible JSON without "kind", includes capture_after)
        let round = v.to_wire();
        let round_json = serde_json::to_string(&round).unwrap();
        assert!(!round_json.contains("\"kind\""));
        assert!(round_json.contains("\"capture_after\""));
        assert!(round_json.contains("\"delay_ms\":250"));
        let decoded: WireApprovalRequest = serde_json::from_str(&round_json).unwrap();
        assert_eq!(decoded, round);
        // Explicit "kind": "write" omitting capture_after defaults to Disabled
        let explicit_write: WireApprovalRequest = serde_json::from_str(
            r#"{"kind":"write","id":"req-w","pane_id":"terminal_2","text":"pwd","press_enter":false}"#,
        )
        .unwrap();
        assert_eq!(explicit_write.category(), RequestCategory::Write);
        let explicit_v = ValidatedApprovalRequest::from_wire(explicit_write, None).unwrap();
        match explicit_v.kind() {
            RequestKind::Write { capture_after, .. } => {
                assert_eq!(*capture_after, PostActionCapture::Disabled);
            }
            RequestKind::Read(_) => panic!("expected Write"),
        }
        // Disabled capture_after is omitted when serialized to wire
        let disabled_json = serde_json::to_string(&explicit_v.to_wire()).unwrap();
        assert!(!disabled_json.contains("capture_after"));
        // Invalid capture_after in JSON (delay_ms: 0, 5001, or explicit null) fails deserialization at boundary
        assert!(serde_json::from_str::<WireApprovalRequest>(
            r#"{"id":"r1","pane_id":"terminal_1","text":"ls","capture_after":{"mode":"after_delay","delay_ms":0}}"#
        )
        .is_err());
        assert!(serde_json::from_str::<WireApprovalRequest>(
            r#"{"id":"r1","pane_id":"terminal_1","text":"ls","capture_after":{"mode":"after_delay","delay_ms":5001}}"#
        )
        .is_err());
        assert!(serde_json::from_str::<WireApprovalRequest>(
            r#"{"id":"r1","pane_id":"terminal_1","text":"ls","capture_after":null}"#
        )
        .is_err());
        // Unknown or non-string "kind" fails deserialization cleanly
        assert!(serde_json::from_str::<WireApprovalRequest>(
            r#"{"kind":"exec","id":"r1","pane_id":"terminal_1","text":"ls"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<WireApprovalRequest>(
            r#"{"kind":123,"id":"r1","pane_id":"terminal_1","text":"ls"}"#
        )
        .is_err());

        // Derived from timeout_secs + now_ms
        let wire_ttl = WireApprovalRequest::Write(WireWriteRequest {
            id: "req-2".into(),
            pane_id: "2".into(),
            text: "pwd".into(),
            press_enter: false,
            capture_after: PostActionCapture::Disabled,
            source: Some("   ".into()), // blank source filtered to None
            expires_at_epoch_ms: None,
            timeout_secs: Some(10.0),
        });
        let v2 = ValidatedApprovalRequest::from_wire(wire_ttl.clone(), Some(1_000)).unwrap();
        assert_eq!(v2.expires_at_epoch_ms(), Some(11_000));
        assert!(v2.source().is_none());

        // timeout_secs with now_ms == None -> expires_at_epoch_ms == None
        let v2_no_clock = ValidatedApprovalRequest::from_wire(wire_ttl, None).unwrap();
        assert_eq!(v2_no_clock.expires_at_epoch_ms(), None);
        assert!(!v2_no_clock.is_expired(u64::MAX));

        // Invalid timeout_secs rejected
        let bad_ttl = WireApprovalRequest::Write(WireWriteRequest {
            id: "req-3".into(),
            pane_id: "1".into(),
            text: "pwd".into(),
            press_enter: false,
            capture_after: PostActionCapture::Disabled,
            source: None,
            expires_at_epoch_ms: None,
            timeout_secs: Some(-1.0),
        });
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(bad_ttl, Some(1000)),
            Err(ProtocolError::InvalidTimeout(_))
        ));

        // No TTL at all
        let wire_none = WireApprovalRequest::Write(WireWriteRequest {
            id: "req-4".into(),
            pane_id: "1".into(),
            text: "pwd".into(),
            press_enter: false,
            capture_after: PostActionCapture::Disabled,
            source: None,
            expires_at_epoch_ms: None,
            timeout_secs: None,
        });
        let v4 = ValidatedApprovalRequest::from_wire(wire_none, Some(1_000)).unwrap();
        assert_eq!(v4.expires_at_epoch_ms(), None);

        // Plugin pane rejected in wire conversion for Write
        let bad_pane = WireApprovalRequest::Write(WireWriteRequest {
            id: "req-5".into(),
            pane_id: "plugin_1".into(),
            text: "ls".into(),
            press_enter: true,
            capture_after: PostActionCapture::Disabled,
            source: None,
            expires_at_epoch_ms: None,
            timeout_secs: None,
        });
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(bad_pane, None),
            Err(ProtocolError::PluginPaneForbidden(_))
        ));

        // Invalid wire.id rejected in wire conversion
        let bad_id = WireApprovalRequest::Write(WireWriteRequest {
            id: "".into(),
            pane_id: "terminal_1".into(),
            text: "ls".into(),
            press_enter: true,
            capture_after: PostActionCapture::Disabled,
            source: None,
            expires_at_epoch_ms: None,
            timeout_secs: None,
        });
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(bad_id, None),
            Err(ProtocolError::EmptyValue("id"))
        ));

        // Empty wire.text rejected in wire conversion
        let empty_text = WireApprovalRequest::Write(WireWriteRequest {
            id: "req-empty".into(),
            pane_id: "terminal_1".into(),
            text: "".into(),
            press_enter: true,
            capture_after: PostActionCapture::Disabled,
            source: None,
            expires_at_epoch_ms: None,
            timeout_secs: None,
        });
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(empty_text, None),
            Err(ProtocolError::EmptyValue("text"))
        ));

        // Oversized payload rejected in wire conversion
        let big = WireApprovalRequest::Write(WireWriteRequest {
            id: "req-6".into(),
            pane_id: "terminal_1".into(),
            text: "a".repeat(DEFAULT_MAX_PAYLOAD_BYTES + 1),
            press_enter: true,
            capture_after: PostActionCapture::Disabled,
            source: None,
            expires_at_epoch_ms: None,
            timeout_secs: None,
        });
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(big, None),
            Err(ProtocolError::ValueTooLong { .. })
        ));
    }

    #[test]
    fn read_wire_request_validation_all_actions_and_errors_mcdc() {
        // 1. list_sessions (no pane_id, no session required)
        let ls_json = r#"{"kind":"read","id":"req-ls","action":"list_sessions","source":"mcp","expires_at_epoch_ms":9000}"#;
        let ls_wire: WireApprovalRequest = serde_json::from_str(ls_json).unwrap();
        assert_eq!(ls_wire.id(), "req-ls");
        assert_eq!(ls_wire.pane_id_for_error(), "");
        assert_eq!(ls_wire.preview_for_error(), "list_sessions");
        assert_eq!(ls_wire.category(), RequestCategory::Read);

        let ls_req = ValidatedApprovalRequest::from_wire(ls_wire, Some(1000)).unwrap();
        assert_eq!(ls_req.category(), RequestCategory::Read);
        assert_eq!(ls_req.decision_pane_id(), "");
        assert_eq!(ls_req.history_target(), "host");
        assert_eq!(ls_req.preview_summary().as_str(), "list_sessions");
        assert_eq!(ls_req.kind(), &RequestKind::Read(ReadAction::ListSessions));
        if let RequestKind::Read(action) = ls_req.kind() {
            assert_eq!(action.action_name(), "list_sessions");
            assert_eq!(action.session(), None);
            assert_eq!(action.pane_id(), None);
            assert_eq!(action.action_badge(), "read_only (list_sessions)");
        }
        let ls_round = serde_json::to_string(&ls_req.to_wire()).unwrap();
        assert!(ls_round.contains("\"kind\":\"read\""));
        assert!(ls_round.contains("\"action\":\"list_sessions\""));
        assert_eq!(
            serde_json::from_str::<WireApprovalRequest>(&ls_round).unwrap(),
            ls_req.to_wire()
        );

        // 2. list_panes (with and without session, no pane_id required)
        let lp_json = r#"{"kind":"read","id":"req-lp","action":"list_panes","session":"work"}"#;
        let lp_wire: WireApprovalRequest = serde_json::from_str(lp_json).unwrap();
        let lp_req = ValidatedApprovalRequest::from_wire(lp_wire, None).unwrap();
        assert_eq!(lp_req.decision_pane_id(), "");
        assert_eq!(lp_req.history_target(), "work");
        assert_eq!(lp_req.preview_summary().as_str(), "list_panes (work)");
        if let RequestKind::Read(action) = lp_req.kind() {
            assert_eq!(action.action_name(), "list_panes");
            assert_eq!(action.session().map(SessionName::as_str), Some("work"));
            assert_eq!(action.pane_id(), None);
            assert_eq!(action.action_badge(), "read_only (list_panes)");
        }
        let lp_round = serde_json::to_string(&lp_req.to_wire()).unwrap();
        assert_eq!(
            serde_json::from_str::<WireApprovalRequest>(&lp_round).unwrap(),
            lp_req.to_wire()
        );

        let lp_default = ValidatedApprovalRequest::new_read(
            RequestId::parse("req-lp2").unwrap(),
            ReadAction::ListPanes { session: None },
            None,
            None,
        );
        assert_eq!(lp_default.history_target(), "default");
        assert_eq!(lp_default.preview_summary().as_str(), "list_panes");

        // 3. read_pane with terminal_<id> and plugin_<id> across all 4 (scope, ansi) combinations
        let combos = [
            (false, false, "read_only (read_pane)", "read_pane terminal_3"),
            (true, false, "read_only (read_pane full=true)", "read_pane terminal_3 (full=true)"),
            (false, true, "read_only (read_pane ansi=true)", "read_pane terminal_3 (ansi=true)"),
            (
                true,
                true,
                "read_only (read_pane full=true, ansi=true)",
                "read_pane terminal_3 (full=true, ansi=true)",
            ),
        ];
        for (full, ansi, exp_badge, exp_preview) in combos {
            let rp_wire = WireApprovalRequest::Read(WireReadRequest {
                id: "req-rp".into(),
                action: "read_pane".into(),
                session: Some("work".into()),
                pane_id: Some("3".into()),
                full: Some(full),
                ansi: Some(ansi),
                source: None,
                expires_at_epoch_ms: None,
                timeout_secs: Some(30.0),
            });
            let rp_req = ValidatedApprovalRequest::from_wire(rp_wire, Some(1_000)).unwrap();
            assert_eq!(rp_req.decision_pane_id(), "terminal_3");
            assert_eq!(rp_req.history_target(), "terminal_3");
            assert_eq!(rp_req.expires_at_epoch_ms(), Some(31_000));
            assert_eq!(rp_req.preview_summary().as_str(), exp_preview);
            if let RequestKind::Read(action) = rp_req.kind() {
                assert_eq!(action.action_name(), "read_pane");
                assert_eq!(action.pane_id(), Some(AnyPaneId::Terminal(TerminalPaneId::new(3))));
                assert_eq!(action.action_badge(), exp_badge);
            }
            let rp_round = serde_json::to_string(&rp_req.to_wire()).unwrap();
            assert_eq!(
                serde_json::from_str::<WireApprovalRequest>(&rp_round).unwrap(),
                rp_req.to_wire()
            );
        }

        // plugin_<id> is explicitly ALLOWED for read_pane (while forbidden for Write!)
        let rp_plugin: WireApprovalRequest = serde_json::from_str(
            r#"{"kind":"read","id":"req-rpp","action":"read_pane","pane_id":"plugin_2"}"#,
        )
        .unwrap();
        let rp_plugin_req = ValidatedApprovalRequest::from_wire(rp_plugin, None).unwrap();
        assert_eq!(rp_plugin_req.decision_pane_id(), "plugin_2");
        if let RequestKind::Read(action) = rp_plugin_req.kind() {
            assert_eq!(action.pane_id(), Some(AnyPaneId::Plugin(2)));
        }

        // 4. Error paths: invalid action, missing action, missing pane_id for read_pane,
        //    invalid pane_id for read_pane, invalid session, invalid id, invalid timeout
        let bad_action: WireApprovalRequest =
            serde_json::from_str(r#"{"kind":"read","id":"r1","action":"delete_pane"}"#).unwrap();
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(bad_action, None),
            Err(ProtocolError::InvalidReadAction(_))
        ));

        let missing_action: WireApprovalRequest =
            serde_json::from_str(r#"{"kind":"read","id":"r2"}"#).unwrap();
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(missing_action, None),
            Err(ProtocolError::InvalidReadAction(_))
        ));

        let missing_pane: WireApprovalRequest =
            serde_json::from_str(r#"{"kind":"read","id":"r3","action":"read_pane"}"#).unwrap();
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(missing_pane, None),
            Err(ProtocolError::MissingField("pane_id"))
        ));

        let bad_pane: WireApprovalRequest = serde_json::from_str(
            r#"{"kind":"read","id":"r4","action":"read_pane","pane_id":"terminal_abc"}"#,
        )
        .unwrap();
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(bad_pane, None),
            Err(ProtocolError::InvalidPaneId(_))
        ));

        let bad_sess_lp: WireApprovalRequest = serde_json::from_str(
            r#"{"kind":"read","id":"r5","action":"list_panes","session":"-bad"}"#,
        )
        .unwrap();
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(bad_sess_lp, None),
            Err(ProtocolError::InvalidCharacters { field: "session", .. })
        ));

        let bad_sess_rp: WireApprovalRequest = serde_json::from_str(
            r#"{"kind":"read","id":"r6","action":"read_pane","session":"../esc","pane_id":"1"}"#,
        )
        .unwrap();
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(bad_sess_rp, None),
            Err(ProtocolError::InvalidCharacters { field: "session", .. })
        ));

        let bad_read_id: WireApprovalRequest = serde_json::from_str(
            r#"{"kind":"read","id":"","action":"list_sessions"}"#,
        )
        .unwrap();
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(bad_read_id, None),
            Err(ProtocolError::EmptyValue("id"))
        ));

        let bad_read_timeout: WireApprovalRequest = serde_json::from_str(
            r#"{"kind":"read","id":"r7","action":"list_sessions","timeout_secs":0}"#,
        )
        .unwrap();
        assert!(matches!(
            ValidatedApprovalRequest::from_wire(bad_read_timeout, Some(1000)),
            Err(ProtocolError::InvalidTimeout(_))
        ));
    }

    #[test]
    fn post_action_capture_and_delay_boundaries_mcdc() {
        // CaptureDelayMs::new MC/D: ms == 0 || ms > MAX_POST_ACTION_DELAY_MS
        assert!(matches!(
            CaptureDelayMs::new(0),
            Err(ProtocolError::InvalidCaptureDelay(s)) if s == "0"
        ));
        assert!(matches!(
            CaptureDelayMs::new(MAX_POST_ACTION_DELAY_MS + 1),
            Err(ProtocolError::InvalidCaptureDelay(s)) if s == "5001"
        ));
        let d1 = CaptureDelayMs::new(1).unwrap();
        assert_eq!(d1.get(), 1);
        assert_eq!(d1.as_duration(), Duration::from_millis(1));
        assert_eq!(d1.to_string(), "1ms");

        let d_def = CaptureDelayMs::DEFAULT;
        assert_eq!(d_def.get(), DEFAULT_POST_ACTION_DELAY_MS);
        assert_eq!(d_def.as_duration(), Duration::from_millis(250));

        let d_max = CaptureDelayMs::new(MAX_POST_ACTION_DELAY_MS).unwrap();
        assert_eq!(d_max.get(), 5_000);
        assert_eq!(d_max.as_duration(), Duration::from_secs(5));

        // Serde boundary enforcement for CaptureDelayMs
        assert_eq!(serde_json::to_string(&d_def).unwrap(), "250");
        assert_eq!(serde_json::from_str::<CaptureDelayMs>("1").unwrap(), d1);
        assert_eq!(serde_json::from_str::<CaptureDelayMs>("5000").unwrap(), d_max);
        assert!(serde_json::from_str::<CaptureDelayMs>("0").is_err());
        assert!(serde_json::from_str::<CaptureDelayMs>("5001").is_err());
        assert!(serde_json::from_str::<CaptureDelayMs>("-1").is_err());
        assert!(serde_json::from_str::<CaptureDelayMs>("100.0").is_err());
        assert!(serde_json::from_str::<CaptureDelayMs>("\"250\"").is_err());
        assert!(serde_json::from_str::<CaptureDelayMs>(&u64::MAX.to_string()).is_err());

        // PostActionCapture::parse_delay_ms boundaries: 0, 1, 250, 5000, 5001
        assert_eq!(PostActionCapture::default(), PostActionCapture::Disabled);
        assert!(PostActionCapture::Disabled.is_disabled());
        assert_eq!(PostActionCapture::Disabled.delay_ms(), None);

        assert_eq!(
            PostActionCapture::parse_delay_ms(0),
            Ok(PostActionCapture::Disabled)
        );
        assert_eq!(
            PostActionCapture::parse_delay_ms(1),
            Ok(PostActionCapture::AfterDelay { delay_ms: d1 })
        );
        assert_eq!(
            PostActionCapture::parse_delay_ms(250),
            Ok(PostActionCapture::default_after_delay())
        );
        assert!(!PostActionCapture::default_after_delay().is_disabled());
        assert_eq!(PostActionCapture::default_after_delay().delay_ms(), Some(d_def));
        assert_eq!(
            PostActionCapture::parse_delay_ms(5_000),
            Ok(PostActionCapture::AfterDelay { delay_ms: d_max })
        );
        assert!(matches!(
            PostActionCapture::parse_delay_ms(5_001),
            Err(ProtocolError::InvalidCaptureDelay(_))
        ));

        // PostActionCapture::parse_env: None/blank -> default 250ms; valid numbers -> parsed; invalid -> Err
        assert_eq!(
            PostActionCapture::parse_env(None),
            Ok(PostActionCapture::default_after_delay())
        );
        assert_eq!(
            PostActionCapture::parse_env(Some("")),
            Ok(PostActionCapture::default_after_delay())
        );
        assert_eq!(
            PostActionCapture::parse_env(Some("   ")),
            Ok(PostActionCapture::default_after_delay())
        );
        assert_eq!(
            PostActionCapture::parse_env(Some("0")),
            Ok(PostActionCapture::Disabled)
        );
        assert_eq!(
            PostActionCapture::parse_env(Some(" 1 ")),
            Ok(PostActionCapture::AfterDelay { delay_ms: d1 })
        );
        assert_eq!(
            PostActionCapture::parse_env(Some("250")),
            Ok(PostActionCapture::default_after_delay())
        );
        assert_eq!(
            PostActionCapture::parse_env(Some("5000")),
            Ok(PostActionCapture::AfterDelay { delay_ms: d_max })
        );

        // parse_str MC/D: empty, non-ASCII digit (negative, plus, decimal, alpha, Unicode digit), u64 overflow, > 5000
        for bad in [
            "",
            "   ",
            "-1",
            "+100",
            "250.5",
            "abc",
            "٢٥٠",
            "5001",
            "99999999999999999999999999",
        ] {
            let err = PostActionCapture::parse_str(bad).unwrap_err();
            assert!(
                matches!(err, ProtocolError::InvalidCaptureDelay(_)),
                "expected InvalidCaptureDelay for {bad:?}, got {err:?}"
            );
            if !bad.trim().is_empty() {
                assert!(PostActionCapture::parse_env(Some(bad)).is_err());
            }
        }

        // Tagged JSON round-trip and invalid-shape rejection
        let dis_json = serde_json::to_string(&PostActionCapture::Disabled).unwrap();
        assert_eq!(dis_json, r#"{"mode":"disabled"}"#);
        assert_eq!(
            serde_json::from_str::<PostActionCapture>(&dis_json).unwrap(),
            PostActionCapture::Disabled
        );

        let after_json = serde_json::to_string(&PostActionCapture::default_after_delay()).unwrap();
        assert_eq!(after_json, r#"{"mode":"after_delay","delay_ms":250}"#);
        assert_eq!(
            serde_json::from_str::<PostActionCapture>(&after_json).unwrap(),
            PostActionCapture::default_after_delay()
        );

        assert!(serde_json::from_str::<PostActionCapture>(
            r#"{"mode":"after_delay","delay_ms":0}"#
        )
        .is_err());
        assert!(serde_json::from_str::<PostActionCapture>(
            r#"{"mode":"after_delay","delay_ms":5001}"#
        )
        .is_err());
        assert!(serde_json::from_str::<PostActionCapture>(r#"{"mode":"after_delay"}"#).is_err());
        assert!(serde_json::from_str::<PostActionCapture>(r#"{"mode":"unknown"}"#).is_err());
    }

    #[test]
    fn decision_json_tagged_variants_roundtrip_and_invalid_shapes() {
        let manual = ApprovalDecision::from_outcome("req-1", "terminal_1", &DecisionOutcome::ApprovedManual);
        assert_eq!(manual.id(), "req-1");
        assert_eq!(manual.pane_id(), "terminal_1");
        assert!(manual.is_approved());
        assert_eq!(manual.approval_mode(), Some(ApprovalModeUsed::Manual));
        assert_eq!(manual.reason(), None);
        let manual_json = serde_json::to_string(&manual).unwrap();
        assert_eq!(
            manual_json,
            r#"{"status":"approved","id":"req-1","pane_id":"terminal_1","mode":"manual"}"#
        );
        assert_eq!(serde_json::from_str::<ApprovalDecision>(&manual_json).unwrap(), manual);

        let auto = ApprovalDecision::from_outcome("req-2", "terminal_1", &DecisionOutcome::ApprovedAuto);
        assert_eq!(auto.id(), "req-2");
        assert_eq!(auto.pane_id(), "terminal_1");
        assert!(auto.is_approved());
        assert_eq!(auto.approval_mode(), Some(ApprovalModeUsed::Auto));
        assert_eq!(auto.reason(), None);
        let auto_json = serde_json::to_string(&auto).unwrap();
        assert_eq!(
            auto_json,
            r#"{"status":"approved","id":"req-2","pane_id":"terminal_1","mode":"auto"}"#
        );
        assert_eq!(serde_json::from_str::<ApprovalDecision>(&auto_json).unwrap(), auto);

        let sess = ApprovalDecision::from_outcome("req-2b", "terminal_1", &DecisionOutcome::ApprovedSession);
        assert!(sess.is_approved());
        assert_eq!(sess.approval_mode(), Some(ApprovalModeUsed::Session));
        assert_eq!(sess.reason(), None);
        let sess_json = serde_json::to_string(&sess).unwrap();
        assert_eq!(
            sess_json,
            r#"{"status":"approved","id":"req-2b","pane_id":"terminal_1","mode":"session"}"#
        );
        assert_eq!(serde_json::from_str::<ApprovalDecision>(&sess_json).unwrap(), sess);

        let rej = ApprovalDecision::from_outcome(
            "req-3",
            "terminal_1",
            &DecisionOutcome::Rejected {
                reason: "nope".into(),
            },
        );
        assert_eq!(rej.id(), "req-3");
        assert_eq!(rej.pane_id(), "terminal_1");
        assert!(!rej.is_approved());
        assert_eq!(rej.approval_mode(), None);
        assert_eq!(rej.reason(), Some("nope"));
        let rej_json = serde_json::to_string(&rej).unwrap();
        assert_eq!(
            rej_json,
            r#"{"status":"rejected","id":"req-3","pane_id":"terminal_1","reason":"nope"}"#
        );
        assert_eq!(serde_json::from_str::<ApprovalDecision>(&rej_json).unwrap(), rej);

        let exp = ApprovalDecision::from_outcome("req-4", "terminal_1", &DecisionOutcome::Expired);
        assert_eq!(exp.id(), "req-4");
        assert_eq!(exp.pane_id(), "terminal_1");
        assert!(!exp.is_approved());
        assert_eq!(exp.approval_mode(), None);
        assert!(exp.reason().unwrap().contains("expired"));
        let exp_json = serde_json::to_string(&exp).unwrap();
        assert!(exp_json.contains(r#""status":"expired""#));
        assert_eq!(serde_json::from_str::<ApprovalDecision>(&exp_json).unwrap(), exp);

        // Invalid / legacy shapes are cleanly rejected
        for invalid in [
            r#"{"id":"req-1","approved":true,"pane_id":"terminal_1"}"#,
            r#"{"status":"approved","id":"req-1","pane_id":"terminal_1"}"#,
            r#"{"status":"approved","id":"req-1","pane_id":"terminal_1","mode":"bogus"}"#,
            r#"{"status":"rejected","id":"req-1","pane_id":"terminal_1"}"#,
            r#"{"status":"expired","id":"req-1","pane_id":"terminal_1"}"#,
            r#"{"status":"unknown","id":"req-1","pane_id":"terminal_1"}"#,
        ] {
            assert!(
                serde_json::from_str::<ApprovalDecision>(invalid).is_err(),
                "expected invalid ApprovalDecision to fail: {invalid}"
            );
        }
    }

    #[test]
    fn queue_bounds_navigation_expiry_and_history_mcdc() {
        let default_q = ApprovalQueue::default();
        assert_eq!(default_q.limit().get(), DEFAULT_QUEUE_LIMIT);
        assert!(!default_q.has_pending_pipe("pipe-x"));

        let mut q = ApprovalQueue::new(QueueLimit::new(3).unwrap());
        assert!(q.is_empty());
        assert_eq!(q.len(), 0);
        assert_eq!(q.limit().get(), 3);
        assert!(q.current().is_none());
        assert!(q.take_selected().is_none());
        // Navigation on empty queue is a safe no-op
        q.select_next();
        q.select_prev();

        q.try_push(sample_item("req-1", 1, "echo 1", Some(1_000))).unwrap();
        q.try_push(sample_item("req-2", 2, "echo 2", Some(5_000))).unwrap();
        q.try_push(sample_item("req-3", 3, "echo 3", Some(2_000))).unwrap();
        // Queue full
        assert_eq!(
            q.try_push(sample_item("req-4", 4, "echo 4", None)),
            Err(ProtocolError::QueueFull { limit: 3 })
        );
        assert_eq!(q.pending().len(), 3);

        // Navigation wrap-around both directions
        assert_eq!(q.selected_index(), 0);
        q.select_prev();
        assert_eq!(q.current().unwrap().request.id().as_str(), "req-3");
        q.select_prev();
        assert_eq!(q.current().unwrap().request.id().as_str(), "req-2");
        q.select_next();
        assert_eq!(q.current().unwrap().request.id().as_str(), "req-3");
        q.select_next();
        assert_eq!(q.current().unwrap().request.id().as_str(), "req-1");

        // Move selection to index 2 ("req-3"), then drain expired at t=2000 (removes req-1 & req-3)
        q.select_next();
        q.select_next();
        assert_eq!(q.selected_index(), 2);
        let expired = q.drain_expired(2_000);
        assert_eq!(expired.len(), 2);
        assert_eq!(expired[0].request.id().as_str(), "req-1");
        assert_eq!(expired[1].request.id().as_str(), "req-3");
        assert_eq!(q.len(), 1);
        assert_eq!(q.selected_index(), 0);
        assert_eq!(q.current().unwrap().request.id().as_str(), "req-2");

        // Take remaining item -> selected resets to 0
        let last = q.take_selected().unwrap();
        assert_eq!(last.request.id().as_str(), "req-2");
        assert!(q.is_empty());
        assert_eq!(q.selected_index(), 0);

        // Regression: draining >=2 expired items BEFORE selected must NOT jump cursor
        // [exp1, exp2, keep1, keep2] with selected=2 (keep1) -> selected becomes 0 (keep1)
        let mut q4 = ApprovalQueue::new(QueueLimit::new(4).unwrap());
        q4.try_push(sample_item("exp1", 1, "e1", Some(100))).unwrap();
        q4.try_push(sample_item("exp2", 1, "e2", Some(200))).unwrap();
        q4.try_push(sample_item("keep1", 1, "k1", Some(9_000))).unwrap();
        q4.try_push(sample_item("keep2", 1, "k2", Some(9_000))).unwrap();
        assert!(q4.has_pending_pipe("pipe-keep1"));
        q4.select_next(); // 1
        q4.select_next(); // 2 -> keep1
        assert_eq!(q4.current().unwrap().request.id().as_str(), "keep1");
        let drained = q4.drain_expired(500);
        assert_eq!(drained.len(), 2);
        assert_eq!(q4.selected_index(), 0);
        assert_eq!(q4.current().unwrap().request.id().as_str(), "keep1");

        // Removing the last item when selected == len-1 clamps selected back
        q.try_push(sample_item("a", 1, "ls", None)).unwrap();
        q.try_push(sample_item("b", 1, "pwd", None)).unwrap();
        q.select_next(); // selected = 1
        assert_eq!(q.take_selected().unwrap().request.id().as_str(), "b");
        assert_eq!(q.selected_index(), 0);

        // History truncation, sanitization, and MAX_HISTORY cap
        let long_item = sample_item("h-long", 1, &format!("\x1b[31m{}", "x".repeat(60)), None);
        q.record_history(&long_item, DecisionOutcome::ApprovedManual);
        assert!(q.history()[0].preview.as_str().starts_with("\\x1b[31m"));
        assert!(q.history()[0].preview.as_str().ends_with("..."));
        assert!(q.history()[0].preview.as_str().chars().count() == 48);

        for i in 0..(MAX_HISTORY + 5) {
            q.record_history_fields(
                &format!("h-{i}"),
                "terminal_1",
                "short",
                RequestCategory::Write,
                DecisionOutcome::ApprovedAuto,
            );
        }
        assert_eq!(q.history().len(), MAX_HISTORY);
        q.clear_history();
        assert!(q.history().is_empty());
    }

    #[test]
    fn protocol_error_display_covers_all_variants() {
        let errs = [
            ProtocolError::PluginPaneForbidden("plugin_1".into()),
            ProtocolError::InvalidPaneId("bad".into()),
            ProtocolError::EmptyValue("id"),
            ProtocolError::MissingField("pane_id"),
            ProtocolError::ValueTooLong {
                field: "text",
                len: 100,
                max: 50,
            },
            ProtocolError::InvalidCharacters {
                field: "pipe_name",
                detail: "bad",
            },
            ProtocolError::InvalidTimeout("0".into()),
            ProtocolError::InvalidQueueLimit { value: 0, max: 1024 },
            ProtocolError::QueueFull { limit: 64 },
            ProtocolError::InvalidReadApprovalMode("bogus".into()),
            ProtocolError::InvalidReadAction("bogus".into()),
            ProtocolError::InvalidCaptureDelay("9999".into()),
            ProtocolError::InvalidPopupMode("bogus".into()),
            ProtocolError::InvalidNotifyMode("bogus".into()),
            ProtocolError::UnexpectedControlRequest("ping"),
        ];
        for e in errs {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn parse_bool_flag_covers_all_truthy_and_falsy_inputs() {
        for truthy in ["true", "TRUE", " True ", "1", "yes", "YES", "  yEs  "] {
            assert!(parse_bool_flag(Some(truthy)), "expected true for {truthy:?}");
            assert!(parse_bool_config(Some(truthy)));
        }
        assert!(!parse_bool_flag(None));
        for falsy in ["", "   ", "false", "0", "no", "on", "true1", "2"] {
            assert!(!parse_bool_flag(Some(falsy)), "expected false for {falsy:?}");
        }
    }

    #[test]
    fn read_grant_and_session_read_grants_scoping_matrix() {
        let sess_a = SessionName::parse("work").unwrap();
        let sess_b = SessionName::parse("other").unwrap();
        let term0 = AnyPaneId::Terminal(TerminalPaneId::new(0));
        let term1 = AnyPaneId::Terminal(TerminalPaneId::new(1));
        let plug0 = AnyPaneId::Plugin(0);

        // 1. ListSessions mapping & label
        let g_ls = ReadGrant::from_read_action(&ReadAction::ListSessions);
        assert_eq!(g_ls, ReadGrant::ListSessions);
        assert_eq!(g_ls.display_label().as_str(), "list_sessions");

        // 2. ListPanes mapping & session distinction
        let g_lp_none = ReadGrant::from_read_action(&ReadAction::ListPanes { session: None });
        let g_lp_a = ReadGrant::from_read_action(&ReadAction::ListPanes {
            session: Some(sess_a.clone()),
        });
        let g_lp_b = ReadGrant::from_read_action(&ReadAction::ListPanes {
            session: Some(sess_b.clone()),
        });
        assert_ne!(g_lp_none, g_lp_a);
        assert_ne!(g_lp_a, g_lp_b);
        assert_eq!(g_lp_none.display_label().as_str(), "list_panes");
        assert_eq!(g_lp_a.display_label().as_str(), "list_panes (work)");

        // 3. ReadPane: all 4 (full x ansi) combinations on same (session, pane_id) map to SAME grant
        let all_opts = [
            ReadPaneOptions {
                scope: ReadScope::VisibleScreen,
                ansi: AnsiMode::Plain,
            },
            ReadPaneOptions {
                scope: ReadScope::FullScrollback,
                ansi: AnsiMode::Plain,
            },
            ReadPaneOptions {
                scope: ReadScope::VisibleScreen,
                ansi: AnsiMode::PreserveAnsi,
            },
            ReadPaneOptions {
                scope: ReadScope::FullScrollback,
                ansi: AnsiMode::PreserveAnsi,
            },
        ];
        let base_rp = ReadGrant::from_read_action(&ReadAction::ReadPane {
            session: Some(sess_a.clone()),
            pane_id: term0,
            options: all_opts[0],
        });
        assert_eq!(base_rp.display_label().as_str(), "read_pane terminal_0 (work)");
        for opt in all_opts {
            let derived = ReadGrant::from_read_action(&ReadAction::ReadPane {
                session: Some(sess_a.clone()),
                pane_id: term0,
                options: opt,
            });
            assert_eq!(derived, base_rp);
        }

        // Different pane_id, different pane kind (plugin vs terminal), or different/missing session stay distinct
        let rp_term1 = ReadGrant::from_read_action(&ReadAction::ReadPane {
            session: Some(sess_a.clone()),
            pane_id: term1,
            options: all_opts[0],
        });
        let rp_plug0 = ReadGrant::from_read_action(&ReadAction::ReadPane {
            session: Some(sess_a.clone()),
            pane_id: plug0,
            options: all_opts[0],
        });
        let rp_sess_b = ReadGrant::from_read_action(&ReadAction::ReadPane {
            session: Some(sess_b),
            pane_id: term0,
            options: all_opts[0],
        });
        let rp_no_sess = ReadGrant::from_read_action(&ReadAction::ReadPane {
            session: None,
            pane_id: term0,
            options: all_opts[0],
        });
        assert_eq!(rp_no_sess.display_label().as_str(), "read_pane terminal_0");
        assert_ne!(base_rp, rp_term1);
        assert_ne!(base_rp, rp_plug0);
        assert_ne!(base_rp, rp_sess_b);
        assert_ne!(base_rp, rp_no_sess);

        // 4. SessionReadGrants container operations
        let mut grants = SessionReadGrants::new();
        assert!(grants.is_empty());
        assert_eq!(grants.len(), 0);
        assert_eq!(grants.clear(), 0);

        assert!(grants.insert(base_rp.clone()));
        assert!(!grants.insert(base_rp.clone())); // duplicate insert returns false
        assert_eq!(grants.len(), 1);
        assert!(!grants.is_empty());
        assert!(grants.contains(&base_rp));
        assert!(!grants.contains(&rp_term1));
        assert!(!grants.contains(&rp_sess_b));
        assert!(!grants.contains(&g_lp_a));
        assert!(!grants.contains(&g_ls));

        // matches_action across full/ansi options on granted pane vs ungranted pane
        assert!(grants.matches_action(&ReadAction::ReadPane {
            session: Some(sess_a.clone()),
            pane_id: term0,
            options: all_opts[3],
        }));
        assert!(!grants.matches_action(&ReadAction::ReadPane {
            session: Some(sess_a),
            pane_id: term1,
            options: all_opts[0],
        }));

        grants.insert(g_ls.clone());
        assert_eq!(grants.len(), 2);
        assert_eq!(grants.clear(), 2);
        assert!(grants.is_empty());
        assert!(!grants.contains(&base_rp));
        assert!(!grants.contains(&g_ls));
    }

    #[test]
    fn cli_arg_value_accepts_windows_plugin_uris_and_executable_paths() {
        let uri = "file:/C:/Users/alice/AppData/Roaming/Zellij/config/plugins/zellij-yamcp.wasm";
        let parsed_uri = CliArgValue::parse("ZELLIJ_PLUGIN_URL", uri).unwrap();
        assert_eq!(parsed_uri.as_str(), uri);

        let exe_name = CliArgValue::parse("ZELLIJ_BIN", "zellij.exe").unwrap();
        assert_eq!(exe_name.as_str(), "zellij.exe");

        let exe_path =
            CliArgValue::parse("ZELLIJ_BIN", r"C:\Program Files\Zellij\zellij.exe").unwrap();
        assert_eq!(exe_path.as_str(), r"C:\Program Files\Zellij\zellij.exe");

        // Control and bidi chars inside a Windows URI remain rejected
        assert!(CliArgValue::parse("ZELLIJ_PLUGIN_URL", "file:/C:/a\u{202E}b.wasm").is_err());
        assert!(CliArgValue::parse("ZELLIJ_PLUGIN_URL", "file:/C:/a\nb.wasm").is_err());
        assert!(CliArgValue::parse("ZELLIJ_BIN", "-zellij.exe").is_err());
    }

    #[test]
    fn popup_mode_notify_mode_plugin_target_ping_and_from_str_mcdc() {
        // PopupMode parsing & predicates (exhaustive across all variants)
        for (raw, expected) in [
            ("disabled", PopupMode::Disabled),
            (" OFF ", PopupMode::Disabled),
            ("false", PopupMode::Disabled),
            ("none", PopupMode::Disabled),
            ("on_request", PopupMode::OnRequest),
            ("ON-REQUEST", PopupMode::OnRequest),
            ("show", PopupMode::OnRequest),
            ("on_request_auto_hide", PopupMode::OnRequestAutoHide),
            ("on-request-auto-hide", PopupMode::OnRequestAutoHide),
            ("auto_hide", PopupMode::OnRequestAutoHide),
            ("AUTO-HIDE", PopupMode::OnRequestAutoHide),
        ] {
            assert_eq!(PopupMode::parse(raw).unwrap(), expected, "raw={raw}");
        }
        assert_eq!(PopupMode::Disabled.as_str(), "disabled");
        assert_eq!(PopupMode::OnRequest.to_string(), "on_request");
        assert_eq!(
            PopupMode::OnRequestAutoHide.to_string(),
            "on_request_auto_hide"
        );
        assert!(!PopupMode::Disabled.shows_on_request());
        assert!(PopupMode::OnRequest.shows_on_request());
        assert!(PopupMode::OnRequestAutoHide.shows_on_request());
        assert!(!PopupMode::Disabled.auto_hides_when_empty());
        assert!(!PopupMode::OnRequest.auto_hides_when_empty());
        assert!(PopupMode::OnRequestAutoHide.auto_hides_when_empty());
        assert!(!PopupMode::Disabled.allows_manual_hide());
        assert!(PopupMode::OnRequest.allows_manual_hide());
        assert!(PopupMode::OnRequestAutoHide.allows_manual_hide());
        let bad_popup = PopupMode::parse("invalid\x1b[31m").unwrap_err();
        assert!(bad_popup.to_string().contains("Invalid popup_mode"));
        assert!(!bad_popup.to_string().contains('\x1b'));

        // NotifyMode parsing & predicates
        for (raw, expected) in [
            ("off", NotifyMode::Off),
            ("NONE", NotifyMode::Off),
            ("false", NotifyMode::Off),
            ("disabled", NotifyMode::Off),
            ("0", NotifyMode::Off),
            ("no", NotifyMode::Off),
            ("bell", NotifyMode::Bell),
            ("TRUE", NotifyMode::Bell),
            ("1", NotifyMode::Bell),
            ("yes", NotifyMode::Bell),
        ] {
            assert_eq!(NotifyMode::parse(raw).unwrap(), expected, "raw={raw}");
        }
        assert_eq!(NotifyMode::Off.to_string(), "off");
        assert_eq!(NotifyMode::Bell.to_string(), "bell");
        assert!(!NotifyMode::Off.rings_bell());
        assert!(NotifyMode::Bell.rings_bell());
        let bad_notify = NotifyMode::parse("toast\n").unwrap_err();
        assert!(bad_notify.to_string().contains("Invalid notify mode"));
        assert!(!bad_notify.to_string().contains('\n'));
        let long_raw = format!("\u{202E}\x1b[31m{}", "x".repeat(MAX_ERROR_SNIPPET_CHARS + 20));
        let long_popup = PopupMode::parse(&long_raw).unwrap_err().to_string();
        assert!(
            long_popup.contains("\\u{202E}")
                && long_popup.contains("\\x1b")
                && long_popup.contains("...")
                && !long_popup.contains('\x1b')
                && !long_popup.contains('\u{202E}')
        );
        assert!(long_popup.len() < 160, "unbounded popup error: {long_popup}");
        let long_notify = NotifyMode::parse(&long_raw).unwrap_err().to_string();
        assert!(
            long_notify.contains("\\u{202E}")
                && long_notify.contains("\\x1b")
                && long_notify.contains("...")
                && !long_notify.contains('\x1b')
                && !long_notify.contains('\u{202E}')
        );
        assert!(long_notify.len() < 160, "unbounded notify error: {long_notify}");

        // Unknown `kind` deserialization error must be bounded and sanitized
        let long_kind_json = serde_json::json!({ "kind": long_raw, "id": "k1" }).to_string();
        let kind_err = serde_json::from_str::<WireApprovalRequest>(&long_kind_json)
            .unwrap_err()
            .to_string();
        assert!(kind_err.contains("Unknown request kind"));
        assert!(
            kind_err.contains("\\u{202E}")
                && kind_err.contains("\\x1b")
                && kind_err.contains("...")
                && !kind_err.contains('\x1b')
                && !kind_err.contains('\u{202E}')
        );
        assert!(kind_err.len() < 160, "unbounded kind error: {kind_err}");

        // PluginTarget classification (all URL schemes case-insensitive vs bare/near-miss aliases)
        for url in [
            "file:/home/u/.config/zellij/plugins/zellij-yamcp.wasm",
            "FILE:/C:/Users/u/zellij-yamcp.wasm",
            "http://example.com/plugin.wasm",
            "HTTPS://example.com/plugin.wasm",
            "zellij:tab-bar",
            "ZELLIJ:status-bar",
        ] {
            let t = PluginTarget::parse(url).unwrap();
            assert!(!t.is_alias(), "expected URL for {url}");
            assert_eq!(t.as_str(), url);
            assert_eq!(t.to_string(), url);
        }
        for alias_raw in [
            "yamcp",
            "file",
            "http",
            "https",
            "zellij",
            "file_alias",
            "https2:x",
        ] {
            let alias = PluginTarget::parse(alias_raw).unwrap();
            assert!(alias.is_alias(), "expected Alias for {alias_raw}");
            assert_eq!(alias.as_str(), alias_raw);
            assert_eq!(alias.as_cli_arg().as_str(), alias_raw);
        }
        assert!(PluginTarget::parse("").is_err());
        assert!(PluginTarget::parse("-bad").is_err());
        assert!(PluginTarget::parse("bad\x00alias").is_err());

        // WireApprovalRequest::Ping roundtrip, negative deser, & from_wire refusal
        assert!(serde_json::from_str::<WireApprovalRequest>(r#"{"kind":"ping"}"#).is_err());
        assert!(serde_json::from_str::<WireApprovalRequest>(r#"{"kind":"ping","id":123}"#).is_err());
        let ping_json = r#"{"kind":"ping","id":"doctor-ping"}"#;
        let wire: WireApprovalRequest = serde_json::from_str(ping_json).unwrap();
        assert_eq!(wire.id(), "doctor-ping");
        assert_eq!(wire.pane_id_for_error(), "");
        assert_eq!(wire.preview_for_error(), "ping");
        assert_eq!(wire.category(), RequestCategory::Read);
        assert_eq!(serde_json::to_string(&wire).unwrap(), ping_json);
        let from_wire_err = ValidatedApprovalRequest::from_wire(wire, Some(1000)).unwrap_err();
        assert_eq!(from_wire_err, ProtocolError::UnexpectedControlRequest("ping"));
        assert!(from_wire_err.to_string().contains("cannot be converted"));

        let pong = PingResponse {
            status: "pong".to_string(),
            id: "doctor-ping".to_string(),
            pipe_name: "yamcp".to_string(),
            permission_status: "granted".to_string(),
            popup_mode: "on_request_auto_hide".to_string(),
            notify_mode: "bell".to_string(),
            approval_mode: "manual".to_string(),
            version: "0.2.0".to_string(),
        };
        let pong_json = serde_json::to_string(&pong).unwrap();
        assert_eq!(serde_json::from_str::<PingResponse>(&pong_json).unwrap(), pong);

        // FromStr impls
        let parsed_pane: TerminalPaneId = "terminal_42".parse().unwrap();
        assert_eq!(parsed_pane.id(), 42);
        assert!("plugin_1".parse::<TerminalPaneId>().is_err());

        let parsed_id: RequestId = "req-abc".parse().unwrap();
        assert_eq!(parsed_id.as_str(), "req-abc");
        assert!("".parse::<RequestId>().is_err());
    }
}
