//! Pure, host-testable Zellij approval-gate state machine and terminal UI renderer.
//!
//! All Zellij WASM host syscalls are abstracted behind [`PluginHost`], making
//! every security check, queue bound, TTL expiry path, scroll offset, keybinding,
//! and responsive render layout deterministically testable on native hosts.

use crate::format::{analyze_payload, render_formatted_command};
use crate::protocol::{
    AnsiMode, AnyPaneId, ApprovalDecision, ApprovalMode, ApprovalQueue, DecisionOutcome,
    NotifyMode, PendingItem, PingResponse, PipeName, PopupMode, PostActionCapture, QueueLimit,
    ReadAction, ReadGrant, ReadScope, RequestCategory, RequestId, RequestKind, SanitizedText,
    SendMode, SessionReadGrants, TerminalPaneId, ValidatedApprovalRequest, WireApprovalRequest,
    DEFAULT_PIPE_NAME, MAX_WIRE_MESSAGE_BYTES,
};
use std::collections::{BTreeMap, HashMap, VecDeque};

// ANSI color helpers for readable terminal UI (only emitted by trusted UI chrome).
const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const YELLOW: &str = "\x1b[33m";
const CYAN: &str = "\x1b[36m";
const INVERT: &str = "\x1b[7m";

/// Maximum number of recently answered CLI pipe IDs remembered to suppress
/// duplicate EOF notifications from `zellij pipe` stdin transport.
const MAX_RESPONDED_PIPES: usize = 128;

/// Interval (seconds) for periodic expiry sweeps when pending requests have TTLs.
pub const EXPIRY_SWEEP_INTERVAL_SECS: f64 = 1.0;

/// Origin of an incoming Zellij pipe message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingPipeSource {
    Cli(String),
    Plugin(u32),
    Keybind,
}

/// Logical key actions supported by the approval-gate pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginKey {
    Accept,
    AllowForSession,
    Reject,
    CancelOrReject,
    SelectNext,
    SelectPrev,
    ScrollDown,
    ScrollUp,
    ToggleAutoApprove,
    ClearSessionGrants,
    ClearHistory,
    Dismiss,
    Other,
}

/// Thin host syscall boundary implemented by the WASM adapter in `src/main.rs`
/// and by in-memory test fakes in unit tests.
pub trait PluginHost {
    fn now_epoch_ms(&self) -> Option<u64>;
    fn cli_pipe_output(&mut self, pipe_id: &str, text: &str);
    fn block_cli_pipe_input(&mut self, pipe_id: &str);
    fn unblock_cli_pipe_input(&mut self, pipe_id: &str);
    fn write_chars_to_terminal(&mut self, pane_id: TerminalPaneId, chars: &str);
    fn write_bytes_to_terminal(&mut self, pane_id: TerminalPaneId, bytes: &[u8]);
    fn set_timeout(&mut self, secs: f64);
    fn show_self(&mut self, should_float_if_hidden: bool);
    fn hide_self(&mut self);
}

/// Approval policy state inside the plugin UI.
/// Makes the illegal state `(Auto, armed = true)` unrepresentable by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalPolicy {
    #[default]
    Manual,
    ManualAutoArmed,
    Auto,
}

impl ApprovalPolicy {
    pub const fn mode(self) -> ApprovalMode {
        match self {
            Self::Manual | Self::ManualAutoArmed => ApprovalMode::Manual,
            Self::Auto => ApprovalMode::Auto,
        }
    }

    pub const fn is_auto(self) -> bool {
        matches!(self, Self::Auto)
    }

    pub const fn is_armed(self) -> bool {
        matches!(self, Self::ManualAutoArmed)
    }

    pub const fn from_mode(mode: ApprovalMode) -> Self {
        match mode {
            ApprovalMode::Manual => Self::Manual,
            ApprovalMode::Auto => Self::Auto,
        }
    }
}

/// Plugin runtime permission state reported by Zellij.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PermissionStatus {
    #[default]
    Pending,
    Granted,
    Denied,
}

impl PermissionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Granted => "granted",
            Self::Denied => "denied",
        }
    }
}

/// Pending terminal bell state emitted once inside `ZellijPlugin::render`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum BellState {
    #[default]
    Idle,
    Pending,
}

/// Narrowed approval type passed into `execute_request`, making it impossible
/// to execute a rejected or expired request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApprovedMode {
    Manual,
    Auto,
    Session,
}

impl ApprovedMode {
    const fn to_outcome(self) -> DecisionOutcome {
        match self {
            Self::Manual => DecisionOutcome::ApprovedManual,
            Self::Auto => DecisionOutcome::ApprovedAuto,
            Self::Session => DecisionOutcome::ApprovedSession,
        }
    }

    const fn status_verb(self) -> &'static str {
        match self {
            Self::Manual => "Accepted",
            Self::Auto => "Auto-approved",
            Self::Session => "Session-allowed",
        }
    }
}

/// Selected-item context used to render contextual footer key hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FooterContext {
    ReadSelected,
    WriteOrEmpty,
}

/// Whether at least one persistent session read grant is currently active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantPresence {
    None,
    Active,
}

/// Pure plugin state machine.
#[derive(Debug)]
pub struct PluginState {
    queue: ApprovalQueue,
    session_read_grants: SessionReadGrants,
    pane_titles: HashMap<String, SanitizedText>,
    pipe_name: PipeName,
    policy: ApprovalPolicy,
    popup_mode: PopupMode,
    notify_mode: NotifyMode,
    bell_state: BellState,
    expiry_timer_armed: bool,
    permission_status: PermissionStatus,
    status_message: Option<SanitizedText>,
    payload_scroll: usize,
    responded_cli_pipes: VecDeque<String>,
}

impl Default for PluginState {
    fn default() -> Self {
        Self::new(QueueLimit::default_limit())
    }
}

impl PluginState {
    pub fn new(queue_limit: QueueLimit) -> Self {
        Self {
            queue: ApprovalQueue::new(queue_limit),
            session_read_grants: SessionReadGrants::new(),
            pane_titles: HashMap::new(),
            pipe_name: PipeName::default_name(),
            policy: ApprovalPolicy::Manual,
            popup_mode: PopupMode::Disabled,
            notify_mode: NotifyMode::Off,
            bell_state: BellState::Idle,
            expiry_timer_armed: false,
            permission_status: PermissionStatus::Pending,
            status_message: None,
            payload_scroll: 0,
            responded_cli_pipes: VecDeque::new(),
        }
    }

    pub fn load_config(&mut self, configuration: &BTreeMap<String, String>) {
        self.pipe_name = configuration
            .get("pipe_name")
            .and_then(|raw| PipeName::parse(raw).ok())
            .unwrap_or_else(PipeName::default_name);

        let mode =
            ApprovalMode::parse_config(configuration.get("auto_approve").map(String::as_str));
        self.policy = ApprovalPolicy::from_mode(mode);

        let mut config_error: Option<String> = None;

        match configuration
            .get("popup_mode")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            None => self.popup_mode = PopupMode::Disabled,
            Some(raw) => match PopupMode::parse(raw) {
                Ok(parsed) => self.popup_mode = parsed,
                Err(err) => {
                    self.popup_mode = PopupMode::Disabled;
                    config_error = Some(err.to_string());
                }
            },
        }

        match configuration
            .get("notify")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            None => self.notify_mode = NotifyMode::Off,
            Some(raw) => match NotifyMode::parse(raw) {
                Ok(parsed) => self.notify_mode = parsed,
                Err(err) => {
                    self.notify_mode = NotifyMode::Off;
                    if config_error.is_none() {
                        config_error = Some(err.to_string());
                    }
                }
            },
        }

        if let Some(err) = config_error {
            self.set_status(&err);
        } else if self.policy.is_auto() {
            self.set_status("Auto-approve ON (configured)");
        }
    }

    pub fn pipe_name(&self) -> &PipeName {
        &self.pipe_name
    }

    pub fn popup_mode(&self) -> PopupMode {
        self.popup_mode
    }

    pub fn notify_mode(&self) -> NotifyMode {
        self.notify_mode
    }

    /// Consume and clear a pending terminal bell alert.
    ///
    /// Called only from `ZellijPlugin::render` so BEL (`\x07`) is written solely
    /// to the plugin pane terminal stream (never corrupting protobuf stdout IPC
    /// in `load`/`update`/`pipe`).
    pub fn take_pending_bell(&mut self) -> bool {
        match self.bell_state {
            BellState::Idle => false,
            BellState::Pending => {
                self.bell_state = BellState::Idle;
                true
            }
        }
    }

    pub fn approval_policy(&self) -> ApprovalPolicy {
        self.policy
    }

    pub fn approval_mode(&self) -> ApprovalMode {
        self.policy.mode()
    }

    pub fn is_auto_approve_armed(&self) -> bool {
        self.policy.is_armed()
    }

    pub fn permission_status(&self) -> PermissionStatus {
        self.permission_status
    }

    pub fn queue(&self) -> &ApprovalQueue {
        &self.queue
    }

    pub fn session_read_grants(&self) -> &SessionReadGrants {
        &self.session_read_grants
    }

    pub fn payload_scroll(&self) -> usize {
        self.payload_scroll
    }

    pub fn status_message(&self) -> Option<&str> {
        self.status_message.as_ref().map(SanitizedText::as_str)
    }

    pub fn set_permission_status(&mut self, status: PermissionStatus) {
        self.permission_status = status;
    }

    pub fn set_permissions_granted(&mut self, granted: bool) {
        self.permission_status = if granted {
            PermissionStatus::Granted
        } else {
            PermissionStatus::Denied
        };
    }

    pub fn update_pane_titles(&mut self, entries: impl IntoIterator<Item = (String, String)>) {
        self.pane_titles.clear();
        for (key, title) in entries {
            let trimmed = title.trim();
            if !trimmed.is_empty() {
                self.pane_titles
                    .insert(key, SanitizedText::from_untrusted(trimmed));
            }
        }
    }

    fn set_status(&mut self, raw: &str) {
        self.status_message = Some(SanitizedText::from_untrusted(raw));
    }

    fn remember_responded_pipe(&mut self, pipe_id: &str) {
        self.responded_cli_pipes.push_back(pipe_id.to_string());
        while self.responded_cli_pipes.len() > MAX_RESPONDED_PIPES {
            self.responded_cli_pipes.pop_front();
        }
    }

    fn was_pipe_responded(&self, pipe_id: &str) -> bool {
        self.responded_cli_pipes.iter().any(|p| p == pipe_id)
    }

    fn respond_cli_pipe<H: PluginHost>(
        &mut self,
        host: &mut H,
        pipe_id: &str,
        decision: &ApprovalDecision,
    ) {
        if let Ok(json) = serde_json::to_string(decision) {
            host.cli_pipe_output(pipe_id, &format!("{json}\n"));
        }
        host.unblock_cli_pipe_input(pipe_id);
        self.remember_responded_pipe(pipe_id);
    }

    fn respond_cli_pipe_json<H: PluginHost, T: serde::Serialize>(
        &mut self,
        host: &mut H,
        pipe_id: &str,
        payload: &T,
    ) {
        if let Ok(json) = serde_json::to_string(payload) {
            host.cli_pipe_output(pipe_id, &format!("{json}\n"));
        }
        host.unblock_cli_pipe_input(pipe_id);
        self.remember_responded_pipe(pipe_id);
    }

    fn on_queue_emptied<H: PluginHost>(&mut self, host: &mut H, queue_became_empty: bool) {
        if self.queue.is_empty() {
            // Clear pending bell unconditionally whenever no requests remain,
            // even in Disabled/OnRequest modes or while auto-approve is armed.
            self.bell_state = BellState::Idle;
        }
        if queue_became_empty
            && self.queue.is_empty()
            && self.popup_mode.auto_hides_when_empty()
            && !self.policy.is_armed()
        {
            host.hide_self();
        }
    }

    fn resolve_pane_label(&self, pane_id: TerminalPaneId) -> SanitizedText {
        self.resolve_any_pane_label(AnyPaneId::Terminal(pane_id))
    }

    fn resolve_any_pane_label(&self, pane_id: AnyPaneId) -> SanitizedText {
        let canonical = pane_id.canonical();
        match self.pane_titles.get(&canonical) {
            Some(title) if !title.is_empty() => {
                SanitizedText::from_untrusted(&format!("{canonical} ({})", title.as_str()))
            }
            Some(_) | None => SanitizedText::from_untrusted(&canonical),
        }
    }

    fn resolve_target_label(&self, kind: &RequestKind) -> SanitizedText {
        match kind {
            RequestKind::Write { pane_id, .. } => self.resolve_pane_label(*pane_id),
            RequestKind::Read(ReadAction::ListSessions) => {
                SanitizedText::from_untrusted("all sessions (host)")
            }
            RequestKind::Read(ReadAction::ListPanes { session }) => match session {
                Some(s) => SanitizedText::from_untrusted(&format!("session '{}'", s.as_str())),
                None => SanitizedText::from_untrusted("default Zellij session"),
            },
            RequestKind::Read(ReadAction::ReadPane {
                session, pane_id, ..
            }) => {
                let pane_label = self.resolve_any_pane_label(*pane_id);
                match session {
                    Some(s) => SanitizedText::from_untrusted(&format!(
                        "{} (session '{}')",
                        pane_label.as_str(),
                        s.as_str()
                    )),
                    None => pane_label,
                }
            }
        }
    }

    /// Sweep expired pending requests, replying with `Expired` and unblocking their CLI pipes.
    /// Returns the number of expired items removed.
    pub fn sweep_expired<H: PluginHost>(&mut self, host: &mut H) -> usize {
        let Some(now_ms) = host.now_epoch_ms() else {
            return 0;
        };
        let expired = self.queue.drain_expired(now_ms);
        let count = expired.len();
        if count > 0 {
            self.payload_scroll = 0;
            for item in expired {
                let outcome = DecisionOutcome::Expired;
                let decision = ApprovalDecision::from_outcome(
                    item.request.id().as_str(),
                    item.request.decision_pane_id(),
                    &outcome,
                );
                self.respond_cli_pipe(host, &item.cli_pipe_id, &decision);
                self.queue.record_history(&item, outcome);
            }
            self.set_status(&format!("Expired {count} timed-out request(s)"));
        }
        count
    }

    /// Execute a validated approval request.
    /// - Write requests write the exact unmodified payload to their validated terminal pane
    ///   (never to a plugin pane).
    /// - Read requests NEVER write to any terminal pane; they only reply approved over the pipe.
    fn execute_request<H: PluginHost>(
        &mut self,
        host: &mut H,
        item: PendingItem,
        approved_mode: ApprovedMode,
    ) {
        match item.request.kind() {
            RequestKind::Write {
                pane_id,
                payload,
                mode,
                ..
            } => {
                host.write_chars_to_terminal(*pane_id, payload.as_str());
                if mode.press_enter() {
                    host.write_bytes_to_terminal(*pane_id, b"\r");
                }
            }
            RequestKind::Read(_) => {}
        }

        let outcome = approved_mode.to_outcome();
        let decision = ApprovalDecision::from_outcome(
            item.request.id().as_str(),
            item.request.decision_pane_id(),
            &outcome,
        );
        self.respond_cli_pipe(host, &item.cli_pipe_id, &decision);
        self.queue.record_history(&item, outcome);

        let verb = approved_mode.status_verb();
        let label = self.resolve_target_label(item.request.kind());
        self.set_status(&format!(
            "{verb} {} -> {}",
            item.request.id().as_str(),
            label.as_str()
        ));
    }

    fn approve_selected<H: PluginHost>(&mut self, host: &mut H) {
        let had_items = !self.queue.is_empty();
        self.sweep_expired(host);
        let Some(item) = self.queue.take_selected() else {
            self.on_queue_emptied(host, had_items);
            return;
        };
        self.payload_scroll = 0;
        if let Some(now_ms) = host.now_epoch_ms() {
            if item.is_expired(now_ms) {
                let outcome = DecisionOutcome::Expired;
                let decision = ApprovalDecision::from_outcome(
                    item.request.id().as_str(),
                    item.request.decision_pane_id(),
                    &outcome,
                );
                self.respond_cli_pipe(host, &item.cli_pipe_id, &decision);
                self.queue.record_history(&item, outcome);
                self.set_status(&format!(
                    "Expired {} before approval",
                    item.request.id().as_str()
                ));
                self.on_queue_emptied(host, had_items);
                return;
            }
        }
        self.execute_request(host, item, ApprovedMode::Manual);
        self.on_queue_emptied(host, had_items);
    }

    fn allow_selected_for_session<H: PluginHost>(&mut self, host: &mut H) {
        let had_items = !self.queue.is_empty();
        self.sweep_expired(host);
        let Some(current) = self.queue.current() else {
            self.on_queue_emptied(host, had_items);
            return;
        };
        match current.request.kind() {
            RequestKind::Write { .. } => {
                self.set_status("Session grant is only available for read requests");
                return;
            }
            RequestKind::Read(_) => {}
        }

        let Some(item) = self.queue.take_selected() else {
            self.on_queue_emptied(host, had_items);
            return;
        };
        self.payload_scroll = 0;
        if let Some(now_ms) = host.now_epoch_ms() {
            if item.is_expired(now_ms) {
                let outcome = DecisionOutcome::Expired;
                let decision = ApprovalDecision::from_outcome(
                    item.request.id().as_str(),
                    item.request.decision_pane_id(),
                    &outcome,
                );
                self.respond_cli_pipe(host, &item.cli_pipe_id, &decision);
                self.queue.record_history(&item, outcome);
                self.set_status(&format!(
                    "Expired {} before approval",
                    item.request.id().as_str()
                ));
                self.on_queue_emptied(host, had_items);
                return;
            }
        }

        let grant = match item.request.kind() {
            RequestKind::Read(action) => ReadGrant::from_read_action(action),
            RequestKind::Write { .. } => return,
        };
        self.session_read_grants.insert(grant.clone());
        self.execute_request(host, item, ApprovedMode::Session);
        self.set_status(&format!(
            "Allowed for session: {}",
            grant.display_label().as_str()
        ));
        self.on_queue_emptied(host, had_items);
    }

    fn clear_session_grants(&mut self) {
        let cleared = self.session_read_grants.clear();
        if cleared == 0 {
            self.set_status("No active session read grants");
        } else {
            self.set_status(&format!("Cleared {cleared} session read grant(s)"));
        }
    }

    fn reject_selected<H: PluginHost>(&mut self, host: &mut H, reason: &str) {
        let had_items = !self.queue.is_empty();
        self.sweep_expired(host);
        let Some(item) = self.queue.take_selected() else {
            self.on_queue_emptied(host, had_items);
            return;
        };
        self.payload_scroll = 0;
        let outcome = DecisionOutcome::Rejected {
            reason: reason.to_string(),
        };
        let decision = ApprovalDecision::from_outcome(
            item.request.id().as_str(),
            item.request.decision_pane_id(),
            &outcome,
        );
        self.respond_cli_pipe(host, &item.cli_pipe_id, &decision);
        self.queue.record_history(&item, outcome);
        self.set_status(&format!(
            "Rejected {} ({})",
            item.request.id().as_str(),
            item.request.history_target()
        ));
        self.on_queue_emptied(host, had_items);
    }

    fn handle_auto_approve_key(&mut self) {
        match self.policy {
            ApprovalPolicy::Auto => {
                self.policy = ApprovalPolicy::Manual;
                self.set_status("Auto-approve OFF (manual review)");
            }
            ApprovalPolicy::Manual => {
                self.policy = ApprovalPolicy::ManualAutoArmed;
                self.set_status("Press 'a' again to confirm AUTO-APPROVE (other key cancels)");
            }
            ApprovalPolicy::ManualAutoArmed => {
                self.policy = ApprovalPolicy::Auto;
                if self.queue.is_empty() {
                    self.set_status("Auto-approve ON (new requests auto-accepted)");
                } else {
                    self.set_status(
                        "Auto-approve ON (new requests auto-accepted; review queued)",
                    );
                }
            }
        }
    }

    /// Handle a key event. Returns `true` if UI should re-render.
    pub fn handle_key<H: PluginHost>(&mut self, host: &mut H, key: PluginKey) -> bool {
        let disarmed = key != PluginKey::ToggleAutoApprove && self.policy.is_armed();
        if disarmed {
            self.policy = ApprovalPolicy::Manual;
            if key == PluginKey::CancelOrReject {
                self.set_status("Auto-approve confirmation cancelled");
                return true;
            }
        }

        let action_changed = match key {
            PluginKey::ToggleAutoApprove => {
                self.handle_auto_approve_key();
                true
            }
            PluginKey::Accept => {
                self.approve_selected(host);
                true
            }
            PluginKey::AllowForSession => {
                self.allow_selected_for_session(host);
                true
            }
            PluginKey::Reject => {
                self.reject_selected(host, "Rejected by user in Zellij approval UI");
                true
            }
            PluginKey::CancelOrReject => {
                if self.queue.is_empty() && self.popup_mode.allows_manual_hide() {
                    host.hide_self();
                    self.set_status("Hidden approval pane");
                } else {
                    self.reject_selected(host, "Rejected by user in Zellij approval UI");
                }
                true
            }
            PluginKey::Dismiss => {
                if !self.popup_mode.allows_manual_hide() {
                    false
                } else if self.queue.is_empty() {
                    host.hide_self();
                    self.set_status("Hidden approval pane");
                    true
                } else {
                    self.set_status("Resolve pending request(s) before hiding");
                    true
                }
            }
            PluginKey::SelectNext => {
                self.queue.select_next();
                self.payload_scroll = 0;
                true
            }
            PluginKey::SelectPrev => {
                self.queue.select_prev();
                self.payload_scroll = 0;
                true
            }
            PluginKey::ScrollDown => {
                if !self.queue.is_empty() {
                    self.payload_scroll = self.payload_scroll.saturating_add(3);
                }
                true
            }
            PluginKey::ScrollUp => {
                self.payload_scroll = self.payload_scroll.saturating_sub(3);
                true
            }
            PluginKey::ClearSessionGrants => {
                self.clear_session_grants();
                true
            }
            PluginKey::ClearHistory => {
                self.queue.clear_history();
                self.set_status("Cleared recent history");
                true
            }
            PluginKey::Other => false,
        };

        if disarmed && !action_changed {
            self.set_status("Auto-approve confirmation cancelled");
        }
        disarmed || action_changed
    }

    fn arm_expiry_timer_if_needed<H: PluginHost>(&mut self, host: &mut H) {
        let has_ttl_pending = self
            .queue
            .pending()
            .iter()
            .any(|item| item.request.expires_at_epoch_ms().is_some());
        if !self.expiry_timer_armed && has_ttl_pending {
            self.expiry_timer_armed = true;
            host.set_timeout(EXPIRY_SWEEP_INTERVAL_SECS);
        }
    }

    /// Handle a periodic timer tick for TTL expiry sweep.
    pub fn handle_timer<H: PluginHost>(&mut self, host: &mut H) -> bool {
        self.expiry_timer_armed = false;
        let had_items = !self.queue.is_empty();
        let expired = self.sweep_expired(host);
        self.on_queue_emptied(host, had_items && self.queue.is_empty());
        self.arm_expiry_timer_if_needed(host);
        expired > 0
    }

    /// Handle an incoming Zellij pipe message.
    /// Only accepts [`IncomingPipeSource::Cli`] messages matching `self.pipe_name`.
    pub fn handle_incoming_pipe<H: PluginHost>(
        &mut self,
        host: &mut H,
        source: IncomingPipeSource,
        name: &str,
        payload: Option<&str>,
    ) -> bool {
        if name != self.pipe_name.as_str() {
            return false;
        }

        let cli_pipe_id = match source {
            IncomingPipeSource::Cli(pipe_id) => pipe_id,
            IncomingPipeSource::Plugin(plugin_id) => {
                self.set_status(&format!(
                    "Rejected non-CLI pipe from plugin_{plugin_id}"
                ));
                return true;
            }
            IncomingPipeSource::Keybind => {
                self.set_status("Rejected non-CLI pipe from keybind");
                return true;
            }
        };

        let expired_before = self.sweep_expired(host);
        let queue_became_empty = expired_before > 0 && self.queue.is_empty();

        let raw_payload = match payload {
            Some(text) if !text.trim().is_empty() => text.trim(),
            Some(_) | None => {
                // When `zellij pipe` reads from stdin, closing stdin can emit a trailing
                // empty EOF message for a pipe_id that is either already answered OR
                // currently pending in manual review. Ignore it cleanly without unblocking.
                if self.was_pipe_responded(&cli_pipe_id) || self.queue.has_pending_pipe(&cli_pipe_id) {
                    self.on_queue_emptied(host, queue_became_empty);
                    return expired_before > 0;
                }
                let err = ApprovalDecision::from_outcome(
                    "",
                    "",
                    &DecisionOutcome::Rejected {
                        reason: "Empty payload received on approval pipe.".to_string(),
                    },
                );
                self.respond_cli_pipe(host, &cli_pipe_id, &err);
                self.set_status("Ignored empty pipe payload");
                self.on_queue_emptied(host, queue_became_empty);
                return true;
            }
        };

        if raw_payload.len() > MAX_WIRE_MESSAGE_BYTES {
            let reason = format!(
                "Payload too large ({} bytes > max {} bytes).",
                raw_payload.len(),
                MAX_WIRE_MESSAGE_BYTES
            );
            let resp = ApprovalDecision::from_outcome(
                "",
                "",
                &DecisionOutcome::Rejected {
                    reason: reason.clone(),
                },
            );
            self.respond_cli_pipe(host, &cli_pipe_id, &resp);
            self.set_status(&reason);
            self.on_queue_emptied(host, queue_became_empty);
            return true;
        }

        let wire = match serde_json::from_str::<WireApprovalRequest>(raw_payload) {
            Ok(w) => w,
            Err(err) => {
                let reason = format!("Invalid JSON payload: {err}");
                let resp = ApprovalDecision::from_outcome(
                    "",
                    "",
                    &DecisionOutcome::Rejected {
                        reason: reason.clone(),
                    },
                );
                self.respond_cli_pipe(host, &cli_pipe_id, &resp);
                self.set_status(&reason);
                self.on_queue_emptied(host, queue_became_empty);
                return true;
            }
        };

        if let WireApprovalRequest::Ping(ping) = wire {
            let safe_id = RequestId::parse(&ping.id)
                .map(|id| id.as_str().to_string())
                .unwrap_or_else(|_| SanitizedText::from_untrusted_bounded(&ping.id, 64).to_string());
            let pong = PingResponse {
                status: "pong".to_string(),
                id: safe_id,
                pipe_name: self.pipe_name.as_str().to_string(),
                permission_status: self.permission_status.as_str().to_string(),
                popup_mode: self.popup_mode.as_str().to_string(),
                notify_mode: self.notify_mode.as_str().to_string(),
                approval_mode: match self.policy.mode() {
                    ApprovalMode::Manual => "manual".to_string(),
                    ApprovalMode::Auto => "auto".to_string(),
                },
                version: env!("CARGO_PKG_VERSION").to_string(),
            };
            self.respond_cli_pipe_json(host, &cli_pipe_id, &pong);
            self.on_queue_emptied(host, queue_became_empty);
            return expired_before > 0;
        }

        let wire_id = wire.id().to_string();
        let wire_pane_id = wire.pane_id_for_error().to_string();
        let wire_preview = wire.preview_for_error().to_string();
        let wire_category = wire.category();
        let now_ms = host.now_epoch_ms();

        let validated = match ValidatedApprovalRequest::from_wire(wire, now_ms) {
            Ok(req) => req,
            Err(err) => {
                let reason = err.to_string();
                let outcome = DecisionOutcome::Rejected {
                    reason: reason.clone(),
                };
                let resp = ApprovalDecision::from_outcome(&wire_id, &wire_pane_id, &outcome);
                self.respond_cli_pipe(host, &cli_pipe_id, &resp);
                self.queue.record_history_fields(
                    &wire_id,
                    &wire_pane_id,
                    &wire_preview,
                    wire_category,
                    outcome,
                );
                self.set_status(&reason);
                self.on_queue_emptied(host, queue_became_empty);
                return true;
            }
        };

        if let Some(now) = now_ms {
            if validated.is_expired(now) {
                let outcome = DecisionOutcome::Expired;
                let decision_pane = validated.decision_pane_id();
                let hist_target = validated.history_target();
                let summary = validated.preview_summary();
                let resp =
                    ApprovalDecision::from_outcome(validated.id().as_str(), &decision_pane, &outcome);
                self.respond_cli_pipe(host, &cli_pipe_id, &resp);
                self.queue.record_history_fields(
                    validated.id().as_str(),
                    &hist_target,
                    summary.as_str(),
                    validated.category(),
                    outcome,
                );
                self.set_status(&format!(
                    "Rejected already-expired request {}",
                    validated.id().as_str()
                ));
                self.on_queue_emptied(host, queue_became_empty);
                return true;
            }
        }

        let item = PendingItem {
            request: validated,
            cli_pipe_id,
        };

        let session_granted = match item.request.kind() {
            RequestKind::Read(action) => self.session_read_grants.matches_action(action),
            RequestKind::Write { .. } => false,
        };

        if self.policy.is_auto() {
            self.execute_request(host, item, ApprovedMode::Auto);
            self.on_queue_emptied(host, queue_became_empty);
        } else if session_granted {
            self.execute_request(host, item, ApprovedMode::Session);
            self.on_queue_emptied(host, queue_became_empty);
        } else {
            let req_id = item.request.id().as_str().to_string();
            let decision_pane = item.request.decision_pane_id();
            let target_label = self.resolve_target_label(item.request.kind());
            let pipe_id = item.cli_pipe_id.clone();
            match self.queue.try_push(item) {
                Ok(()) => {
                    host.block_cli_pipe_input(&pipe_id);
                    self.arm_expiry_timer_if_needed(host);
                    if self.popup_mode.shows_on_request() {
                        host.show_self(true);
                    }
                    if self.notify_mode.rings_bell() {
                        self.bell_state = BellState::Pending;
                    }
                    self.set_status(&format!("Queued {req_id} for {}", target_label.as_str()));
                }
                Err(err) => {
                    let reason = err.to_string();
                    let resp = ApprovalDecision::from_outcome(
                        &req_id,
                        decision_pane,
                        &DecisionOutcome::Rejected {
                            reason: reason.clone(),
                        },
                    );
                    self.respond_cli_pipe(host, &pipe_id, &resp);
                    self.set_status(&reason);
                    self.on_queue_emptied(host, queue_became_empty);
                }
            }
        }
        true
    }

    pub fn format_header(&self, width: usize) -> String {
        let (perm_plain, perm_styled) = match self.permission_status {
            PermissionStatus::Granted => ("READY", format!("{GREEN}READY{RESET}")),
            PermissionStatus::Denied => ("NO PERM", format!("{RED}NO PERM{RESET}")),
            PermissionStatus::Pending => ("PENDING", format!("{YELLOW}PENDING{RESET}")),
        };

        let (
            mode_full_plain,
            mode_full_styled,
            mode_compact_plain,
            mode_compact_styled,
            mode_short_plain,
            mode_short_styled,
        ) = match self.policy {
            ApprovalPolicy::Auto => (
                " AUTO-APPROVE ",
                format!("{INVERT}{BOLD}{YELLOW} AUTO-APPROVE {RESET}"),
                "AUTO-APPROVE",
                format!("{INVERT}{BOLD}{YELLOW}AUTO-APPROVE{RESET}"),
                "AUTO",
                format!("{INVERT}{BOLD}{YELLOW}AUTO{RESET}"),
            ),
            ApprovalPolicy::ManualAutoArmed => (
                "CONFIRM AUTO?",
                format!("{INVERT}{BOLD}{RED}CONFIRM AUTO?{RESET}"),
                "CONFIRM?",
                format!("{INVERT}{BOLD}{RED}CONFIRM?{RESET}"),
                "ARM",
                format!("{INVERT}{BOLD}{RED}ARM{RESET}"),
            ),
            ApprovalPolicy::Manual => (
                "MANUAL",
                format!("{GREEN}MANUAL{RESET}"),
                "MANUAL",
                format!("{GREEN}MANUAL{RESET}"),
                "MAN",
                format!("{GREEN}MAN{RESET}"),
            ),
        };

        let q = self.queue.len();
        let g = self.session_read_grants.len();
        if g > 0 {
            let full_plain =
                format!(" AI Approval Gate | Q:{q} | Grants:{g} | {perm_plain} | {mode_full_plain}");
            if full_plain.chars().count() <= width {
                return format!(
                    "{BOLD}{CYAN} AI Approval Gate{RESET} | Q:{BOLD}{q}{RESET} | {CYAN}Grants:{BOLD}{g}{RESET} | {perm_styled} | {mode_full_styled}"
                );
            }

            let med_grants_plain =
                format!(" Gate Q:{q} | Grants:{g} | {perm_plain} | {mode_compact_plain}");
            if med_grants_plain.chars().count() <= width {
                return format!(
                    "{BOLD}{CYAN} Gate{RESET} Q:{BOLD}{q}{RESET} | {CYAN}Grants:{BOLD}{g}{RESET} | {perm_styled} | {mode_compact_styled}"
                );
            }

            let med_sep_plain =
                format!(" Gate Q:{q} | G:{g} | {perm_plain} | {mode_compact_plain}");
            if med_sep_plain.chars().count() <= width {
                return format!(
                    "{BOLD}{CYAN} Gate{RESET} Q:{BOLD}{q}{RESET} | {CYAN}G:{BOLD}{g}{RESET} | {perm_styled} | {mode_compact_styled}"
                );
            }

            let med_plain = format!(" Gate Q:{q} G:{g} {perm_plain} {mode_compact_plain}");
            if med_plain.chars().count() <= width {
                return format!(
                    "{BOLD}{CYAN} Gate{RESET} Q:{BOLD}{q}{RESET} {CYAN}G:{BOLD}{g}{RESET} {perm_styled} {mode_compact_styled}"
                );
            }

            let compact_plain = format!(" Q:{q} G:{g} {perm_plain} {mode_short_plain}");
            if compact_plain.chars().count() <= width {
                return format!(
                    " Q:{BOLD}{q}{RESET} {CYAN}G:{BOLD}{g}{RESET} {perm_styled} {mode_short_styled}"
                );
            }

            return truncate_chars(&compact_plain, width);
        }

        let full_plain = format!(" AI Approval Gate | Q:{q} | {perm_plain} | {mode_full_plain}");
        if full_plain.chars().count() <= width {
            return format!(
                "{BOLD}{CYAN} AI Approval Gate{RESET} | Q:{BOLD}{q}{RESET} | {perm_styled} | {mode_full_styled}"
            );
        }

        let med_sep_plain = format!(" Gate Q:{q} | {perm_plain} | {mode_compact_plain}");
        if med_sep_plain.chars().count() <= width {
            return format!(
                "{BOLD}{CYAN} Gate{RESET} Q:{BOLD}{q}{RESET} | {perm_styled} | {mode_compact_styled}"
            );
        }

        let med_plain = format!(" Gate Q:{q} {perm_plain} {mode_compact_plain}");
        if med_plain.chars().count() <= width {
            return format!(
                "{BOLD}{CYAN} Gate{RESET} Q:{BOLD}{q}{RESET} {perm_styled} {mode_compact_styled}"
            );
        }

        let compact_plain = format!(" Q:{q} {perm_plain} {mode_short_plain}");
        if compact_plain.chars().count() <= width {
            return format!(" Q:{BOLD}{q}{RESET} {perm_styled} {mode_short_styled}");
        }

        truncate_chars(&compact_plain, width)
    }

    pub fn format_footer(&self, width: usize) -> String {
        let context = match self.queue.current().map(|item| item.request.category()) {
            Some(RequestCategory::Read) => FooterContext::ReadSelected,
            Some(RequestCategory::Write) | None => FooterContext::WriteOrEmpty,
        };
        let grants = if self.session_read_grants.is_empty() {
            GrantPresence::None
        } else {
            GrantPresence::Active
        };

        let (auto_plain, auto_styled, auto_narrow_plain, auto_narrow_styled) = match self.policy {
            ApprovalPolicy::Auto => (
                "[a] Auto:ON",
                format!("{YELLOW}{BOLD}[a] Auto:ON{RESET}"),
                "[a]Auto:ON",
                format!("{YELLOW}{BOLD}[a]Auto:ON{RESET}"),
            ),
            ApprovalPolicy::ManualAutoArmed => (
                "[a] Confirm!",
                format!("{RED}{BOLD}[a] Confirm!{RESET}"),
                "[a]Confirm!",
                format!("{RED}{BOLD}[a]Confirm!{RESET}"),
            ),
            ApprovalPolicy::Manual => (
                "[a] Auto:OFF",
                format!("{YELLOW}[a]{RESET} Auto:OFF"),
                "[a]Auto:OFF",
                format!("{YELLOW}[a]{RESET}Auto:OFF"),
            ),
        };

        match context {
            FooterContext::ReadSelected => {
                if grants == GrantPresence::Active {
                    let wide_grants_plain = format!(
                        " [y/Enter] Once  [s] Session  [n/d/Esc] Reject  {auto_plain}  [c] Clear grants"
                    );
                    if wide_grants_plain.chars().count() <= width {
                        return format!(
                            " {GREEN}[y/Enter]{RESET} Once  {CYAN}{BOLD}[s]{RESET} Session  {RED}[n/d/Esc]{RESET} Reject  {auto_styled}  {CYAN}[c]{RESET} Clear grants"
                        );
                    }
                }

                let wide_plain = format!(
                    " [y/Enter] Once  [s] Session  [n/d/Esc] Reject  {auto_plain}"
                );
                if wide_plain.chars().count() <= width {
                    return format!(
                        " {GREEN}[y/Enter]{RESET} Once  {CYAN}{BOLD}[s]{RESET} Session  {RED}[n/d/Esc]{RESET} Reject  {auto_styled}"
                    );
                }

                if grants == GrantPresence::Active {
                    let med_grants_plain =
                        format!(" [y]Once [s] Session [n]No {auto_narrow_plain} [c]Clr");
                    if med_grants_plain.chars().count() <= width {
                        return format!(
                            " {GREEN}[y]{RESET}Once {CYAN}{BOLD}[s]{RESET} Session {RED}[n]{RESET}No {auto_narrow_styled} {CYAN}[c]{RESET}Clr"
                        );
                    }
                }

                let med_plain = format!(" [y]Once [s] Session [n]No {auto_narrow_plain}");
                if med_plain.chars().count() <= width {
                    return format!(
                        " {GREEN}[y]{RESET}Once {CYAN}{BOLD}[s]{RESET} Session {RED}[n]{RESET}No {auto_narrow_styled}"
                    );
                }

                let (narrow_plain, narrow_styled) = match self.policy {
                    ApprovalPolicy::Auto => (
                        " [y]1 [s] Session [a]Auto:ON",
                        format!(
                            " {GREEN}[y]{RESET}1 {CYAN}{BOLD}[s]{RESET} Session {YELLOW}{BOLD}[a]Auto:ON{RESET}"
                        ),
                    ),
                    ApprovalPolicy::ManualAutoArmed => (
                        " [y]1 [s] Session [a]Confirm!",
                        format!(
                            " {GREEN}[y]{RESET}1 {CYAN}{BOLD}[s]{RESET} Session {RED}{BOLD}[a]Confirm!{RESET}"
                        ),
                    ),
                    ApprovalPolicy::Manual => (
                        " [y]Once [s] Session [n]No",
                        format!(
                            " {GREEN}[y]{RESET}Once {CYAN}{BOLD}[s]{RESET} Session {RED}[n]{RESET}No"
                        ),
                    ),
                };
                if narrow_plain.chars().count() <= width {
                    return narrow_styled;
                }

                format!("{DIM}{}{RESET}", truncate_chars(narrow_plain, width))
            }
            FooterContext::WriteOrEmpty => {
                let show_hide_hint =
                    self.queue.is_empty() && self.popup_mode.allows_manual_hide();
                if show_hide_hint {
                    if grants == GrantPresence::Active {
                        let hide_grants_plain = format!(
                            " [y/Enter] OK  [n/Esc] No  {auto_plain}  [c] Clear grants  [q] Hide"
                        );
                        if hide_grants_plain.chars().count() <= width {
                            return format!(
                                " {GREEN}[y/Enter]{RESET} OK  {RED}[n/Esc]{RESET} No  {auto_styled}  {CYAN}[c]{RESET} Clear grants  {DIM}[q] Hide{RESET}"
                            );
                        }
                    } else {
                        let hide_plain = format!(
                            " [y/Enter] OK  [n/Esc] No  [j/k] Nav  {auto_plain}  [r] Clr  [q] Hide"
                        );
                        if hide_plain.chars().count() <= width {
                            return format!(
                                " {GREEN}[y/Enter]{RESET} OK  {RED}[n/Esc]{RESET} No  {CYAN}[j/k]{RESET} Nav  {auto_styled}  {DIM}[r] Clr{RESET}  {DIM}[q] Hide{RESET}"
                            );
                        }
                    }
                }
                if grants == GrantPresence::Active {
                    let extra_wide_plain = format!(
                        " [y/Enter] OK  [n/Esc] No  [j/k] Nav  [/] Scr  {auto_plain}  [c] Clear grants  [r] Clr"
                    );
                    if extra_wide_plain.chars().count() <= width {
                        return format!(
                            " {GREEN}[y/Enter]{RESET} OK  {RED}[n/Esc]{RESET} No  {CYAN}[j/k]{RESET} Nav  {DIM}[/]{RESET} Scr  {auto_styled}  {CYAN}[c]{RESET} Clear grants  {DIM}[r] Clr{RESET}"
                        );
                    }

                    let wide_grants_plain = format!(
                        " [y/Enter] OK  [n/Esc] No  [j/k] Nav  {auto_plain}  [c] Clear grants"
                    );
                    if wide_grants_plain.chars().count() <= width {
                        return format!(
                            " {GREEN}[y/Enter]{RESET} OK  {RED}[n/Esc]{RESET} No  {CYAN}[j/k]{RESET} Nav  {auto_styled}  {CYAN}[c]{RESET} Clear grants"
                        );
                    }
                } else {
                    let wide_plain = format!(
                        " [y/Enter] OK  [n/Esc] No  [j/k] Nav  [/] Scr  {auto_plain}  [r] Clr"
                    );
                    if wide_plain.chars().count() <= width {
                        return format!(
                            " {GREEN}[y/Enter]{RESET} OK  {RED}[n/Esc]{RESET} No  {CYAN}[j/k]{RESET} Nav  {DIM}[/]{RESET} Scr  {auto_styled}  {DIM}[r] Clr{RESET}"
                        );
                    }
                }

                if grants == GrantPresence::Active {
                    let med_grants_plain =
                        format!(" [y]OK [n]No [j/k]Nav {auto_plain} [c]ClrG [r]Clr");
                    if med_grants_plain.chars().count() <= width {
                        return format!(
                            " {GREEN}[y]{RESET}OK {RED}[n]{RESET}No {CYAN}[j/k]{RESET}Nav {auto_styled} {CYAN}[c]{RESET}ClrG {DIM}[r]Clr{RESET}"
                        );
                    }
                }

                let med_plain = format!(" [y]OK [n]No [j/k]Nav {auto_plain} [r]Clr");
                if med_plain.chars().count() <= width {
                    return format!(
                        " {GREEN}[y]{RESET}OK {RED}[n]{RESET}No {CYAN}[j/k]{RESET}Nav {auto_styled} {DIM}[r]Clr{RESET}"
                    );
                }

                if grants == GrantPresence::Active {
                    let narrow_grants_plain =
                        format!(" [y]OK [n]No {auto_narrow_plain} [c]Clr");
                    if narrow_grants_plain.chars().count() <= width {
                        return format!(
                            " {GREEN}[y]{RESET}OK {RED}[n]{RESET}No {auto_narrow_styled} {CYAN}[c]{RESET}Clr"
                        );
                    }
                }

                let narrow_plain = format!(" [y]OK [n]No {auto_narrow_plain}");
                if narrow_plain.chars().count() <= width {
                    return format!(" {GREEN}[y]{RESET}OK {RED}[n]{RESET}No {auto_narrow_styled}");
                }

                format!("{DIM}{}{RESET}", truncate_chars(&narrow_plain, width))
            }
        }
    }

    /// Render the UI into lines guaranteed to fit strictly within `rows.max(6)` × `cols.max(20)`.
    pub fn render_lines(&mut self, rows: usize, cols: usize) -> Vec<String> {
        let width = cols.max(20);
        let max_rows = rows.max(6);
        let divider = "─".repeat(width);
        let mut lines: Vec<String> = Vec::with_capacity(max_rows);

        lines.push(self.format_header(width));
        lines.push(format!("{DIM}{divider}{RESET}"));

        let show_status = self.status_message.is_some() && max_rows >= 10;
        let footer_reserve = if show_status { 3 } else { 2 };
        let body_budget = max_rows.saturating_sub(lines.len() + footer_reserve);

        if self.queue.is_empty() {
            if self.policy.is_auto() {
                let msg = truncate_chars(
                    &format!(" AUTO-APPROVE active on pipe `{}`...", self.pipe_name),
                    width,
                );
                lines.push(format!("{YELLOW}{BOLD}{msg}{RESET}"));
            } else {
                let empty_msg = truncate_chars(
                    &format!(" Waiting on pipe `{}`...", self.pipe_name),
                    width,
                );
                lines.push(format!("{DIM}{empty_msg}{RESET}"));
            }

            let remaining = body_budget.saturating_sub(1);
            if !self.queue.history().is_empty() && remaining >= 2 {
                lines.push(format!("{DIM}{divider}{RESET}"));
                lines.push(format!("{BOLD} Recent:{RESET}"));
                for entry in self.queue.history().iter().take(remaining.saturating_sub(2)) {
                    let badge = match (&entry.outcome, entry.category) {
                        (
                            DecisionOutcome::ApprovedAuto,
                            RequestCategory::Write | RequestCategory::Read,
                        ) => format!("{YELLOW}{BOLD}AUTO{RESET}"),
                        (
                            DecisionOutcome::ApprovedSession,
                            RequestCategory::Read | RequestCategory::Write,
                        ) => format!("{CYAN}{BOLD}SESS{RESET}"),
                        (DecisionOutcome::ApprovedManual, RequestCategory::Read) => {
                            format!("{CYAN}READ{RESET}")
                        }
                        (DecisionOutcome::ApprovedManual, RequestCategory::Write) => {
                            format!("{GREEN}OK  {RESET}")
                        }
                        (
                            DecisionOutcome::Rejected { .. },
                            RequestCategory::Write | RequestCategory::Read,
                        ) => format!("{RED}NO  {RESET}"),
                        (
                            DecisionOutcome::Expired,
                            RequestCategory::Write | RequestCategory::Read,
                        ) => format!("{DIM}EXP {RESET}"),
                    };
                    let raw_text = if entry.pane_id.is_empty() {
                        format!("{} {}", entry.id.as_str(), entry.preview.as_str())
                    } else {
                        format!(
                            "{} {}: {}",
                            entry.id.as_str(),
                            entry.pane_id.as_str(),
                            entry.preview.as_str()
                        )
                    };
                    let text = truncate_chars(&raw_text, width.saturating_sub(6));
                    lines.push(format!(" {badge} {text}"));
                }
            }
        } else {
            let max_list_rows = self.queue.len().min(3).min(body_budget / 3).max(1);
            let selected = self.queue.selected_index();
            let start = if selected >= max_list_rows {
                selected + 1 - max_list_rows
            } else {
                0
            };

            for (idx, item) in self
                .queue
                .pending()
                .iter()
                .enumerate()
                .skip(start)
                .take(max_list_rows)
            {
                let safe_first = item.request.preview_summary();
                let kind_tag = match item.request.kind() {
                    RequestKind::Write { mode, .. } => {
                        if mode.press_enter() {
                            ">"
                        } else {
                            "."
                        }
                    }
                    RequestKind::Read(_) => "R",
                };
                let marker = if idx == selected { "*" } else { " " };
                let plain = format!(
                    "{marker}[{}/{}] {kind_tag} {}",
                    idx + 1,
                    self.queue.len(),
                    safe_first.as_str()
                );
                let label = truncate_chars(&plain, width);
                if idx == selected {
                    lines.push(format!("{INVERT}{BOLD}{label}{RESET}"));
                } else {
                    lines.push(label);
                }
            }

            if lines.len() < max_rows.saturating_sub(footer_reserve) {
                lines.push(format!("{DIM}{divider}{RESET}"));
            }

            if let Some(selected_item) = self.queue.current() {
                let req = &selected_item.request;
                let target_label = truncate_chars(
                    self.resolve_target_label(req.kind()).as_str(),
                    width.saturating_sub(9),
                );
                let detail_budget = max_rows.saturating_sub(lines.len() + footer_reserve);

                match req.kind() {
                    RequestKind::Write {
                        payload,
                        mode,
                        capture_after,
                        ..
                    } => {
                        let action_line =
                            format_write_action_line(*mode, *capture_after, width);

                        let analysis = analyze_payload(payload.as_str());
                        let newline_in_text =
                            matches!(mode, SendMode::Text) && analysis.has_newline_or_cr;
                        let warning_banner = match (newline_in_text, analysis.has_control_or_bidi) {
                            (true, true) => {
                                let msg = if width >= 40 {
                                    " WARN: \\n/\\r + ctrl/bidi in send_text!"
                                } else {
                                    " WARN: \\n/\\r+ctrl in text!"
                                };
                                Some(truncate_chars(msg, width))
                            }
                            (true, false) => {
                                let msg = if width >= 38 {
                                    " WARN: \\n/\\r in send_text (may exec!)"
                                } else {
                                    " WARN: \\n/\\r in send_text!"
                                };
                                Some(truncate_chars(msg, width))
                            }
                            (false, true) => {
                                let msg = if width >= 36 {
                                    " WARN: escaped control/bidi chars"
                                } else {
                                    " WARN: escaped ctrl/bidi!"
                                };
                                Some(truncate_chars(msg, width))
                            }
                            (false, false) => None,
                        };

                        if detail_budget >= 1 {
                            lines.push(format!("{BOLD} Target:{RESET} {target_label}"));
                        }
                        if detail_budget >= 2 {
                            lines.push(action_line);
                        }
                        if let Some(warn) = warning_banner {
                            if lines.len() < max_rows.saturating_sub(footer_reserve) {
                                lines.push(format!("{RED}{BOLD}{warn}{RESET}"));
                            }
                        }
                        if lines.len() + 1 < max_rows.saturating_sub(footer_reserve) {
                            lines.push(format!("{BOLD} Payload:{RESET}"));
                        }

                        let payload_rows = max_rows.saturating_sub(lines.len() + footer_reserve);
                        if payload_rows > 0 {
                            let formatted = render_formatted_command(payload.as_str(), width);
                            let total = formatted.len();
                            let visible = if total <= payload_rows {
                                payload_rows
                            } else if payload_rows >= 2 {
                                payload_rows - 1
                            } else {
                                1
                            };
                            let max_offset = total.saturating_sub(visible);
                            let offset = self.payload_scroll.min(max_offset);
                            self.payload_scroll = offset;

                            if total <= payload_rows {
                                for line in formatted {
                                    lines.push(line.rendered);
                                }
                            } else if payload_rows >= 2 {
                                let end = (offset + visible).min(total);
                                let remaining_below = total.saturating_sub(end);
                                for line in formatted.into_iter().skip(offset).take(visible) {
                                    lines.push(line.rendered);
                                }
                                let overflow_msg = if offset > 0 && remaining_below > 0 {
                                    format!(" ... +{remaining_below} more; ↑{offset} above [/]")
                                } else if offset > 0 {
                                    format!(" ... end; ↑{offset} above [ up")
                                } else {
                                    format!(" ... (+{remaining_below} more lines; ] scroll)")
                                };
                                let more = truncate_chars(&overflow_msg, width);
                                lines.push(format!("{DIM}{more}{RESET}"));
                            } else if let Some(line) = formatted.into_iter().nth(offset) {
                                // Single payload row with multiple lines: append inline overflow marker
                                // so lines are never silently truncated.
                                let extra = total.saturating_sub(1);
                                let suffix = format!(" ... (+{extra})");
                                let suffix_len = suffix.chars().count();
                                let prefix_budget = width.saturating_sub(suffix_len);
                                let prefix = truncate_chars(&line.plain, prefix_budget);
                                lines.push(format!("{prefix}{DIM}{suffix}{RESET}"));
                            }
                        }
                    }
                    RequestKind::Read(action) => {
                        let target_full = self.resolve_target_label(req.kind());
                        let badge_full = action.action_badge();
                        let avail_inline = width.saturating_sub(9);
                        let content_limit = max_rows.saturating_sub(footer_reserve);

                        if detail_budget >= 1 {
                            if target_full.as_str().chars().count() <= avail_inline {
                                lines.push(format!("{BOLD} Target:{RESET} {}", target_full.as_str()));
                            } else {
                                lines.push(format!("{BOLD} Target:{RESET}"));
                                for chunk in wrap_plain(target_full.as_str(), width.saturating_sub(2)) {
                                    if lines.len() < content_limit {
                                        lines.push(format!("  {chunk}"));
                                    }
                                }
                            }
                        }

                        if lines.len() < content_limit {
                            if badge_full.chars().count() <= avail_inline {
                                lines.push(format!("{BOLD} Action:{RESET} {CYAN}{badge_full}{RESET}"));
                            } else {
                                lines.push(format!("{BOLD} Action:{RESET}"));
                                for chunk in wrap_plain(&badge_full, width.saturating_sub(2)) {
                                    if lines.len() < content_limit {
                                        lines.push(format!("  {CYAN}{chunk}{RESET}"));
                                    }
                                }
                            }
                        }

                        let detail_lines = self.format_read_details(action, req.source(), width);
                        let avail = content_limit.saturating_sub(lines.len());
                        for dl in detail_lines.into_iter().take(avail) {
                            lines.push(dl);
                        }
                    }
                }
            }
        }

        while lines.len() < max_rows.saturating_sub(footer_reserve) {
            lines.push(String::new());
        }

        if show_status {
            if let Some(ref msg) = self.status_message {
                let text = truncate_chars(msg.as_str(), width.saturating_sub(1));
                lines.push(format!(" {DIM}{text}{RESET}"));
            }
        }

        if lines.len() < max_rows {
            lines.push(format!("{DIM}{divider}{RESET}"));
        }
        if lines.len() < max_rows {
            lines.push(self.format_footer(width));
        }

        lines.truncate(max_rows);
        lines
    }

    fn format_read_details(
        &self,
        action: &ReadAction,
        source: Option<&SanitizedText>,
        width: usize,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let summary = match action {
            ReadAction::ListSessions => {
                SanitizedText::from_untrusted("Read-only: list available Zellij sessions.")
            }
            ReadAction::ListPanes { session } => match session {
                Some(s) => SanitizedText::from_untrusted(&format!(
                    "Read-only: list panes in session '{}'.",
                    s.as_str()
                )),
                None => {
                    SanitizedText::from_untrusted("Read-only: list panes in default Zellij session.")
                }
            },
            ReadAction::ReadPane {
                pane_id, options, ..
            } => {
                let scope = match options.scope {
                    ReadScope::FullScrollback => "full scrollback (full=true)",
                    ReadScope::VisibleScreen => "visible screen (full=false)",
                };
                let ansi = match options.ansi {
                    AnsiMode::PreserveAnsi => ", ansi=true",
                    AnsiMode::Plain => "",
                };
                SanitizedText::from_untrusted(&format!(
                    "Read-only: dump {scope}{ansi} of {}.",
                    pane_id.canonical()
                ))
            }
        };
        let wrap_w = width.saturating_sub(1).max(1);
        for chunk in wrap_plain(summary.as_str(), wrap_w) {
            out.push(format!(" {CYAN}{chunk}{RESET}"));
        }
        if let Some(src) = source {
            for chunk in wrap_plain(&format!("Source: {}", src.as_str()), wrap_w) {
                out.push(format!(" {DIM}{chunk}{RESET}"));
            }
        }
        for chunk in wrap_plain("No input will be written to any pane.", wrap_w) {
            out.push(format!(" {DIM}{chunk}{RESET}"));
        }
        out
    }
}

fn format_write_action_line(
    mode: SendMode,
    capture_after: PostActionCapture,
    width: usize,
) -> String {
    let (
        mode_full_plain,
        mode_full_styled,
        mode_med_plain,
        mode_med_styled,
        mode_short_plain,
        mode_short_styled,
    ) = match mode {
        SendMode::Command => (
            "cmd (+Enter)",
            format!("{YELLOW}cmd (+Enter){RESET}"),
            "cmd (+Enter)",
            format!("{YELLOW}cmd (+Enter){RESET}"),
            "cmd",
            format!("{YELLOW}cmd{RESET}"),
        ),
        SendMode::Text => (
            "send_text (no Enter)",
            format!("{CYAN}send_text (no Enter){RESET}"),
            "send_text",
            format!("{CYAN}send_text{RESET}"),
            "text",
            format!("{CYAN}text{RESET}"),
        ),
    };

    match capture_after {
        PostActionCapture::Disabled => {
            let full_plain = format!(" Action: {mode_full_plain}");
            if full_plain.chars().count() <= width {
                return format!("{BOLD} Action:{RESET} {mode_full_styled}");
            }
            let med_plain = format!(" Action: {mode_med_plain}");
            if med_plain.chars().count() <= width {
                return format!("{BOLD} Action:{RESET} {mode_med_styled}");
            }
            let short_plain = format!(" Action: {mode_short_plain}");
            if short_plain.chars().count() <= width {
                return format!("{BOLD} Action:{RESET} {mode_short_styled}");
            }
            truncate_chars(&short_plain, width)
        }
        PostActionCapture::AfterDelay { delay_ms } => {
            let ms = delay_ms.get();
            let full_plain = format!(" Action: {mode_full_plain} + read screen after {ms}ms");
            if full_plain.chars().count() <= width {
                return format!(
                    "{BOLD} Action:{RESET} {mode_full_styled} {CYAN}+ read screen after {ms}ms{RESET}"
                );
            }
            let med_plain = format!(" Action: {mode_med_plain} + read ({ms}ms)");
            if med_plain.chars().count() <= width {
                return format!(
                    "{BOLD} Action:{RESET} {mode_med_styled} {CYAN}+ read ({ms}ms){RESET}"
                );
            }
            let short_plain = format!(" Action: {mode_short_plain} +read {ms}ms");
            if short_plain.chars().count() <= width {
                return format!(
                    "{BOLD} Action:{RESET} {mode_short_styled} {CYAN}+read {ms}ms{RESET}"
                );
            }
            let compact_plain = format!(" {mode_short_plain} +read {ms}ms");
            if compact_plain.chars().count() <= width {
                return format!(" {mode_short_styled} {CYAN}+read {ms}ms{RESET}");
            }
            let tiny_plain = format!(" {mode_short_plain} +read");
            if tiny_plain.chars().count() <= width {
                return format!(" {mode_short_styled} {CYAN}+read{RESET}");
            }
            truncate_chars(&tiny_plain, width)
        }
    }
}

fn wrap_plain(s: &str, max_chars: usize) -> Vec<String> {
    let width = max_chars.max(1);
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    if chars.len() <= width {
        return vec![s.to_string()];
    }
    let mut out = Vec::new();
    let mut start = 0;
    while start < chars.len() {
        let remaining = chars.len() - start;
        if remaining <= width {
            if let Some(tail) = chars.get(start..) {
                out.push(tail.iter().collect());
            }
            break;
        }
        let min_break = start + width / 2;
        let max_break = start + width;
        let break_pos = (min_break..=max_break)
            .rev()
            .find(|&pos| chars.get(pos) == Some(&' '));
        if let Some(pos) = break_pos {
            if let Some(slice) = chars.get(start..pos) {
                out.push(slice.iter().collect());
            }
            start = pos + 1;
        } else {
            if let Some(slice) = chars.get(start..start + width) {
                out.push(slice.iter().collect());
            }
            start += width;
        }
    }
    out
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars <= 3 || s.chars().count() <= max_chars {
        return s.chars().take(max_chars).collect();
    }
    let prefix: String = s.chars().take(max_chars - 3).collect();
    format!("{prefix}...")
}

/// Default pipe name constant re-exported for callers.
pub fn default_pipe_name() -> &'static str {
    DEFAULT_PIPE_NAME
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ApprovalModeUsed, CaptureDelayMs};
    use serde_json::json;
    use std::cell::RefCell;

    #[derive(Default)]
    struct FakeHost {
        now_ms: Option<u64>,
        clock_sequence: RefCell<VecDeque<Option<u64>>>,
        outputs: Vec<(String, String)>,
        blocked: Vec<String>,
        unblocked: Vec<String>,
        written_chars: Vec<(TerminalPaneId, String)>,
        written_bytes: Vec<(TerminalPaneId, Vec<u8>)>,
        timeouts: Vec<f64>,
        show_self_calls: Vec<bool>,
        hide_self_calls: usize,
    }

    impl PluginHost for FakeHost {
        fn now_epoch_ms(&self) -> Option<u64> {
            if let Some(next) = self.clock_sequence.borrow_mut().pop_front() {
                return next;
            }
            self.now_ms
        }
        fn cli_pipe_output(&mut self, pipe_id: &str, text: &str) {
            self.outputs.push((pipe_id.to_string(), text.to_string()));
        }
        fn block_cli_pipe_input(&mut self, pipe_id: &str) {
            self.blocked.push(pipe_id.to_string());
        }
        fn unblock_cli_pipe_input(&mut self, pipe_id: &str) {
            self.unblocked.push(pipe_id.to_string());
        }
        fn write_chars_to_terminal(&mut self, pane_id: TerminalPaneId, chars: &str) {
            self.written_chars.push((pane_id, chars.to_string()));
        }
        fn write_bytes_to_terminal(&mut self, pane_id: TerminalPaneId, bytes: &[u8]) {
            self.written_bytes.push((pane_id, bytes.to_vec()));
        }
        fn set_timeout(&mut self, secs: f64) {
            self.timeouts.push(secs);
        }
        fn show_self(&mut self, should_float_if_hidden: bool) {
            self.show_self_calls.push(should_float_if_hidden);
        }
        fn hide_self(&mut self) {
            self.hide_self_calls += 1;
        }
    }

    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for ch in chars.by_ref() {
                    if ch.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    fn req_json(id: &str, pane: &str, text: &str, press_enter: bool) -> String {
        json!({
            "id": id,
            "pane_id": pane,
            "text": text,
            "press_enter": press_enter,
            "source": "test"
        })
        .to_string()
    }

    #[test]
    fn load_config_and_pipe_source_restrictions() {
        let mut state = PluginState::default();
        assert_eq!(default_pipe_name(), "yamcp");
        let mut cfg = BTreeMap::new();
        cfg.insert("pipe_name".into(), "custom_pipe".into());
        cfg.insert("auto_approve".into(), "true".into());
        state.load_config(&cfg);
        assert_eq!(state.pipe_name().as_str(), "custom_pipe");
        assert!(state.approval_mode().is_auto());
        assert!(state.status_message().unwrap().contains("configured"));

        // Invalid pipe_name falls back to default
        let mut bad_cfg = BTreeMap::new();
        bad_cfg.insert("pipe_name".into(), "-bad".into());
        state.load_config(&bad_cfg);
        assert_eq!(state.pipe_name().as_str(), "yamcp");
        assert!(!state.approval_mode().is_auto());

        let mut host = FakeHost::default();
        // Wrong pipe name ignored
        assert!(!state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p1".into()),
            "other_pipe",
            Some("{}")
        ));
        // Non-CLI sources rejected cleanly
        assert!(state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Plugin(7),
            "yamcp",
            Some("{}")
        ));
        assert!(state.status_message().unwrap().contains("plugin_7"));
        assert!(state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Keybind,
            "yamcp",
            Some("{}")
        ));
        assert!(state.status_message().unwrap().contains("keybind"));
        assert!(host.outputs.is_empty());
    }

    #[test]
    fn incoming_pipe_validation_bounds_and_eof_dedup() {
        let mut state = PluginState::new(QueueLimit::new(1).unwrap());
        let mut host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };

        // Empty payload on fresh pipe replies error and unblocks
        assert!(state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-empty".into()),
            "yamcp",
            Some("  ")
        ));
        assert!(host.outputs[0].1.contains("Empty payload"));
        assert_eq!(host.unblocked[0], "p-empty");

        // Subsequent EOF None on same already-responded pipe_id is ignored
        assert!(!state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-empty".into()),
            "yamcp",
            None
        ));
        assert_eq!(host.outputs.len(), 1);

        // Oversized wire message rejected before JSON parsing
        let huge = "a".repeat(MAX_WIRE_MESSAGE_BYTES + 1);
        assert!(state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-big".into()),
            "yamcp",
            Some(&huge)
        ));
        assert!(host.outputs.last().unwrap().1.contains("Payload too large"));

        // Invalid JSON rejected
        assert!(state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-badjson".into()),
            "yamcp",
            Some("{oops")
        ));
        assert!(host.outputs.last().unwrap().1.contains("Invalid JSON"));

        // Plugin target refused with request id preserved
        let plugin_payload = req_json("req-p", "plugin_2", "ls", true);
        assert!(state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-plug".into()),
            "yamcp",
            Some(&plugin_payload)
        ));
        let dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(dec.id(), "req-p");
        assert!(!dec.is_approved());
        assert!(dec.reason().unwrap().contains("Refused to write to plugin pane"));

        // Already-expired request rejected immediately
        let expired_payload = json!({
            "id": "req-old",
            "pane_id": "terminal_1",
            "text": "ls",
            "press_enter": true,
            "expires_at_epoch_ms": 999
        })
        .to_string();
        assert!(state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-exp".into()),
            "yamcp",
            Some(&expired_payload)
        ));
        let exp_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert!(!exp_dec.is_approved());
        assert!(matches!(exp_dec, ApprovalDecision::Expired { .. }));
        assert!(exp_dec.reason().unwrap().contains("expired"));

        // Valid request queues and blocks pipe; trailing EOF on STILL-PENDING pipe is ignored!
        let ok1 = json!({
            "id": "req-1",
            "pane_id": "terminal_1",
            "text": "echo ok",
            "press_enter": true,
            "expires_at_epoch_ms": 5_000
        })
        .to_string();
        let outputs_before = host.outputs.len();
        let unblocked_before = host.unblocked.len();
        assert!(state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-1".into()),
            "yamcp",
            Some(&ok1)
        ));
        assert_eq!(state.queue().len(), 1);
        assert_eq!(host.blocked, vec!["p-1"]);
        assert_eq!(host.timeouts.len(), 1);

        // Regression (HIGH): EOF None or blank payload on STILL-PENDING pipe must NOT unblock/reply
        assert!(!state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-1".into()),
            "yamcp",
            None
        ));
        assert!(!state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-1".into()),
            "yamcp",
            Some("   ")
        ));
        assert_eq!(host.outputs.len(), outputs_before);
        assert_eq!(host.unblocked.len(), unblocked_before);
        assert_eq!(state.queue().len(), 1);

        let ok2 = req_json("req-2", "terminal_1", "echo 2", true);
        assert!(state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-2".into()),
            "yamcp",
            Some(&ok2)
        ));
        assert!(host.outputs.last().unwrap().1.contains("queue is full"));

        // Remembered responded pipes stays bounded at MAX_RESPONDED_PIPES
        for i in 0..(MAX_RESPONDED_PIPES + 5) {
            state.remember_responded_pipe(&format!("pipe-{i}"));
        }
        assert_eq!(state.responded_cli_pipes.len(), MAX_RESPONDED_PIPES);
    }

    #[test]
    fn manual_approve_reject_expiry_and_two_step_auto_approve() {
        let mut state = PluginState::default();
        state.update_pane_titles([
            ("terminal_1".into(), "shell \x1b[31m".into()),
            ("terminal_2".into(), "   ".into()),
        ]);
        let mut host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };

        // Queue send_command and send_text
        let c1 = json!({
            "id": "req-1",
            "pane_id": "terminal_1",
            "text": "ls -la",
            "press_enter": true,
            "expires_at_epoch_ms": 5_000
        })
        .to_string();
        let c2 = req_json("req-2", "terminal_2", "partial", false);
        state.handle_incoming_pipe(&mut host, IncomingPipeSource::Cli("p1".into()), "yamcp", Some(&c1));
        state.handle_incoming_pipe(&mut host, IncomingPipeSource::Cli("p2".into()), "yamcp", Some(&c2));

        // Navigate & scroll
        assert!(state.handle_key(&mut host, PluginKey::ScrollDown));
        assert_eq!(state.payload_scroll(), 3);
        assert!(state.handle_key(&mut host, PluginKey::ScrollUp));
        assert_eq!(state.payload_scroll(), 0);
        assert!(state.handle_key(&mut host, PluginKey::SelectNext));
        assert_eq!(state.queue().selected_index(), 1);
        assert!(state.handle_key(&mut host, PluginKey::SelectPrev));
        assert_eq!(state.queue().selected_index(), 0);
        assert!(!state.handle_key(&mut host, PluginKey::Other));

        // Two-step auto-approve guard: first 'a' arms, Esc cancels without rejecting queue!
        assert!(state.handle_key(&mut host, PluginKey::ToggleAutoApprove));
        assert!(state.is_auto_approve_armed());
        assert!(!state.approval_mode().is_auto());
        assert!(state.handle_key(&mut host, PluginKey::CancelOrReject));
        assert!(!state.is_auto_approve_armed());
        assert_eq!(state.queue().len(), 2);

        // Two consecutive 'a' presses enable auto-approve while preserving queued items
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        assert!(state.approval_mode().is_auto());
        assert_eq!(state.queue().len(), 2);
        assert!(state.status_message().unwrap().contains("review queued"));

        // New incoming request while auto-approve is ON executes immediately
        let auto_req = req_json("req-auto", "terminal_1", "echo auto", true);
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-auto".into()),
            "yamcp",
            Some(&auto_req),
        );
        assert_eq!(host.written_chars.len(), 1);
        assert_eq!(host.written_bytes, vec![(TerminalPaneId::new(1), b"\r".to_vec())]);
        let auto_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(auto_dec.approval_mode(), Some(ApprovalModeUsed::Auto));

        // Single 'a' disables auto-approve immediately
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        assert!(!state.approval_mode().is_auto());

        // Advance clock past req-1 expiry; timer tick sweeps req-1 and keeps req-2
        host.now_ms = Some(6_000);
        assert!(state.handle_timer(&mut host));
        assert_eq!(state.queue().len(), 1);
        assert_eq!(state.queue().current().unwrap().request.id().as_str(), "req-2");

        // Approve req-2 (send_text -> no \r byte written)
        state.handle_key(&mut host, PluginKey::Accept);
        assert_eq!(host.written_chars.last().unwrap().1, "partial");
        assert_eq!(host.written_bytes.len(), 1); // still only 1 from req-auto

        // Empty queue accept/reject are safe no-ops; timer returns false when nothing expires
        state.handle_key(&mut host, PluginKey::Accept);
        state.handle_key(&mut host, PluginKey::Reject);
        assert!(!state.handle_timer(&mut host));

        // Arming with empty queue -> second 'a' sets empty-queue auto-approve message
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        assert!(state.status_message().unwrap().contains("auto-accepted)"));
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);

        // Clear history
        state.handle_key(&mut host, PluginKey::ClearHistory);
        assert!(state.queue().history().is_empty());
    }

    #[test]
    fn render_sanitizes_warns_scrolls_and_fits_bounds() {
        let mut state = PluginState::default();
        let mut host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };
        state.update_pane_titles([("terminal_1".into(), "bash\x1b[2J\u{202E}".into())]);

        // Header/footer across permissions, approval policies, and widths
        for perm in [
            PermissionStatus::Pending,
            PermissionStatus::Granted,
            PermissionStatus::Denied,
        ] {
            state.set_permission_status(perm);
            assert_eq!(state.permission_status(), perm);
            for policy in [
                ApprovalPolicy::Manual,
                ApprovalPolicy::ManualAutoArmed,
                ApprovalPolicy::Auto,
            ] {
                state.policy = policy;
                assert_eq!(state.approval_policy(), policy);
                for w in [20, 30, 42, 55, 85] {
                    let h = strip_ansi(&state.format_header(w));
                    assert!(h.chars().count() <= w, "header overflow: {h:?} > {w}");
                    let f = strip_ansi(&state.format_footer(w));
                    assert!(f.chars().count() <= w, "footer overflow: {f:?} > {w}");
                }
            }
        }
        state.policy = ApprovalPolicy::Manual;
        state.set_permission_status(PermissionStatus::Granted);

        // Idle render with NO status_message and NO history -> show_status=(F,T), history=(F,T)
        let fresh_idle = state.render_lines(20, 60);
        assert_eq!(fresh_idle.len(), 20);

        // Idle render with history entries of all outcome types (Write + Read)
        state.queue.record_history_fields(
            "id1",
            "terminal_1",
            "ls",
            RequestCategory::Write,
            DecisionOutcome::ApprovedManual,
        );
        state.queue.record_history_fields(
            "id2",
            "terminal_1",
            "ls",
            RequestCategory::Write,
            DecisionOutcome::ApprovedAuto,
        );
        state.queue.record_history_fields(
            "id3",
            "terminal_1",
            "ls",
            RequestCategory::Write,
            DecisionOutcome::Rejected { reason: "no".into() },
        );
        state.queue.record_history_fields(
            "id4",
            "terminal_1",
            "ls",
            RequestCategory::Write,
            DecisionOutcome::Expired,
        );
        state.queue.record_history_fields(
            "id5",
            "",
            "list_sessions",
            RequestCategory::Read,
            DecisionOutcome::ApprovedManual,
        );
        let idle = state.render_lines(20, 60);
        assert_eq!(idle.len(), 20);
        // Idle with history at tiny height (rows=6) -> remaining < 2 (history=(T,F))
        let idle_tiny = state.render_lines(6, 30);
        assert_eq!(idle_tiny.len(), 6);
        let idle_plain = idle.iter().map(|l| strip_ansi(l)).collect::<Vec<_>>().join("\n");
        assert!(idle_plain.contains("AUTO"));
        assert!(idle_plain.contains("OK"));
        assert!(idle_plain.contains("READ"));
        assert!(idle_plain.contains("NO"));
        assert!(idle_plain.contains("EXP"));

        // Idle in AUTO mode
        state.policy = ApprovalPolicy::Auto;
        let idle_auto = state.render_lines(12, 60);
        assert!(strip_ansi(&idle_auto[2]).contains("AUTO-APPROVE active"));
        state.policy = ApprovalPolicy::Manual;

        // Queue send_text with embedded newline (must show warning!) and many lines (scrolling)
        let long_text = (1..=20)
            .map(|i| format!("line_{i} && echo {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let p = req_json("req-nl", "terminal_1", &long_text, false);
        state.handle_incoming_pipe(&mut host, IncomingPipeSource::Cli("p1".into()), "yamcp", Some(&p));

        let view0 = state.render_lines(16, 65);
        assert_eq!(view0.len(), 16);
        let view0_plain = view0.iter().map(|l| strip_ansi(l)).collect::<Vec<_>>().join("\n");
        assert!(view0_plain.contains("WARN: \\n/\\r in send_text"));
        assert!(view0_plain.contains("more lines; ] scroll"));
        assert!(!view0_plain.contains('\u{202E}'));

        // Narrow pane (30 cols) still shows full untruncated warning banner
        let narrow_warn = state.render_lines(16, 30);
        let narrow_plain = narrow_warn.iter().map(|l| strip_ansi(l)).collect::<Vec<_>>().join("\n");
        assert!(narrow_plain.contains("WARN: \\n/\\r in send_text!"));

        // Scroll middle and scroll to end
        state.handle_key(&mut host, PluginKey::ScrollDown);
        let view_mid = state.render_lines(16, 65);
        let mid_plain = view_mid.iter().map(|l| strip_ansi(l)).collect::<Vec<_>>().join("\n");
        assert!(mid_plain.contains("above [/]"));

        for _ in 0..20 {
            state.handle_key(&mut host, PluginKey::ScrollDown);
        }
        let view_end = state.render_lines(16, 65);
        let end_plain = view_end.iter().map(|l| strip_ansi(l)).collect::<Vec<_>>().join("\n");
        assert!(end_plain.contains("end; ↑"));

        // Tiny rows (6) still fits strictly
        let tiny = state.render_lines(6, 20);
        assert_eq!(tiny.len(), 6);

        // Control/bidi warning on SendMode::Command
        state.handle_key(&mut host, PluginKey::Reject);
        let bidi_cmd = req_json("req-bidi", "terminal_1", "echo \x1b[31mhi\u{202E}", true);
        state.handle_incoming_pipe(&mut host, IncomingPipeSource::Cli("p2".into()), "yamcp", Some(&bidi_cmd));
        let bidi_view = state.render_lines(16, 65);
        let bidi_plain = bidi_view.iter().map(|l| strip_ansi(l)).collect::<Vec<_>>().join("\n");
        assert!(bidi_plain.contains("WARN: escaped control/bidi chars"));

        let bidi_narrow = state.render_lines(16, 30);
        let bidi_narrow_plain = bidi_narrow
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(bidi_narrow_plain.contains("WARN: escaped ctrl/bidi!"));

        // Helper truncate_chars boundary
        assert_eq!(truncate_chars("abcdef", 3), "abc");
        assert_eq!(truncate_chars("abcdef", 5), "ab...");
    }

    #[test]
    fn arming_then_non_esc_key_disarms_and_executes_key() {
        let mut state = PluginState::default();
        let mut host = FakeHost::default();
        let req = req_json("req-1", "terminal_1", "echo hi", true);
        state.handle_incoming_pipe(&mut host, IncomingPipeSource::Cli("p1".into()), "yamcp", Some(&req));

        // Arming then non-Esc key disarms and executes key
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        assert!(state.is_auto_approve_armed());
        // Pressing Accept while armed disarms AND accepts
        state.handle_key(&mut host, PluginKey::Accept);
        assert!(!state.is_auto_approve_armed());
        assert!(state.queue().is_empty());
        assert_eq!(host.written_chars.len(), 1);
    }

    #[test]
    fn timer_dedup_no_amplification_and_post_sweep_expiry_race() {
        let mut state = PluginState::default();
        let mut host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };

        // Enqueue 3 TTL items -> set_timeout called ONLY ONCE (no timer amplification)
        for i in 1..=3 {
            let payload = json!({
                "id": format!("ttl-{i}"),
                "pane_id": "terminal_1",
                "text": format!("echo {i}"),
                "press_enter": true,
                "expires_at_epoch_ms": 2_000 + i * 1_000
            })
            .to_string();
            state.handle_incoming_pipe(
                &mut host,
                IncomingPipeSource::Cli(format!("p-{i}")),
                "yamcp",
                Some(&payload),
            );
        }
        assert_eq!(host.timeouts.len(), 1);

        // Timer tick before any expiry: re-arms ONCE because TTL items still remain
        assert!(!state.handle_timer(&mut host));
        assert_eq!(host.timeouts.len(), 2);

        // Enqueue a non-TTL item, then expire all 3 TTL items on next timer tick
        let no_ttl = req_json("no-ttl", "terminal_1", "echo forever", true);
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-forever".into()),
            "yamcp",
            Some(&no_ttl),
        );
        host.now_ms = Some(10_000);
        assert!(state.handle_timer(&mut host));
        assert_eq!(state.queue().len(), 1);
        // Must NOT re-arm timer when only non-TTL items remain!
        assert_eq!(host.timeouts.len(), 2);

        // Post-sweep expiry race in approve_selected:
        // First clock read (in sweep_expired) returns 1_999 (not expired);
        // second clock read (after take_selected) returns 2_000 (expired!)
        let mut race_state = PluginState::default();
        let mut race_host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };
        let race_req = json!({
            "id": "race-1",
            "pane_id": "terminal_1",
            "text": "echo race",
            "press_enter": true,
            "expires_at_epoch_ms": 2_000
        })
        .to_string();
        race_state.handle_incoming_pipe(
            &mut race_host,
            IncomingPipeSource::Cli("p-race".into()),
            "yamcp",
            Some(&race_req),
        );
        *race_host.clock_sequence.borrow_mut() = VecDeque::from([Some(1_999), Some(2_000)]);
        race_state.handle_key(&mut race_host, PluginKey::Accept);
        assert!(race_host.written_chars.is_empty());
        assert!(race_state.status_message().unwrap().contains("Expired race-1"));
    }

    #[test]
    fn render_combined_warnings_multi_queue_leading_newline_and_one_row_overflow() {
        let mut state = PluginState::default();
        let mut host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };

        // 1. Clean SendMode::Command -> no warning banner
        let clean_cmd = req_json("q1", "terminal_1", "echo clean", true);
        // 2. Clean SendMode::Text -> no warning banner
        let clean_txt = req_json("q2", "terminal_1", "partial", false);
        // 3. Leading-newline payload in queue preview + combined (\n + ctrl/bidi) warning
        let combo = req_json("q3", "terminal_1", "\nrm -rf / \x1b[31m\u{202E}", false);
        // 4. Fourth item to exercise selected >= max_list_rows scrolling in queue list
        let fourth = req_json("q4", "terminal_1", "a\nb\nc\nd\ne", true);

        for (p, body) in [
            ("p1", clean_cmd),
            ("p2", clean_txt),
            ("p3", combo),
            ("p4", fourth),
        ] {
            state.handle_incoming_pipe(
                &mut host,
                IncomingPipeSource::Cli(p.into()),
                "yamcp",
                Some(&body),
            );
        }

        // Clean SendMode::Command (selected=0): no WARN banner
        let v_clean_cmd = state
            .render_lines(18, 60)
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!v_clean_cmd.contains("WARN:"));
        // Queue list shows leading-newline item's visible preview ("\nrm -rf /")
        assert!(v_clean_cmd.contains("\\nrm -rf /"));

        // Clean SendMode::Text (selected=1): no WARN banner
        state.handle_key(&mut host, PluginKey::SelectNext);
        let v_clean_txt = state
            .render_lines(18, 60)
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!v_clean_txt.contains("WARN:"));

        // Combined warning (\n + ctrl/bidi in send_text, selected=2): both wide & narrow
        state.handle_key(&mut host, PluginKey::SelectNext);
        let v_combo_wide = state
            .render_lines(18, 60)
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(v_combo_wide.contains("WARN: \\n/\\r + ctrl/bidi in send_text!"));
        let v_combo_narrow = state
            .render_lines(18, 30)
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(v_combo_narrow.contains("WARN: \\n/\\r+ctrl in text!"));

        // Select 4th item (selected=3 >= max_list_rows=3) and render with payload_rows == 1
        // With 13 rows: header(2) + list(2) + div(1) + target(1) + action(1) + payload_hdr(1) + status/div/footer(3) = 11 -> 2 rows;
        // With 12 rows: body_budget=7, list=2, div=1, target=1, action=1, payload_hdr=1 -> payload_rows=1!
        state.handle_key(&mut host, PluginKey::SelectNext);
        let one_row = state.render_lines(12, 32);
        assert_eq!(one_row.len(), 12);
        let plain_lines: Vec<String> = one_row.iter().map(|l| strip_ansi(l)).collect();
        for l in &plain_lines {
            assert!(l.chars().count() <= 32, "line exceeded 32 cols: {l:?}");
        }
        let joined = plain_lines.join("\n");
        assert!(joined.contains("*[4/4]"), "expected selected 4th row: {joined}");
        assert!(joined.contains("... (+4)"), "expected 1-row inline overflow marker: {joined}");
    }

    #[test]
    fn read_requests_manual_accept_reject_expiry_auto_approve_never_write_to_terminal() {
        let mut state = PluginState::default();
        state.set_permission_status(PermissionStatus::Granted);
        state.update_pane_titles([
            ("terminal_1".into(), "shell \x1b[31m\u{202E}".into()),
            ("plugin_2".into(), "AI Approval Gate".into()),
        ]);
        let mut host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };

        // 1. Queue list_sessions, list_panes (with session), list_panes (default), read_pane (terminal + full=true), read_pane (plugin_2 + ansi=true)
        let r_ls = json!({
            "kind": "read",
            "id": "r-ls",
            "action": "list_sessions",
            "source": "zellij-yamcp-mcp",
            "expires_at_epoch_ms": 5_000
        })
        .to_string();
        let r_lp = json!({
            "kind": "read",
            "id": "r-lp",
            "action": "list_panes",
            "session": "work",
            "source": "mcp",
            "expires_at_epoch_ms": 5_000
        })
        .to_string();
        let r_lp_def = json!({
            "kind": "read",
            "id": "r-lp-def",
            "action": "list_panes"
        })
        .to_string();
        let r_rp_full = json!({
            "kind": "read",
            "id": "r-rp-full",
            "action": "read_pane",
            "session": "work",
            "pane_id": "terminal_1",
            "full": true,
            "ansi": false
        })
        .to_string();
        let r_rp_plugin = json!({
            "kind": "read",
            "id": "r-rp-plug",
            "action": "read_pane",
            "pane_id": "plugin_2",
            "full": false,
            "ansi": true
        })
        .to_string();

        for (p, body) in [
            ("p-ls", &r_ls),
            ("p-lp", &r_lp),
            ("p-lp-def", &r_lp_def),
            ("p-rp-full", &r_rp_full),
            ("p-rp-plug", &r_rp_plugin),
        ] {
            assert!(state.handle_incoming_pipe(
                &mut host,
                IncomingPipeSource::Cli(p.into()),
                "yamcp",
                Some(body)
            ));
        }
        assert_eq!(state.queue().len(), 5);

        // Verify rendering of each queued Read request across wide and narrow bounds
        let expected_snippets = [
            ("read_only (list_sessions)", "all sessions (host)"),
            ("read_only (list_panes)", "session 'work'"),
            ("read_only (list_panes)", "default Zellij session"),
            ("read_only (read_pane full=true)", "terminal_1 (shell \\x1b[31m\\u{202E})"),
            ("read_only (read_pane ansi=true)", "plugin_2 (AI Approval Gate)"),
        ];
        for (idx, (badge, target)) in expected_snippets.iter().enumerate() {
            if idx > 0 {
                state.handle_key(&mut host, PluginKey::SelectNext);
            }
            let wide = state.render_lines(18, 80);
            assert_eq!(wide.len(), 18);
            let wide_plain: Vec<String> = wide.iter().map(|l| strip_ansi(l)).collect();
            for line in &wide_plain {
                assert!(line.chars().count() <= 80, "overflow: {line:?}");
                assert!(!line.contains('\u{202E}'), "raw bidi leaked: {line:?}");
            }
            let joined = wide_plain.join("\n");
            assert!(joined.contains(badge), "missing badge {badge:?} in:\n{joined}");
            assert!(joined.contains(target), "missing target {target:?} in:\n{joined}");
            assert!(joined.contains("No input will be written"));

            // Narrow render fits strictly within 24 cols
            let narrow = state.render_lines(12, 24);
            assert_eq!(narrow.len(), 12);
            for line in narrow.iter().map(|l| strip_ansi(l)) {
                assert!(line.chars().count() <= 24, "narrow overflow: {line:?}");
            }
        }

        // Navigate back to index 0 (r-ls) and Accept -> approved=true, ZERO writes to terminal!
        state.handle_key(&mut host, PluginKey::SelectNext);
        assert_eq!(state.queue().selected_index(), 0);
        state.handle_key(&mut host, PluginKey::Accept);
        assert!(host.written_chars.is_empty(), "Read accept MUST NOT write chars!");
        assert!(host.written_bytes.is_empty(), "Read accept MUST NOT write bytes!");
        let ls_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(ls_dec.id(), "r-ls");
        assert!(ls_dec.is_approved());
        assert_eq!(ls_dec.pane_id(), "");
        assert_eq!(ls_dec.approval_mode(), Some(ApprovalModeUsed::Manual));

        // Next item is r-lp -> Reject -> approved=false, ZERO writes!
        state.handle_key(&mut host, PluginKey::Reject);
        let lp_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(lp_dec.id(), "r-lp");
        assert!(!lp_dec.is_approved());
        assert!(host.written_chars.is_empty());

        // Accept remaining 3 items (r-lp-def, r-rp-full, r-rp-plug) -> all approved, ZERO writes!
        for expected_id in ["r-lp-def", "r-rp-full", "r-rp-plug"] {
            state.handle_key(&mut host, PluginKey::Accept);
            let dec: ApprovalDecision =
                serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
            assert_eq!(dec.id(), expected_id);
            assert!(dec.is_approved());
        }
        assert!(state.queue().is_empty());
        assert!(host.written_chars.is_empty());
        assert!(host.written_bytes.is_empty());

        // Idle view shows READ badge in Recent Decisions
        let idle = state
            .render_lines(18, 70)
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(idle.contains("READ"), "expected READ badge in:\n{idle}");

        // Expiry of Read request (timer sweep + already-expired incoming)
        let exp_read = json!({
            "kind": "read",
            "id": "r-exp",
            "action": "read_pane",
            "pane_id": "terminal_1",
            "expires_at_epoch_ms": 2_000
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-exp".into()),
            "yamcp",
            Some(&exp_read),
        );
        host.now_ms = Some(2_500);
        assert!(state.handle_timer(&mut host));
        let exp_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(exp_dec.id(), "r-exp");
        assert!(!exp_dec.is_approved());
        assert!(matches!(exp_dec, ApprovalDecision::Expired { .. }));
        assert!(exp_dec.reason().unwrap().contains("expired"));
        assert!(host.written_chars.is_empty());

        // Already-expired Read request rejected immediately
        let old_read = json!({
            "kind": "read",
            "id": "r-old",
            "action": "list_sessions",
            "expires_at_epoch_ms": 1_000
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-old".into()),
            "yamcp",
            Some(&old_read),
        );
        let old_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(old_dec.id(), "r-old");
        assert!(!old_dec.is_approved());
        assert!(host.written_chars.is_empty());

        // Auto-Approve ON: Read request immediately replies status=approved, mode=auto, ZERO writes!
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        assert!(state.approval_mode().is_auto());
        let auto_read = json!({
            "kind": "read",
            "id": "r-auto",
            "action": "read_pane",
            "pane_id": "terminal_1",
            "full": true
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-auto".into()),
            "yamcp",
            Some(&auto_read),
        );
        let auto_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(auto_dec.id(), "r-auto");
        assert!(auto_dec.is_approved());
        assert_eq!(auto_dec.approval_mode(), Some(ApprovalModeUsed::Auto));
        assert_eq!(auto_dec.pane_id(), "terminal_1");
        assert!(host.written_chars.is_empty(), "Auto-approved Read MUST NOT write chars!");
        assert!(host.written_bytes.is_empty(), "Auto-approved Read MUST NOT write bytes!");

        // Invalid read request (missing pane_id) still rejected cleanly in Auto-Approve mode
        let invalid_read = json!({
            "kind": "read",
            "id": "r-invalid",
            "action": "read_pane"
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-inv".into()),
            "yamcp",
            Some(&invalid_read),
        );
        let inv_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(inv_dec.id(), "r-invalid");
        assert!(!inv_dec.is_approved());
        assert!(inv_dec.reason().unwrap().contains("pane_id"));
    }

    #[test]
    fn session_read_grants_allow_scope_clear_and_write_isolation() {
        let mut state = PluginState::default();
        state.set_permission_status(PermissionStatus::Granted);
        let mut host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };

        // Empty queue: AllowForSession is a no-op; ClearSessionGrants reports none active
        assert!(state.handle_key(&mut host, PluginKey::AllowForSession));
        assert!(state.session_read_grants().is_empty());
        assert!(state.status_message().is_none());
        assert!(state.handle_key(&mut host, PluginKey::ClearSessionGrants));
        assert_eq!(state.status_message(), Some("No active session read grants"));

        // 1. Queue list_sessions, list_panes(work), and read_pane(work, terminal_0, full=false, ansi=false)
        let r_ls = json!({
            "kind": "read",
            "id": "r-ls-1",
            "action": "list_sessions"
        })
        .to_string();
        let r_lp = json!({
            "kind": "read",
            "id": "r-lp-1",
            "action": "list_panes",
            "session": "work"
        })
        .to_string();
        let r_rp = json!({
            "kind": "read",
            "id": "r-rp-1",
            "action": "read_pane",
            "session": "work",
            "pane_id": "terminal_0",
            "full": false,
            "ansi": false
        })
        .to_string();

        for (p, body) in [("p-ls-1", &r_ls), ("p-lp-1", &r_lp), ("p-rp-1", &r_rp)] {
            state.handle_incoming_pipe(
                &mut host,
                IncomingPipeSource::Cli(p.into()),
                "yamcp",
                Some(body),
            );
        }
        assert_eq!(state.queue().len(), 3);

        // Press 's' on each -> approves immediately, adds grant, ZERO terminal writes
        state.handle_key(&mut host, PluginKey::AllowForSession);
        assert_eq!(state.status_message(), Some("Allowed for session: list_sessions"));
        let dec_ls: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(dec_ls.id(), "r-ls-1");
        assert!(dec_ls.is_approved());
        assert_eq!(dec_ls.approval_mode(), Some(ApprovalModeUsed::Session));

        state.handle_key(&mut host, PluginKey::AllowForSession);
        assert_eq!(state.status_message(), Some("Allowed for session: list_panes (work)"));
        let dec_lp: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(dec_lp.id(), "r-lp-1");
        assert!(dec_lp.is_approved());

        state.handle_key(&mut host, PluginKey::AllowForSession);
        assert_eq!(
            state.status_message(),
            Some("Allowed for session: read_pane terminal_0 (work)")
        );
        let dec_rp: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(dec_rp.id(), "r-rp-1");
        assert!(dec_rp.is_approved());

        assert!(state.queue().is_empty());
        assert_eq!(state.session_read_grants().len(), 3);
        assert!(host.written_chars.is_empty());
        assert!(host.written_bytes.is_empty());

        // 2. Subsequent matching reads (including full=true & ansi=true variations) auto-approve
        // immediately WITHOUT queueing and WITHOUT calling block_cli_pipe_input!
        let blocked_before = host.blocked.len();
        let r_ls2 = json!({"kind": "read", "id": "r-ls-2", "action": "list_sessions"}).to_string();
        let r_lp2 = json!({"kind": "read", "id": "r-lp-2", "action": "list_panes", "session": "work"}).to_string();
        let r_rp2 = json!({
            "kind": "read",
            "id": "r-rp-2",
            "action": "read_pane",
            "session": "work",
            "pane_id": "terminal_0",
            "full": true,
            "ansi": true
        })
        .to_string();

        for (p, expected_id, body) in [
            ("p-ls-2", "r-ls-2", &r_ls2),
            ("p-lp-2", "r-lp-2", &r_lp2),
            ("p-rp-2", "r-rp-2", &r_rp2),
        ] {
            state.handle_incoming_pipe(
                &mut host,
                IncomingPipeSource::Cli(p.into()),
                "yamcp",
                Some(body),
            );
            let dec: ApprovalDecision =
                serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
            assert_eq!(dec.id(), expected_id);
            assert!(dec.is_approved());
            assert_eq!(dec.approval_mode(), Some(ApprovalModeUsed::Session));
        }
        assert!(state.queue().is_empty());
        assert_eq!(host.blocked.len(), blocked_before);
        assert!(host.written_chars.is_empty());
        assert!(host.written_bytes.is_empty());
        assert_eq!(state.queue().history()[0].outcome, DecisionOutcome::ApprovedSession);

        // 3. Non-matching reads MUST still prompt (different pane, plugin pane, different/missing session)
        let non_matching = [
            ("p-nm-1", json!({"kind":"read","id":"nm-1","action":"list_panes","session":"other"}).to_string()),
            ("p-nm-2", json!({"kind":"read","id":"nm-2","action":"list_panes"}).to_string()),
            ("p-nm-3", json!({"kind":"read","id":"nm-3","action":"read_pane","session":"work","pane_id":"terminal_1"}).to_string()),
            ("p-nm-4", json!({"kind":"read","id":"nm-4","action":"read_pane","session":"other","pane_id":"terminal_0"}).to_string()),
            ("p-nm-5", json!({"kind":"read","id":"nm-5","action":"read_pane","pane_id":"terminal_0"}).to_string()),
            ("p-nm-6", json!({"kind":"read","id":"nm-6","action":"read_pane","session":"work","pane_id":"plugin_0"}).to_string()),
        ];
        for (p, body) in &non_matching {
            state.handle_incoming_pipe(
                &mut host,
                IncomingPipeSource::Cli((*p).into()),
                "yamcp",
                Some(body),
            );
        }
        assert_eq!(state.queue().len(), non_matching.len());
        // Reject them all cleanly
        for _ in 0..non_matching.len() {
            state.handle_key(&mut host, PluginKey::Reject);
        }
        assert!(state.queue().is_empty());

        // 4. Write requests to terminal_0 are NEVER matched by read_pane grants,
        // and pressing 's' on Write (send_command or send_text) MUST NOT approve or grant!
        let w_cmd = req_json("w-cmd", "terminal_0", "echo danger", true);
        let w_txt = req_json("w-txt", "terminal_0", "raw text", false);
        state.handle_incoming_pipe(&mut host, IncomingPipeSource::Cli("pw-1".into()), "yamcp", Some(&w_cmd));
        state.handle_incoming_pipe(&mut host, IncomingPipeSource::Cli("pw-2".into()), "yamcp", Some(&w_txt));
        assert_eq!(state.queue().len(), 2);
        let outputs_before_write_s = host.outputs.len();

        state.handle_key(&mut host, PluginKey::AllowForSession);
        assert_eq!(
            state.status_message(),
            Some("Session grant is only available for read requests")
        );
        assert_eq!(state.queue().len(), 2);
        assert_eq!(host.outputs.len(), outputs_before_write_s);
        assert_eq!(state.session_read_grants().len(), 3);
        assert!(host.written_chars.is_empty());

        // Select send_text and press 's' -> also refused cleanly
        state.handle_key(&mut host, PluginKey::SelectNext);
        state.handle_key(&mut host, PluginKey::AllowForSession);
        assert_eq!(
            state.status_message(),
            Some("Session grant is only available for read requests")
        );
        assert_eq!(state.queue().len(), 2);
        assert_eq!(host.outputs.len(), outputs_before_write_s);
        assert!(host.written_chars.is_empty());

        // Reject both queued write requests
        state.handle_key(&mut host, PluginKey::Reject);
        state.handle_key(&mut host, PluginKey::Reject);
        assert!(state.queue().is_empty());

        // 5. Turning auto_approve ON and OFF leaves session_read_grants intact
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        assert!(state.approval_mode().is_auto());
        let r_auto_check = json!({"kind":"read","id":"r-auto-chk","action":"list_sessions"}).to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-auto-chk".into()),
            "yamcp",
            Some(&r_auto_check),
        );
        assert_eq!(state.queue().history()[0].outcome, DecisionOutcome::ApprovedAuto);

        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        assert!(!state.approval_mode().is_auto());
        assert_eq!(state.session_read_grants().len(), 3);

        // After turning auto-approve OFF, granted reads STILL auto-approve via session grant
        let r_after_auto = json!({
            "kind": "read",
            "id": "r-after-auto",
            "action": "read_pane",
            "session": "work",
            "pane_id": "terminal_0",
            "full": true
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-after-auto".into()),
            "yamcp",
            Some(&r_after_auto),
        );
        assert!(state.queue().is_empty());
        assert_eq!(state.queue().history()[0].outcome, DecisionOutcome::ApprovedSession);

        // 6. Pressing 'c' revokes all grants so subsequent matching reads prompt again
        state.handle_key(&mut host, PluginKey::ClearSessionGrants);
        assert_eq!(state.status_message(), Some("Cleared 3 session read grant(s)"));
        assert!(state.session_read_grants().is_empty());

        let r_after_clear = json!({
            "kind": "read",
            "id": "r-after-clear",
            "action": "read_pane",
            "session": "work",
            "pane_id": "terminal_0"
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-after-clear".into()),
            "yamcp",
            Some(&r_after_clear),
        );
        assert_eq!(state.queue().len(), 1);
    }

    #[test]
    fn session_read_grants_expiry_arming_and_queue_full_edge_cases() {
        // 1. Expired read selected when pressing 's' (caught by sweep_expired) -> NO grant, NO approval!
        let mut state = PluginState::new(QueueLimit::new(1).unwrap());
        let mut host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };
        let exp_read = json!({
            "kind": "read",
            "id": "r-exp-1",
            "action": "list_sessions",
            "expires_at_epoch_ms": 2_000
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-exp-1".into()),
            "yamcp",
            Some(&exp_read),
        );
        host.now_ms = Some(2_500);
        state.handle_key(&mut host, PluginKey::AllowForSession);
        assert!(state.session_read_grants().is_empty());
        assert!(state.queue().is_empty());
        let dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(dec.id(), "r-exp-1");
        assert!(!dec.is_approved());
        assert!(dec.reason().unwrap().contains("expired"));

        // 2. Post-sweep clock race on 's' (sweep sees 1_999, post-take check sees 2_000) -> NO grant, NO approval!
        host.now_ms = Some(1_000);
        let race_read = json!({
            "kind": "read",
            "id": "r-race",
            "action": "read_pane",
            "pane_id": "terminal_0",
            "expires_at_epoch_ms": 2_000
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-race".into()),
            "yamcp",
            Some(&race_read),
        );
        *host.clock_sequence.borrow_mut() = VecDeque::from([Some(1_999), Some(2_000)]);
        state.handle_key(&mut host, PluginKey::AllowForSession);
        assert!(state.session_read_grants().is_empty());
        assert!(state.status_message().unwrap().contains("Expired r-race"));
        let race_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert!(!race_dec.is_approved());

        // 3. Pressing 's' while ManualAutoArmed disarms AND grants/approves
        host.now_ms = Some(1_000);
        let arm_read = json!({
            "kind": "read",
            "id": "r-arm",
            "action": "list_sessions"
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-arm".into()),
            "yamcp",
            Some(&arm_read),
        );
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        assert!(state.is_auto_approve_armed());
        state.handle_key(&mut host, PluginKey::AllowForSession);
        assert!(!state.is_auto_approve_armed());
        assert_eq!(state.session_read_grants().len(), 1);
        assert!(state.queue().is_empty());

        // 4. Already-expired incoming read that matches an active grant is STILL rejected as Expired!
        let old_matching = json!({
            "kind": "read",
            "id": "r-old-match",
            "action": "list_sessions",
            "expires_at_epoch_ms": 500
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-old-match".into()),
            "yamcp",
            Some(&old_matching),
        );
        let old_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(old_dec.id(), "r-old-match");
        assert!(!old_dec.is_approved());

        // 5. Queue at limit (1/1 occupied by a Write): matching incoming read still succeeds immediately!
        let fill_write = req_json("w-full", "terminal_0", "ls", true);
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-wfull".into()),
            "yamcp",
            Some(&fill_write),
        );
        assert_eq!(state.queue().len(), 1);
        let match_when_full = json!({
            "kind": "read",
            "id": "r-when-full",
            "action": "list_sessions"
        })
        .to_string();
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-when-full".into()),
            "yamcp",
            Some(&match_when_full),
        );
        let full_dec: ApprovalDecision =
            serde_json::from_str(host.outputs.last().unwrap().1.trim()).unwrap();
        assert_eq!(full_dec.id(), "r-when-full");
        assert!(full_dec.is_approved());
        assert_eq!(state.queue().len(), 1); // write still queued

        // 6. Pressing 'c' while ManualAutoArmed disarms AND clears grants
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        assert!(state.is_auto_approve_armed());
        state.handle_key(&mut host, PluginKey::ClearSessionGrants);
        assert!(!state.is_auto_approve_armed());
        assert!(state.session_read_grants().is_empty());
    }

    #[test]
    fn header_and_footer_render_session_grants_and_read_choices_matrix() {
        let mut host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };

        let read_req = json!({
            "kind": "read",
            "id": "r-ui",
            "action": "read_pane",
            "pane_id": "terminal_0"
        })
        .to_string();
        let write_req = req_json("w-ui", "terminal_0", "ls -la", true);

        let widths = [20, 24, 30, 38, 42, 46, 51, 55, 65, 85, 100];

        // Exhaustive Cartesian product across (queue state x grant presence x permission x policy x width)
        for scenario in ["empty", "write", "read"] {
            for with_grants in [false, true] {
                let mut state = PluginState::default();
                if with_grants {
                    state.session_read_grants.insert(ReadGrant::ListSessions);
                    state.session_read_grants.insert(ReadGrant::ReadPane {
                        session: None,
                        pane_id: AnyPaneId::Terminal(TerminalPaneId::new(1)),
                    });
                }
                match scenario {
                    "write" => {
                        state.handle_incoming_pipe(
                            &mut host,
                            IncomingPipeSource::Cli("p-w".into()),
                            "yamcp",
                            Some(&write_req),
                        );
                    }
                    "read" => {
                        state.handle_incoming_pipe(
                            &mut host,
                            IncomingPipeSource::Cli("p-r".into()),
                            "yamcp",
                            Some(&read_req),
                        );
                    }
                    _ => {}
                }

                for perm in [
                    PermissionStatus::Pending,
                    PermissionStatus::Granted,
                    PermissionStatus::Denied,
                ] {
                    state.set_permission_status(perm);
                    for policy in [
                        ApprovalPolicy::Manual,
                        ApprovalPolicy::ManualAutoArmed,
                        ApprovalPolicy::Auto,
                    ] {
                        state.policy = policy;
                        for &w in &widths {
                            let header = strip_ansi(&state.format_header(w));
                            assert!(
                                header.chars().count() <= w,
                                "header overflow ({scenario}, grants={with_grants}, {perm:?}, {policy:?}, w={w}): {header:?}"
                            );
                            let footer = strip_ansi(&state.format_footer(w));
                            assert!(
                                footer.chars().count() <= w,
                                "footer overflow ({scenario}, grants={with_grants}, {perm:?}, {policy:?}, w={w}): {footer:?}"
                            );

                            // Header grant badge checks
                            if with_grants {
                                if w >= 51 {
                                    assert!(
                                        header.contains("Grants:2"),
                                        "expected Grants:2 at w={w}: {header:?}"
                                    );
                                } else if w >= 24 {
                                    assert!(
                                        header.contains("G:2") || header.contains("Grants:2"),
                                        "expected G:2/Grants:2 at w={w}: {header:?}"
                                    );
                                }
                            } else {
                                assert!(!header.contains("Grants:"), "unexpected Grants: {header:?}");
                                assert!(!header.contains("G:"), "unexpected G: {header:?}");
                            }

                            // Footer contextual choice checks
                            if scenario == "read" {
                                if w >= 30 {
                                    assert!(
                                        footer.contains("[s] Session"),
                                        "expected '[s] Session' on Read at w={w} ({policy:?}): {footer:?}"
                                    );
                                }
                                if w >= 85 {
                                    assert!(footer.contains("[y/Enter] Once"), "{footer:?}");
                                    assert!(footer.contains("[n/d/Esc] Reject"), "{footer:?}");
                                    if with_grants {
                                        assert!(footer.contains("[c] Clear grants"), "{footer:?}");
                                    } else {
                                        assert!(!footer.contains("[c] Clear grants"), "{footer:?}");
                                    }
                                }
                            } else {
                                assert!(
                                    !footer.contains("[s] Session"),
                                    "must NOT show '[s] Session' on {scenario}: {footer:?}"
                                );
                                if with_grants && w >= 85 {
                                    assert!(footer.contains("[c] Clear grants"), "{footer:?}");
                                }
                            }
                        }
                    }
                }
            }
        }

        // Full render_lines idle view shows SESS badge and Grants:1 strictly within rows x cols
        let mut idle_state = PluginState::default();
        idle_state.set_permission_status(PermissionStatus::Granted);
        idle_state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-idle".into()),
            "yamcp",
            Some(&read_req),
        );
        idle_state.handle_key(&mut host, PluginKey::AllowForSession);
        for (rows, cols) in [(18, 70), (12, 30)] {
            let rendered = idle_state.render_lines(rows, cols);
            assert_eq!(rendered.len(), rows);
            let plain_lines: Vec<String> = rendered.iter().map(|l| strip_ansi(l)).collect();
            for line in &plain_lines {
                assert!(line.chars().count() <= cols, "line overflow {cols}: {line:?}");
            }
            let joined = plain_lines.join("\n");
            assert!(joined.contains("SESS"), "expected SESS badge in:\n{joined}");
            assert!(
                joined.contains("Grants:1") || joined.contains("G:1"),
                "expected grant badge in:\n{joined}"
            );
        }
    }

    #[test]
    fn write_render_shows_post_action_capture_indicator_across_modes_and_widths() {
        let mut host = FakeHost {
            now_ms: Some(1_000),
            ..Default::default()
        };

        // Direct exhaustive width matrix for format_write_action_line
        let captures = [
            PostActionCapture::Disabled,
            PostActionCapture::AfterDelay {
                delay_ms: CaptureDelayMs::new(250).unwrap(),
            },
            PostActionCapture::AfterDelay {
                delay_ms: CaptureDelayMs::new(5_000).unwrap(),
            },
        ];
        for mode in [SendMode::Command, SendMode::Text] {
            for capture in captures {
                for width in [11, 16, 20, 24, 26, 36, 45, 60, 80] {
                    let line = strip_ansi(&format_write_action_line(mode, capture, width));
                    assert!(
                        line.chars().count() <= width,
                        "action line overflow ({mode:?}, {capture:?}, w={width}): {line:?}"
                    );
                    match capture {
                        PostActionCapture::Disabled => {
                            assert!(
                                !line.contains("+ read") && !line.contains("+read"),
                                "Disabled must not show post-read indicator ({mode:?}, w={width}): {line:?}"
                            );
                            if width >= 20 {
                                assert!(
                                    !line.contains("..."),
                                    "Disabled must not truncate at w={width} ({mode:?}): {line:?}"
                                );
                            }
                            if width >= 29 {
                                let exp_mode = match mode {
                                    SendMode::Command => "cmd (+Enter)",
                                    SendMode::Text => "send_text (no Enter)",
                                };
                                assert!(line.contains(exp_mode), "w={width}: {line:?}");
                            }
                        }
                        PostActionCapture::AfterDelay { delay_ms } => {
                            let ms = delay_ms.get();
                            assert!(
                                line.contains("+read") || line.contains("+ read"),
                                "AfterDelay must keep +read visible even at narrow w={width} ({mode:?}, {ms}ms): {line:?}"
                            );
                            if width >= 20 {
                                assert!(
                                    line.contains(&format!("{ms}ms")),
                                    "AfterDelay must show delay '{ms}ms' at w={width} ({mode:?}): {line:?}"
                                );
                                assert!(
                                    !line.contains("..."),
                                    "AfterDelay must not truncate at w={width} ({mode:?}, {ms}ms): {line:?}"
                                );
                            }
                            if width >= 60 {
                                let expected = format!("+ read screen after {ms}ms");
                                assert!(
                                    line.contains(&expected),
                                    "expected {expected:?} in {line:?}"
                                );
                            }
                        }
                    }
                }
            }
        }

        // Full render_lines integration: AfterDelay vs Disabled queued write requests
        let mut state = PluginState::default();
        state.set_permission_status(PermissionStatus::Granted);
        let with_capture = json!({
            "id": "w-cap",
            "pane_id": "terminal_1",
            "text": "cargo test",
            "press_enter": true,
            "capture_after": {"mode": "after_delay", "delay_ms": 250}
        })
        .to_string();
        let without_capture = json!({
            "id": "w-nocap",
            "pane_id": "terminal_1",
            "text": "partial",
            "press_enter": false,
            "capture_after": {"mode": "disabled"}
        })
        .to_string();

        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-cap".into()),
            "yamcp",
            Some(&with_capture),
        );
        state.handle_incoming_pipe(
            &mut host,
            IncomingPipeSource::Cli("p-nocap".into()),
            "yamcp",
            Some(&without_capture),
        );

        let view_cap = state
            .render_lines(18, 80)
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            view_cap.contains("cmd (+Enter) + read screen after 250ms"),
            "expected post-read indicator in:\n{view_cap}"
        );

        // Narrow render still shows compact +read indicator without overflow
        let narrow_cap = state.render_lines(18, 28);
        for line in narrow_cap.iter().map(|l| strip_ansi(l)) {
            assert!(line.chars().count() <= 28, "overflow: {line:?}");
        }
        let narrow_joined = narrow_cap
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            narrow_joined.contains("+read 250ms") || narrow_joined.contains("+ read (250ms)"),
            "expected compact post-read indicator in:\n{narrow_joined}"
        );

        // Switch to Disabled item -> no post-read indicator shown
        state.handle_key(&mut host, PluginKey::SelectNext);
        let view_nocap = state
            .render_lines(18, 80)
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(view_nocap.contains("send_text (no Enter)"));
        assert!(
            !view_nocap.contains("+ read"),
            "Disabled write must omit post-read indicator:\n{view_nocap}"
        );
    }

    #[test]
    fn format_write_action_line_width_sweep_invariants_20_to_120() {
        let captures = [
            PostActionCapture::Disabled,
            PostActionCapture::AfterDelay {
                delay_ms: CaptureDelayMs::new(1).unwrap(),
            },
            PostActionCapture::AfterDelay {
                delay_ms: CaptureDelayMs::new(250).unwrap(),
            },
            PostActionCapture::AfterDelay {
                delay_ms: CaptureDelayMs::new(5_000).unwrap(),
            },
        ];

        for mode in [SendMode::Command, SendMode::Text] {
            for capture in captures {
                for width in 20..=120 {
                    let rendered = strip_ansi(&format_write_action_line(mode, capture, width));
                    let visible_len = rendered.chars().count();
                    assert!(
                        visible_len <= width,
                        "overflow at w={width} ({mode:?}, {capture:?}): len={visible_len}, line={rendered:?}"
                    );
                    assert!(
                        !rendered.contains("..."),
                        "unexpected ellipsis truncation at w={width} ({mode:?}, {capture:?}): {rendered:?}"
                    );

                    match capture {
                        PostActionCapture::Disabled => {
                            assert!(
                                !rendered.contains("+read") && !rendered.contains("+ read"),
                                "Disabled must never show +read at w={width} ({mode:?}): {rendered:?}"
                            );
                        }
                        PostActionCapture::AfterDelay { delay_ms } => {
                            let ms_label = format!("{}ms", delay_ms.get());
                            assert!(
                                rendered.contains("+read") || rendered.contains("+ read"),
                                "AfterDelay must always show +read at w={width} ({mode:?}, {ms_label}): {rendered:?}"
                            );
                            assert!(
                                rendered.contains(&ms_label),
                                "AfterDelay must always show '{ms_label}' at w={width} ({mode:?}): {rendered:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    fn plugin_with(pairs: &[(&str, &str)]) -> PluginState {
        let mut state = PluginState::default();
        let cfg: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        state.load_config(&cfg);
        state
    }

    fn write_req_json(id: &str, expires_at: u64) -> String {
        json!({
            "id": id,
            "pane_id": "terminal_1",
            "text": "echo hi",
            "press_enter": true,
            "expires_at_epoch_ms": expires_at
        })
        .to_string()
    }

    fn pipe_json(state: &mut PluginState, host: &mut FakeHost, pipe_id: &str, body: Option<&str>) -> bool {
        state.handle_incoming_pipe(host, IncomingPipeSource::Cli(pipe_id.into()), "yamcp", body)
    }

    #[test]
    fn popup_mode_and_notify_exhaustive_matrix_and_key_guards() {
        for popup in [PopupMode::Disabled, PopupMode::OnRequest, PopupMode::OnRequestAutoHide] {
            for notify in [NotifyMode::Off, NotifyMode::Bell] {
                for auto_on in [false, true] {
                    let mut pairs = vec![("popup_mode", popup.as_str()), ("notify", notify.as_str())];
                    if auto_on {
                        pairs.push(("auto_approve", "true"));
                    }
                    let mut state = plugin_with(&pairs);
                    assert_eq!((state.popup_mode(), state.notify_mode()), (popup, notify));

                    let mut host = FakeHost { now_ms: Some(1_000), ..FakeHost::default() };
                    let req = write_req_json("m-1", 10_000);
                    pipe_json(&mut state, &mut host, "p1", Some(&req));

                    if auto_on {
                        assert!(host.show_self_calls.is_empty());
                        assert!(!state.take_pending_bell());
                        assert_eq!(host.hide_self_calls, 0);
                        continue;
                    }

                    assert_eq!(host.show_self_calls, if popup.shows_on_request() { vec![true] } else { vec![] });
                    assert_eq!(state.take_pending_bell(), notify.rings_bell());
                    assert!(!state.take_pending_bell());

                    // Dismiss 'q' while pending must NOT hide
                    assert_eq!(state.handle_key(&mut host, PluginKey::Dismiss), popup.allows_manual_hide());
                    assert_eq!(host.hide_self_calls, 0);

                    // Approve sole item -> auto-hide ONLY in OnRequestAutoHide
                    state.handle_key(&mut host, PluginKey::Accept);
                    assert_eq!(host.hide_self_calls, usize::from(popup.auto_hides_when_empty()));

                    // Idle 'q' and 'Esc' hide in OnRequest / OnRequestAutoHide only
                    let prev = host.hide_self_calls;
                    assert_eq!(state.handle_key(&mut host, PluginKey::Dismiss), popup.allows_manual_hide());
                    assert_eq!(host.hide_self_calls, prev + usize::from(popup.allows_manual_hide()));
                    let prev2 = host.hide_self_calls;
                    state.handle_key(&mut host, PluginKey::CancelOrReject);
                    assert_eq!(host.hide_self_calls, prev2 + usize::from(popup.allows_manual_hide()));
                }
            }
        }
    }

    #[test]
    fn popup_config_errors_and_auto_hide_edge_cases() {
        let state = plugin_with(&[("popup_mode", "bogus"), ("notify", "toast")]);
        assert_eq!((state.popup_mode(), state.notify_mode()), (PopupMode::Disabled, NotifyMode::Off));
        assert!(state.status_message().unwrap().contains("Invalid popup_mode"));
        let state2 = plugin_with(&[("notify", "toast")]);
        assert_eq!(state2.notify_mode(), NotifyMode::Off);
        assert!(state2.status_message().unwrap().contains("Invalid notify mode"));

        let mut popup_state = plugin_with(&[("popup_mode", "on_request_auto_hide")]);
        let mut host = FakeHost { now_ms: Some(1_000), ..FakeHost::default() };

        // Expiry while armed must NOT auto-hide; Esc disarms without hiding
        pipe_json(&mut popup_state, &mut host, "pt1", Some(&write_req_json("t-1", 5_000)));
        assert_eq!(host.show_self_calls, vec![true]);
        popup_state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        assert!(popup_state.is_auto_approve_armed());
        host.now_ms = Some(6_000);
        assert!(popup_state.handle_timer(&mut host));
        assert_eq!(host.hide_self_calls, 0);
        popup_state.handle_key(&mut host, PluginKey::CancelOrReject);
        assert!(!popup_state.is_auto_approve_armed());
        assert_eq!(host.hide_self_calls, 0);

        // Partial expiry (timer + ping) keeps pane open; full expiry hides; empty timer is no-op
        let (req_short, req_long) = (write_req_json("t-short", 2_000), write_req_json("t-long", 20_000));
        host.now_ms = Some(1_000);
        pipe_json(&mut popup_state, &mut host, "ps", Some(&req_short));
        pipe_json(&mut popup_state, &mut host, "pl", Some(&req_long));
        host.now_ms = Some(3_000);
        assert!(popup_state.handle_timer(&mut host));
        assert_eq!((popup_state.queue().len(), host.hide_self_calls), (1, 0));
        host.now_ms = Some(21_000);
        assert!(popup_state.handle_timer(&mut host));
        assert_eq!(host.hide_self_calls, 1);
        host.hide_self_calls = 0;
        assert!(!popup_state.handle_timer(&mut host));
        assert_eq!(host.hide_self_calls, 0);

        host.now_ms = Some(1_000);
        pipe_json(&mut popup_state, &mut host, "pp-s", Some(&req_short));
        pipe_json(&mut popup_state, &mut host, "pp-l", Some(&req_long));
        host.now_ms = Some(3_000);
        assert!(pipe_json(&mut popup_state, &mut host, "p-ping-partial", Some(r#"{"kind":"ping","id":"p-partial"}"#)));
        assert_eq!((popup_state.queue().len(), host.hide_self_calls), (1, 0));
        host.now_ms = Some(21_000);
        assert!(pipe_json(&mut popup_state, &mut host, "p-ping2", Some(r#"{"kind":"ping","id":"p2"}"#)));
        assert_eq!(host.hide_self_calls, 1);

        // New request right after an older item expired must NOT call hide_self before show_self
        host.hide_self_calls = 0;
        host.show_self_calls.clear();
        host.now_ms = Some(1_000);
        pipe_json(&mut popup_state, &mut host, "p-old", Some(&write_req_json("old-1", 2_000)));
        host.now_ms = Some(3_000);
        pipe_json(&mut popup_state, &mut host, "p-new", Some(&write_req_json("new-1", 10_000)));
        assert_eq!((host.hide_self_calls, host.show_self_calls.len()), (0, 2));

        // Reject & session-allow emptying the queue both auto-hide
        popup_state.handle_key(&mut host, PluginKey::Reject);
        assert_eq!(host.hide_self_calls, 1);
        let r_req = json!({"kind": "read", "id": "r-hide", "action": "list_sessions", "expires_at_epoch_ms": 10_000}).to_string();
        pipe_json(&mut popup_state, &mut host, "p-read", Some(&r_req));
        popup_state.handle_key(&mut host, PluginKey::AllowForSession);
        assert_eq!(host.hide_self_calls, 2);
    }

    #[test]
    fn ping_pipe_responds_with_metadata_without_side_effects() {
        let mut state = plugin_with(&[
            ("pipe_name", "custom"),
            ("popup_mode", "on_request_auto_hide"),
            ("notify", "bell"),
        ]);
        state.set_permission_status(PermissionStatus::Granted);
        let mut host = FakeHost { now_ms: Some(1_000), ..FakeHost::default() };
        let ping_json = r#"{"kind":"ping","id":"doctor-ping"}"#;

        assert!(!state.handle_incoming_pipe(&mut host, IncomingPipeSource::Cli("p-ping".into()), "custom", Some(ping_json)));
        assert!(state.queue().is_empty() && state.queue().history().is_empty());
        assert!(host.show_self_calls.is_empty() && host.hide_self_calls == 0 && !state.take_pending_bell());
        assert_eq!(host.unblocked, vec!["p-ping".to_string()]);
        let pong: PingResponse = serde_json::from_str(host.outputs[0].1.trim()).unwrap();
        assert_eq!(
            (pong.status.as_str(), pong.id.as_str(), pong.pipe_name.as_str(), pong.permission_status.as_str(), pong.popup_mode.as_str(), pong.notify_mode.as_str(), pong.approval_mode.as_str(), pong.version.as_str()),
            ("pong", "doctor-ping", "custom", "granted", "on_request_auto_hide", "bell", "manual", env!("CARGO_PKG_VERSION"))
        );

        // Sanitized/bounded fallback id + ManualAutoArmed & Auto approval modes
        let nasty_ping = json!({"kind": "ping", "id": format!("{}\u{202E}\x1b[31m", "z".repeat(80))}).to_string();
        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        state.handle_incoming_pipe(&mut host, IncomingPipeSource::Cli("p-armed".into()), "custom", Some(&nasty_ping));
        let pong_armed: PingResponse = serde_json::from_str(host.outputs[1].1.trim()).unwrap();
        assert_eq!(pong_armed.approval_mode, "manual");
        assert!(pong_armed.id.contains("...") && !pong_armed.id.contains(['\x1b', '\u{202E}']) && pong_armed.id.chars().count() <= 64);

        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
        state.handle_incoming_pipe(&mut host, IncomingPipeSource::Cli("p-auto".into()), "custom", Some(ping_json));
        let pong_auto: PingResponse = serde_json::from_str(host.outputs[2].1.trim()).unwrap();
        assert_eq!(pong_auto.approval_mode, "auto");
    }

    #[test]
    fn disarm_on_dismiss_or_other_rerenders_eof_partial_expiry_and_bell_cleared() {
        for popup in [PopupMode::Disabled, PopupMode::OnRequest, PopupMode::OnRequestAutoHide] {
            for key in [PluginKey::Dismiss, PluginKey::Other] {
                let mut state = plugin_with(&[("popup_mode", popup.as_str())]);
                let mut host = FakeHost::default();
                state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
                assert!(state.handle_key(&mut host, key));
                assert!(!state.is_auto_approve_armed());
                assert!(!state.status_message().unwrap_or("").contains("Press 'a' again"));
            }
        }

        let mut action_state = PluginState::default();
        let mut ahost = FakeHost::default();
        action_state.handle_key(&mut ahost, PluginKey::ToggleAutoApprove);
        assert!(action_state.handle_key(&mut ahost, PluginKey::ClearHistory));
        assert!(!action_state.is_auto_approve_armed());
        assert_eq!(action_state.status_message(), Some("Cleared recent history"));

        // EOF dedup: partial expiry re-renders without hiding; full expiry hides
        let mut state = plugin_with(&[("popup_mode", "on_request_auto_hide"), ("notify", "bell")]);
        let mut host = FakeHost { now_ms: Some(1_000), ..FakeHost::default() };
        let (short_req, long_req) = (write_req_json("e-short", 2_000), write_req_json("e-long", 20_000));
        pipe_json(&mut state, &mut host, "ps", Some(&short_req));
        pipe_json(&mut state, &mut host, "pl", Some(&long_req));
        host.now_ms = Some(3_000);
        assert!(pipe_json(&mut state, &mut host, "pl", None));
        assert_eq!((state.queue().len(), host.hide_self_calls), (1, 0));
        host.now_ms = Some(21_000);
        assert!(pipe_json(&mut state, &mut host, "pl", None));
        assert!(state.queue().is_empty() && host.hide_self_calls == 1);

        // BellState cleared when queue empties before render() via timer (armed), accept, or reject
        let mut bell = plugin_with(&[("notify", "bell")]);
        let mut bhost = FakeHost { now_ms: Some(1_000), ..FakeHost::default() };
        pipe_json(&mut bell, &mut bhost, "b1", Some(&short_req));
        bell.handle_key(&mut bhost, PluginKey::ToggleAutoApprove);
        bhost.now_ms = Some(3_000);
        assert!(bell.handle_timer(&mut bhost));
        assert!(!bell.take_pending_bell());

        bhost.now_ms = Some(1_000);
        pipe_json(&mut bell, &mut bhost, "b2", Some(&long_req));
        bell.handle_key(&mut bhost, PluginKey::Accept);
        assert!(!bell.take_pending_bell());
        pipe_json(&mut bell, &mut bhost, "b3", Some(&long_req));
        bell.handle_key(&mut bhost, PluginKey::Reject);
        assert!(!bell.take_pending_bell());
    }

    #[test]
    fn footer_hide_hint_fits_widths_20_to_120() {
        let mut host = FakeHost { now_ms: Some(1_000), ..FakeHost::default() };
        for popup in [PopupMode::Disabled, PopupMode::OnRequest, PopupMode::OnRequestAutoHide] {
            for policy in [ApprovalPolicy::Manual, ApprovalPolicy::ManualAutoArmed, ApprovalPolicy::Auto] {
                for has_grant in [false, true] {
                    let mut pairs = vec![("popup_mode", popup.as_str())];
                    if policy.is_auto() {
                        pairs.push(("auto_approve", "true"));
                    }
                    let mut state = plugin_with(&pairs);
                    if policy.is_armed() {
                        state.handle_key(&mut host, PluginKey::ToggleAutoApprove);
                    }
                    if has_grant {
                        state.session_read_grants.insert(ReadGrant::ListSessions);
                    }
                    for width in 20..=120 {
                        let rendered = strip_ansi(&state.format_footer(width));
                        assert!(rendered.chars().count() <= width, "overflow w={width}: {rendered:?}");
                        if width >= 80 {
                            assert_eq!(rendered.contains("[q] Hide"), popup.allows_manual_hide());
                            if has_grant {
                                assert!(rendered.contains("[c] Clear grants"));
                            }
                        }
                    }
                }
            }
        }

        let mut state = plugin_with(&[("popup_mode", "on_request_auto_hide")]);
        pipe_json(&mut state, &mut host, "p-fw", Some(&write_req_json("fw-1", 10_000)));
        assert!(!strip_ansi(&state.format_footer(100)).contains("[q] Hide"));
    }
}
