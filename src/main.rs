#![forbid(unsafe_code)]

//! Thin Zellij `0.45.1` WASM plugin adapter (`zellij-yamcp.wasm`).
//!
//! All state-machine, validation, sanitization, formatting, and rendering logic
//! lives in the shared `zellij_yamcp` library so it can be unit-tested on
//! native hosts with full branch and MC/D coverage.

#[cfg(target_arch = "wasm32")]
use std::collections::BTreeMap;
#[cfg(target_arch = "wasm32")]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(target_arch = "wasm32")]
use zellij_yamcp::plugin::{
    IncomingPipeSource, PermissionStatus as PluginPermissionStatus, PluginHost, PluginKey,
    PluginState,
};
#[cfg(target_arch = "wasm32")]
use zellij_yamcp::protocol::TerminalPaneId;
#[cfg(target_arch = "wasm32")]
use zellij_tile::prelude::*;

#[cfg(target_arch = "wasm32")]
struct WasmHost;

#[cfg(target_arch = "wasm32")]
impl PluginHost for WasmHost {
    fn now_epoch_ms(&self) -> Option<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
    }

    fn cli_pipe_output(&mut self, pipe_id: &str, text: &str) {
        cli_pipe_output(pipe_id, text);
    }

    fn block_cli_pipe_input(&mut self, pipe_id: &str) {
        block_cli_pipe_input(pipe_id);
    }

    fn unblock_cli_pipe_input(&mut self, pipe_id: &str) {
        unblock_cli_pipe_input(pipe_id);
    }

    fn write_chars_to_terminal(&mut self, pane_id: TerminalPaneId, chars: &str) {
        write_chars_to_pane_id(chars, PaneId::Terminal(pane_id.id()));
    }

    fn write_bytes_to_terminal(&mut self, pane_id: TerminalPaneId, bytes: &[u8]) {
        write_to_pane_id(bytes.to_vec(), PaneId::Terminal(pane_id.id()));
    }

    fn set_timeout(&mut self, secs: f64) {
        set_timeout(secs);
    }

    fn show_self(&mut self, should_float_if_hidden: bool) {
        show_self(should_float_if_hidden);
    }

    fn hide_self(&mut self) {
        hide_self();
    }
}

#[cfg(target_arch = "wasm32")]
#[derive(Default)]
struct ZellijApprovalPlugin {
    state: PluginState,
}

#[cfg(target_arch = "wasm32")]
register_plugin!(ZellijApprovalPlugin);

#[cfg(target_arch = "wasm32")]
fn map_bare_key(key: BareKey) -> PluginKey {
    #[allow(clippy::wildcard_enum_match_arm)] // external zellij_tile enum with many variants
    match key {
        BareKey::Char('y') | BareKey::Enter => PluginKey::Accept,
        BareKey::Char('s') => PluginKey::AllowForSession,
        BareKey::Char('n') | BareKey::Char('d') => PluginKey::Reject,
        BareKey::Esc => PluginKey::CancelOrReject,
        BareKey::Char('j') | BareKey::Down => PluginKey::SelectNext,
        BareKey::Char('k') | BareKey::Up => PluginKey::SelectPrev,
        BareKey::Char(']') | BareKey::PageDown => PluginKey::ScrollDown,
        BareKey::Char('[') | BareKey::PageUp => PluginKey::ScrollUp,
        BareKey::Char('a') => PluginKey::ToggleAutoApprove,
        BareKey::Char('c') => PluginKey::ClearSessionGrants,
        BareKey::Char('r') => PluginKey::ClearHistory,
        BareKey::Char('q') => PluginKey::Dismiss,
        _ => PluginKey::Other,
    }
}

#[cfg(target_arch = "wasm32")]
fn map_pipe_source(source: PipeSource) -> IncomingPipeSource {
    match source {
        PipeSource::Cli(pipe_id) => IncomingPipeSource::Cli(pipe_id),
        PipeSource::Plugin(id) => IncomingPipeSource::Plugin(id),
        PipeSource::Keybind => IncomingPipeSource::Keybind,
    }
}

#[cfg(target_arch = "wasm32")]
impl ZellijPlugin for ZellijApprovalPlugin {
    fn load(&mut self, configuration: BTreeMap<String, String>) {
        self.state.load_config(&configuration);

        request_permission(&[
            PermissionType::ReadApplicationState,
            PermissionType::WriteToStdin,
            PermissionType::ReadCliPipes,
        ]);

        subscribe(&[
            EventType::Key,
            EventType::PaneUpdate,
            EventType::PermissionRequestResult,
            EventType::Timer,
        ]);
    }

    fn update(&mut self, event: Event) -> bool {
        let mut host = WasmHost;
        #[allow(clippy::wildcard_enum_match_arm)] // external zellij_tile enum with many variants
        match event {
            Event::PermissionRequestResult(status) => {
                let mapped = match status {
                    PermissionStatus::Granted => PluginPermissionStatus::Granted,
                    PermissionStatus::Denied => PluginPermissionStatus::Denied,
                };
                self.state.set_permission_status(mapped);
                true
            }
            Event::PaneUpdate(manifest) => {
                let entries = manifest.panes.values().flat_map(|panes| {
                    panes.iter().map(|pane| {
                        let key = if pane.is_plugin {
                            format!("plugin_{}", pane.id)
                        } else {
                            format!("terminal_{}", pane.id)
                        };
                        (key, pane.title.clone())
                    })
                });
                self.state.update_pane_titles(entries);
                true
            }
            Event::Timer(_) => self.state.handle_timer(&mut host),
            Event::Key(key) if key.has_no_modifiers() => {
                self.state.handle_key(&mut host, map_bare_key(key.bare_key))
            }
            _ => false,
        }
    }

    fn pipe(&mut self, pipe_message: PipeMessage) -> bool {
        let mut host = WasmHost;
        let source = map_pipe_source(pipe_message.source);
        self.state.handle_incoming_pipe(
            &mut host,
            source,
            &pipe_message.name,
            pipe_message.payload.as_deref(),
        )
    }

    fn render(&mut self, rows: usize, cols: usize) {
        // Emit terminal bell (BEL) only inside `render()` so stdout is never
        // corrupted during protobuf host IPC in `load()`, `update()`, or `pipe()`.
        if self.state.take_pending_bell() {
            print!("\x07");
        }
        let lines = self.state.render_lines(rows, cols);
        let total = lines.len();
        for (i, line) in lines.into_iter().enumerate() {
            if i + 1 < total {
                println!("{line}");
            } else {
                print!("{line}");
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    eprintln!(
        "zellij-yamcp is a Zellij WASM plugin. Build it with:\n  cargo build --offline --target wasm32-wasip1 --release --bin zellij-yamcp"
    );
}
