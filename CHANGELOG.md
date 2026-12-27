# Changelog

All notable changes to `zellij-yamcp` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **On-demand `load_plugins` popup (`popup_mode`)**: Extended `PluginHost` / `WasmHost` with `show_self(true)` and `hide_self()` (no extra permissions required) and added `PopupMode` (`disabled` | `on_request` | `on_request_auto_hide`) plus idle dismiss via `q` / `Esc`.
- **Terminal bell alert (`notify`)**: Added `NotifyMode` (`off` | `bell`, default `off`) emitting BEL (`\x07`) inside `render()` when a request enters manual review.
- **Zellij `plugins {}` alias support**: Added `PluginTarget` (`Url` vs `Alias`) and shared `build_pipe_args`; bare aliases (e.g. `ZELLIJ_PLUGIN_URL=yamcp`) omit auto-injected `--plugin-configuration` to prevent duplicate panes when alias blocks configure `popup_mode`/`notify`.
- **Self-diagnostic CLI (`--check` / `doctor`)**: Added `src/doctor.rs` and `WireApprovalRequest::Ping` / `PingResponse` to verify Zellij version compatibility (`>= 0.44.0`), session routing, plugin file/symlink mismatches, audit log config, and a live pipe health probe.
- **Multi-session `list_sessions` routing**: Added optional `session` parameter on `list_sessions`, `ZELLIJ_APPROVAL_SESSION` env var, and automatic fallback to an active `"main"` session when multiple sessions exist.

### Fixed
- Detected Zellij `0.46.x` exit-`0` ambiguous multi-session responses (diagnostic `stderr` across `pipe`, `list-panes`, `dump-screen`, and post-action captures, plus session-list `stdout` for structured `pipe`/`list-panes`) instead of returning raw ANSI session lists or leaking session names in JSON parse errors.
- Redacted raw stdout from `Invalid JSON decision from approval plugin` error messages.
- Implemented `std::str::FromStr` alongside `TryFrom<&str>` for `TerminalPaneId` and `RequestId` to satisfy Clippy `1.101`.

### Changed
- CI live E2E matrix now runs against both Zellij `0.45.1` and `0.46.2`.

## [0.2.0] - 2026-12-20

### Added
- **Merged Action → Observation Flow**: Approved `send_command` and `send_text` calls now wait briefly (`250ms` default, configurable via `ZELLIJ_ACTION_READ_DELAY_MS` or per-call `wait_ms` in `0..=5000`, where `0` disables capture) and return the target pane's visible plain-text screen alongside the approval decision in a single MCP tool call.
- **Type-Safe Capture Policy**: Added `CaptureDelayMs` (`1..=5000`), tagged `PostActionCapture` (`disabled` | `after_delay`), and `Sleeper` test boundary in the MCP server.
- **Plugin UI Read-Back Disclosure**: Queued write requests now show `+ read screen after <ms>ms` (with compact tiers keeping `+read` and `<ms>ms` visible down to 20 columns) when post-action capture is enabled.
- **Regression Suites**: Added width-sweep invariant tests (`20..=120`) for `format_write_action_line` and an adversarial MCP parameter suite verifying bounded, sanitized error responses and audit entries.

### Changed
- **Breaking Wire Protocol**:
  - Refactored `ApprovalDecision` from a flat struct (`approved`, `reason`, `auto_approved`) into a tagged enum (`status`: `approved` | `rejected` | `expired`, with `mode`: `manual` | `auto` | `session` on `approved`).
  - Added `capture_after` to `WireWriteRequest` / `RequestKind::Write` so the approval UI explicitly reflects whether read-back is requested.
  - Wrapped `send_command` and `send_text` MCP responses in `ActionResponse { decision, observation }` (`PostActionObservation`: `ok` | `error` | `skipped`). Capture failures after an approved write preserve `isError: false`.
  - Rejected unexpected `mode: "session"` on write approvals as a protocol error (`isError: true`).

### Fixed
- Bounded and sanitized untrusted string snippets in `ProtocolError::Display`, `wait_ms` type errors, and invalid `pane_id` audit log entries (`SanitizedText::from_untrusted_bounded`, max 64 chars).
- Recorded post-action screen captures as metadata-only `read_pane` audit entries (never logging raw screen contents).

## [0.1.0] - 2026-12-20

### Added
- **Pure-Rust Architecture (`#![forbid(unsafe_code)]`)**: Shared protocol, validation, sanitization, shell formatting, audit logging, MCP server, and plugin state-machine library (`zellij_yamcp`) powering both the Zellij `0.45.1` WASM plugin (`zellij-yamcp.wasm`) and the native stdio MCP server (`zellij-yamcp-mcp`).
- **Dynamic Session Discovery**:
  - Added the `list_sessions` MCP tool (`zellij list-sessions --no-formatting`) returning structured `{ name, active, raw }` JSON arrays and handling empty/no-session states cleanly.
  - Added an optional `session` parameter (validated via `SessionName`) to `list_panes`, `read_pane`, `send_command`, and `send_text` with precedence: explicit `session` arg -> `ZELLIJ_SESSION` env var -> omitted `--session` (with a clear hint pointing to `list_sessions` if multiple sessions exist).
- **MCP `2025-06-18` `elicitation/create` & Tool Annotations**:
  - Upgraded protocol version negotiation to prefer `2025-06-18` with `2024-11-05` fallback.
  - Added `readOnlyHint`, `destructiveHint`, and `openWorldHint` annotations on all 5 MCP tools.
  - Gated `list_sessions`, `list_panes`, and `read_pane` behind server-initiated `elicitation/create` requests (fail-closed by default when clients do not advertise `capabilities.elicitation`, with explicit opt-in via `ZELLIJ_ALLOW_WITHOUT_ELICITATION=true`).
  - Kept the in-terminal **AI Approval Gate** pane as the sole approval UI for `send_command` and `send_text`.
- **In-Terminal Approval Gate Plugin (`zellij-yamcp.wasm`)**:
  - Accepts `PipeSource::Cli` only, enforces wire/payload/queue caps and TTL expiry sweeps, and sanitizes all untrusted UI text via `SanitizedText`.
  - Quote-aware shell command formatter with aligned operator steps, trailing-newline indicators, newline/control/bidi warning banners, and scrollable payload view.
  - Two-step Auto-Approve confirmation (`a` + `a` to enable; single `a` to disable immediately) with `AUTO` history badge.
- **Sensitive Activity Logging (`src/audit.rs`)**:
  - Append-only JSONL audit log (`0700` directory, `0600` file, symlink refusal) recording all 5 MCP tools and elicitation rejections while never logging `read_pane` scrollback contents.
- **Release Packaging**: Added `install.sh`, `LICENSE` (MIT), `.gitignore`, and GitHub Actions CI workflow (`.github/workflows/ci.yml`).
