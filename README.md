# Zellij-YAMCP

**Zellij-YAMCP** (*Yet Another MCP* — **Zellij AI Approval Gate**) is a human-in-the-loop bridge written in **100% safe Rust (`#![forbid(unsafe_code)]`)** that lets AI agents discover Zellij sessions, inspect panes behind **human approval (Zellij AI Approval Gate by default, or MCP `2025-06-18` elicitation / client dialogs via `ZELLIJ_READ_APPROVAL`)**, and **request explicit human approval inside Zellij** before any command or text is typed into a terminal pane.

Both the **native MCP stdio server (`zellij-ai-approval-mcp`)** and the **Zellij `0.45.1` WASM plugin (`zellij-ai-approval.wasm`)** share a single protocol, validation, sanitization, and formatting library (`zellij_ai_approval`) so wire schemas and security invariants cannot drift apart.

## Quick Install

### Prerequisites
- **Zellij `0.44+`** (tested with `0.45.1`) — Linux, macOS, or native Windows
- **Rust toolchain** with the `wasm32-wasip1` target (if building from source):
  ```bash
  rustup target add wasm32-wasip1
  ```

### Linux / macOS (from source)
```bash
git clone https://github.com/RulentWave/Zellij-YAMCP.git
cd Zellij-YAMCP
./install.sh
```
This builds `zellij-ai-approval-mcp` and `zellij-ai-approval.wasm`, installs them to `~/.local/bin/` and `~/.config/zellij/plugins/`, renders `~/.config/zellij/layouts/ai-approval.kdl` with your exact literal `file:/...` path (backing up any existing layout to `.bak`), and prints your ready-to-paste `mcp_config.json` snippet.

### Windows (Native, PowerShell)
```powershell
git clone https://github.com/RulentWave/Zellij-YAMCP.git
cd Zellij-YAMCP
.\install.ps1
```
Installs `zellij-ai-approval-mcp.exe` to `%LOCALAPPDATA%\zellij-ai-approval\bin\`, `zellij-ai-approval.wasm` to `%APPDATA%\Zellij\config\plugins\`, and `ai-approval.kdl` to `%APPDATA%\Zellij\config\layouts\` with the exact literal `file:/C:/...` URI.

### Prebuilt Releases
Tagged releases (`v*`) on GitHub publish:
- `zellij-ai-approval.wasm` (cross-platform WASI plugin)
- `zellij-ai-approval-mcp-x86_64-unknown-linux-gnu.tar.gz`
- `zellij-ai-approval-mcp-x86_64-pc-windows-msvc.zip`
- `SHA256SUMS.txt`

## Quick Start (How to Use)

1. **Add the MCP server** to your AI client (example `~/.gemini/config/mcp_config.json`):
   ```json
   {
     "mcpServers": {
       "zellij-ai-approval": {
         "command": "/home/<you>/.local/bin/zellij-ai-approval-mcp",
         "args": [],
         "env": {
           "ZELLIJ_PLUGIN_URL": "file:/home/<you>/.config/zellij/plugins/zellij-ai-approval.wasm",
           "ZELLIJ_PIPE_NAME": "ai_approval",
           "ZELLIJ_APPROVAL_TIMEOUT": "120"
         }
       }
     }
   }
   ```
   *(No session name needs to be hardcoded — agents can call `list_sessions` and pass `session` on any tool.)*

2. **Launch Zellij with the layout** (any session name works):
   ```bash
   zellij --session <name> --new-session-with-layout ai-approval
   ```
   When Zellij prompts for plugin permissions (`ReadApplicationState`, `WriteToStdin`, `ReadCliPipes`), press **`y`**.

3. **Already in a Zellij session without the layout?** Open the approval pane directly:
   ```bash
   zellij action new-pane --floating --pinned true \
     --plugin file:/home/<you>/.config/zellij/plugins/zellij-ai-approval.wasm \
     --configuration pipe_name=ai_approval \
     --name "AI Approval Gate"
   ```

4. **Approve or reject requests inside the `AI Approval Gate` pane:**
   | Key | Action |
   | --- | --- |
   | `y` / `Enter` | Allow this time (writes command/text for `send_*`, returns data for reads) |
   | `s` | **Allow for session** (read requests only — scoped to `list_sessions`, `list_panes(session)`, or `read_pane(session, pane_id)`) |
   | `n` / `d` / `Esc` | Reject (also cancels `AUTO-APPROVE` arming) |
   | `j` / `k` / `↑` / `↓` | Navigate queued requests |
   | `[` / `]` / `PgUp` / `PgDn` | Scroll long payloads |
   | `a` then `a` | Turn **Auto-Approve ON** (single `a` turns it back **OFF**) |
   | `c` | Clear/revoke all remembered session read grants |
   | `r` | Clear Recent Decisions history |

## Architecture

```
AI Agent (MCP Client)
   │  stdio JSON-RPC 2.0 (MCP 2025-06-18 / 2024-11-05, 256 KiB line cap)
   ▼
zellij-ai-approval-mcp (Native Rust binary, #![forbid(unsafe_code)], no zellij-tile dep)
   ├── Read-only tools (gated by ZELLIJ_READ_APPROVAL: `zellij` [default] | `elicitation` | `client`):
   │     ├── list_sessions ──► zellij list-sessions --no-formatting
   │     ├── list_panes    ──► zellij [--session S] action list-panes --all --json
   │     └── read_pane     ──► zellij [--session S] action dump-screen --pane-id <id> [--full] [--ansi]
   └── Write tools (always gated by the in-terminal AI Approval Gate plugin pane):
         └── send_command / send_text
                 │  zellij [--session S] pipe --name ai_approval
                 │         [--plugin file:... --plugin-configuration pipe_name=...]
                 │  (JSON request + TTL delivered via STDIN — never in argv / cmdline)
                 ▼
   zellij-ai-approval.wasm (Zellij 0.45.1 WASM plugin, wasm32-wasip1, #![forbid(unsafe_code)])
     • Accepts PipeSource::Cli only (rejects Plugin / Keybind pipes)
     • Enforces wire byte cap (128 KiB), payload cap (64 KiB), queue cap (64), & TTL expiry sweep
     • Type-safe RequestKind::Write vs RequestKind::Read(ReadAction): read approvals NEVER write to any pane
     • Sanitizes all untrusted UI fields via SanitizedText (ESC, C0/C1, DEL, Unicode bidi/ZW/tags)
     • Manual mode (default): blocks CLI pipe with block_cli_pipe_input(pipe_id),
       renders formatted steps / read_only cyan badges, newline/control warnings, and scrollable payload view
     • Auto-approve mode (two-step `a` + `a` to enable; single `a` to disable):
       validates target, executes write (or approves read without writing), replies approved=true (auto_approved=true),
       and logs an `AUTO` audit entry
     • On Accept (y / Enter): verifies request is not expired; for Write requests writes exact unmodified
       payload via write_chars_to_pane_id (+ \r for send_command); for Read requests replies approved once without writing
     • On Allow for Session (s, Read requests only): remembers a typed ReadGrant for the current plugin session
       (list_sessions, list_panes(session), or read_pane(session, pane_id) covering full/ansi variations),
       approves immediately without writing, shows Grants:N / G:N in header + SESS in Recent Decisions, and
       auto-approves matching future reads; never applies to Write requests; revoke anytime with c
     • On Reject (n / d / Esc): discards without writing
     • Replies via cli_pipe_output(pipe_id, json) + unblock_cli_pipe_input(pipe_id)
```

## Security & Type-System Invariants

- **`#![forbid(unsafe_code)]`** enforced at every crate root (`src/lib.rs`, `src/main.rs`, `src/bin/zellij-ai-approval-mcp.rs`) with zero `.unwrap()`, `.expect()`, or `unreachable!()` in production paths.
- **Validated newtypes** with private fields and fallible constructors (`src/protocol.rs`):
  - `TerminalPaneId(u32)`: strictly ASCII digits or `terminal_<ascii-digits>`; cannot represent `plugin_<id>` (prevents writing to plugin panes at the type level).
  - `AnyPaneId`: `Terminal(TerminalPaneId) | Plugin(u32)` for read-only `read_pane`.
  - `SendMode` (`Command | Text`), `ApprovalMode` (`Manual | Auto`), `ReadApprovalMode` (`Zellij | Elicitation | Client`), `RequestKind` (`Write | Read(ReadAction)`), `ReadGrant` (`ListSessions | ListPanes { session } | ReadPane { session, pane_id }`) + `SessionReadGrants` (type-level guarantee that session grants can only represent read-only actions, never writes), `DecisionOutcome` (`ApprovedManual | ApprovedAuto | ApprovedSession | Rejected | Expired`).
  - `BoundedPayload` (non-empty `1..=65536` bytes enforced uniformly across both MCP tools and `ValidatedApprovalRequest::from_wire`), `QueueLimit` (default 64, max 1024), `RequestId` (max 128 bytes, no control/bidi chars, plus infallible `from_u64`/`from_fallback`), `PipeName` (ASCII `[A-Za-z0-9._-]`, no leading `-`), `SessionName` and `CliArgValue` (rejects leading `-` and control/bidi chars for `session`, `ZELLIJ_BIN`, `ZELLIJ_PLUGIN_URL`, `ZELLIJ_PLUGIN_CONFIGURATION`), `PositiveTimeoutSecs` (`0 < t <= 86400`, finite only).
  - `SanitizedText` & `preview_line`: escapes ESC (`\x1b`), all C0/C1/DEL control characters (`0x00–0x1f`, `0x7f–0x9f`), and Unicode bidi/zero-width/tag format characters (`U+200B–U+200F`, `U+2028–U+202E`, `U+2060–U+206F`, `U+FEFF`, `U+E0000–U+E007F`, etc.) in every untrusted display field (`text`, `id`, `pane_id`, `pane.title`, `source`, history preview, status messages, elicitation prompts), and exposes leading-newline payloads (e.g. `"\nrm -rf /"`) in queue/history previews instead of showing a blank line.
- **Stdin payload transport**: `zellij-ai-approval-mcp` writes JSON approval requests to `zellij pipe` via **stdin** rather than positional CLI arguments, avoiding `/proc/<pid>/cmdline` leaks and `ARG_MAX` limits, and verifies `decision.id == req_id` on plugin replies.
- **TTL expiry hygiene**: MCP attaches `expires_at_epoch_ms` to each request; the plugin arms at most one periodic timer (`expiry_timer_armed`) while any pending item carries a TTL, sweeps expired items without shifting the selection cursor, and re-checks expiry right before executing an accepted request so timed-out requests cannot execute later.
- **MCP JSON-RPC robustness**: rejects non-object `arguments` (`-32602`), non-object `params`, invalid boolean flags, oversized stdin lines (> 256 KiB, including elicitation replies), and always invokes `zellij` directly via `Command::new` (`shell=false`).

## Features

### Dynamic Session Discovery

No session name needs to be hardcoded in your MCP client config:

- Use **`list_sessions`** to inspect available Zellij sessions (`zellij list-sessions --no-formatting`), returned as a structured JSON array of `{ "name": string, "active": boolean, "raw": string }` (returning `[]` cleanly when no sessions exist).
- Pass the optional **`session`** parameter (validated with `SessionName`) to `list_panes`, `read_pane`, `send_command`, or `send_text`.
- **Session resolution precedence** on every session-scoped tool:
  1. Explicit `session` tool argument (if provided and non-null).
  2. Configured `ZELLIJ_SESSION` environment variable (if set).
  3. Omitted `--session` (lets Zellij use `ZELLIJ_SESSION_NAME` or the sole running session; if Zellij fails because multiple sessions exist, the error includes an explicit hint directing the agent to `list_sessions` and the `session` parameter).

### Read-Only Tool Approval (`ZELLIJ_READ_APPROVAL`) & Tool Annotations

- **Protocol negotiation**: supports MCP `2025-06-18` (preferred) and falls back to `2024-11-05` if the client requests `2024-11-05` or an older revision.
- **Read-only tool approval (`list_sessions`, `list_panes`, `read_pane`)** is controlled by `ZELLIJ_READ_APPROVAL` (case-insensitive; invalid values are rejected at startup):
  - **`zellij`** *(default)* — routes read approvals through the in-terminal **`AI Approval Gate`** Zellij plugin pane via `zellij pipe` stdin (`kind: "read"`). Requests render with a distinct cyan `read_only (...)` badge, target session/pane, and three clear choices in the footer:
    - **`y` / `Enter` (Allow once)** — approves this single read request (`READ` badge) without writing to any terminal pane.
    - **`s` (Allow for session)** — remembers a scoped `ReadGrant` in plugin memory for the lifetime of the Zellij session and approves immediately (`SESS` badge, `Grants:N` / `G:N` cyan header badge):
      - `list_sessions` grants future `list_sessions` calls.
      - `list_panes` grants future `list_panes` calls for that exact `session` (or default session).
      - `read_pane` grants future `read_pane` calls for that exact `(session, pane_id)` — intentionally covering subsequent `full=true`/`full=false` and `ansi=true`/`ansi=false` variations on the same pane while still prompting for other panes, other sessions, or other read tools.
      - Write tools (`send_command`, `send_text`) can **never** be session-granted (pressing `s` on a write request keeps it queued and shows a warning).
      - Press **`c`** at any time to clear all remembered session read grants so future reads prompt again. Toggling `auto_approve` (`a`) ON/OFF leaves explicitly granted session read grants intact.
    - **`a` (`a` twice to turn on Auto-Approve)** — auto-approves all new incoming requests (`AUTO` badge) until toggled back off with a single `a`.
    - Works reliably with MCP clients that do not interactively prompt on `elicitation/create` (including clients that auto-cancel elicitation).
  - **`elicitation`** — uses MCP `2025-06-18` `elicitation/create` over stdio, requiring explicit boolean confirmation (`confirm: true`, default `false`). When the client does not advertise `capabilities.elicitation`, read-only tools fail closed unless `ZELLIJ_ALLOW_WITHOUT_ELICITATION=true` is also set.
  - **`client`** — skips pipe and elicitation prompts and relies on the MCP client's own tool-approval dialogs.
- **Write tool approval (`send_command`, `send_text`)**: always uses the in-terminal **AI Approval Gate** pane exclusively (no double-prompting via elicitation).
- **MCP Tool Annotations** (exposed in `tools/list`):

| Tool | `readOnlyHint` | `destructiveHint` | `openWorldHint` | Approval Gate |
| --- | :---: | :---: | :---: | --- |
| `list_sessions` | `true` | `false` | `false` | `ZELLIJ_READ_APPROVAL` (`zellij` default) |
| `list_panes` | `true` | `false` | `false` | `ZELLIJ_READ_APPROVAL` (`zellij` default) |
| `read_pane` | `true` | `false` | `false` | `ZELLIJ_READ_APPROVAL` (`zellij` default) |
| `send_command` | `false` | `true` | `false` | Zellij AI Approval Gate pane |
| `send_text` | `false` | `true` | `false` | Zellij AI Approval Gate pane |

### Readable Command Formatting

Chained shell commands sent by agents are formatted for display using a quote-aware parser ([src/format.rs](src/format.rs)):

- Splits top-level `;`, `&&`, `||`, `|`, and `|&` onto separate, aligned, color-coded lines.
- Preserves single-quoted strings (`'...'`), double-quoted strings (`"..."`), escaped operators (`\;`, `\&`), backticks, command substitutions (`$(...)`), arithmetic bitshifts (`$(( 1 << 4 ))` are not misclassified as heredocs), shell comments (`# ...`), noclobber redirections (`>|`), `case` terminators (`;;`, `;&`), multiline strings, and heredoc bodies (`<<EOF`, `<<-EOF`).
- Preserves an explicit `[trailing \n]` / `[trailing \r\n]` indicator instead of silently dropping trailing newlines.
- Displays a high-visibility red warning banner when `send_text` contains embedded `\n` or `\r`, when any payload contains escaped control/bidi characters, or a **combined** banner (`WARN: \n/\r + ctrl/bidi in send_text!`) when both are present.
- Supports payload scrolling with `]` / `PageDown` and `[` / `PageUp` with explicit overflow indicators (`... (+N more lines)`, `↑M above`, and inline `... (+N)` even when only 1 payload row is available) so long payloads are never silently truncated.
- **Display-only**: when approved, the **exact original unmodified payload** is written to the target terminal pane.

### Two-Step Auto-Approve Mode

- Defaults to **MANUAL** (`ApprovalMode::Manual`) for safety.
- Enabling auto-approve requires a **two-step confirmation**: press `a` once to arm (`CONFIRM?` / `[a] Confirm!`), then press `a` a second time to activate `AUTO-APPROVE`. Pressing `Esc` cancels arming without rejecting queued items; any other key disarms before executing.
- Disabling auto-approve is **instant**: a single `a` press switches immediately back to `MANUAL`.
- Already-queued pending requests remain in the queue for explicit review when toggling to `AUTO-APPROVE`; new valid incoming requests execute immediately without blocking the CLI pipe.
- Safety checks still apply in auto-approve mode: `plugin_<id>` targets, oversized payloads, invalid JSON, and expired requests are still refused cleanly.
- Every auto-approved command is recorded in **Recent** with an `AUTO` badge, and the JSON decision includes `"auto_approved": true` (omitted in manual mode for backward compatibility).

### Sensitive Activity Logging

Every MCP tool call (`list_sessions`, `list_panes`, `read_pane`, `send_command`, `send_text`) and every elicitation rejection/error is logged by the **native MCP server** (`zellij-ai-approval-mcp`) as append-only JSONL — the WASM plugin itself requires no filesystem permissions (`FullHdAccess` is never requested).

> **Treat this log as sensitive:** it records full `send_command` / `send_text` payloads (which may contain credentials, tokens, or private paths), session names, pane IDs, and decisions. Raw terminal scrollback from `read_pane` is **never** written to the log (only `full`/`ansi` flags and `byte_len`).

- **Default path:**
  1. `$ZELLIJ_AI_APPROVAL_LOG` if set (must be an absolute path without `..` or control characters; drive-prefixed `C:\...` or `C:/...` on Windows).
  2. `$XDG_STATE_HOME/zellij-ai-approval/activity.jsonl` if `XDG_STATE_HOME` is set.
  3. `$HOME/.local/state/zellij-ai-approval/activity.jsonl` if `HOME` is set.
  4. `%LOCALAPPDATA%\zellij-ai-approval\activity.jsonl` on Windows when neither `XDG_STATE_HOME` nor `HOME` is set.
- **Disabling logging:** set `ZELLIJ_AI_APPROVAL_LOG=off` (or `none` or empty `""`).
- **Filesystem hardening:**
  - On Unix: parent directory created with mode **`0700`**; log file created with mode **`0600`**; existing files with looser permissions (`mode & 0o077 != 0`) are automatically tightened to `0600`.
  - On Windows: best-effort user-only ACL hardening via `icacls` (`shell=false`, `/inheritance:r /grant:r` for `%USERDOMAIN%\%USERNAME%` or `%USERNAME%`), logging a brief non-secret warning to `stderr` if ACL tightening fails.
  - On both Unix and Windows: refuses to open symlinks (both target file and leaf parent directory) or non-regular files.
  - Payloads are never echoed to `stdout` or `stderr`.
- **JSONL schema (one compact JSON object per line):**
  ```json
  {"timestamp":"2026-12-20T18:45:01.123Z","event":"send_command","session":"my-workspace","pipe_name":"ai_approval","request_id":"req-1a2b3c4d5e6f7890","pane_id":"terminal_1","press_enter":true,"payload":"ls -la","outcome":"approved_manual"}
  ```
  Fields: `timestamp` (UTC RFC-3339 with ms), `event` (`list_sessions` | `list_panes` | `read_pane` | `send_command` | `send_text`), `session`, `pipe_name` (`send_*`), `request_id` (`send_*`), `pane_id`, `press_enter` (`send_*`), `full`/`ansi` (`read_pane`), `payload` (`send_*` only), `outcome` (`ok` | `approved_manual` | `approved_auto` | `rejected` | `timed_out` | `error`), `reason`, `byte_len` (`list_sessions` / `list_panes` / `read_pane`).
- **Inspecting and pruning the log:**
  ```bash
  # Inspect the last 20 entries
  tail -n 20 ~/.local/state/zellij-ai-approval/activity.jsonl | jq .

  # Filter rejections or write commands
  jq 'select(.outcome == "rejected" or .event == "send_command")' \
    ~/.local/state/zellij-ai-approval/activity.jsonl

  # Prune: keep only the most recent 1,000 entries while preserving 0600 permissions
  (umask 077 && tail -n 1000 ~/.local/state/zellij-ai-approval/activity.jsonl \
    > ~/.local/state/zellij-ai-approval/activity.jsonl.tmp \
    && mv ~/.local/state/zellij-ai-approval/activity.jsonl.tmp \
          ~/.local/state/zellij-ai-approval/activity.jsonl)

  # Or wipe completely
  rm -f ~/.local/state/zellij-ai-approval/activity.jsonl
  ```

## Quick Install (`install.sh`)

```bash
./install.sh
```

`install.sh` builds both release binaries, installs:
- `~/.config/zellij/plugins/zellij-ai-approval.wasm`
- `~/.config/zellij/layouts/ai-approval.kdl` (rendered using literal `$HOME` so Zellij `0.45.1` matches `file:` URLs across symlinks like `/home` → `/var/home`)
- `~/.local/bin/zellij-ai-approval-mcp`

and prints a ready-to-paste `mcp_config.json` snippet.

## Windows (Native)

Zellij `0.44+` (including `0.45.1`) runs natively on Windows via Windows Named Pipes (`zellij.exe`), and both `zellij-ai-approval-mcp.exe` and `zellij-ai-approval.wasm` support native Windows with zero `unsafe` code and zero extra crates.

### Quick Install (`install.ps1`)

Ensure the WASM target is installed (`rustup target add wasm32-wasip1`) and `zellij.exe` is in `PATH` (or set `ZELLIJ_BIN`), then run from PowerShell:

```powershell
.\install.ps1
```

`install.ps1` builds both release artifacts and installs:
- `%APPDATA%\Zellij\config\plugins\zellij-ai-approval.wasm`
- `%APPDATA%\Zellij\config\layouts\ai-approval.kdl` (backing up any existing layout to `ai-approval.kdl.bak` and rendering the exact literal forward-slash `file:/C:/...` plugin URI)
- `%LOCALAPPDATA%\zellij-ai-approval\bin\zellij-ai-approval-mcp.exe`

Launch Zellij with the installed layout:

```powershell
zellij --new-session-with-layout "$env:APPDATA\Zellij\config\layouts\ai-approval.kdl"
```

### Windows `mcp_config.json`

Use the exact literal forward-slash `file:/C:/...` URI matching the layout's `plugin location=...`:

```json
{
  "mcpServers": {
    "zellij-ai-approval": {
      "command": "C:\\Users\\<user>\\AppData\\Local\\zellij-ai-approval\\bin\\zellij-ai-approval-mcp.exe",
      "args": [],
      "env": {
        "ZELLIJ_PLUGIN_URL": "file:/C:/Users/<user>/AppData/Roaming/Zellij/config/plugins/zellij-ai-approval.wasm",
        "ZELLIJ_PIPE_NAME": "ai_approval",
        "ZELLIJ_APPROVAL_TIMEOUT": "120",
        "ZELLIJ_READ_APPROVAL": "zellij"
      }
    }
  }
}
```

### Windows Activity Log & ACLs

- Default path: `%LOCALAPPDATA%\zellij-ai-approval\activity.jsonl` (fallback when `ZELLIJ_AI_APPROVAL_LOG`, `XDG_STATE_HOME`, and `HOME` are unset; disable with `ZELLIJ_AI_APPROVAL_LOG=off`).
- On creation/open, `FileAuditSink` refuses symlinks and non-regular files and performs best-effort ACL hardening via `icacls` (`/inheritance:r /grant:r` restricted to `%USERDOMAIN%\%USERNAME%` or `%USERNAME%`), printing a brief non-secret warning to `stderr` if ACL tightening fails.

## Manual Build

```bash
# 1. Native MCP server binary (does not depend on zellij-tile)
CCACHE_DISABLE=1 cargo build --offline --release --bin zellij-ai-approval-mcp

# 2. Zellij 0.45.1 WASM plugin
CCACHE_DISABLE=1 cargo build --offline --target wasm32-wasip1 --release --bin zellij-ai-approval
```

Compiled artifacts:
- Native MCP server: `target/release/zellij-ai-approval-mcp`
- Zellij WASM plugin: `target/wasm32-wasip1/release/zellij-ai-approval.wasm`

## Launch the Layout

```bash
# Launch with an auto-named session
zellij --new-session-with-layout ~/.config/zellij/layouts/ai-approval.kdl

# Or launch with a specific session name
zellij --session <session> --new-session-with-layout ~/.config/zellij/layouts/ai-approval.kdl
```

On first launch, Zellij prompts for three plugin permissions:
- `ReadApplicationState` — read pane titles via `Event::PaneUpdate`.
- `WriteToStdin` — write accepted commands/text to the target terminal pane.
- `ReadCliPipes` — receive `zellij pipe` requests and return decisions via `cli_pipe_output`.

### Plugin Keybindings

| Key | Action |
| --- | --- |
| `y` / `Enter` | Allow selected request once (writes to target pane for Write requests; approves without writing for Read requests) |
| `s` | **Allow for session** (Read requests only): approves and remembers a scoped `ReadGrant` (`list_sessions`, `list_panes` per session, or `read_pane` per session+pane including `full`/`ansi` variations) for the session; never grants Write requests |
| `n` / `d` | Reject selected request without writing |
| `Esc` | Cancel auto-approve arming if armed; otherwise reject selected request |
| `j` / `Down` | Select next queued request |
| `k` / `Up` | Select previous queued request |
| `]` / `PageDown` | Scroll long payload down |
| `[` / `PageUp` | Scroll long payload up |
| `a` | Arm/confirm Auto-Approve (`a` twice to enable; single `a` to disable immediately; preserves existing session read grants) |
| `c` | Clear all remembered per-session read grants |
| `r` | Clear recent decision history |

### Plugin Configuration Options (in KDL layout)

```kdl
plugin location="file:/home/<user>/.config/zellij/plugins/zellij-ai-approval.wasm" {
    pipe_name "ai_approval"
    // Optional: start with auto-approve enabled ("true", "1", or "yes")
    // auto_approve "true"
}
```

> **Note:** If you enable `auto_approve "true"` in the layout AND set `ZELLIJ_PLUGIN_URL` in your MCP client config, also set `ZELLIJ_PLUGIN_CONFIGURATION="pipe_name=ai_approval,auto_approve=true"` so Zellij routes `zellij pipe --plugin ...` to the existing layout pane rather than spawning a duplicate instance.

## MCP Server Configuration

Example MCP client config snippet (omit `ZELLIJ_SESSION` to let agents discover and target sessions dynamically via `list_sessions` + the optional `session` argument, or set `ZELLIJ_SESSION` to pin a default):

```json
{
  "mcpServers": {
    "zellij-ai-approval": {
      "command": "/home/<user>/.local/bin/zellij-ai-approval-mcp",
      "args": [],
      "env": {
        "ZELLIJ_PLUGIN_URL": "file:/home/<user>/.config/zellij/plugins/zellij-ai-approval.wasm",
        "ZELLIJ_PIPE_NAME": "ai_approval",
        "ZELLIJ_APPROVAL_TIMEOUT": "120",
        "ZELLIJ_READ_APPROVAL": "zellij"
      }
    }
  }
}
```

`ZELLIJ_READ_APPROVAL` defaults to `"zellij"` (in-terminal **AI Approval Gate** pane). Set `"ZELLIJ_READ_APPROVAL": "elicitation"` to use MCP `2025-06-18` `elicitation/create` (optionally with `"ZELLIJ_ALLOW_WITHOUT_ELICITATION": "true"` for clients without elicitation support), or `"ZELLIJ_READ_APPROVAL": "client"` to rely on the MCP client's own tool-approval prompts.

### Exposed Tools

- `list_sessions` — `{}` — lists Zellij sessions (`[{ "name", "active", "raw" }]`) via `zellij list-sessions --no-formatting`.
- `list_panes` — `{ "session"?: "<session>" }` — returns `zellij [--session <session>] action list-panes --all --json`.
- `read_pane` — `{ "session"?: "<session>", "pane_id": "terminal_1", "full": false, "ansi": false }` — verifies pane existence and runs `zellij action dump-screen`.
- `send_command` — `{ "session"?: "<session>", "pane_id": "terminal_1", "command": "ls -la" }` — queues approval over stdin; appends `\r` on Accept.
- `send_text` — `{ "session"?: "<session>", "pane_id": "terminal_1", "text": "partial input" }` — queues approval over stdin; no Enter appended; warns visibly if `\n`/`\r` is present.

## Repository Layout

- [Cargo.toml](Cargo.toml) — Package manifest (`serde`, `serde_json`; `zellij-tile = "0.45.1"` scoped strictly to `cfg(target_arch = "wasm32")`).
- [src/lib.rs](src/lib.rs) — Shared `#![forbid(unsafe_code)]` library crate root.
- [src/audit.rs](src/audit.rs) — Sensitive activity JSONL logger, pure-`std` RFC-3339 UTC formatter, `AuditLogPath` validation, `0700`/`0600` symlink-refusing `FileAuditSink`, and unit tests.
- [src/protocol.rs](src/protocol.rs) — Validated newtypes, `parse_bool_flag`, `SanitizedText`, wire DTOs, `ApprovalDecision`, `DecisionOutcome`, bounded `ApprovalQueue` with TTL expiry, and MC/D unit tests.
- [src/format.rs](src/format.rs) — Quote-aware shell formatter, `PayloadAnalysis`, trailing-newline preservation, `$((<<))` fix, and MC/D unit tests.
- [src/mcp.rs](src/mcp.rs) — Pure MCP `2025-06-18` / `2024-11-05` JSON-RPC 2.0 handler, `elicitation/create` round-trip, tool annotations, `list_sessions` parser, session resolution, `ZellijRunner` trait, bounded stdio loop, and MC/D unit tests.
- [src/plugin.rs](src/plugin.rs) — Pure approval-gate state machine, `PluginHost` trait, responsive renderer, and MC/D unit tests.
- [src/main.rs](src/main.rs) — Thin `#![forbid(unsafe_code)]` Zellij `0.45.1` WASM plugin binary (`zellij-ai-approval`).
- [src/bin/zellij-ai-approval-mcp.rs](src/bin/zellij-ai-approval-mcp.rs) — Thin `#![forbid(unsafe_code)]` native MCP stdio server binary (`zellij-ai-approval-mcp`).
- [layouts/approval.kdl](layouts/approval.kdl) — Zellij layout with `shell` + `logs` terminal panes and the persistent `AI Approval Gate` plugin pane.
- [install.sh](install.sh) — Unix build & install script for plugin, rendered KDL layout, and native MCP binary.
- [install.ps1](install.ps1) — Windows PowerShell build & install script for plugin, rendered KDL layout (`file:/C:/...`), and `zellij-ai-approval-mcp.exe`.
- [tests/test_zellij_live.py](tests/test_zellij_live.py) — Live end-to-end integration tests driving the native Rust `zellij-ai-approval-mcp` binary against real Zellij `0.45.1` attached to a PTY.
- [.github/workflows/ci.yml](.github/workflows/ci.yml) — CI workflow covering unit tests, strict Clippy, release builds, `cargo llvm-cov --branch`, and live Zellij tests.
- [CHANGELOG.md](CHANGELOG.md) & [LICENSE](LICENSE) — Release changelog and MIT license.

## Running Tests

```bash
# 1. Rust unit & integration tests (offline)
CCACHE_DISABLE=1 cargo test --offline --all-targets --all-features

# 2. Clippy strict gate on both host and wasm32-wasip1
CCACHE_DISABLE=1 cargo clippy --offline --lib --bins --all-features -- \
  -D warnings -D clippy::wildcard_enum_match_arm -D clippy::match_wildcard_for_single_variants \
  -D clippy::unwrap_used -D clippy::indexing_slicing
CCACHE_DISABLE=1 cargo clippy --offline --target wasm32-wasip1 --bin zellij-ai-approval -- \
  -D warnings -D clippy::wildcard_enum_match_arm -D clippy::match_wildcard_for_single_variants \
  -D clippy::unwrap_used -D clippy::indexing_slicing

# 3. Validate install.sh syntax
bash -n install.sh

# 4. Live end-to-end Zellij 0.45.1 integration tests
python3 tests/test_zellij_live.py -v
```

## Coverage Tooling & MC/D Verification Summary

- **Toolchain check:** `rustc 1.100.1` (stable) and `rustc 1.102.0-nightly` are installed, but `cargo-llvm-cov`, `llvm-cov`, `llvm-profdata`, `llvm-tools-preview`, `grcov`, and `cargo-tarpaulin` are **not** installed in this offline environment, so automated compiler branch/MC/D instrumentation reports cannot be generated locally (`.github/workflows/ci.yml` includes a `cargo +nightly llvm-cov --branch` job for CI).
- **Per-decision MC/D verification checklist** (all exercised by passing unit tests in `src/audit.rs`, `src/protocol.rs`, `src/format.rs`, `src/mcp.rs`, `src/plugin.rs`, and `src/bin/zellij-ai-approval-mcp.rs`):
  - `audit`: `format_utc_rfc3339` (epoch `0`, leap day `2024-02-29`, non-leap `2023-03-01`, `2026-12-20T18:45:01.123Z`, `23:59:59.999Z`), `resolve_audit_log_target` (`""`/`"none"`/`"off"`, explicit path, invalid relative/`..`/root/NUL/control/bidi, `XDG_STATE_HOME` vs `HOME` vs missing), `FileAuditSink` (`0700` dir, `0600` file, tightening `0644 -> 0600`, append, symlink file & symlink parent refusal, non-regular file refusal), and `McpServer` audit emission across all 5 tools (`AuditEvent::ListSessions`..`SendText`) including elicitation rejections/errors without leaking `read_pane` contents.
  - `parse_bool_flag` / `parse_bool_config`: `"true"`, `"1"`, `"yes"` (trimmed, mixed case) vs `None`, `""`, `"false"`, `"0"`, `"no"`, `"on"`, `"2"`.
  - `parse_ascii_u32`: `digits.is_empty() || !digits.bytes().all(is_ascii_digit)` — tested `(T,_)`, `(F,T)` (`+1`, `-1`, Unicode `١`, `abc`), `(F,F)` (valid + `u32` overflow).
  - `SessionName::parse` & `CliArgValue::parse`: `starts_with('-') || chars().any(is_control_or_dangerous_format)` — tested `(T,F)`, `(F,T)` (`\n`, `\u{202E}`), `(F,F)`.
  - `PipeName::parse`: `starts_with('-') || !bytes().all(is_valid_pipe_name_byte)` plus `is_ascii_alphanumeric || '_' || '-' || '.'` — tested empty, `max` (64), `max+1` (65), `-lead`, `a=b`, `a,b`, and each valid character class.
  - `PositiveTimeoutSecs::parse`: `!is_finite() || secs <= 0.0 || secs > MAX_TIMEOUT_SECS` — tested `(T,_,_)` (`NaN`, `±inf`), `(F,T,_)` (`0.0`, `-5.0`), `(F,F,T)` (`86400.1`), `(F,F,F)` (`0.0001`, `86400.0`).
  - `QueueLimit::new`: `limit == 0 || limit > MAX_QUEUE_LIMIT` — tested `0`, `1`, `1024`, `1025`.
  - `ApprovalQueue::drain_expired`: cursor stability across `[exp, exp, keep1, keep2]` with `selected = 2`, plus `ApprovalQueue::default()`, `has_pending_pipe`, and `preview_line` for leading newlines.
  - `contains_newline_or_cr`: `b == b'\n' || b == b'\r'` — tested `(T,F)`, `(F,T)`, `(F,F)`.
  - `contains_control_or_bidi`: `(ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t') || is_dangerous_unicode_format(ch)` — tested plain, `\n`/`\r`/`\t`, ESC (`\x1b`), C1 (`\u{009B}`), bidi (`\u{202E}`), ZW (`\u{200B}`), soft hyphen (`\u{00AD}`), tag (`\u{E0020}`).
  - `PayloadAnalysis::has_warning`: `(matches!(mode, Text) && has_newline_or_cr) || has_control_or_bidi` — tested clean, newline-only on `Command` vs `Text`, and control/bidi on both modes.
  - `format::split_line_steps` & `detect_heredocs`: all operator guards (`&&`, `||`, `|`, `|&`, `;`, `>|`, `;;`, `;&`), leading/trailing operators, leading empty line, trailing `\` inside quotes, trailing `$`, `$((...))` arithmetic bitshift guard, heredoc `<<` vs here-string `<<<`, quote states, and `truncate_line`.
  - `mcp`:
    - `negotiate_protocol_version`: `!v.is_empty() && v <= PROTOCOL_VERSION_LEGACY` — tested `None`, `""`, `"   "`, `"2024-11-05"`, `"2024-10-07"`, `"2025-06-18"`, `"2025-11-25"`.
    - `client_advertises_elicitation`: missing `params`, missing `capabilities`, missing `elicitation`, non-object (`true`, `null`, `[]`, `"yes"`), and object `{}`.
    - `strip_ansi_sequences`, `is_no_active_sessions_message` (`(T,T)`, `(T,F)`, `(F,T)`, `(F,F)`), and `parse_sessions_output` (active, current, exited, spaced names, bare names, metadata-only lines, ANSI-escaped lines, empty/no-active output).
    - `resolve_session` & `format_zellij_failure`: explicit `session` overriding `ZELLIJ_SESSION`, `null`/omitted falling back to `ZELLIJ_SESSION` and `None`, invalid types/values, and `session.is_none() && is_ambiguous_session_error(&detail)` hint matrix.
    - `authorize_read_tool`, `parse_elicitation_response`, and `StdioElicitationChannel`: `accept` + `confirm: true`, `accept` + `confirm: false` / missing `confirm` / missing `content`, `decline`, `cancel`, JSON-RPC `error` (with/without message), malformed JSON/object/id/result/action, oversized line (`TooLong`), blank lines + interleaved progress notification + `notifications/cancelled`, EOF, reader/writer I/O errors, `UnavailableElicitationChannel`, unsupported client fail-closed vs `ZELLIJ_ALLOW_WITHOUT_ELICITATION=true`, and zero elicitation on `send_command`/`send_text`.
    - All 5 tools' schemas & annotations, stdin transport, `--plugin-configuration` default vs override vs omitted, `decision.id` mismatch check, all `RunnerError` & exit-code failure paths, and multi-chunk `BufReader::with_capacity(16, ...)` bounded stdio line limits.
  - `plugin`: `IncomingPipeSource` (`Cli` vs `Plugin` vs `Keybind`), EOF deduplication, wire size cap, JSON parse/validation errors, pre-expired/timer-swept/post-sweep race TTL expiry, single-timer deduplication, queue-full rejection, two-step auto-approve arm/cancel/confirm/disable, persistent per-session read grants (`s` on reads vs writes/empty/expired/armed, `full`/`ansi` equivalence vs pane/session/action isolation, `c` revocation, independence from `auto_approve` toggle, queue-full bypass for granted reads), responsive header/footer/layout bounds across all `(PermissionStatus, ApprovalPolicy, FooterContext, GrantPresence)` combinations (`Grants:N`/`G:N`, `[s] Session`, `[c] Clear grants`, `SESS` history badge), all 4 `(newline_in_text, has_control_or_bidi)` banner cases, multi-item queue scrolling, 1-row inline overflow marker (`... (+N)`), and scroll indicator.

## Verification Status

All checks pass locally offline with **0 compiler warnings**, **0 clippy warnings**, and **0 `unsafe` blocks**:
- `CCACHE_DISABLE=1 cargo clippy --offline --lib --bins --all-features -- -D warnings -D clippy::wildcard_enum_match_arm -D clippy::match_wildcard_for_single_variants -D clippy::unwrap_used -D clippy::indexing_slicing`: **succeeded** (0 warnings)
- `CCACHE_DISABLE=1 cargo clippy --offline --target wasm32-wasip1 --bin zellij-ai-approval -- -D warnings -D clippy::wildcard_enum_match_arm -D clippy::match_wildcard_for_single_variants -D clippy::unwrap_used -D clippy::indexing_slicing`: **succeeded** (0 warnings)
- `CCACHE_DISABLE=1 cargo test --offline --all-targets --all-features`: **63 passed** (61 library tests + 2 native binary subprocess runner tests)
- `CCACHE_DISABLE=1 cargo build --offline --release --bin zellij-ai-approval-mcp`: **succeeded** (0 warnings)
- `CCACHE_DISABLE=1 cargo build --offline --target wasm32-wasip1 --release --bin zellij-ai-approval`: **succeeded** (0 warnings)
- `bash -n install.sh`: **succeeded**
- `python3 tests/test_zellij_live.py -v`: **16 passed** in `~9.9s` against real Zellij `0.45.1` driving the compiled Rust `zellij-ai-approval-mcp` binary and `zellij-ai-approval.wasm` plugin (including default `ZELLIJ_READ_APPROVAL=zellij` in-terminal read approval for `list_sessions`/`list_panes`/`read_pane`, persistent per-session read grants via `s` + revocation via `c` + write isolation, `ZELLIJ_READ_APPROVAL=elicitation` MCP `2025-06-18` `elicitation/create` accept/decline/fail-closed, `ZELLIJ_READ_APPROVAL=client`, dynamic `session` parameter, `terminal_999` error handling, and `0600` sensitive activity logging).

## Zellij 0.45.1 Caveats

- `--session <SESSION>` is a **top-level** flag (`zellij --session <name> pipe ...` and `zellij --session <name> action ...`), not a sub-flag on `zellij pipe`.
- Use `--new-session-with-layout <path>` (not `--layout`) when launching a new session with a layout.
- `--plugin <url>` requires a matching `--plugin-configuration` (e.g. `pipe_name=ai_approval`) AND an exact literal URL string (symlinks like `/home` vs `/var/home` are not canonicalized by Zellij). `zellij-ai-approval-mcp` automatically passes `--plugin-configuration pipe_name=<pipe_name>` whenever `ZELLIJ_PLUGIN_URL` is set (override via `ZELLIJ_PLUGIN_CONFIGURATION`).
- `zellij pipe` reads from STDIN when no positional `<PAYLOAD>` argument is given; closing stdin may deliver a trailing empty EOF pipe notification which the plugin deduplicates cleanly by `cli_pipe_id`.
- `zellij action dump-screen` returns empty for WASM plugin panes; `tests/test_zellij_live.py` inspects the ANSI-stripped client PTY output for plugin UI assertions and uses `dump-screen` for terminal panes.
