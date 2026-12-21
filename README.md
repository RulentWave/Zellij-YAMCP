# Zellij-YAMCP

**Zellij-YAMCP** connects AI agents (Claude Code, Antigravity, Cursor, etc.) to your [Zellij](https://zellij.dev) terminal sessions over MCP — **with you in the loop**. When an agent wants to inspect a pane or run a command, the request shows up inside an **AI Approval Gate** pane in Zellij so you can read it, format-check chained shell commands, and accept or reject it before anything runs.

## Features

- **In-terminal approval** — review every `send_command` and `send_text` right inside Zellij before it touches your shell.
- **Readable shell formatting** — splits chained commands (`&&`, `||`, `;`, `|`) onto clean lines without changing what actually executes, and warns if raw text contains hidden newlines or control characters.
- **Read-approval controls** — allow `list_sessions`, `list_panes`, and `read_pane` once (`y`), **for the rest of the session** (`s`), or switch to client/elicitation prompts.
- **Two-step Auto-Approve** — press `a` twice when you want hands-off execution; press `a` once to return to manual review.
- **Works across sessions & OSes** — no hardcoded session names; supports Linux, macOS, and native Windows (Zellij `0.44+`).
- **Private activity log** — records timestamps, sessions, panes, commands, and decisions to a user-only JSONL file (never logs terminal scrollback).

---

## Install

Requires **Zellij `0.44+`** (tested on `0.45.1`). If building from source, install Rust and the WASI target:

```bash
rustup target add wasm32-wasip1
```

### Linux / macOS

```bash
git clone https://github.com/RulentWave/Zellij-YAMCP.git
cd Zellij-YAMCP
./install.sh
```

This builds and installs:
- `~/.local/bin/zellij-yamcp-mcp` (MCP server)
- `~/.config/zellij/plugins/zellij-yamcp.wasm` (Zellij plugin)
- `~/.config/zellij/layouts/yamcp.kdl` (workspace layout)

### Windows (PowerShell)

```powershell
git clone https://github.com/RulentWave/Zellij-YAMCP.git
cd Zellij-YAMCP
.\install.ps1
```

Installs to `%LOCALAPPDATA%\zellij-yamcp\bin\` and `%APPDATA%\Zellij\config\`.

*(Prebuilt `.wasm`, Linux tarballs, and Windows zips are also attached to [GitHub Releases](https://github.com/RulentWave/Zellij-YAMCP/releases).)*

---

## Connect Your AI Client

Both `install.sh` and `install.ps1` print an exact `mcp_config.json` snippet with your paths filled in. It looks like this:

**Linux / macOS:**
```json
{
  "mcpServers": {
    "zellij-yamcp": {
      "command": "/home/<you>/.local/bin/zellij-yamcp-mcp",
      "args": [],
      "env": {
        "ZELLIJ_PLUGIN_URL": "file:/home/<you>/.config/zellij/plugins/zellij-yamcp.wasm"
      }
    }
  }
}
```

**Windows:**
```json
{
  "mcpServers": {
    "zellij-yamcp": {
      "command": "C:\\Users\\<you>\\AppData\\Local\\zellij-yamcp\\bin\\zellij-yamcp-mcp.exe",
      "args": [],
      "env": {
        "ZELLIJ_PLUGIN_URL": "file:/C:/Users/<you>/AppData/Roaming/Zellij/config/plugins/zellij-yamcp.wasm"
      }
    }
  }
}
```

---

## Usage

### Start a new Zellij session with the approval pane

```bash
zellij --session work --new-session-with-layout yamcp
```

On first launch, Zellij asks permission for the plugin to read pane state, write to stdin, and read CLI pipes — press **`y`** to grant.

### Or open the approval pane inside any existing session

```bash
zellij action new-pane --floating --pinned true \
  --plugin file:/home/<you>/.config/zellij/plugins/zellij-yamcp.wasm \
  --configuration pipe_name=yamcp \
  --name "AI Approval Gate"
```

You can also bind a shortcut in `~/.config/zellij/config.kdl` to toggle it anytime:

```kdl
bind "Alt a" {
    LaunchOrFocusPlugin "file:/home/<you>/.config/zellij/plugins/zellij-yamcp.wasm" {
        floating true
        move_to_focused_tab true
        pipe_name "yamcp"
    }
}
```

### Keys in the `AI Approval Gate` pane

| Key | What it does |
| --- | --- |
| `y` or `Enter` | **Allow once** — runs the command/text (or returns the read output) |
| `s` | **Allow for session** *(reads only)* — remembers approval for that read tool / pane for the rest of the session |
| `n`, `d`, or `Esc` | **Reject** (also cancels Auto-Approve confirmation) |
| `j` / `k` or `↑` / `↓` | Move between queued requests |
| `[` / `]` or `PgUp` / `PgDn` | Scroll long commands |
| `a` then `a` | Turn **Auto-Approve ON** (press `a` once to turn it back **OFF**) |
| `c` | Revoke remembered session read permissions |
| `r` | Clear the recent decisions list |

---

## MCP Tools Exposed

| Tool | Description |
| --- | --- |
| `list_sessions` | List running and exited Zellij sessions |
| `list_panes` | List panes in a session (`session` optional) |
| `read_pane` | Read visible screen or `full` scrollback from a pane (`session` optional) |
| `send_command` | Propose a shell command, press Enter if approved, and return the approval decision plus the pane's visible plain-text screen after a short delay (`session` and `wait_ms` optional) |
| `send_text` | Propose raw text without pressing Enter if approved, and return the approval decision plus the pane's visible plain-text screen after a short delay (`session` and `wait_ms` optional) |

---

## Configuration

All environment variables on `zellij-yamcp-mcp` are optional except `ZELLIJ_PLUGIN_URL` (recommended so requests always route to your plugin):

| Variable | Default | Purpose |
| --- | --- | --- |
| `ZELLIJ_PLUGIN_URL` | *(unset)* | `file:/...` URI of `zellij-yamcp.wasm` (must match the exact path spelling in your layout) |
| `ZELLIJ_SESSION` | *(auto)* | Pin a default session name if you prefer not to let the agent pick via `session` |
| `ZELLIJ_READ_APPROVAL` | `zellij` | How read tools are approved: `zellij` (in-pane), `elicitation` (MCP prompt), or `client` (no extra prompt) |
| `ZELLIJ_APPROVAL_TIMEOUT` | `120` | Seconds to wait for a decision before timing out |
| `ZELLIJ_ACTION_READ_DELAY_MS` | `250` | Milliseconds (`0..=5000`) to wait after an approved `send_command`/`send_text` before capturing the pane's visible screen (`0` disables post-action capture; per-call `wait_ms` overrides) |
| `ZELLIJ_YAMCP_LOG` | *(OS state dir)* | Custom path for the activity log, or `off` to disable logging |
| `ZELLIJ_PIPE_NAME` | `yamcp` | Zellij pipe name (only change if you changed `pipe_name` in your layout) |

### Activity Log

By default, tool activity (timestamp, session, pane, command/text, and decision — **never** pane screen contents) is logged with user-only permissions to:
- **Linux / macOS:** `$XDG_STATE_HOME/zellij-yamcp/activity.jsonl` (or `~/.local/state/zellij-yamcp/activity.jsonl`)
- **Windows:** `%LOCALAPPDATA%\zellij-yamcp\activity.jsonl`

Set `ZELLIJ_YAMCP_LOG=off` in your MCP config to disable it.

---

## Troubleshooting

- **`There is no active session!` when launching a layout:** Zellij's `--layout` flag adds a tab to an *existing* session when combined with `--session`. Use `--new-session-with-layout` (`-n`) to start a new named session:
  ```bash
  zellij -s work -n yamcp
  ```
- **A second floating plugin pane opens instead of using the existing pane:** Make sure the `file:/...` path in `ZELLIJ_PLUGIN_URL` matches your layout's `plugin location="file:/..."` **character-for-character** (Zellij does not canonicalize symlinks like `/home` vs `/var/home`). Re-running `./install.sh` or `.\install.ps1` prints matching paths automatically.

---

## Development

```bash
cargo test --all-targets --all-features
cargo build --release --bin zellij-yamcp-mcp
cargo build --target wasm32-wasip1 --release --bin zellij-yamcp
python3 tests/test_zellij_live.py -v
```

## License

[MIT](LICENSE)
