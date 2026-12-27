#!/usr/bin/env bash
set -euo pipefail

# Build and install zellij-yamcp (WASM plugin + native MCP server + layout).
# Uses literal $HOME paths (never canonicalized across symlinks like /home -> /var/home)
# because Zellij 0.44+ matches `file:` plugin URLs literally.

if [[ -z "${HOME:-}" ]]; then
    echo "Error: HOME environment variable must be set." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -L)"
cd "${SCRIPT_DIR}"

if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: cargo not found in PATH." >&2
    exit 1
fi

WASM_DEST="${HOME}/.config/zellij/plugins/zellij-yamcp.wasm"
LAYOUT_DEST="${HOME}/.config/zellij/layouts/yamcp.kdl"
BIN_DEST="${HOME}/.local/bin/zellij-yamcp-mcp"

echo "==> Building native MCP server (zellij-yamcp-mcp)..."
cargo build --release --bin zellij-yamcp-mcp

echo "==> Building Zellij WASM plugin (zellij-yamcp.wasm)..."
if ! cargo build --target wasm32-wasip1 --release --bin zellij-yamcp; then
    echo "Error: wasm32-wasip1 build failed. Ensure the target is installed: rustup target add wasm32-wasip1" >&2
    exit 1
fi

mkdir -p "${HOME}/.config/zellij/plugins" "${HOME}/.config/zellij/layouts" "${HOME}/.local/bin"

echo "==> Installing WASM plugin to ${WASM_DEST}"
install -m 0644 "${SCRIPT_DIR}/target/wasm32-wasip1/release/zellij-yamcp.wasm" "${WASM_DEST}"

echo "==> Installing native MCP server to ${BIN_DEST}"
install -m 0755 "${SCRIPT_DIR}/target/release/zellij-yamcp-mcp" "${BIN_DEST}"

TMP_LAYOUT="$(mktemp)"
cleanup() {
    rm -f "${TMP_LAYOUT}"
}
trap cleanup EXIT

cat > "${TMP_LAYOUT}" <<EOF
// Zellij layout for AI Terminal with the Approval Gate plugin.
//
// Launch a new session with:
//   zellij --new-session-with-layout "${LAYOUT_DEST}"
// Or with a custom session name:
//   zellij --session <session> --new-session-with-layout "${LAYOUT_DEST}"

layout {
    default_tab_template {
        pane size=1 borderless=true {
            plugin location="zellij:tab-bar"
        }
        children
        pane size=1 borderless=true {
            plugin location="zellij:status-bar"
        }
    }

    tab name="ai-workspace" focus=true {
        pane split_direction="vertical" {
            // Left: agent / shell workspace terminal pane
            pane size="62%" focus=true {
                // Normal interactive shell
            }

            // Right: persistent AI Approval Gate plugin pane
            pane size="38%" name="AI Approval Gate" {
                plugin location="file:${WASM_DEST}" {
                    pipe_name "yamcp"
                    // Optional: start with auto-approve enabled ("true", "1", or "yes")
                    // auto_approve "true"
                    // Optional: on-demand popup for hidden/suppressed panes ("disabled" | "on_request" | "on_request_auto_hide")
                    // popup_mode "disabled"
                    // Optional: terminal bell on queued manual review ("off" | "bell")
                    // notify "off"
                }
            }
        }
    }
}
EOF

if [[ -f "${LAYOUT_DEST}" ]]; then
    BACKUP_LAYOUT="${LAYOUT_DEST}.bak"
    echo "==> Existing layout found; backing up to ${BACKUP_LAYOUT}"
    cp -p "${LAYOUT_DEST}" "${BACKUP_LAYOUT}"
fi

echo "==> Installing rendered Zellij layout to ${LAYOUT_DEST}"
install -m 0644 "${TMP_LAYOUT}" "${LAYOUT_DEST}"

cat <<EOF

Installation complete!

1. Choose how to load the plugin:

   Option A (Recommended — global load_plugins + plugins {} alias):
   Add this to ~/.config/zellij/config.kdl:

     plugins {
         yamcp location="file:${WASM_DEST}" {
             pipe_name "yamcp"
             popup_mode "on_request_auto_hide"
             // notify "bell"
         }
     }
     load_plugins {
         yamcp
     }

   Option B (Dedicated split-pane layout):
     zellij --new-session-with-layout "${LAYOUT_DEST}"
   (or pass --session <session> to pick a specific session name)

2. Add this server entry to your MCP client configuration (mcp_config.json):

{
  "mcpServers": {
    "zellij-yamcp": {
      "command": "${BIN_DEST}",
      "args": [],
      "env": {
        "ZELLIJ_PLUGIN_URL": "yamcp",
        "ZELLIJ_PIPE_NAME": "yamcp",
        "ZELLIJ_APPROVAL_TIMEOUT": "120"
      }
    }
  }
}

   If using Option B without a plugins {} alias, set "ZELLIJ_PLUGIN_URL" to
   "file:${WASM_DEST}" instead. When using the "yamcp" alias, leave
   ZELLIJ_PLUGIN_CONFIGURATION unset.

3. Verify your setup:
     "${BIN_DEST}" --check   (alias: doctor)
   Already-running Zellij sessions must be restarted to load an updated .wasm
   binary or new plugins {} alias. On first launch, press 'y' once to grant
   plugin permissions.

Notes:
- Omit ZELLIJ_SESSION to let the agent discover sessions dynamically via 'list_sessions'
  and target any session using the optional 'session' parameter. When multiple sessions exist,
  set ZELLIJ_APPROVAL_SESSION, pass 'session' to 'list_sessions', or name your primary session 'main'.
- Read-only tools ('list_sessions', 'list_panes', 'read_pane') default to in-terminal
  approval via the AI Approval Gate pane (ZELLIJ_READ_APPROVAL="zellij", with 's' to
  allow for the session). You can also set "elicitation" or "client".
- Activity logs default to ~/.local/state/zellij-yamcp/activity.jsonl
  (disable with "ZELLIJ_YAMCP_LOG": "off").
EOF
