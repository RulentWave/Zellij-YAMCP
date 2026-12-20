#!/usr/bin/env bash
set -euo pipefail

# Build and install zellij-ai-approval (WASM plugin + native MCP server + layout).
# Uses literal $HOME paths (never canonicalized across symlinks like /home -> /var/home)
# because Zellij 0.45.1 matches `file:` plugin URLs literally.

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

WASM_DEST="${HOME}/.config/zellij/plugins/zellij-ai-approval.wasm"
LAYOUT_DEST="${HOME}/.config/zellij/layouts/ai-approval.kdl"
BIN_DEST="${HOME}/.local/bin/zellij-ai-approval-mcp"

echo "==> Building native MCP server (zellij-ai-approval-mcp)..."
cargo build --release --bin zellij-ai-approval-mcp

echo "==> Building Zellij WASM plugin (zellij-ai-approval.wasm)..."
if ! cargo build --target wasm32-wasip1 --release --bin zellij-ai-approval; then
    echo "Error: wasm32-wasip1 build failed. Ensure the target is installed: rustup target add wasm32-wasip1" >&2
    exit 1
fi

mkdir -p "${HOME}/.config/zellij/plugins" "${HOME}/.config/zellij/layouts" "${HOME}/.local/bin"

echo "==> Installing WASM plugin to ${WASM_DEST}"
install -m 0644 "${SCRIPT_DIR}/target/wasm32-wasip1/release/zellij-ai-approval.wasm" "${WASM_DEST}"

echo "==> Installing native MCP server to ${BIN_DEST}"
install -m 0755 "${SCRIPT_DIR}/target/release/zellij-ai-approval-mcp" "${BIN_DEST}"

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
            // Left: agent / shell workspace terminal panes
            pane split_direction="horizontal" size="62%" {
                pane name="shell" focus=true {
                    // Normal interactive shell
                }
                pane name="logs" size="35%" {
                    // Secondary terminal pane for servers, builds, or logs
                }
            }

            // Right: persistent AI Approval Gate plugin pane
            pane size="38%" name="AI Approval Gate" {
                plugin location="file:${WASM_DEST}" {
                    pipe_name "ai_approval"
                    // Optional: start with auto-approve enabled ("true", "1", or "yes")
                    // auto_approve "true"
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

1. Launch a Zellij session with the Approval Gate layout:
     zellij --new-session-with-layout "${LAYOUT_DEST}"
   (or pass --session <session> to pick a specific session name)

2. Add this server entry to your MCP client configuration (mcp_config.json):

{
  "mcpServers": {
    "zellij-ai-approval": {
      "command": "${BIN_DEST}",
      "args": [],
      "env": {
        "ZELLIJ_PLUGIN_URL": "file:${WASM_DEST}",
        "ZELLIJ_PIPE_NAME": "ai_approval",
        "ZELLIJ_APPROVAL_TIMEOUT": "120"
      }
    }
  }
}

Notes:
- Omit ZELLIJ_SESSION to let the agent discover sessions dynamically via 'list_sessions'
  and target any session using the optional 'session' parameter (or set ZELLIJ_SESSION
  to pin a default session).
- Read-only tools ('list_sessions', 'list_panes', 'read_pane') require MCP 2025-06-18
  'elicitation/create' approval by default (fail-closed). If your MCP client does not
  advertise elicitation support and relies on its own tool-approval dialogs, add:
    "ZELLIJ_ALLOW_WITHOUT_ELICITATION": "true"
EOF
