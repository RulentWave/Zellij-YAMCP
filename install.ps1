#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Build and install zellij-yamcp (WASM plugin + native MCP server + layout) on Windows.
# Uses exact literal forward-slash `file:/C:/...` plugin URIs because Zellij 0.44+ matches
# `file:` plugin URLs literally.

if ([string]::IsNullOrWhiteSpace($env:APPDATA)) {
    [Console]::Error.WriteLine("Error: APPDATA environment variable must be set.")
    exit 1
}

if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    [Console]::Error.WriteLine("Error: LOCALAPPDATA environment variable must be set.")
    exit 1
}

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    [Console]::Error.WriteLine("Error: cargo not found in PATH.")
    exit 1
}

$ScriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ScriptDir)) {
    $ScriptDir = (Get-Location).Path
}

$PluginDir = Join-Path $env:APPDATA "Zellij\config\plugins"
$LayoutDir = Join-Path $env:APPDATA "Zellij\config\layouts"
$BinDir = Join-Path $env:LOCALAPPDATA "zellij-yamcp\bin"

$WasmDest = Join-Path $PluginDir "zellij-yamcp.wasm"
$LayoutDest = Join-Path $LayoutDir "yamcp.kdl"
$BinDest = Join-Path $BinDir "zellij-yamcp-mcp.exe"

# Literal forward-slash file URI (e.g. file:/C:/Users/alice/AppData/Roaming/Zellij/config/plugins/zellij-yamcp.wasm)
$WasmForward = $WasmDest -replace '\\', '/'
$PluginUrl = "file:/" + $WasmForward.TrimStart('/')

Push-Location -LiteralPath $ScriptDir
try {
    Write-Host "==> Building native MCP server (zellij-yamcp-mcp.exe)..."
    & cargo build --release --bin zellij-yamcp-mcp
    if ($LASTEXITCODE -ne 0) {
        [Console]::Error.WriteLine("Error: native MCP server build failed.")
        exit $LASTEXITCODE
    }

    Write-Host "==> Building Zellij WASM plugin (zellij-yamcp.wasm)..."
    & cargo build --target wasm32-wasip1 --release --bin zellij-yamcp
    if ($LASTEXITCODE -ne 0) {
        [Console]::Error.WriteLine("Error: wasm32-wasip1 build failed. Ensure the target is installed: rustup target add wasm32-wasip1")
        exit $LASTEXITCODE
    }

    New-Item -ItemType Directory -Force -Path $PluginDir, $LayoutDir, $BinDir | Out-Null

    $WasmSrc = Join-Path $ScriptDir "target\wasm32-wasip1\release\zellij-yamcp.wasm"
    $BinSrc = Join-Path $ScriptDir "target\release\zellij-yamcp-mcp.exe"

    Write-Host "==> Installing WASM plugin to $WasmDest"
    Copy-Item -Force -LiteralPath $WasmSrc -Destination $WasmDest

    Write-Host "==> Installing native MCP server to $BinDest"
    Copy-Item -Force -LiteralPath $BinSrc -Destination $BinDest

    $LayoutContent = @"
// Zellij layout for AI Terminal with the Approval Gate plugin.
//
// Launch a new session with:
//   zellij --new-session-with-layout "$LayoutDest"
// Or with a custom session name:
//   zellij --session <session> --new-session-with-layout "$LayoutDest"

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
                plugin location="$PluginUrl" {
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
"@

    if (Test-Path -LiteralPath $LayoutDest) {
        $BackupLayout = "$LayoutDest.bak"
        Write-Host "==> Existing layout found; backing up to $BackupLayout"
        Copy-Item -Force -LiteralPath $LayoutDest -Destination $BackupLayout
    }

    Write-Host "==> Installing rendered Zellij layout to $LayoutDest"
    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($LayoutDest, $LayoutContent + "`n", $Utf8NoBom)
}
finally {
    Pop-Location
}

$BinDestJson = $BinDest.Replace('\', '\\')
$AuditLogDefault = Join-Path $env:LOCALAPPDATA "zellij-yamcp\activity.jsonl"

Write-Host @"

Installation complete!

1. Choose how to load the plugin:

   Option A (Recommended — global load_plugins + plugins {} alias):
   Add this to %APPDATA%\Zellij\config\config.kdl:

     plugins {
         yamcp location="$PluginUrl" {
             pipe_name "yamcp"
             popup_mode "on_request_auto_hide"
             // notify "bell"
         }
     }
     load_plugins {
         yamcp
     }

   Option B (Dedicated split-pane layout):
     zellij --new-session-with-layout "$LayoutDest"
   (or pass --session <session> to pick a specific session name)

2. Add this server entry to your MCP client configuration (mcp_config.json):

{
  "mcpServers": {
    "zellij-yamcp": {
      "command": "$BinDestJson",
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
   "$PluginUrl" instead. When using the "yamcp" alias, leave
   ZELLIJ_PLUGIN_CONFIGURATION unset.

3. Verify your setup:
     & "$BinDest" --check   (alias: doctor)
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
- Activity logs default to: $AuditLogDefault
  (disable with "ZELLIJ_YAMCP_LOG": "off").
"@
