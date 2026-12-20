#![forbid(unsafe_code)]

//! Shared protocol, validation, formatting, MCP JSON-RPC, and approval-gate
//! state machine library used by both the Zellij `0.45.1` WASM plugin
//! (`zellij-ai-approval`) and the native MCP server (`zellij-ai-approval-mcp`).

pub mod audit;
pub mod format;
pub mod mcp;
pub mod plugin;
pub mod protocol;
