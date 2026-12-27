#![forbid(unsafe_code)]

//! Shared protocol, validation, formatting, MCP JSON-RPC, and approval-gate
//! state machine library used by both the Zellij `0.45.1` WASM plugin
//! (`zellij-yamcp`) and the native MCP server (`zellij-yamcp-mcp`).

pub mod audit;
pub mod doctor;
pub mod format;
pub mod mcp;
pub mod plugin;
pub mod protocol;
