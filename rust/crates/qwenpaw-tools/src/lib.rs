#![forbid(unsafe_code)]
//! Pure-Rust built-in agent tools (all 26 QwenPaw tools), tool-call streaming
//! coordinator (`ToolCallTracker`), and safe workspace file service.

pub mod builtins;
pub mod registry;
pub mod tool_calls;
pub mod workspace_files;

pub use builtins::{builtin_tool_names, register_all_builtins};
pub use registry::{
    AgentToolBridge, Tool, ToolContext, ToolDefinition, ToolInfo, ToolOutput, Toolkit,
};
pub use tool_calls::{ToolCallChunk, ToolCallRecord, ToolCallState, ToolCallTracker};
pub use workspace_files::{
    FileMetadataView, FileTreeEntry, FileTreePage, MdFileInfo, ProjectDirView, WorkspaceFileService,
};
