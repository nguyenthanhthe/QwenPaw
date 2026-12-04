//! All 26 built-in QwenPaw tools registered into [`crate::registry::Toolkit`].

pub mod exec_web_tools;
pub mod file_tools;
pub mod meta_agent_tools;

use std::sync::Arc;

use crate::registry::Toolkit;

/// Return all 26 built-in QwenPaw tool names in canonical order.
pub fn builtin_tool_names() -> Vec<&'static str> {
    vec![
        "read_file",
        "write_file",
        "edit_file",
        "append_file",
        "grep_search",
        "glob_search",
        "send_file_to_user",
        "execute_shell_command",
        "web_search",
        "web_fetch",
        "browser",
        "desktop_screenshot",
        "view_image",
        "view_video",
        "view_audio",
        "get_current_time",
        "set_user_timezone",
        "get_token_usage",
        "list_agents",
        "chat_with_agent",
        "submit_to_agent",
        "check_agent_task",
        "spawn_subagent",
        "delegate_external_agent",
        "run_tool_batch",
        "activate_f1_exploration_mode",
    ]
}

/// Register all 26 built-in QwenPaw tools into `toolkit`.
pub fn register_all_builtins(toolkit: &mut Toolkit) {
    // 1..=7: File & search tools
    toolkit.register(Arc::new(file_tools::ReadFileTool));
    toolkit.register(Arc::new(file_tools::WriteFileTool));
    toolkit.register(Arc::new(file_tools::EditFileTool));
    toolkit.register(Arc::new(file_tools::AppendFileTool));
    toolkit.register(Arc::new(file_tools::GrepSearchTool));
    toolkit.register(Arc::new(file_tools::GlobSearchTool));
    toolkit.register(Arc::new(file_tools::SendFileToUserTool));

    // 8..=15: Shell, web, browser, screenshot, and media tools
    toolkit.register(Arc::new(exec_web_tools::ExecuteShellCommandTool));
    toolkit.register(Arc::new(exec_web_tools::WebSearchTool));
    toolkit.register(Arc::new(exec_web_tools::WebFetchTool));
    toolkit.register(Arc::new(exec_web_tools::BrowserTool));
    toolkit.register(Arc::new(exec_web_tools::DesktopScreenshotTool));
    toolkit.register(Arc::new(exec_web_tools::ViewImageTool));
    toolkit.register(Arc::new(exec_web_tools::ViewVideoTool));
    toolkit.register(Arc::new(exec_web_tools::ViewAudioTool));

    // 16..=26: Time, usage, multi-agent, batch, and mode tools
    toolkit.register(Arc::new(meta_agent_tools::GetCurrentTimeTool));
    toolkit.register(Arc::new(meta_agent_tools::SetUserTimezoneTool));
    toolkit.register(Arc::new(meta_agent_tools::GetTokenUsageTool));
    toolkit.register(Arc::new(meta_agent_tools::ListAgentsTool));
    toolkit.register(Arc::new(meta_agent_tools::ChatWithAgentTool));
    toolkit.register(Arc::new(meta_agent_tools::SubmitToAgentTool));
    toolkit.register(Arc::new(meta_agent_tools::CheckAgentTaskTool));
    toolkit.register(Arc::new(meta_agent_tools::SpawnSubagentTool));
    toolkit.register(Arc::new(meta_agent_tools::DelegateExternalAgentTool));
    toolkit.register(Arc::new(meta_agent_tools::RunToolBatchTool));
    toolkit.register(Arc::new(meta_agent_tools::ActivateF1ExplorationModeTool));
}
