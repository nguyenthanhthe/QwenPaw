//! All 26 built-in QwenPaw tools registered into [`crate::registry::Toolkit`].

pub mod exec_web_tools;
pub mod file_tools;
pub mod meta_agent_tools;

use std::path::Path;
use std::sync::Arc;

use crate::registry::Toolkit;

pub(crate) fn path_to_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = if raw
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(r"\\?\UNC\"))
    {
        format!("//{}", &raw[8..])
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    let slash = stripped.replace('\\', "/");
    if slash.starts_with("//") {
        format!("file:{slash}")
    } else if slash.starts_with('/') {
        format!("file://{slash}")
    } else {
        format!("file:///{slash}")
    }
}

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

#[cfg(test)]
mod tests {
    use super::path_to_file_url;
    use std::path::Path;

    #[test]
    fn path_to_file_url_formats_unix_and_windows_paths() {
        assert_eq!(
            path_to_file_url(Path::new("/tmp/clip.mp4")),
            "file:///tmp/clip.mp4"
        );
        assert_eq!(
            path_to_file_url(Path::new(r"C:\Users\Alice\clip.mp4")),
            "file:///C:/Users/Alice/clip.mp4"
        );
        assert_eq!(
            path_to_file_url(Path::new(r"\\?\C:\Users\Alice\clip.mp4")),
            "file:///C:/Users/Alice/clip.mp4"
        );
        assert_eq!(
            path_to_file_url(Path::new(r"\\server\share\clip.mp4")),
            "file://server/share/clip.mp4"
        );
        assert_eq!(
            path_to_file_url(Path::new(r"\\?\UNC\server\share\clip.mp4")),
            "file://server/share/clip.mp4"
        );
    }
}
