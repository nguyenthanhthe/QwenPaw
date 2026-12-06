#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use async_trait::async_trait;
use qwenpaw_config::{ConfigStore, ToolsConfig};
use qwenpaw_security::ToolGuardEngine;
use qwenpaw_storage::TokenUsageManager;
use qwenpaw_tools::{
    builtin_tool_names, AgentToolBridge, ToolCallState, ToolCallTracker, ToolContext, Toolkit,
    WorkspaceFileService,
};
use qwenpaw_types::{QwenPawError, Result, TRUNCATION_NOTICE_MARKER};
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct MockAgentBridge;

#[async_trait]
impl AgentToolBridge for MockAgentBridge {
    async fn list_agents(&self) -> Result<Value> {
        Ok(json!({ "agents": [{ "id": "default", "name": "Default" }] }))
    }

    async fn chat_with_agent(
        &self,
        to_agent: &str,
        text: &str,
        _session_id: Option<&str>,
        _timeout_secs: u64,
    ) -> Result<Value> {
        Ok(json!({ "from": to_agent, "reply": format!("echo:{text}") }))
    }

    async fn submit_to_agent(
        &self,
        to_agent: &str,
        _text: &str,
        _session_id: Option<&str>,
        _timeout_secs: Option<f64>,
    ) -> Result<Value> {
        Ok(json!({ "task_id": format!("task-{to_agent}-1"), "status": "queued" }))
    }

    async fn check_agent_task(&self, task_id: &str) -> Result<Value> {
        Ok(json!({ "task_id": task_id, "status": "completed", "result": "ok" }))
    }

    async fn spawn_subagent(&self, params: Value) -> Result<Value> {
        Ok(json!({ "spawned": true, "task": params["task"] }))
    }
}

#[test]
fn all_26_builtin_tools_are_registered() {
    let tk = Toolkit::with_builtins();
    let expected = builtin_tool_names();
    assert_eq!(expected.len(), 26);
    for name in &expected {
        assert!(tk.get(name).is_some(), "missing builtin tool '{name}'");
    }
    let infos = tk.list_info(&ToolsConfig::default());
    assert_eq!(infos.len(), 26);
    // `delegate_external_agent` defaults to disabled.
    assert!(!tk.is_enabled("delegate_external_agent"));
    assert!(tk.is_enabled("read_file"));
}

#[tokio::test]
async fn file_crud_grep_glob_and_send_file() {
    let dir = tempdir().unwrap();
    let tk = Toolkit::with_builtins();
    let ctx = ToolContext::new("default", "sess-1", dir.path());

    // write_file -> read_file -> edit_file -> append_file
    tk.execute(
        &ctx,
        "write_file",
        json!({ "file_path": "src/demo.txt", "content": "alpha\nbeta\ngamma\n" }),
    )
    .await
    .unwrap();

    let slice = tk
        .execute(
            &ctx,
            "read_file",
            json!({ "file_path": "src/demo.txt", "start_line": 2, "end_line": 3 }),
        )
        .await
        .unwrap();
    assert_eq!(slice.text_content(), "2: beta\n3: gamma");

    tk.execute(
        &ctx,
        "edit_file",
        json!({ "file_path": "src/demo.txt", "old_text": "beta", "new_text": "BETA_UPDATED" }),
    )
    .await
    .unwrap();

    tk.execute(
        &ctx,
        "append_file",
        json!({ "file_path": "src/demo.txt", "content": "delta\n" }),
    )
    .await
    .unwrap();

    // grep_search with regex + case-insensitive + include_pattern
    let grep = tk
        .execute(
            &ctx,
            "grep_search",
            json!({
                "pattern": "beta_\\w+",
                "is_regex": true,
                "case_sensitive": false,
                "include_pattern": "*.txt"
            }),
        )
        .await
        .unwrap();
    assert!(grep.text_content().contains("BETA_UPDATED"));

    // glob_search
    let glob = tk
        .execute(&ctx, "glob_search", json!({ "pattern": "**/*.txt" }))
        .await
        .unwrap();
    assert!(glob.text_content().contains("src/demo.txt"));

    // send_file_to_user
    let delivered = tk
        .execute(
            &ctx,
            "send_file_to_user",
            json!({ "file_path": "src/demo.txt" }),
        )
        .await
        .unwrap();
    assert!(!delivered.is_error);
    assert_eq!(delivered.content.len(), 2);
}

#[tokio::test]
async fn execute_shell_command_and_tool_guard_blocking() {
    let dir = tempdir().unwrap();
    let tk = Toolkit::with_builtins();
    let mut guard = ToolGuardEngine::new();
    guard.set_enabled(true);
    let mut ctx = ToolContext::new("default", "sess-shell", dir.path());
    ctx.guard = Arc::new(guard);

    // Safe command runs through PortablePtySpawner cleanly.
    #[cfg(unix)]
    let ok_out = tk
        .execute(
            &ctx,
            "execute_shell_command",
            json!({ "command": "printf \"hello_\\\nrust_tools\"" }),
        )
        .await
        .unwrap();
    #[cfg(windows)]
    let ok_out = tk
        .execute(
            &ctx,
            "execute_shell_command",
            json!({ "command": "echo hello_rust_tools" }),
        )
        .await
        .unwrap();
    assert!(!ok_out.is_error);
    assert!(ok_out.text_content().contains("hello_rust_tools"));

    // Catastrophic command `rm -rf /` MUST be blocked by ToolGuardEngine BEFORE execution!
    let blocked = tk
        .execute(
            &ctx,
            "execute_shell_command",
            json!({ "command": "rm -rf /" }),
        )
        .await;
    assert!(matches!(blocked, Err(QwenPawError::SandboxViolation(_))));
}

#[tokio::test]
async fn web_fetch_and_web_search_against_local_mock_http() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp = if req.starts_with("GET /page") {
                let body =
                    "<html><body><h1>Hello QwenPaw</h1><p>Pure <b>Rust</b>!</p></body></html>";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            } else {
                let body = r#"{"results":[{"title":"QwenPaw Docs","url":"https://qwenpaw.example","content":"Fast Rust agent"}]}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            };
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let dir = tempdir().unwrap();
    let tk = Toolkit::with_builtins();
    let mut ctx = ToolContext::new("default", "sess-web", dir.path());
    ctx.tool_configs.insert(
        "web_search".to_string(),
        BTreeMap::from([
            ("provider".to_string(), json!("tavily")),
            (
                "endpoint".to_string(),
                json!(format!("http://{addr}/search")),
            ),
            ("api_key".to_string(), json!("test-key")),
        ]),
    );

    let fetched = tk
        .execute(
            &ctx,
            "web_fetch",
            json!({ "url": format!("http://{addr}/page") }),
        )
        .await
        .unwrap();
    assert!(!fetched.is_error);
    assert!(fetched.text_content().contains("Hello QwenPaw"));
    assert!(fetched.text_content().contains("Rust"));

    let searched = tk
        .execute(&ctx, "web_search", json!({ "search_term": "qwenpaw rust" }))
        .await
        .unwrap();
    assert!(!searched.is_error);
    assert!(searched.text_content().contains("QwenPaw Docs"));

    server.await.unwrap();
}

#[tokio::test]
async fn run_tool_batch_and_output_offloading_and_tracker() {
    let dir = tempdir().unwrap();
    let tk = Arc::new(Toolkit::with_builtins());
    let tracker = Arc::new(ToolCallTracker::new());
    let mut ctx = ToolContext::new("default", "sess-batch", dir.path());
    ctx.toolkit = Some(tk.clone());
    ctx.tool_calls = Some(tracker.clone());

    let batch = tk
        .execute(
            &ctx,
            "run_tool_batch",
            json!({
                "actions": [
                    { "tool": "write_file", "args": { "file_path": "b.txt", "content": "batch-ok" } },
                    { "tool": "read_file", "args": { "file_path": "b.txt" } }
                ],
                "last_only": true
            }),
        )
        .await
        .unwrap();
    assert!(!batch.is_error);
    assert!(batch.text_content().contains("batch-ok"));

    // Oversized output truncation & disk offloading check.
    ctx.max_output_bytes = 64;
    fs::write(dir.path().join("big.txt"), "A".repeat(256)).unwrap();
    let big = tk
        .execute(&ctx, "read_file", json!({ "file_path": "big.txt" }))
        .await
        .unwrap();
    assert!(big.text_content().contains(TRUNCATION_NOTICE_MARKER));
    assert!(big.metadata.contains_key("offload_path"));

    // ToolCallTracker live broadcast streaming, deadline extension, and cancellation.
    tracker
        .start("s-track", "call-1", "demo", Some(30.0))
        .unwrap();
    let mut rx = tracker.subscribe("s-track", "call-1").unwrap();
    tracker
        .append_output("s-track", "call-1", "chunk-1")
        .unwrap();
    let chunk = rx.recv().await.unwrap();
    assert_eq!(chunk.text, "chunk-1");
    tracker.extend_deadline("s-track", "call-1", 15.0).unwrap();
    let cancelled = tracker.cancel("s-track", "call-1").unwrap();
    assert_eq!(cancelled.state, ToolCallState::Cancelled);
    assert_eq!(tracker.list("s-track").unwrap().len(), 1);
}

#[tokio::test]
async fn meta_tools_agent_bridge_and_workspace_files() {
    let dir = tempdir().unwrap();
    let tk = Toolkit::with_builtins();
    let cfg_store = Arc::new(ConfigStore::new(dir.path()));
    let usage_mgr = Arc::new(TokenUsageManager::new(dir.path().join("token_usage.json")));
    usage_mgr.record("openai", "gpt-4o", 400, 100, 0, 0, 0, false, None, None);

    let mut ctx = ToolContext::new("default", "sess-meta", dir.path());
    ctx.config_store = Some(cfg_store.clone());
    ctx.token_usage = Some(usage_mgr);
    ctx.agent_bridge = Some(Arc::new(MockAgentBridge));

    let tz_set = tk
        .execute(
            &ctx,
            "set_user_timezone",
            json!({ "timezone_name": "Asia/Beijing" }),
        )
        .await
        .unwrap();
    assert!(tz_set.text_content().contains("Asia/Shanghai"));
    assert_eq!(
        cfg_store.load_config().unwrap().user_timezone,
        "Asia/Shanghai"
    );

    let now_out = tk
        .execute(&ctx, "get_current_time", json!({}))
        .await
        .unwrap();
    assert!(now_out.text_content().contains("Asia/Shanghai"));

    let usage_out = tk
        .execute(&ctx, "get_token_usage", json!({ "days": 7 }))
        .await
        .unwrap();
    assert!(usage_out.text_content().contains("400"));

    let agents = tk.execute(&ctx, "list_agents", json!({})).await.unwrap();
    assert!(agents.text_content().contains("Default"));

    let reply = tk
        .execute(
            &ctx,
            "chat_with_agent",
            json!({ "to_agent": "helper", "text": "ping" }),
        )
        .await
        .unwrap();
    assert!(reply.text_content().contains("echo:ping"));

    assert!(!ctx.f1_exploration_mode.load(Ordering::SeqCst));
    tk.execute(&ctx, "activate_f1_exploration_mode", json!({}))
        .await
        .unwrap();
    assert!(ctx.f1_exploration_mode.load(Ordering::SeqCst));

    // WorkspaceFileService boundary & CRUD checks.
    let ws = WorkspaceFileService::new(dir.path());
    ws.write_md_file("AGENTS.md", "# Agents").unwrap();
    assert_eq!(ws.read_md_file("AGENTS.md").unwrap(), "# Agents");
    assert_eq!(ws.list_md_files().unwrap().len(), 1);
    assert!(ws.resolve_inside("../escape.txt").is_err());
    assert!(ws.resolve_inside("CON.txt").is_err());

    let page = ws.tree("", None, Some(10)).unwrap();
    assert!(page.entries.iter().any(|e| e.name == "AGENTS.md"));
}

#[test]
fn workspace_validate_project_dirs_handles_existing_missing_and_verbatim_paths() {
    let dir = tempdir().unwrap();
    let ws_root = dir.path().join("ws");
    let other_dir = dir.path().join("other");
    fs::create_dir_all(&ws_root).unwrap();
    fs::create_dir_all(&other_dir).unwrap();

    let ws = WorkspaceFileService::new(&ws_root);
    let ws_with_dot = ws_root.join(".");
    let ws_with_parent = other_dir.join("..").join("ws");
    let missing_sibling = dir.path().join("does_not_exist");

    let entries = vec![
        (ws_root.display().to_string(), Some("main".to_string())),
        (ws_with_dot.display().to_string(), None),
        (ws_with_parent.display().to_string(), None),
        (other_dir.display().to_string(), Some("other".to_string())),
        (missing_sibling.display().to_string(), None),
        ("   ".to_string(), None),
    ];
    let views = ws.validate_project_dirs(&entries);
    assert_eq!(views.len(), 6);

    assert!(views[0].exists && views[0].is_workspace);
    assert_eq!(views[0].label.as_deref(), Some("main"));
    assert!(views[1].exists && views[1].is_workspace);
    assert!(views[2].exists && views[2].is_workspace);
    assert!(views[3].exists && !views[3].is_workspace);
    assert!(!views[4].exists && !views[4].is_workspace);
    assert!(!views[5].exists && !views[5].is_workspace);

    // Non-existent workspace root still compares equal to matching non-existent lexical path.
    let missing_ws_root = dir.path().join("future_ws");
    let missing_ws = WorkspaceFileService::new(&missing_ws_root);
    let missing_equiv = dir.path().join("other").join("..").join("future_ws");
    let missing_views = missing_ws.validate_project_dirs(&[
        (missing_ws_root.display().to_string(), None),
        (missing_equiv.display().to_string(), None),
        (other_dir.display().to_string(), None),
    ]);
    assert!(!missing_views[0].exists && missing_views[0].is_workspace);
    assert!(!missing_views[1].exists && missing_views[1].is_workspace);
    assert!(missing_views[2].exists && !missing_views[2].is_workspace);

    #[cfg(windows)]
    {
        let canonical = ws_root.canonicalize().unwrap();
        let raw = canonical.to_string_lossy();
        let verbatim = if raw.starts_with(r"\\?\") {
            raw.to_string()
        } else {
            format!(r"\\?\{raw}")
        };
        let win_views = ws.validate_project_dirs(&[(verbatim, None)]);
        assert!(win_views[0].exists && win_views[0].is_workspace);
    }
}
