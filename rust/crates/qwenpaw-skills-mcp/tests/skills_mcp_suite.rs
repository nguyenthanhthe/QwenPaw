#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use qwenpaw_sandbox::{ExecutionResult, InteractiveProcess, ProcessSpawner, SpawnSpec};
use qwenpaw_skills_mcp::mail_mcp::{
    classify_folder, detect_special_folders, normalize_subject, parse_message_ids,
    InMemoryMailTransport, MailAccountConfig, MailFolderInfo, MailMcpServer, MailMessage,
    MailThreadStore,
};
use qwenpaw_skills_mcp::market::{
    HttpMarketProvider, MarketResult, MarketService, StaticCatalogProvider,
};
use qwenpaw_skills_mcp::mcp::{
    McpAccessEffect, McpAccessPolicy, McpAccessRule, McpClient, McpClientCreateRequest, McpManager,
    McpToolAccessOverride, McpToolDefaultPolicy, McpTransport, SseMcpClient, StdioMcpClient,
    StreamableHttpMcpClient,
};
use qwenpaw_skills_mcp::plugins::{PluginRegistry, PluginStatus};
use qwenpaw_skills_mcp::skills::{parse_skill_md, SkillManager, SkillScanHook, SkillScanVerdict};
use qwenpaw_types::{QwenPawError, Result};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn find_repo_path(parts: &[&str]) -> PathBuf {
    let mut dir = std::env::current_dir().expect("current_dir");
    loop {
        let mut candidate = dir.clone();
        for part in parts {
            candidate.push(part);
        }
        if candidate.exists() {
            return candidate;
        }
        if !dir.pop() {
            panic!("could not locate repo-relative path {parts:?} from current_dir");
        }
    }
}

fn build_zip(files: &[(&str, &str)]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        for (name, body) in files {
            zw.start_file(*name, opts).expect("start_file");
            zw.write_all(body.as_bytes()).expect("write_all");
        }
        zw.finish().expect("finish zip");
    }
    cursor.into_inner()
}

struct BlockingScanHook;

#[async_trait]
impl SkillScanHook for BlockingScanHook {
    async fn scan_dir(
        &self,
        skill_name: &str,
        _skill_dir: &std::path::Path,
    ) -> Result<SkillScanVerdict> {
        Ok(SkillScanVerdict::block(format!(
            "blocked suspicious skill {skill_name}"
        )))
    }
}

#[tokio::test]
async fn skills_frontmatter_zip_install_pool_and_scan_hook() {
    // Verify parsing a real upstream SKILL.md
    let real_md_path = find_repo_path(&[
        "src",
        "qwenpaw",
        "agents",
        "skills",
        "browser-en",
        "SKILL.md",
    ]);
    let real_md = std::fs::read_to_string(&real_md_path).expect("read browser-en SKILL.md");
    let (fm, body) = parse_skill_md(&real_md).expect("parse browser-en");
    assert_eq!(fm.name.as_deref(), Some("browser"));
    assert_eq!(fm.version_text, "0.3");
    assert_eq!(fm.emoji, "🌐");
    assert!(body.contains("# Browser"));

    // Build a valid skill zip with nested folder + references + scripts + requirements
    let skill_md = "\u{feff}---\r\nname: demo-skill\r\ndescription: Demo automation skill\r\nversion: \"1.2.0\"\r\ntags: [\"ops\", \"ops\", \"superlongtagname123456\"]\r\nmetadata:\r\n  qwenpaw:\r\n    emoji: \"🚀\"\r\n    requires:\r\n      bins: [\"rg\"]\r\n      env: [\"DEMO_TOKEN\"]\r\n      mcps: [\"mail\"]\r\n---\r\n# Demo Skill Body\r\n";
    let zip_bytes = build_zip(&[
        ("demo-wrapper/SKILL.md", skill_md),
        ("demo-wrapper/references/guide.md", "Reference text"),
        ("demo-wrapper/scripts/helper.py", "print('hi')"),
    ]);

    let tmp = std::env::temp_dir().join(format!("qwenpaw-skills-{}", Uuid::new_v4().simple()));
    let ws = tmp.join("workspace");
    let pool = tmp.join("skill_pool");
    let mgr = SkillManager::new(ws.clone(), pool.clone());

    let installed = mgr
        .install_from_zip(&zip_bytes, None, true, false)
        .await
        .expect("install zip");
    assert_eq!(installed.name, "demo-skill");
    assert_eq!(installed.emoji, "🚀");
    assert_eq!(installed.version_text, "1.2.0");
    assert_eq!(installed.requirements.require_bins, vec!["rg"]);
    assert_eq!(installed.requirements.require_envs, vec!["DEMO_TOKEN"]);
    assert_eq!(installed.requirements.require_mcps, vec!["mail"]);
    assert_eq!(installed.tags, vec!["ops", "superlongtagname"]);
    assert!(installed.enabled);

    let info = mgr
        .get_skill("demo-skill")
        .await
        .expect("get_skill")
        .expect("exists");
    assert!(info.references.contains_key("guide.md"));
    assert!(info.scripts.contains_key("helper.py"));

    // Disable -> enabled prompts drops it; update metadata -> persists.
    let disabled = mgr.disable_skill("demo-skill").await.expect("disable");
    assert!(!disabled.enabled);
    assert!(mgr
        .enabled_skill_prompts()
        .await
        .expect("prompts")
        .is_empty());

    let updated = mgr
        .set_skill_metadata(
            "demo-skill",
            Some(vec!["console".into(), "telegram".into()]),
            Some(true),
            Some(vec!["fast".into()]),
        )
        .await
        .expect("set metadata");
    assert_eq!(updated.channels, vec!["console", "telegram"]);
    assert!(updated.preload);
    assert_eq!(updated.tags, vec!["fast"]);

    let reenabled = mgr.enable_skill("demo-skill").await.expect("enable");
    assert!(reenabled.enabled);
    assert_eq!(mgr.enabled_skill_prompts().await.expect("prompts").len(), 1);

    // Pool import & list
    let pool_spec = mgr
        .pool_import_from_dir(&ws.join("skills/demo-skill"), Some("pooled-demo"), false)
        .await
        .expect("pool import");
    assert_eq!(pool_spec.name, "pooled-demo");
    assert_eq!(mgr.pool_list().await.expect("pool list").len(), 1);

    // Zip-slip traversal must be rejected
    let evil_zip = build_zip(&[("../escape/SKILL.md", "---\nname: evil\n---\n")]);
    let err = mgr
        .install_from_zip(&evil_zip, None, true, true)
        .await
        .expect_err("zip slip must fail");
    assert!(err.to_string().contains("unsafe path traversal"));

    // Blocking scan hook rejects installation with SkillScan
    let guarded_mgr =
        SkillManager::new(ws.clone(), pool.clone()).with_scan_hook(Arc::new(BlockingScanHook));
    let scan_err = guarded_mgr
        .install_from_zip(&zip_bytes, Some("blocked-skill"), true, true)
        .await
        .expect_err("scan hook must block");
    assert!(matches!(scan_err, QwenPawError::SkillScan(_)));

    assert!(mgr.uninstall("demo-skill").await.expect("uninstall"));
    assert!(mgr.list_skills().await.expect("list empty").is_empty());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn parse_skill_md_handles_bare_frontmatter_delimiters_without_panicking() {
    let (fm_bare, body_bare) = parse_skill_md("---").expect("parse bare ---");
    assert_eq!(fm_bare.name, None);
    assert_eq!(body_bare, "---");

    let (fm_bom, body_bom) = parse_skill_md("\u{feff}---").expect("parse BOM ---");
    assert_eq!(fm_bom.name, None);
    assert_eq!(body_bom, "---");

    let (fm_nl, body_nl) = parse_skill_md("---\n").expect("parse ---\\n");
    assert_eq!(fm_nl.name, None);
    assert_eq!(body_nl, "---\n");

    let (fm_crlf, body_crlf) = parse_skill_md("---\r\n").expect("parse ---\\r\\n");
    assert_eq!(fm_crlf.name, None);
    assert_eq!(body_crlf, "---\n");

    let (fm_unclosed, body_unclosed) =
        parse_skill_md("---\n# Unclosed").expect("parse unclosed ---");
    assert_eq!(fm_unclosed.name, None);
    assert_eq!(body_unclosed, "---\n# Unclosed");

    let (fm_utf8, body_utf8) =
        parse_skill_md("---\nname: 中文技能\ndescription: 描述\n---\n正文内容")
            .expect("parse utf8");
    assert_eq!(fm_utf8.name.as_deref(), Some("中文技能"));
    assert_eq!(fm_utf8.description, "描述");
    assert_eq!(body_utf8, "正文内容");
}

#[test]
fn parse_skill_md_handles_empty_frontmatter_and_rejects_non_delimiter_extra_lines() {
    let (fm_empty, body_empty) = parse_skill_md("---\n---\n正文").expect("parse empty frontmatter");
    assert_eq!(fm_empty.name, None);
    assert_eq!(body_empty, "正文");

    let (fm_empty_blank, body_empty_blank) =
        parse_skill_md("---\n\n---\n正文").expect("parse blank frontmatter");
    assert_eq!(fm_empty_blank.name, None);
    assert_eq!(body_empty_blank, "正文");

    let (fm_empty_eof, body_empty_eof) =
        parse_skill_md("---\n---").expect("parse empty frontmatter at EOF");
    assert_eq!(fm_empty_eof.name, None);
    assert_eq!(body_empty_eof, "");

    let (fm_eof, body_eof) =
        parse_skill_md("---\nname: test\n---").expect("parse closing delimiter at EOF");
    assert_eq!(fm_eof.name.as_deref(), Some("test"));
    assert_eq!(body_eof, "");

    let (fm_unclosed_extra, body_unclosed_extra) =
        parse_skill_md("---\nname: test\n---extra").expect("unclosed extra line");
    assert_eq!(fm_unclosed_extra.name, None);
    assert_eq!(body_unclosed_extra, "---\nname: test\n---extra");

    let err = parse_skill_md("---\nname: test\n---extra\n---\nbody")
        .expect_err("malformed YAML inside ---extra frontmatter should error");
    assert!(matches!(err, QwenPawError::Skills(_)));
}

struct MockStdioProcess {
    rx_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    alive: bool,
}

impl InteractiveProcess for MockStdioProcess {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        let text = String::from_utf8_lossy(data);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(req) = serde_json::from_str::<Value>(trimmed) {
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("");
                let reply = match method {
                    "initialize" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "protocolVersion": "2024-11-05", "serverInfo": { "name": "mock-stdio" } }
                    }),
                    "tools/list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [
                                { "name": "echo", "description": "Echo input", "inputSchema": { "type": "object" } },
                                { "name": "secret_op", "description": "Restricted", "inputSchema": { "type": "object" } }
                            ]
                        }
                    }),
                    "tools/call" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("called:{}", req["params"]["name"].as_str().unwrap_or("")) }],
                            "isError": false
                        }
                    }),
                    _ => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
                };
                let mut payload = format!("noise-banner\n{}\n", reply).into_bytes();
                self.rx_queue
                    .lock()
                    .expect("lock")
                    .push_back(std::mem::take(&mut payload));
            }
        }
        Ok(())
    }

    fn read_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.rx_queue.lock().expect("lock").pop_front())
    }

    fn read_chunk_timeout(&mut self, _timeout: Duration) -> Result<Option<Vec<u8>>> {
        if !self.alive {
            return Ok(None);
        }
        Ok(self
            .rx_queue
            .lock()
            .expect("lock")
            .pop_front()
            .or_else(|| Some(Vec::new())))
    }

    fn resize(&mut self, _rows: u16, _cols: u16) -> Result<()> {
        Ok(())
    }

    fn try_wait(&mut self) -> Result<Option<i32>> {
        Ok(if self.alive { None } else { Some(0) })
    }

    fn kill(&mut self) -> Result<()> {
        self.alive = false;
        Ok(())
    }
}

struct MockProcessSpawner;

#[async_trait]
impl ProcessSpawner for MockProcessSpawner {
    async fn execute(&self, _spec: SpawnSpec) -> Result<ExecutionResult> {
        Ok(ExecutionResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: false,
            duration_ms: 0,
            sandbox_violation: None,
        })
    }

    async fn spawn_interactive(
        &self,
        _spec: SpawnSpec,
        _cols: u16,
        _rows: u16,
    ) -> Result<Box<dyn InteractiveProcess>> {
        Ok(Box::new(MockStdioProcess {
            rx_queue: Arc::new(Mutex::new(VecDeque::new())),
            alive: true,
        }))
    }
}

async fn spawn_mock_http_mcp_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first_line = raw.lines().next().unwrap_or("");
                let body_part = raw.split("\r\n\r\n").nth(1).unwrap_or("");

                if first_line.starts_with("GET /sse") {
                    let sse = "event: endpoint\ndata: /messages\n\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        sse.len(),
                        sse
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }

                let req: Value = serde_json::from_str(body_part).unwrap_or_else(|_| json!({}));
                let id = req["id"].as_u64().unwrap_or(0);
                let method = req["method"].as_str().unwrap_or("");
                let result = match method {
                    "initialize" => {
                        json!({ "protocolVersion": "2024-11-05", "serverInfo": { "name": "mock-http" } })
                    }
                    "tools/list" => json!({
                        "tools": [{ "name": "ping_remote", "description": "Remote ping", "inputSchema": { "type": "object" } }]
                    }),
                    "tools/call" => json!({
                        "content": [{ "type": "text", "text": format!("remote:{}", req["params"]["name"].as_str().unwrap_or("")) }],
                        "isError": false
                    }),
                    _ => json!({}),
                };
                let envelope = json!({ "jsonrpc": "2.0", "id": id, "result": result });
                if first_line.starts_with("POST /messages") {
                    let sse = format!("event: message\ndata: {}\n\n", envelope);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        sse.len(),
                        sse
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let body = envelope.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });
    (format!("http://127.0.0.1:{port}"), handle)
}

#[tokio::test]
async fn mcp_http_sse_stdio_and_manager_policy_oauth() {
    let (base_url, server) = spawn_mock_http_mcp_server().await;

    // 1. Streamable HTTP MCP client
    let http_client =
        StreamableHttpMcpClient::new(format!("{base_url}/mcp"), BTreeMap::new(), Some(5.0))
            .expect("http client");
    let init = http_client.initialize().await.expect("http init");
    assert_eq!(init["serverInfo"]["name"], "mock-http");
    let tools = http_client.list_tools().await.expect("http list");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "ping_remote");
    let res = http_client
        .call_tool("ping_remote", json!({}))
        .await
        .expect("http call");
    assert_eq!(res["content"][0]["text"], "remote:ping_remote");
    http_client.close().await.expect("http close");

    // 2. SSE MCP client (GET /sse -> endpoint /messages -> SSE data reply)
    let sse_client =
        SseMcpClient::new(format!("{base_url}/sse"), BTreeMap::new(), Some(5.0)).expect("sse");
    let sse_init = sse_client.initialize().await.expect("sse init");
    assert_eq!(sse_init["serverInfo"]["name"], "mock-http");
    let sse_tools = sse_client.list_tools().await.expect("sse list");
    assert_eq!(sse_tools[0].name, "ping_remote");
    sse_client.close().await.expect("sse close");

    // 3. Stdio MCP client over EscapeScan-safe ProcessSpawner
    let spawner: Arc<dyn ProcessSpawner> = Arc::new(MockProcessSpawner);
    let stdio_client = StdioMcpClient::new(
        SpawnSpec::new("mock-mcp", Vec::<String>::new()),
        Arc::clone(&spawner),
    );
    let stdio_init = stdio_client.initialize().await.expect("stdio init");
    assert_eq!(stdio_init["serverInfo"]["name"], "mock-stdio");
    let stdio_tools = stdio_client.list_tools().await.expect("stdio tools");
    assert_eq!(stdio_tools.len(), 2);
    stdio_client.close().await.expect("stdio close");

    // 4. McpManager CRUD, whitelist, policy precedence, and OAuth lifecycle
    let tmp = std::env::temp_dir().join(format!("qwenpaw-mcp-{}", Uuid::new_v4().simple()));
    let state_path = tmp.join("mcp.json");
    let mgr = McpManager::with_spawner(Some(state_path.clone()), spawner);
    mgr.create_client(
        "local_stdio",
        McpClientCreateRequest {
            name: "Local Stdio".into(),
            description: "Test server".into(),
            enabled: true,
            transport: McpTransport::Stdio,
            url: String::new(),
            headers: BTreeMap::new(),
            command: "mock-mcp".into(),
            args: vec![],
            env: BTreeMap::new(),
            cwd: String::new(),
            http_timeout: Some(5.0),
            tools: Some(vec!["echo".into()]),
        },
    )
    .await
    .expect("create client");

    let listed = mgr.list_tools("local_stdio").await.expect("list_tools");
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .find(|t| t.name == "echo")
            .expect("echo")
            .enabled
    );
    assert!(
        !listed
            .iter()
            .find(|t| t.name == "secret_op")
            .expect("secret")
            .enabled
    );

    // Default policy is deny -> call_tool denied
    let denied = mgr
        .call_tool("local_stdio", "echo", json!({}), "console", Some("alice"))
        .await
        .expect_err("expected policy deny");
    assert!(matches!(denied, QwenPawError::SandboxViolation(_)));

    // Set nuanced policy with client + tool defaults + user override
    let policy = McpAccessPolicy {
        default_effect: McpAccessEffect::Deny,
        client_overrides: vec![McpAccessRule {
            source_type: "channel".into(),
            source_value: "console".into(),
            subject_type: "all".into(),
            subject_value: String::new(),
            effect: McpAccessEffect::Ask,
        }],
        tool_defaults: vec![McpToolDefaultPolicy {
            tool_name: "echo".into(),
            effect: McpAccessEffect::Allow,
        }],
        tool_overrides: vec![McpToolAccessOverride {
            source_type: "channel".into(),
            source_value: "console".into(),
            subject_type: "user".into(),
            subject_value: "banned_user".into(),
            effect: McpAccessEffect::Deny,
            tool_name: "echo".into(),
        }],
        unmanaged_rules_count: 0,
    };
    mgr.update_policy("local_stdio", policy)
        .await
        .expect("update policy");

    assert_eq!(
        mgr.evaluate_policy("local_stdio", "echo", "console", Some("alice"))
            .await,
        McpAccessEffect::Allow
    );
    assert_eq!(
        mgr.evaluate_policy("local_stdio", "echo", "console", Some("banned_user"))
            .await,
        McpAccessEffect::Deny
    );

    let ok_call = mgr
        .call_tool("local_stdio", "echo", json!({}), "console", Some("alice"))
        .await
        .expect("allowed call");
    assert_eq!(ok_call["content"][0]["text"], "called:echo");

    // Non-whitelisted tool rejected even if policy allows
    let wl_err = mgr
        .call_tool(
            "local_stdio",
            "secret_op",
            json!({}),
            "console",
            Some("alice"),
        )
        .await
        .expect_err("whitelist reject");
    assert!(wl_err.to_string().contains("whitelist"));

    // OAuth pending -> complete -> revoke
    let state_tok = mgr.start_oauth_pending("local_stdio", "read write").await;
    let oauth = mgr
        .complete_oauth(&state_tok, "cid-1", 1_999_999_999.0)
        .await
        .expect("complete oauth");
    assert!(oauth.authorized);
    mgr.revoke_oauth("local_stdio").await.expect("revoke");
    let toggled = mgr.toggle_client("local_stdio").await.expect("toggle");
    assert!(!toggled.enabled);

    mgr.close_all().await.expect("close all");
    server.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn plugins_validation_registry_and_market_service() {
    // 1. Validate real upstream hello plugin template
    let template_dir = find_repo_path(&["src", "qwenpaw", "plugins", "templates", "hello"]);
    let report = PluginRegistry::validate_dir(&template_dir);
    assert!(report.valid, "errors: {:?}", report.errors);
    assert_eq!(report.manifest.as_ref().expect("manifest").id, "hello-sdk");

    let tmp = std::env::temp_dir().join(format!("qwenpaw-plugins-{}", Uuid::new_v4().simple()));
    let plugins_root = tmp.join("plugins");
    let bad_dir = tmp.join("bad_plugin");
    std::fs::create_dir_all(&bad_dir).expect("mkdir");
    std::fs::write(
        bad_dir.join("plugin.json"),
        json!({
            "id": "INVALID ID!",
            "name": "",
            "version": "1.0.0",
            "entry": { "backend": "../escape.py" }
        })
        .to_string(),
    )
    .expect("write bad");
    let bad_report = PluginRegistry::validate_dir(&bad_dir);
    assert!(!bad_report.valid);
    assert!(bad_report.errors.len() >= 3);

    #[cfg(windows)]
    {
        let win_bad = tmp.join("win_bad_plugin");
        std::fs::create_dir_all(&win_bad).expect("mkdir");
        std::fs::write(
            win_bad.join("plugin.json"),
            json!({
                "id": "win-bad",
                "name": "Win Bad",
                "version": "1.0.0",
                "entry": { "backend": "C:escape.py" }
            })
            .to_string(),
        )
        .expect("write win bad");
        let win_report = PluginRegistry::validate_dir(&win_bad);
        assert!(!win_report.valid);
        assert!(win_report
            .errors
            .iter()
            .any(|e| e.contains("contains unsafe path")));
    }

    let mut registry = PluginRegistry::new(Some(tmp.join("plugin_state.json")));
    let installed = registry
        .install_from_dir(&template_dir, &plugins_root, false)
        .expect("install plugin");
    assert_eq!(installed.id, "hello-sdk");
    assert_eq!(installed.status, PluginStatus::Enabled);

    let disabled = registry.disable("hello-sdk").expect("disable");
    assert_eq!(disabled.status, PluginStatus::Disabled);
    registry
        .update_config(
            "hello-sdk",
            BTreeMap::from([("greeting".into(), json!("hi"))]),
        )
        .expect("config");
    assert_eq!(
        registry.get_config("hello-sdk").expect("get cfg")["greeting"],
        "hi"
    );
    assert!(registry.uninstall("hello-sdk").expect("uninstall"));

    // 2. MarketService with StaticCatalogProvider + live local mock HttpMarketProvider
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind market");
    let port = listener.local_addr().expect("addr").port();
    let market_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let body = json!({
                "results": [{
                    "source": "hub_http",
                    "slug": "remote-skill",
                    "name": "Remote Skill",
                    "description": "Fetched over HTTP",
                    "source_url": "https://example.com/remote-skill.zip",
                    "version": "0.9.0",
                    "author": "qwenpaw"
                }],
                "total": 1,
                "has_more": false
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let mut market = MarketService::new();
    market.register_provider(Arc::new(StaticCatalogProvider::new(
        "local",
        "Local Catalog",
        vec![MarketResult {
            source: "local".into(),
            slug: "pdf-helper".into(),
            name: "PDF Helper".into(),
            description: Some("Extract forms".into()),
            source_url: "https://example.com/pdf.zip".into(),
            version: Some("1.0.0".into()),
            author: Some("qwenpaw".into()),
            icon_url: None,
            stats: None,
        }],
    )));
    market.register_provider(Arc::new(
        HttpMarketProvider::new(
            "hub_http",
            "HTTP Hub",
            format!("http://127.0.0.1:{port}/search"),
        )
        .expect("http provider"),
    ));
    assert_eq!(market.list_providers().len(), 2);

    let pages = BTreeMap::from([("local".to_string(), 1), ("hub_http".to_string(), 1)]);
    let resp = market.search("pdf", &pages, 10, "en", None).await;
    assert!(resp.errors.is_empty());
    assert_eq!(resp.results.len(), 2);

    market_srv.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn mail_mcp_sqlite_thread_store_and_jsonrpc_stdio_server() {
    // Pure helpers parity
    assert_eq!(
        normalize_subject("Re: 回复：Fwd[2]: Hello World"),
        "hello world"
    );
    assert_eq!(
        parse_message_ids("ref <a@x.com> <b@y.com>"),
        vec!["<a@x.com>", "<b@y.com>"]
    );
    assert_eq!(classify_folder("INBOX", &[]), "inbox");
    assert_eq!(classify_folder("已发送", &[]), "sent");
    assert_eq!(classify_folder("已删除", &[]), "trash");
    let specials = detect_special_folders(&[
        MailFolderInfo {
            name: "INBOX".into(),
            flags: vec![],
            message_count: 1,
        },
        MailFolderInfo {
            name: "已发送".into(),
            flags: vec![],
            message_count: 0,
        },
        MailFolderInfo {
            name: "Trash".into(),
            flags: vec!["\\Trash".into()],
            message_count: 0,
        },
    ]);
    assert_eq!(specials["trash"], "Trash");

    // Seed InMemoryMailTransport + SQLite MailThreadStore
    let transport = Arc::new(InMemoryMailTransport::new());
    transport
        .seed_message(MailMessage {
            folder: "INBOX".into(),
            uid: "101".into(),
            message_id: "<root-1@example.com>".into(),
            in_reply_to: String::new(),
            references: vec![],
            subject: "Quarterly Report".into(),
            from: "boss@example.com".into(),
            to: vec!["me@163.com".into()],
            cc: vec![],
            timestamp: chrono::Utc::now().timestamp() - 60,
            body: "Please send the quarterly numbers.".into(),
            flags: vec![],
        })
        .await;

    let store = Arc::new(MailThreadStore::open_in_memory().expect("sqlite mem"));
    let cfg = MailAccountConfig::for_email("me@163.com", "authcode12345678").expect("cfg");
    let server = Arc::new(MailMcpServer::new(Some(cfg), transport, store));

    // Drive server over async duplex stdio transport!
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_clone = Arc::clone(&server);
    let srv_task = tokio::spawn(async move {
        srv_clone
            .serve_stdio(BufReader::new(srv_r), srv_w)
            .await
            .expect("serve_stdio");
    });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    async fn rpc(
        w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
        r: &mut tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
        req: Value,
    ) -> Value {
        let mut line = req.to_string();
        line.push('\n');
        w.write_all(line.as_bytes()).await.expect("write");
        w.flush().await.expect("flush");
        let resp_line = r.next_line().await.expect("read").expect("eof");
        serde_json::from_str(&resp_line).expect("json resp")
    }

    let init = rpc(
        &mut cli_w,
        &mut cli_lines,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
    )
    .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "qwenpawmail-mcp");

    let tools = rpc(
        &mut cli_w,
        &mut cli_lines,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(tools["result"]["tools"].as_array().map(Vec::len), Some(21));

    // list_messages indexes the seeded message into SQLite MailThreadStore
    let listed = rpc(
        &mut cli_w,
        &mut cli_lines,
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "list_messages", "arguments": { "folder": "INBOX", "limit": 10 } }
        }),
    )
    .await;
    assert_eq!(listed["result"]["isError"], false);

    // reply_message sends reply and links into the SAME thread via In-Reply-To!
    let replied = rpc(
        &mut cli_w,
        &mut cli_lines,
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "reply_message",
                "arguments": { "folder": "INBOX", "uid": "101", "body": "Numbers attached." }
            }
        }),
    )
    .await;
    assert_eq!(replied["result"]["isError"], false);
    let reply_body: Value = serde_json::from_str(
        replied["result"]["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    let thread_id = reply_body["thread_id"].as_str().expect("tid").to_string();

    // get_thread must show 2 messages in the thread!
    let thread_res = rpc(
        &mut cli_w,
        &mut cli_lines,
        json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "get_thread", "arguments": { "thread_id": thread_id } }
        }),
    )
    .await;
    let thread_json: Value = serde_json::from_str(
        thread_res["result"]["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(thread_json["thread"]["message_count"], 2);

    // update_thread custom label succeeds; system label "inbox" rejected
    let lbl_ok = rpc(
        &mut cli_w,
        &mut cli_lines,
        json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": { "name": "update_thread", "arguments": { "thread_id": thread_id, "add_labels": ["urgent"] } }
        }),
    )
    .await;
    assert_eq!(lbl_ok["result"]["isError"], false);

    let lbl_sys = rpc(
        &mut cli_w,
        &mut cli_lines,
        json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": { "name": "update_thread", "arguments": { "thread_id": thread_id, "add_labels": ["inbox"] } }
        }),
    )
    .await;
    assert_eq!(lbl_sys["result"]["isError"], true);

    // search_threads + get_mailbox_stats + delete_thread
    let stats_res = rpc(
        &mut cli_w,
        &mut cli_lines,
        json!({
            "jsonrpc": "2.0", "id": 8, "method": "tools/call",
            "params": { "name": "get_mailbox_stats", "arguments": { "days": 30 } }
        }),
    )
    .await;
    let stats_json: Value = serde_json::from_str(
        stats_res["result"]["content"][0]["text"]
            .as_str()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(stats_json["total_messages"], 2);
    assert_eq!(stats_json["total_threads"], 1);

    let del_res = rpc(
        &mut cli_w,
        &mut cli_lines,
        json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": { "name": "delete_thread", "arguments": { "thread_id": thread_id } }
        }),
    )
    .await;
    assert_eq!(del_res["result"]["isError"], false);

    cli_w.shutdown().await.expect("shutdown");
    drop(cli_w);
    drop(cli_lines);
    srv_task.await.expect("srv join");
}
