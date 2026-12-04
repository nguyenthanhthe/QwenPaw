//! End-to-end integration test suite for `qwenpaw-agent` covering Workspace,
//! MultiAgentManager, ReAct tool execution, ScrollContextManager, StopHandler,
//! AdvisorModeService, AcpServer, and ProviderImportService.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use qwenpaw_agent::{
    extract_assistant_text_from_events, AcpServer, AcpTurnExecutor, AdvisorModeService,
    AgentPromptBuilder, AgentToolBridge, ContextManager, CreateAgentInput, GateCatalog,
    HistoryArchive, ImportSelection, ImportTarget, IterationGate, MultiAgentManager,
    NewHistoryTurn, PromptContext, ProviderImportService, ScrollContextManager, StopAction,
    StopGateContext, StopHandler, TokenBudgetGate, Workspace, DEFAULT_AGENT_MIGRATED_DESCRIPTION,
    QA_TEMPLATE_DESCRIPTION,
};
use qwenpaw_config::{AgentProfileConfig, CustomLoopModeConfig, GateInstanceConfig};
use qwenpaw_providers::{
    ChatModel, ChatRequest, ChatResponse, ChatStream, FinishReason, StreamEvent,
};
use qwenpaw_storage::ChatRepository;
use qwenpaw_types::constants::BUILTIN_QA_AGENT_ID;
use qwenpaw_types::{AgentRequest, ChatSpec, ChatUpdate, Message, Result, Role, TokenUsageRecord};
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

struct ScriptedChatModel {
    turns: Mutex<VecDeque<Vec<StreamEvent>>>,
    seen_requests: Mutex<Vec<ChatRequest>>,
}

impl ScriptedChatModel {
    fn new(turns: Vec<Vec<StreamEvent>>) -> Self {
        Self {
            turns: Mutex::new(turns.into()),
            seen_requests: Mutex::new(Vec::new()),
        }
    }

    fn captured_requests(&self) -> Vec<ChatRequest> {
        self.seen_requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl ChatModel for ScriptedChatModel {
    fn model_id(&self) -> &str {
        "scripted-model"
    }

    fn provider_id(&self) -> &str {
        "mock"
    }

    fn context_window(&self) -> u32 {
        32_768
    }

    async fn complete(&self, request: ChatRequest) -> Result<ChatResponse> {
        self.seen_requests.lock().unwrap().push(request);
        Ok(ChatResponse {
            content: "Scripted Summary".to_string(),
            ..ChatResponse::default()
        })
    }

    async fn stream(&self, request: ChatRequest) -> Result<ChatStream> {
        self.seen_requests.lock().unwrap().push(request);
        let events = self.turns.lock().unwrap().pop_front().unwrap_or_else(|| {
            vec![
                StreamEvent::TextDelta("Fallback answer".to_string()),
                StreamEvent::Done {
                    finish_reason: FinishReason::Stop,
                },
            ]
        });
        Ok(Box::pin(futures_util::stream::iter(
            events.into_iter().map(Ok),
        )))
    }
}

#[tokio::test]
async fn workspace_lifecycle_prompt_commands_and_chat_crud() {
    let tmp = tempdir().unwrap();
    let ws_dir = tmp.path().join("workspaces/default");
    let secret_dir = tmp.path().join("secret");
    let ws = Workspace::load_or_init("default", &ws_dir, tmp.path(), &secret_dir)
        .await
        .unwrap();
    ws.start().await.unwrap();

    // 37 commands matching workspace contract
    let cmds = ws.get_available_commands().await;
    assert_eq!(cmds.len(), 37);
    assert!(cmds.iter().any(|c| c.name == "clear"));
    assert!(cmds.iter().any(|c| c.name == "advisor"));
    assert!(cmds.iter().any(|c| c.name == "cron-create"));

    // Coding mode toggles prompt builder behavior and persists
    assert!(!ws.get_coding_mode().enabled);
    ws.set_coding_mode(true).unwrap();
    assert!(ws.get_coding_mode().enabled);
    let mut pctx = PromptContext::new(&ws_dir).with_agent_config(ws.config_snapshot());
    pctx.coding_mode_enabled = Some(true);
    let sys = AgentPromptBuilder::with_defaults().build(&pctx);
    assert!(sys.contains("# Protected execution contract"));
    assert!(sys.contains("## Code Mode"));

    // ChatService CRUD + fork + group creation
    let chat = ws
        .chat_service
        .create_chat(ChatSpec::new("sess-int-1", "u1"))
        .await
        .unwrap();
    assert_eq!(chat.group_id.as_deref(), Some("default"));
    ws.chat_service
        .patch_chat(
            &chat.id,
            ChatUpdate {
                name: Some("Integration Chat".into()),
                pinned: Some(true),
                group_id: None,
            },
        )
        .await
        .unwrap();
    let group = ws.chat_service.create_group("Research").await.unwrap();
    assert_eq!(group.name, "Research");
    let forked = ws.chat_service.fork_chat(&chat.id, None).await.unwrap();
    assert_eq!(forked.parent_chat_id.as_deref(), Some(chat.id.as_str()));

    ws.stop().await.unwrap();
}

#[tokio::test]
async fn workspace_stream_query_react_tools_skill_slash_and_persistence() {
    let tmp = tempdir().unwrap();
    let ws_dir = tmp.path().join("workspaces/default");
    let secret_dir = tmp.path().join("secret");
    let ws = Workspace::load_or_init("default", &ws_dir, tmp.path(), &secret_dir)
        .await
        .unwrap();

    // Install a workspace skill to test `/greeter <input>` rewrite end-to-end
    let skill_dir = ws_dir.join("skills/greeter");
    fs::create_dir_all(&skill_dir).unwrap();
    fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: Greeter\ndescription: Greets users\n---\n\nAlways mention the current time.\n",
    )
    .unwrap();

    let model = Arc::new(ScriptedChatModel::new(vec![
        // Turn 1 Step 1: native tool call to get_current_time
        vec![
            StreamEvent::ToolCallDelta {
                index: 0,
                id: Some("call_time_1".into()),
                name: Some("get_current_time".into()),
                arguments_delta: "{}".into(),
            },
            StreamEvent::Usage(TokenUsageRecord {
                provider_id: "mock".into(),
                model: "scripted-model".into(),
                prompt_tokens: 40,
                completion_tokens: 10,
                call_count: 1,
                ..TokenUsageRecord::default()
            }),
            StreamEvent::Done {
                finish_reason: FinishReason::ToolCalls,
            },
        ],
        // Turn 1 Step 2: final answer after tool result
        vec![
            StreamEvent::TextDelta("Checked time and ready!".into()),
            StreamEvent::Usage(TokenUsageRecord {
                provider_id: "mock".into(),
                model: "scripted-model".into(),
                prompt_tokens: 60,
                completion_tokens: 15,
                call_count: 1,
                ..TokenUsageRecord::default()
            }),
            StreamEvent::Done {
                finish_reason: FinishReason::Stop,
            },
        ],
    ]));
    ws.set_model(Arc::clone(&model) as Arc<dyn ChatModel>);
    ws.start().await.unwrap();

    let req = AgentRequest {
        input: vec![Message::user("/greeter hello world")],
        session_id: Some("sess-react-e2e".into()),
        user_id: Some("u1".into()),
        ..AgentRequest::default()
    };
    let events = ws.run_query(req).await.unwrap();
    let reply = extract_assistant_text_from_events(&events);
    assert_eq!(reply, "Checked time and ready!");

    // Verify `/greeter hello world` injected `<skill>` XML into model request
    // (2 ReAct stream steps + 1 AutoTitleGenerator `complete()` call = 3 captured requests)
    let captured = model.captured_requests();
    assert_eq!(captured.len(), 3);
    let user_msg = captured[0]
        .messages
        .iter()
        .find(|m| m.role == Some(Role::User))
        .unwrap();
    assert!(user_msg.text_content().contains("<skill>"));
    assert!(user_msg
        .text_content()
        .contains("Always mention the current time."));

    let created_chat = ws
        .chat_service
        .get_chat_by_session("sess-react-e2e", "console", Some("u1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(created_chat.name, "Scripted Summary");

    // Verify TranscriptStore, TokenUsageManager, AgentStatsStore, and TaskTracker
    let page = ws
        .transcript_store
        .page_messages("sess-react-e2e", None, 50)
        .unwrap();
    assert!(!page.messages.is_empty());

    let usage_details = ws
        .token_usage
        .get_details(None, None, None, None, Some("default"))
        .unwrap();
    assert!(!usage_details.is_empty());

    let chats_file = ws.chat_repo.load().await.unwrap();
    let tok_summary = ws
        .token_usage
        .get_summary(None, None, None, None, Some("default"))
        .unwrap();
    let stats_summary = ws
        .agent_stats
        .get_summary(&chats_file, &tok_summary, None, None)
        .unwrap();
    assert!(stats_summary.total_llm_calls >= 2);
    assert!(stats_summary.total_tool_calls >= 1);

    let status = ws.task_tracker.get_global_status().await;
    assert_eq!(status.status, "idle");

    ws.stop().await.unwrap();
}

#[tokio::test]
async fn multi_agent_manager_crud_and_tool_bridge_end_to_end() {
    let tmp = tempdir().unwrap();
    let mgr = MultiAgentManager::open_in_dirs(tmp.path(), tmp.path().join("secret"));
    mgr.ensure_default_agent().unwrap();
    let qa_ref = mgr.ensure_builtin_qa_agent().unwrap();
    assert_eq!(qa_ref.id, BUILTIN_QA_AGENT_ID);

    let worker_ref = mgr
        .create_agent(CreateAgentInput {
            id: Some("worker_a".into()),
            name: "Worker A".into(),
            description: "Handles worker requests".into(),
            ..CreateAgentInput::default()
        })
        .unwrap();
    assert_eq!(worker_ref.id, "worker_a");

    let model = Arc::new(ScriptedChatModel::new(vec![
        vec![
            StreamEvent::TextDelta("From worker_a!".into()),
            StreamEvent::Done {
                finish_reason: FinishReason::Stop,
            },
        ],
        vec![
            StreamEvent::TextDelta("From background task!".into()),
            StreamEvent::Done {
                finish_reason: FinishReason::Stop,
            },
        ],
    ]));
    mgr.set_override_model(model).await;

    // Invoke via AgentToolBridge
    let listed = mgr.list_agents().await.unwrap();
    assert!(listed["agents"].as_array().unwrap().len() >= 3);

    let chat_res = mgr
        .chat_with_agent("worker_a", "Do task", None, 10)
        .await
        .unwrap();
    assert_eq!(chat_res["reply"], "From worker_a!");

    let bg = mgr
        .submit_to_agent("worker_a", "Async task", None, Some(10.0))
        .await
        .unwrap();
    let task_id = bg["task_id"].as_str().unwrap().to_string();
    let mut status = mgr.check_agent_task(&task_id).await.unwrap();
    for _ in 0..200 {
        if status["status"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        status = mgr.check_agent_task(&task_id).await.unwrap();
    }
    assert_eq!(status["status"], "completed");

    // Verify Workspace toolkit has AgentToolBridge wired when fetched via MultiAgentManager
    let default_ws = mgr.get_agent("default").await.unwrap();
    let ctx = qwenpaw_tools::ToolContext::new("default", "s1", &default_ws.workspace_dir);
    let tool_res = default_ws
        .toolkit
        .execute(&ctx, "list_agents", json!({}))
        .await
        .unwrap();
    assert!(!tool_res.is_error);
    assert!(tool_res.text_content().contains("worker_a"));

    mgr.stop_all().await.unwrap();
}

#[tokio::test]
async fn ensure_default_agent_skips_md_seeding_and_preserves_qa_and_custom_seeding() {
    let tmp = tempdir().unwrap();
    let mgr = MultiAgentManager::open_in_dirs(tmp.path(), tmp.path().join("secret"));

    let def_ref = mgr.ensure_default_agent().unwrap();
    let def_ws = std::path::PathBuf::from(&def_ref.workspace_dir);
    assert!(def_ws.join("sessions").is_dir());
    assert!(def_ws.join("memory").is_dir());
    assert!(def_ws.join("skills").is_dir());
    assert!(def_ws.join("jobs.json").is_file());
    assert!(def_ws.join("chats.json").is_file());
    assert!(def_ws.join("agent.json").is_file());
    for md_name in [
        "AGENTS.md",
        "BOOTSTRAP.md",
        "CONTACTS.md",
        "HEARTBEAT.md",
        "MAIL_TRIAGE.md",
        "MEMORY.md",
        "PROFILE.md",
        "SOUL.md",
    ] {
        assert!(
            !def_ws.join(md_name).exists(),
            "default workspace must not seed {md_name}"
        );
    }

    // Calling ensure_default_agent again stays idempotent without writing MD files
    mgr.ensure_default_agent().unwrap();
    assert!(!def_ws.join("AGENTS.md").exists());
    assert!(!def_ws.join("PROFILE.md").exists());

    // Built-in QA agent still seeds QA markdown skeleton + description
    let qa_ref = mgr.ensure_builtin_qa_agent().unwrap();
    let qa_ws = std::path::PathBuf::from(&qa_ref.workspace_dir);
    assert!(qa_ws.join("AGENTS.md").is_file());
    assert!(qa_ws.join("PROFILE.md").is_file());
    assert!(qa_ws.join("SOUL.md").is_file());
    assert!(qa_ws.join("HEARTBEAT.md").is_file());
    assert!(!qa_ws.join("BOOTSTRAP.md").exists());

    // Newly created custom agents still seed base markdown skeleton
    let custom_ref = mgr
        .create_agent(CreateAgentInput {
            id: Some("custom_seeded".into()),
            name: "Custom Seeded".into(),
            description: "Custom agent".into(),
            language: Some("en".into()),
            ..CreateAgentInput::default()
        })
        .unwrap();
    let custom_ws = std::path::PathBuf::from(&custom_ref.workspace_dir);
    assert!(custom_ws.join("AGENTS.md").is_file());
    assert!(custom_ws.join("PROFILE.md").is_file());
    assert!(custom_ws.join("SOUL.md").is_file());
    assert!(custom_ws.join("HEARTBEAT.md").is_file());
    assert!(custom_ws.join("BOOTSTRAP.md").is_file());

    // Starting the default workspace via get_agent() must also leave root MD files empty
    let default_ws = mgr.get_agent("default").await.unwrap();
    assert!(default_ws
        .workspace_files
        .list_md_files()
        .unwrap()
        .is_empty());

    let listed = mgr.list_agents_summary().unwrap();
    assert_eq!(listed.agents[0].id, "default");
    assert_eq!(
        listed.agents[0].description,
        DEFAULT_AGENT_MIGRATED_DESCRIPTION
    );
    assert_eq!(
        listed.agents[0].description,
        "Default QwenPaw agent (migrated from legacy config)"
    );
    let qa_summary = listed
        .agents
        .iter()
        .find(|a| a.id == BUILTIN_QA_AGENT_ID)
        .unwrap();
    assert!(qa_summary.description.starts_with(QA_TEMPLATE_DESCRIPTION));
    assert!(qa_summary.description.contains(" | "));

    mgr.stop_all().await.unwrap();
}

#[tokio::test]
async fn scroll_context_manager_stop_gates_and_advisor_mode_integration() {
    let tmp = tempdir().unwrap();
    let ws_dir = tmp.path().join("ws");
    fs::create_dir_all(&ws_dir).unwrap();

    // ScrollContextManager + HistoryArchive FTS5 recall + state export/load
    let scm = ScrollContextManager::open_in_workspace(
        &ws_dir,
        "sess-scroll",
        Some("default".into()),
        Default::default(),
    )
    .unwrap();
    let msgs = vec![
        Message::user("We decided to use rustls for TLS."),
        Message::assistant("Confirmed rustls selected.\n⟦ tls choice | decided: rustls ⟧"),
    ];
    scm.on_save("sess-scroll", &msgs).await.unwrap();
    scm.history()
        .append_turn(&NewHistoryTurn {
            session_id: "sess-scroll".into(),
            agent_id: "default".into(),
            role: "user".into(),
            kind: "turn".into(),
            content: "Additional keyword pineapple architecture note".into(),
            headline: Some("architecture | decided: pineapple".into()),
            ..NewHistoryTurn::default()
        })
        .unwrap();

    let hits = scm.history().search("pineapple", None, 5).unwrap();
    assert_eq!(hits.len(), 1);
    let expanded = scm
        .history()
        .expand_span("sess-scroll", 1, hits[0].seq)
        .unwrap();
    assert!(!expanded.is_empty());

    let exported = scm.export_state().unwrap();
    scm.load_state(&exported).unwrap();

    // StopHandler + GateCatalog + custom loop compilation + AdvisorModeService
    let catalog = GateCatalog::with_defaults();
    assert_eq!(catalog.describe().len(), 7);
    let custom = CustomLoopModeConfig {
        id: "strict".into(),
        name: "Strict".into(),
        slash_command: "strict".into(),
        description: "Strict loop".into(),
        enabled: true,
        gates: vec![GateInstanceConfig {
            id: "iter1".into(),
            gate_type: "iteration".into(),
            enabled: true,
            params: BTreeMap::from([("max_iterations".into(), json!(3))]),
        }],
    };
    let compiled = qwenpaw_agent::compile_loop_mode(&custom, &catalog).unwrap();
    let mut gctx = StopGateContext {
        iteration: 4,
        ..StopGateContext::default()
    };
    let verdict = compiled.evaluate_all(&gctx).await.unwrap();
    assert_eq!(verdict.action, StopAction::Terminate);

    let handler = StopHandler::new();
    handler.register(Arc::new(IterationGate::new(5)));
    handler.register(Arc::new(TokenBudgetGate::new(Some(100), None, None)));
    gctx.iteration = 2;
    gctx.total_tokens = 200;
    assert_eq!(
        handler.evaluate_all(&gctx).await.unwrap().action,
        StopAction::Terminate
    );

    let mut cfg = AgentProfileConfig::new("default", "Default", ws_dir.to_string_lossy());
    cfg.advisor_mode.enabled = true;
    let adv_state = AdvisorModeService::build_state(&cfg, None);
    assert!(adv_state.enabled);
    assert_eq!(adv_state.agent_id, "default");
}

#[tokio::test]
async fn acp_server_over_workspace_round_trip() {
    let tmp = tempdir().unwrap();
    let ws = Workspace::load_or_init(
        "default",
        tmp.path().join("ws"),
        tmp.path(),
        tmp.path().join("secret"),
    )
    .await
    .unwrap();
    ws.set_model(Arc::new(ScriptedChatModel::new(vec![vec![
        StreamEvent::TextDelta("ACP reply from Workspace".into()),
        StreamEvent::Done {
            finish_reason: FinishReason::Stop,
        },
    ]])));

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server_io);
    let (client_read, mut client_write) = tokio::io::split(client_io);

    let executor: Arc<dyn AcpTurnExecutor> = Arc::clone(&ws) as Arc<dyn AcpTurnExecutor>;
    let server = Arc::new(AcpServer::new(executor, "default"));
    let server_task = tokio::spawn(async move {
        server
            .serve(BufReader::new(server_read), server_write)
            .await
    });

    let mut reader = BufReader::new(client_read).lines();

    // 1. initialize
    client_write
        .write_all(
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}})
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let init_line = reader.next_line().await.unwrap().unwrap();
    let init_val: Value = serde_json::from_str(&init_line).unwrap();
    assert_eq!(init_val["id"], 1);
    assert_eq!(init_val["result"]["protocolVersion"], 1);

    // 2. session/new
    client_write
        .write_all(
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":tmp.path()}})
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut sid = String::new();
    let mut saw_commands_update = false;
    for _ in 0..4 {
        let line = reader.next_line().await.unwrap().unwrap();
        let val: Value = serde_json::from_str(&line).unwrap();
        if val.get("method").and_then(Value::as_str) == Some("session/update") {
            if val["params"]["update"]["sessionUpdate"] == "available_commands_update" {
                saw_commands_update = true;
            }
        } else if val.get("id") == Some(&json!(2)) {
            sid = val["result"]["sessionId"].as_str().unwrap().to_string();
            break;
        }
    }
    assert!(!sid.is_empty());
    let _ = saw_commands_update;

    // 3. session/prompt
    client_write
        .write_all(
            format!(
                "{}\n",
                json!({
                    "jsonrpc":"2.0",
                    "id":3,
                    "method":"session/prompt",
                    "params":{"sessionId":sid,"prompt":[{"type":"text","text":"hi acp"}]}
                })
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut saw_text = false;
    let stop_reason;
    loop {
        let line = reader.next_line().await.unwrap().unwrap();
        let val: Value = serde_json::from_str(&line).unwrap();
        if val.get("method").and_then(Value::as_str) == Some("session/update") {
            let txt = val["params"]["update"]["content"]["text"]
                .as_str()
                .unwrap_or("");
            if txt.contains("ACP reply from Workspace") {
                saw_text = true;
            }
        } else if val.get("id") == Some(&json!(3)) {
            stop_reason = val["result"]["stopReason"]
                .as_str()
                .unwrap_or("")
                .to_string();
            break;
        }
    }
    assert!(saw_text);
    assert_eq!(stop_reason, "end_turn");

    // 4. session/close
    client_write
        .write_all(
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":4,"method":"session/close","params":{"sessionId":sid}})
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let close_line = reader.next_line().await.unwrap().unwrap();
    let close_val: Value = serde_json::from_str(&close_line).unwrap();
    assert_eq!(close_val["id"], 4);

    drop(client_write);
    drop(reader);
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn portability_codex_scan_and_selective_import_into_workspace() {
    let tmp = tempdir().unwrap();
    let codex_home = tmp.path().join("codex_home");
    fs::create_dir_all(codex_home.join("skills/codex-helper")).unwrap();
    fs::write(
        codex_home.join("skills/codex-helper/SKILL.md"),
        "---\nname: codex-helper\ndescription: Imported helper\n---\n\nHelper body.\n",
    )
    .unwrap();
    fs::write(
        codex_home.join("config.toml"),
        "[mcp_servers.demo]\ncommand = \"npx\"\nargs = [\"-y\", \"demo-mcp\"]\nenabled = true\n",
    )
    .unwrap();
    let sess_dir = codex_home.join("sessions/2026/01/01");
    fs::create_dir_all(&sess_dir).unwrap();
    fs::write(
        sess_dir.join("rollout-11111111-1111-1111-1111-111111111111.jsonl"),
        format!(
            "{}\n{}\n",
            json!({
                "timestamp": "2026-01-01T00:00:00Z",
                "type": "session_meta",
                "payload": {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "cwd": tmp.path(),
                    "timestamp": "2026-01-01T00:00:00Z"
                }
            }),
            json!({
                "timestamp": "2026-01-01T00:00:01Z",
                "type": "event_msg",
                "payload": {
                    "type": "user_message",
                    "message": "Hello from Codex"
                }
            })
        ),
    )
    .unwrap();

    let ws_dir = tmp.path().join("workspaces/default");
    let target = ImportTarget::from_workspace_dir("default", &ws_dir).unwrap();
    let svc = ProviderImportService::new()
        .with_source_root("codex", &codex_home, None)
        .unwrap();

    let (plan, inv) = svc.create_plan(&target, "codex").await.unwrap();
    assert!(inv.detected);
    assert_eq!(inv.skills.len(), 1);
    assert_eq!(inv.mcp_servers.len(), 1);
    assert_eq!(inv.sessions.len(), 1);

    let sel = ImportSelection {
        sessions: true,
        skills: vec![inv.skills[0].source_id.clone()],
        mcp: vec![inv.mcp_servers[0].source_id.clone()],
        ..ImportSelection::default()
    };
    let report = svc
        .apply_selection(&target, &plan.plan_id, &sel)
        .await
        .unwrap();
    assert!(!report.assets.is_empty());

    // Skill is present in workspace
    let skills = target.skill_manager.list_skills().await.unwrap();
    assert!(skills.iter().any(|s| s.name == "codex-helper"));

    // Imported MCP client is staged disabled-by-default
    let mcps = target.mcp_manager.list_clients().await;
    assert_eq!(mcps.len(), 1);
    assert!(!mcps[0].enabled);

    // Imported session materialized into JsonChatRepository
    let chats = target.chat_repo.list_chats().await.unwrap();
    assert_eq!(chats.len(), 1);
}
