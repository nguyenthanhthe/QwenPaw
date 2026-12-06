//! Comprehensive unit and wire-format parity tests for `qwenpaw-types`.

#![forbid(unsafe_code)]

use chrono::{TimeZone, Utc};
use qwenpaw_types::channel::{
    ChannelAddress, ControlRequestBinding, ConversationRef, EventBatchAck, IdentityParams,
    InboundEvent, RejectedEvent, BUILTIN_CHANNEL_TYPES, DEFAULT_CHANNEL,
    RELEASE_TARGET_PLATFORM_TAGS,
};
use qwenpaw_types::chats::{
    default_chat_groups, is_windows_reserved_name, validate_storage_id, BatchArchiveResult,
    BatchFailure, BatchFailureReason, ChatContextState, ChatGroup, ChatGroupCreate, ChatGroupKind,
    ChatGroupOrderUpdate, ChatGroupUpdate, ChatHistory, ChatHistoryMetadata, ChatMessagePage,
    ChatSpec, ChatUpdate, ChatUserMessage, ChatUserMessagePage, ChatsFile, RuntimeSnapshot,
    SessionSource, TranscriptCursor, TranscriptPage, CHAT_NAME_MAX_LENGTH, CRON_CHAT_GROUP_ID,
    DEFAULT_CHAT_GROUP_ID, SUBAGENT_CHAT_GROUP_ID,
};
use qwenpaw_types::constants::{
    normalize_resolved_path, normalize_resolved_path_with, resolve_backup_dir_with,
    resolve_home_dir_with, resolve_secret_dir_with, resolve_working_dir_with,
    upload_max_size_mb_with, EnvVarLoader, RuntimePaths, BACKUP_DIR_ENV, BUILTIN_QA_AGENT_ID,
    LEGACY_QA_AGENT_ID, PROJECT_NAME, SECRET_DIR_ENV, TRUNCATION_NOTICE_MARKER, WORKING_DIR_ENV,
};
use qwenpaw_types::crons::{
    crontab_dow_to_name, normalize_cron_5_fields, CronExecutionRecord, CronExecutionStatus,
    CronJobRequest, CronJobSpec, CronJobState, CronJobView, CronTriggerKind, DispatchMode,
    DispatchSpec, DispatchTarget, DispatchType, JobRuntimeSpec, JobsFile, RepeatEndType,
    ScheduleSpec, ScheduleType, TaskType,
};
use qwenpaw_types::errors::{convert_model_exception, QwenPawError};
use qwenpaw_types::identifiers::{
    validate_channel_key, validate_digest, validate_digest_default, validate_platform_tag,
    validate_python_abi, DescriptorValidationError, PLATFORM_ALIASES,
};
use qwenpaw_types::schemas::{
    AgentRequest, AgentResponse, AudioContent, ContentBlock, ContentType, DataContent, Event,
    FileContent, FunctionCall, FunctionCallOutput, ImageContent, Message, MessageType,
    RefusalContent, Role, RunStatus, TextContent, VideoContent,
};
use qwenpaw_types::usage::{
    fmt_tokens, ContextUsageSnapshot, TokenUsageByModel, TokenUsageRecord, TokenUsageStats,
    TokenUsageSummary, TurnUsage, UsageEvent, TURN_USAGE_META_KEY,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// 1. Streaming Envelope Schemas (byte-for-byte Python parity)
// ---------------------------------------------------------------------------

#[test]
fn text_content_matches_python_wire_json() {
    let mut tc = TextContent::new("hello");
    tc.extra.insert("extra_k".to_string(), json!(1));
    let dumped = serde_json::to_string(&tc).unwrap();
    let expected = r#"{"type":"text","delta":false,"index":null,"status":null,"object":"content","msg_id":null,"text":"hello","extra_k":1}"#;
    assert_eq!(dumped, expected);

    let parsed: TextContent = serde_json::from_str(expected).unwrap();
    assert_eq!(parsed, tc);
}

#[test]
fn data_content_matches_python_wire_json() {
    let dc = DataContent::new(json!({"k": [1, 2]}));
    let dumped = serde_json::to_string(&dc).unwrap();
    let expected = r#"{"type":"data","delta":false,"index":null,"status":null,"object":"content","msg_id":null,"data":{"k":[1,2]}}"#;
    assert_eq!(dumped, expected);
}

#[test]
fn all_content_block_variants_round_trip_and_preserve_unknown() {
    let wire = r#"{"id":"abc123","type":"message","role":"user","content":[{"type":"text","delta":false,"index":null,"status":null,"object":"content","msg_id":null,"text":"hi"},{"type":"custom","x":1}],"status":"in_progress","metadata":null}"#;
    let msg: Message = serde_json::from_str(wire).unwrap();
    assert_eq!(msg.id, "abc123");
    assert_eq!(msg.r#type, MessageType::Message);
    assert_eq!(msg.role, Some(Role::User));
    assert_eq!(msg.status, RunStatus::InProgress);
    assert_eq!(msg.content.len(), 2);
    assert_eq!(msg.content[0].content_type(), Some(ContentType::Text));
    assert_eq!(msg.content[0].as_text(), Some("hi"));
    assert_eq!(
        msg.content[1],
        ContentBlock::Unknown(json!({"type": "custom", "x": 1}))
    );
    assert_eq!(serde_json::to_string(&msg).unwrap(), wire);

    // Every modality variant
    let blocks = vec![
        ContentBlock::Text(TextContent::new("t")),
        ContentBlock::Image(ImageContent::new("https://example.com/a.png")),
        ContentBlock::Audio(AudioContent::new(Some("YWJj".into()), Some("wav".into()))),
        ContentBlock::Video(VideoContent::new("https://example.com/a.mp4")),
        ContentBlock::File(FileContent::new(
            Some("report.pdf".into()),
            Some("file:///tmp/report.pdf".into()),
        )),
        ContentBlock::Data(DataContent::new(json!({"call_id": "1"}))),
        ContentBlock::Refusal(RefusalContent::new("cannot comply")),
        ContentBlock::Unknown(json!("raw-string-item")),
    ];
    let serialized = serde_json::to_string(&blocks).unwrap();
    let restored: Vec<ContentBlock> = serde_json::from_str(&serialized).unwrap();
    assert_eq!(restored, blocks);

    // Malformed typed dict falls back to Unknown rather than failing message parse.
    let malformed: ContentBlock =
        serde_json::from_value(json!({"type": "text", "delta": "not-a-bool"})).unwrap();
    assert!(matches!(malformed, ContentBlock::Unknown(_)));
}

#[test]
fn agent_request_strips_control_provenance_and_keeps_extra() {
    let incoming = r#"{
        "input": [{"id": "m1", "role": "user", "content": [{"type": "text", "text": "yo"}]}],
        "session_id": "console:u1",
        "_channel_control_state": {"binding": "spoof"},
        "_channel_actor_unknown": true,
        "temperature": 0.5
    }"#;
    let req: AgentRequest = serde_json::from_str(incoming).unwrap();
    assert_eq!(req.session_id.as_deref(), Some("console:u1"));
    assert_eq!(req.user_id, None);
    assert!(req.stream);
    assert!(!req.extra.contains_key("_channel_control_state"));
    assert!(!req.extra.contains_key("_channel_actor_unknown"));
    assert_eq!(req.extra.get("temperature"), Some(&json!(0.5)));

    let dumped = serde_json::to_string(&req).unwrap();
    let expected = r#"{"input":[{"id":"m1","type":"message","role":"user","content":[{"type":"text","delta":false,"index":null,"status":null,"object":"content","msg_id":null,"text":"yo"}],"status":"in_progress","metadata":null}],"session_id":"console:u1","user_id":null,"stream":true,"metadata":null,"temperature":0.5}"#;
    assert_eq!(dumped, expected);
}

#[test]
fn agent_response_event_and_function_call_round_trip() {
    let resp = AgentResponse {
        id: Some("r1".to_string()),
        ..AgentResponse::default()
    };
    assert_eq!(
        serde_json::to_string(&resp).unwrap(),
        r#"{"id":"r1","output":[],"status":"completed","created_at":null,"completed_at":null,"metadata":null}"#
    );

    let fc: FunctionCall = serde_json::from_str(
        r#"{"call_id":"c1","name":"read_file","arguments":"{}","vendor_tag":true}"#,
    )
    .unwrap();
    assert_eq!(fc.name.as_deref(), Some("read_file"));
    assert_eq!(fc.extra.get("vendor_tag"), Some(&json!(true)));

    let fco: FunctionCallOutput =
        serde_json::from_str(r#"{"call_id":"c1","name":"read_file","output":"ok"}"#).unwrap();
    assert_eq!(fco.output.as_deref(), Some("ok"));

    let ev: Event = serde_json::from_str(
        r#"{"object":"response","status":"in_progress","data":{"step":1},"seq":42}"#,
    )
    .unwrap();
    assert_eq!(ev.status, Some(RunStatus::InProgress));
    assert_eq!(ev.extra.get("seq"), Some(&json!(42)));
}

#[test]
fn message_helpers_and_uuid_hex() {
    let mut msg = Message::user("hello");
    assert_eq!(msg.id.len(), 32);
    assert!(msg
        .id
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    msg.add_content(ContentBlock::text(" world")).completed();
    assert_eq!(msg.status, RunStatus::Completed);
    assert_eq!(msg.text_content(), "hello world");
    msg.in_progress();
    assert_eq!(msg.status, RunStatus::InProgress);
}

// ---------------------------------------------------------------------------
// 2. Chats & Transcript Models
// ---------------------------------------------------------------------------

#[test]
fn chat_spec_wire_format_includes_computed_archived_and_validates_storage_id() {
    let ts = Utc.with_ymd_and_hms(2026, 12, 4, 12, 32, 57).unwrap();
    let mut spec = ChatSpec::new("console:u1", "u1");
    spec.id = "c1".to_string();
    spec.storage_id = "c1".to_string();
    spec.created_at = ts;
    spec.updated_at = ts;

    let dumped = serde_json::to_string(&spec).unwrap();
    let expected = r#"{"id":"c1","storage_id":"c1","name":"New Chat","session_id":"console:u1","user_id":"u1","channel":"console","created_at":"2026-12-04T12:32:57Z","updated_at":"2026-12-04T12:32:57Z","last_finished_at":null,"meta":{},"status":"idle","pinned":false,"archived_at":null,"source":"chat","group_id":null,"parent_session_id":null,"root_session_id":null,"parent_chat_id":null,"fork_name_root_id":null,"fork_turn_id":null,"fork_turn_seq":null,"archived":false}"#;
    assert_eq!(dumped, expected);

    // Round-trip ignores computed archived field and computes from archived_at
    let parsed: ChatSpec = serde_json::from_str(&dumped).unwrap();
    assert_eq!(parsed, spec);
    assert!(!parsed.archived());

    // Archived timestamp flips computed field to true
    spec.archived_at = Some(ts);
    let val: Value = serde_json::to_value(&spec).unwrap();
    assert_eq!(val["archived"], json!(true));

    // Default storage_id to id and cap long names on deserialize
    let long_name = "é".repeat(CHAT_NAME_MAX_LENGTH + 25);
    let minimal: ChatSpec = serde_json::from_value(json!({
        "id": "legacy-chat",
        "session_id": "s1",
        "user_id": "u1",
        "name": long_name
    }))
    .unwrap();
    assert_eq!(minimal.storage_id, "legacy-chat");
    assert_eq!(minimal.name.chars().count(), CHAT_NAME_MAX_LENGTH);

    // Reject unsafe and Windows reserved storage_ids
    for unsafe_id in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        "CON",
        "con",
        "LPT1",
        "NUL",
        "bad:id",
        "-lead",
    ] {
        let res = serde_json::from_value::<ChatSpec>(json!({
            "id": unsafe_id,
            "session_id": "s",
            "user_id": "u"
        }));
        assert!(
            res.is_err(),
            "expected rejection for storage_id={unsafe_id:?}"
        );
    }
    assert!(is_windows_reserved_name("com9"));
    assert!(!is_windows_reserved_name("COM0"));
    assert!(validate_storage_id(&"a".repeat(251)).is_ok());
    assert!(validate_storage_id(&"a".repeat(252)).is_err());
}

#[test]
fn chat_updates_groups_and_chats_file_system_group_restoration() {
    // ChatUpdate forbids extra fields and caps long names
    let long = "x".repeat(CHAT_NAME_MAX_LENGTH + 10);
    let upd: ChatUpdate = serde_json::from_value(json!({"name": long})).unwrap();
    assert_eq!(
        upd.name.as_deref().map(str::len),
        Some(CHAT_NAME_MAX_LENGTH)
    );
    assert!(serde_json::from_value::<ChatUpdate>(json!({"name": "ok", "bogus": true})).is_err());

    // ChatGroupCreate / ChatGroupUpdate / ChatGroupOrderUpdate validations
    assert!(serde_json::from_value::<ChatGroupCreate>(json!({"name": ""})).is_err());
    assert!(serde_json::from_value::<ChatGroupCreate>(json!({"name": "Work"})).is_ok());
    assert!(serde_json::from_value::<ChatGroupUpdate>(json!({})).is_err());
    assert!(serde_json::from_value::<ChatGroupUpdate>(json!({"pinned": true})).is_ok());
    assert!(
        serde_json::from_value::<ChatGroupOrderUpdate>(json!({"group_ids": ["only1"]})).is_err()
    );
    assert!(serde_json::from_value::<ChatGroupOrderUpdate>(
        json!({"group_ids": ["default", "cron"]})
    )
    .is_ok());

    // ChatsFile restores missing built-in system groups
    let custom = ChatGroup {
        id: "work-1".to_string(),
        name: "Work".to_string(),
        order: 0,
        kind: ChatGroupKind::Custom,
        source: None,
        pinned: false,
    };
    let restored: ChatsFile = serde_json::from_value(json!({
        "version": 1,
        "chats": [],
        "groups": [custom]
    }))
    .unwrap();
    let ids: HashSet<&str> = restored.groups.iter().map(|g| g.id.as_str()).collect();
    assert_eq!(
        ids,
        HashSet::from([
            "work-1",
            DEFAULT_CHAT_GROUP_ID,
            CRON_CHAT_GROUP_ID,
            SUBAGENT_CHAT_GROUP_ID
        ])
    );
    assert_eq!(default_chat_groups().len(), 3);
    assert_eq!(SessionSource::Cron.default_group_id(), CRON_CHAT_GROUP_ID);
}

#[test]
fn transcript_and_history_dtos_round_trip() {
    let c1 = TranscriptCursor {
        turn_seq: 3,
        ordinal: 1,
        content_before: 0,
        text_before: 0,
        snapshot_turn_seq: Some(10),
        snapshot_event_seq: Some(50),
    };
    let c2 = TranscriptCursor {
        snapshot_turn_seq: Some(99),
        snapshot_event_seq: Some(100),
        ..c1.clone()
    };
    // Python dataclass uses compare=False on snapshot_* fields.
    assert_eq!(c1, c2);

    let page = TranscriptPage {
        messages: vec![Message::user("hi")],
        next_before: Some(c1),
        has_more: true,
        snapshot_turn_seq: 10,
        snapshot_event_seq: 50,
    };
    let page_rt: TranscriptPage =
        serde_json::from_str(&serde_json::to_string(&page).unwrap()).unwrap();
    assert_eq!(page_rt, page);

    let history = ChatHistory {
        messages: vec![Message::assistant("ok")],
        history: Some(ChatHistoryMetadata {
            has_more: true,
            next_before: Some("cur1".into()),
            snapshot: Some("s1".into()),
            migration_pending: false,
        }),
        context_state: Some(ChatContextState {
            generation: 2,
            usage: None,
        }),
        ..ChatHistory::default()
    };
    let history_rt: ChatHistory =
        serde_json::from_str(&serde_json::to_string(&history).unwrap()).unwrap();
    assert_eq!(history_rt, history);

    let msg_page = ChatMessagePage {
        has_more: false,
        messages: vec![Message::user("hello")],
        ..ChatMessagePage::default()
    };
    let msg_page_rt: ChatMessagePage =
        serde_json::from_str(&serde_json::to_string(&msg_page).unwrap()).unwrap();
    assert_eq!(msg_page_rt, msg_page);

    let user_page = ChatUserMessagePage {
        items: vec![ChatUserMessage {
            message_id: "m1".into(),
            client_message_id: None,
            preview: "hello".into(),
            created_at: "2026-12-04T00:00:00Z".into(),
            anchor: "a1".into(),
        }],
        total: 1,
        ..ChatUserMessagePage::default()
    };
    let user_page_rt: ChatUserMessagePage =
        serde_json::from_str(&serde_json::to_string(&user_page).unwrap()).unwrap();
    assert_eq!(user_page_rt, user_page);

    let batch = BatchArchiveResult {
        succeeded: vec!["c1".into()],
        failed: vec![BatchFailure {
            chat_id: "c2".into(),
            reason: BatchFailureReason::InProgress,
            message: "busy".into(),
        }],
    };
    let batch_rt: BatchArchiveResult =
        serde_json::from_str(&serde_json::to_string(&batch).unwrap()).unwrap();
    assert_eq!(batch_rt, batch);

    let snap = RuntimeSnapshot {
        state: BTreeMap::from([("k".into(), json!(1))]),
        context_generation: 3,
        current_usage: None,
    };
    let snap_rt: RuntimeSnapshot =
        serde_json::from_str(&serde_json::to_string(&snap).unwrap()).unwrap();
    assert_eq!(snap_rt, snap);
}

// ---------------------------------------------------------------------------
// 3. Cron Models & Crontab Normalization
// ---------------------------------------------------------------------------

#[test]
fn crontab_dow_and_schedule_normalization() {
    assert_eq!(crontab_dow_to_name("*"), "*");
    assert_eq!(crontab_dow_to_name("0"), "sun");
    assert_eq!(crontab_dow_to_name("1"), "mon");
    assert_eq!(crontab_dow_to_name("7"), "sun");
    assert_eq!(crontab_dow_to_name("mon"), "mon");
    assert_eq!(crontab_dow_to_name("1,3,5"), "mon,wed,fri");
    assert_eq!(crontab_dow_to_name("1-5"), "mon-fri");
    assert_eq!(crontab_dow_to_name("*/2"), "*/2");
    assert_eq!(crontab_dow_to_name("1-5/2"), "mon-fri/2");

    assert_eq!(normalize_cron_5_fields("0 9 * * 1").unwrap(), "0 9 * * mon");
    assert_eq!(normalize_cron_5_fields("9 * * 1").unwrap(), "0 9 * * mon");
    assert_eq!(normalize_cron_5_fields("* * 0").unwrap(), "0 0 * * sun");
    assert!(normalize_cron_5_fields("0 0 9 * * mon").is_err());
    assert!(normalize_cron_5_fields("* *").is_err());

    // Once schedule validation rules
    assert!(serde_json::from_value::<ScheduleSpec>(json!({"type": "once"})).is_err());
    let t1 = Utc.with_ymd_and_hms(2026, 12, 4, 10, 0, 0).unwrap();
    let t2 = Utc.with_ymd_and_hms(2026, 12, 5, 10, 0, 0).unwrap();
    let once_repeat: ScheduleSpec = serde_json::from_value(json!({
        "type": "once",
        "run_at": t1,
        "repeat_every_days": 2
    }))
    .unwrap();
    assert_eq!(once_repeat.repeat_end_type, Some(RepeatEndType::Never));

    // repeat_until must be strictly after run_at
    assert!(serde_json::from_value::<ScheduleSpec>(json!({
        "type": "once",
        "run_at": t2,
        "repeat_every_days": 1,
        "repeat_end_type": "until",
        "repeat_until": t1
    }))
    .is_err());
    let valid_until: ScheduleSpec = serde_json::from_value(json!({
        "type": "once",
        "run_at": t1,
        "repeat_every_days": 1,
        "repeat_end_type": "until",
        "repeat_until": t2
    }))
    .unwrap();
    assert_eq!(valid_until.repeat_until, Some(t2));
    assert!(serde_json::from_value::<ScheduleSpec>(json!({
        "type": "once",
        "run_at": t1,
        "repeat_every_days": 1,
        "repeat_end_type": "count"
    }))
    .is_err());
}

#[test]
fn cron_job_spec_matches_python_wire_json_and_validation_rules() {
    let wire = r#"{"id":"j1","name":"daily","enabled":true,"schedule":{"type":"cron","cron":"0 9 * * 1-5","run_at":null,"timezone":"UTC","repeat_every_days":null,"repeat_end_type":null,"repeat_until":null,"repeat_count":null},"task_type":"agent","text":null,"request":{"input":"hi","session_id":"stale","user_id":"stale","foo":"bar"},"dispatch":{"type":"channel","channel":"console","target":{"user_id":"u1","session_id":"console:u1"},"mode":"stream","silent":false,"meta":{}},"save_result_to_inbox":null,"runtime":{"max_concurrency":1,"timeout_seconds":120,"misfire_grace_seconds":600,"share_session":false,"tool_safety":false},"meta":{}}"#;
    let job: CronJobSpec = serde_json::from_str(wire).unwrap();

    // Normalized DOW + synced request user/session + defaulted save_result_to_inbox=true
    let expected = r#"{"id":"j1","name":"daily","enabled":true,"schedule":{"type":"cron","cron":"0 9 * * mon-fri","run_at":null,"timezone":"UTC","repeat_every_days":null,"repeat_end_type":null,"repeat_until":null,"repeat_count":null},"task_type":"agent","text":null,"request":{"input":"hi","session_id":"console:u1","user_id":"u1","foo":"bar"},"dispatch":{"type":"channel","channel":"console","target":{"user_id":"u1","session_id":"console:u1"},"mode":"stream","silent":false,"meta":{}},"save_result_to_inbox":true,"runtime":{"max_concurrency":1,"timeout_seconds":120,"misfire_grace_seconds":600,"share_session":false,"tool_safety":false},"meta":{}}"#;
    assert_eq!(serde_json::to_string(&job).unwrap(), expected);

    // Product rule: text + cron defaults save_result_to_inbox to false
    let text_cron: CronJobSpec = serde_json::from_value(json!({
        "name": "ping",
        "schedule": {"type": "cron", "cron": "0 9 * * mon"},
        "task_type": "text",
        "text": "hello",
        "dispatch": {"target": {"user_id": "u1", "session_id": "console:u1"}}
    }))
    .unwrap();
    assert_eq!(text_cron.save_result_to_inbox, Some(false));
    assert_eq!(text_cron.request, None);

    // Reject empty text and silent text delivery
    assert!(serde_json::from_value::<CronJobSpec>(json!({
        "name": "bad",
        "schedule": {"type": "cron", "cron": "0 9 * * mon"},
        "task_type": "text",
        "text": "   ",
        "dispatch": {"target": {"user_id": "u1", "session_id": "console:u1"}}
    }))
    .is_err());
    assert!(serde_json::from_value::<CronJobSpec>(json!({
        "name": "silent-text",
        "schedule": {"type": "cron", "cron": "0 9 * * mon"},
        "task_type": "text",
        "text": "hello",
        "dispatch": {"target": {"user_id": "u1", "session_id": "console:u1"}, "silent": true}
    }))
    .is_err());

    // JobsFile default version is 2 + CronJobView / CronExecutionRecord round-trip
    let jf = JobsFile::default();
    assert_eq!(jf.version, 2);
    let view = CronJobView {
        spec: job,
        state: CronJobState::default(),
    };
    let view_rt: CronJobView =
        serde_json::from_str(&serde_json::to_string(&view).unwrap()).unwrap();
    assert_eq!(view_rt, view);

    let exec_rec = CronExecutionRecord {
        run_at: Utc.with_ymd_and_hms(2026, 12, 4, 9, 0, 0).unwrap(),
        status: CronExecutionStatus::Success,
        error: None,
        trigger: CronTriggerKind::Scheduled,
    };
    let exec_rt: CronExecutionRecord =
        serde_json::from_str(&serde_json::to_string(&exec_rec).unwrap()).unwrap();
    assert_eq!(exec_rt, exec_rec);

    // Validate enums & helper constructors
    assert_eq!(ScheduleType::default(), ScheduleType::Cron);
    assert_eq!(DispatchType::default(), DispatchType::Channel);
    assert_eq!(DispatchMode::default(), DispatchMode::Stream);
    assert_eq!(TaskType::default(), TaskType::Agent);
    let _ = JobRuntimeSpec::default();
    let _ = CronJobRequest::default();
    let _ = DispatchSpec::new(DispatchTarget {
        user_id: "u1".into(),
        session_id: "s1".into(),
    });
}

// ---------------------------------------------------------------------------
// 4. Token Usage DTOs
// ---------------------------------------------------------------------------

#[test]
fn token_usage_matches_python_wire_json() {
    let rec = TokenUsageRecord {
        prompt_tokens: 10,
        completion_tokens: 5,
        date: "2026-04-24".to_string(),
        provider_id: "openai".to_string(),
        model: "gpt-4".to_string(),
        call_count: 1,
        ..TokenUsageRecord::default()
    };
    let expected_rec = r#"{"prompt_tokens":10,"completion_tokens":5,"cache_read_tokens":0,"cache_write_tokens":0,"cache_eligible_input_tokens":0,"cache_observed_calls":0,"call_count":1,"date":"2026-04-24","provider_id":"openai","model":"gpt-4","agent_id":null}"#;
    assert_eq!(serde_json::to_string(&rec).unwrap(), expected_rec);
    assert_eq!(rec.total_tokens(), 15);

    let summary = TokenUsageSummary::default();
    let expected_sum = r#"{"total_prompt_tokens":0,"total_completion_tokens":0,"total_cache_read_tokens":0,"total_cache_write_tokens":0,"total_cache_eligible_input_tokens":0,"cache_observed_calls":0,"cache_hit_rate":null,"total_calls":0,"by_model":{},"by_date":{}}"#;
    assert_eq!(serde_json::to_string(&summary).unwrap(), expected_sum);

    // TurnUsage accepts both Python prompt_tokens/completion_tokens and input_tokens/output_tokens
    let tu_py: TurnUsage = serde_json::from_value(json!({
        "provider_id": "openai",
        "model_name": "gpt-4",
        "prompt_tokens": 100,
        "completion_tokens": 25,
        "total_tokens": 125,
        "cache_read_tokens": 40,
        "cache_write_tokens": 0,
        "cache_observed": true,
        "cache_hit_rate": 40.0
    }))
    .unwrap();
    assert_eq!(tu_py.input_tokens(), 100);
    assert_eq!(tu_py.output_tokens(), 25);

    let tu_alias: TurnUsage = serde_json::from_value(json!({
        "input_tokens": 80,
        "output_tokens": 20,
        "total_tokens": 100
    }))
    .unwrap();
    assert_eq!(tu_alias.prompt_tokens, 80);
    assert_eq!(tu_alias.completion_tokens, 20);

    let mut stats = TokenUsageStats::default();
    stats.add_assign(&rec.stats());
    assert_eq!(stats.total_tokens(), 15);

    assert_eq!(fmt_tokens(999), "999");
    assert_eq!(fmt_tokens(1000), "1.0K");
    assert_eq!(fmt_tokens(1550), "1.6K");
    assert_eq!(TURN_USAGE_META_KEY, "qwenpaw_turn_usage");

    let _ = TokenUsageByModel::default();
    let _ = UsageEvent::default();
    let _ = ContextUsageSnapshot::default();
}

// ---------------------------------------------------------------------------
// 5. Errors & Model Exception Conversion
// ---------------------------------------------------------------------------

#[test]
fn error_codes_http_statuses_and_model_conversion() {
    let cases: Vec<(QwenPawError, &str, u16)> = vec![
        (QwenPawError::Config("bad".into()), "CONFIG_ERROR", 400),
        (
            QwenPawError::AgentConfigConflict("a1".into()),
            "AGENT_CONFIG_STALE",
            409,
        ),
        (
            QwenPawError::ModelExecution("fail".into()),
            "MODEL_EXECUTION_ERROR",
            502,
        ),
        (QwenPawError::ModelTimeout("t".into()), "MODEL_TIMEOUT", 504),
        (
            QwenPawError::UnauthorizedModelAccess("u".into()),
            "UNAUTHORIZED_MODEL_ACCESS",
            401,
        ),
        (
            QwenPawError::ModelQuotaExceeded("q".into()),
            "MODEL_QUOTA_EXCEEDED",
            429,
        ),
        (
            QwenPawError::ModelContextLengthExceeded("c".into()),
            "MODEL_CONTEXT_LENGTH_EXCEEDED",
            400,
        ),
        (
            QwenPawError::UnknownAgent("x".into()),
            "UNKNOWN_AGENT_ERROR",
            404,
        ),
        (
            QwenPawError::ExternalService("e".into()),
            "EXTERNAL_SERVICE_ERROR",
            502,
        ),
        (
            QwenPawError::ModelNotFound("m".into()),
            "MODEL_NOT_FOUND",
            404,
        ),
        (
            QwenPawError::RateLimitExceeded("r".into()),
            "RATE_LIMIT_EXCEEDED",
            429,
        ),
        (
            QwenPawError::SandboxViolation("s".into()),
            "SANDBOX_VIOLATION",
            403,
        ),
        (
            QwenPawError::BackupConflict("b1".into()),
            "BACKUP_CONFLICT",
            409,
        ),
        (
            QwenPawError::BackupValidation("bad".into()),
            "BACKUP_VALIDATION_ERROR",
            400,
        ),
        (QwenPawError::Auth("no".into()), "AUTH_ERROR", 401),
        (
            QwenPawError::SkillConflict("dup".into()),
            "SKILLS_ERROR",
            409,
        ),
        (QwenPawError::Storage("disk".into()), "STORAGE_ERROR", 500),
    ];
    for (err, code, status) in cases {
        assert_eq!(err.error_code(), code);
        assert_eq!(err.http_status(), status);
        let env = err.to_error_envelope();
        assert_eq!(env.detail.code, code);
    }

    // Conversion rules matching exceptions.py
    let e0 = convert_model_exception(None, "ValueError", "plain local bug", Some("gpt-4"));
    assert_eq!(e0.error_code(), "UNKNOWN_AGENT_ERROR");

    let e1 = convert_model_exception(Some(401), "APIStatusError", "bad key", Some("gpt-4"));
    assert_eq!(e1.error_code(), "UNAUTHORIZED_MODEL_ACCESS");
    assert_eq!(e1.http_status(), 401);

    let e2 = convert_model_exception(Some(429), "RateLimitError", "slow down", Some("gpt-4"));
    assert_eq!(e2.error_code(), "MODEL_QUOTA_EXCEEDED");

    let e3 = convert_model_exception(
        None,
        "APIError",
        "Request timed out after 30s",
        Some("qwen-max"),
    );
    assert_eq!(e3.error_code(), "MODEL_TIMEOUT");

    let e4 = convert_model_exception(
        Some(400),
        "BadRequestError",
        "maximum context length exceeded",
        Some("qwen-max"),
    );
    assert_eq!(e4.error_code(), "MODEL_CONTEXT_LENGTH_EXCEEDED");

    let e5 = convert_model_exception(
        Some(400),
        "ValidationError",
        "invalid key field in schema",
        Some("qwen-max"),
    );
    assert_eq!(e5.error_code(), "MODEL_EXECUTION_ERROR");

    let desc_err: QwenPawError = DescriptorValidationError::new("bad key").into();
    assert_eq!(desc_err.error_code(), "VALIDATION_ERROR");
}

// ---------------------------------------------------------------------------
// 6. Constants, EnvVarLoader & Path Resolution
// ---------------------------------------------------------------------------

#[test]
fn env_var_loader_and_working_dir_resolution() {
    assert_eq!(PROJECT_NAME, "QwenPaw");
    assert_eq!(BUILTIN_QA_AGENT_ID, "QwenPaw_QA_Agent_0.2");
    assert_eq!(LEGACY_QA_AGENT_ID, "CoPaw_QA_Agent_0.1beta1");
    assert_eq!(TRUNCATION_NOTICE_MARKER, "<<<TRUNCATED>>>");

    // Bool parsing
    for truthy in ["true", "TRUE", "True", "1", "yes", "YES"] {
        assert!(EnvVarLoader::get_bool_with("K", false, |_| Some(
            truthy.to_string()
        )));
    }
    for falsy in ["false", "0", "no", "", "on"] {
        assert!(!EnvVarLoader::get_bool_with("K", true, |_| Some(
            falsy.to_string()
        )));
    }
    assert!(EnvVarLoader::get_bool_with("K", true, |_| None));

    // Int clamping and parse fallback
    assert_eq!(
        EnvVarLoader::get_int_with("K", 5, Some(1), Some(10), |_| Some(" 0 ".into())),
        1
    );
    assert_eq!(
        EnvVarLoader::get_int_with("K", 5, Some(1), Some(10), |_| Some("42".into())),
        10
    );
    assert_eq!(
        EnvVarLoader::get_int_with("K", 5, Some(1), Some(10), |_| Some("abc".into())),
        5
    );

    // Float clamping and infinity handling
    assert_eq!(
        EnvVarLoader::get_float_with("K", 5.0, Some(0.0), None, false, |_| Some("inf".into())),
        5.0
    );
    assert!(
        EnvVarLoader::get_float_with("K", 5.0, Some(0.0), None, true, |_| Some("inf".into()))
            .is_infinite()
    );
    assert_eq!(
        EnvVarLoader::get_float_with("K", 5.0, Some(1.0), Some(10.0), false, |_| Some(
            "0.2".into()
        )),
        1.0
    );

    // Upload max size parsing
    assert_eq!(upload_max_size_mb_with(|_| Some(" 25 ".into())), Some(25));
    assert_eq!(upload_max_size_mb_with(|_| Some("-5".into())), None);
    assert_eq!(upload_max_size_mb_with(|_| Some("".into())), None);

    // Working / Secret / Backup dir priority
    #[cfg(unix)]
    {
        let home = Path::new("/tmp/qwenpaw_test_home_nonexistent");
        let cwd = Path::new("/tmp");

        // 1. Explicit QWENPAW_WORKING_DIR wins over legacy ~/.copaw
        let wd_explicit = resolve_working_dir_with(
            |k| {
                if k == WORKING_DIR_ENV {
                    Some("~/custom_paw".into())
                } else {
                    None
                }
            },
            Some(home),
            true,
            Some(cwd),
        );
        assert_eq!(wd_explicit, home.join("custom_paw"));

        // 2. Legacy ~/.copaw when exists and QWENPAW_WORKING_DIR unset
        let wd_legacy = resolve_working_dir_with(|_| None, Some(home), true, Some(cwd));
        assert_eq!(wd_legacy, home.join(".copaw"));

        // 3. Default ~/.qwenpaw when neither set nor legacy exists
        let wd_default = resolve_working_dir_with(|_| None, Some(home), false, Some(cwd));
        assert_eq!(wd_default, home.join(".qwenpaw"));

        // Secret & backup dirs default to <working_dir>.secret / <working_dir>.backups
        assert_eq!(
            resolve_secret_dir_with(&wd_default, |_| None, Some(home), Some(cwd)),
            PathBuf::from(format!("{}.secret", wd_default.display()))
        );
        assert_eq!(
            resolve_backup_dir_with(&wd_default, |_| None, Some(home), Some(cwd)),
            PathBuf::from(format!("{}.backups", wd_default.display()))
        );
        assert_eq!(
            resolve_secret_dir_with(
                &wd_default,
                |k| (k == SECRET_DIR_ENV).then(|| "~/my_sec".into()),
                Some(home),
                Some(cwd)
            ),
            home.join("my_sec")
        );
        assert_eq!(
            resolve_backup_dir_with(
                &wd_default,
                |k| (k == BACKUP_DIR_ENV).then(|| "~/my_bak".into()),
                Some(home),
                Some(cwd)
            ),
            home.join("my_bak")
        );

        let paths = RuntimePaths::resolve_with(|_| None, Some(home), false, Some(cwd));
        assert_eq!(paths.config_file, wd_default.join("config.json"));
        assert_eq!(paths.jobs_file, wd_default.join("jobs.json"));
        assert_eq!(paths.chats_file, wd_default.join("chats.json"));
        assert_eq!(paths.token_usage_file, wd_default.join("token_usage.json"));
        assert_eq!(paths.memory_dir, wd_default.join("memory"));
    }

    #[cfg(windows)]
    {
        let home = Path::new(r"C:\qwenpaw_test_home_nonexistent");
        let cwd = Path::new(r"C:\");

        // 1. Explicit QWENPAW_WORKING_DIR (tilde + backslash and explicit drive path)
        let wd_explicit = resolve_working_dir_with(
            |k| {
                if k == WORKING_DIR_ENV {
                    Some(r"~\custom_paw".into())
                } else {
                    None
                }
            },
            Some(home),
            true,
            Some(cwd),
        );
        assert_eq!(wd_explicit, home.join("custom_paw"));

        let wd_drive = resolve_working_dir_with(
            |k| (k == WORKING_DIR_ENV).then(|| r"D:\qwenpaw_data\ws".into()),
            Some(home),
            true,
            Some(cwd),
        );
        assert_eq!(wd_drive, PathBuf::from(r"D:\qwenpaw_data\ws"));

        // 2. Legacy ~/.copaw when exists and QWENPAW_WORKING_DIR unset
        let wd_legacy = resolve_working_dir_with(|_| None, Some(home), true, Some(cwd));
        assert_eq!(wd_legacy, home.join(".copaw"));

        // 3. Default ~/.qwenpaw when neither set nor legacy exists
        let wd_default = resolve_working_dir_with(|_| None, Some(home), false, Some(cwd));
        assert_eq!(wd_default, home.join(".qwenpaw"));

        assert_eq!(
            resolve_secret_dir_with(&wd_default, |_| None, Some(home), Some(cwd)),
            PathBuf::from(format!("{}.secret", wd_default.display()))
        );
        assert_eq!(
            resolve_backup_dir_with(&wd_default, |_| None, Some(home), Some(cwd)),
            PathBuf::from(format!("{}.backups", wd_default.display()))
        );
        assert_eq!(
            resolve_secret_dir_with(
                &wd_default,
                |k| (k == SECRET_DIR_ENV).then(|| "~/my_sec".into()),
                Some(home),
                Some(cwd)
            ),
            home.join("my_sec")
        );
        assert_eq!(
            resolve_backup_dir_with(
                &wd_default,
                |k| (k == BACKUP_DIR_ENV).then(|| r"~\my_bak".into()),
                Some(home),
                Some(cwd)
            ),
            home.join("my_bak")
        );

        let paths = RuntimePaths::resolve_with(|_| None, Some(home), false, Some(cwd));
        assert_eq!(paths.config_file, wd_default.join("config.json"));
        assert_eq!(paths.jobs_file, wd_default.join("jobs.json"));
        assert_eq!(paths.chats_file, wd_default.join("chats.json"));
        assert_eq!(paths.token_usage_file, wd_default.join("token_usage.json"));
        assert_eq!(paths.memory_dir, wd_default.join("memory"));
    }
}

#[test]
fn home_dir_resolution_precedence_unix_and_windows() {
    use std::collections::HashMap;
    use std::ffi::OsString;

    let make_lookup = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), OsString::from(*v)))
            .collect();
        move |key: &str| map.get(key).cloned()
    };

    // Unix (`windows = false`): only HOME is consulted; USERPROFILE/HOMEDRIVE+HOMEPATH ignored.
    let unix_env = make_lookup(&[
        ("HOME", "/home/alice"),
        ("USERPROFILE", r"C:\Users\alice"),
        ("HOMEDRIVE", "C:"),
        ("HOMEPATH", r"\Users\alice"),
    ]);
    assert_eq!(
        resolve_home_dir_with(&unix_env, false),
        Some(PathBuf::from("/home/alice"))
    );

    let unix_only_win_vars = make_lookup(&[
        ("HOME", "   "),
        ("USERPROFILE", r"C:\Users\alice"),
        ("HOMEDRIVE", "C:"),
        ("HOMEPATH", r"\Users\alice"),
    ]);
    assert_eq!(resolve_home_dir_with(&unix_only_win_vars, false), None);

    // Windows (`windows = true`): USERPROFILE wins over MSYS HOME and HOMEDRIVE+HOMEPATH.
    let win_profile_wins = make_lookup(&[
        ("HOME", "/home/alice"),
        ("USERPROFILE", r"C:\Users\alice"),
        ("HOMEDRIVE", "D:"),
        ("HOMEPATH", r"\Users\other"),
    ]);
    assert_eq!(
        resolve_home_dir_with(&win_profile_wins, true),
        Some(PathBuf::from(r"C:\Users\alice"))
    );

    // Empty/whitespace USERPROFILE falls back to HOMEDRIVE + HOMEPATH.
    let win_drive_and_path = make_lookup(&[
        ("USERPROFILE", "  "),
        ("HOMEDRIVE", "C:"),
        ("HOMEPATH", r"\Users\bob"),
        ("HOME", "/home/bob"),
    ]);
    assert_eq!(
        resolve_home_dir_with(&win_drive_and_path, true),
        Some(PathBuf::from(r"C:\Users\bob"))
    );

    // Trailing slash on HOMEDRIVE + leading slash on HOMEPATH collapses duplicate separator.
    let win_drive_trailing_slash = make_lookup(&[
        ("HOMEDRIVE", r"C:\"),
        ("HOMEPATH", r"\Users\bob"),
        ("HOME", "/home/bob"),
    ]);
    assert_eq!(
        resolve_home_dir_with(&win_drive_trailing_slash, true),
        Some(PathBuf::from(r"C:\Users\bob"))
    );

    // HOMEPATH alone without HOMEDRIVE works; HOMEDRIVE alone without HOMEPATH falls back to HOME.
    let win_homepath_only = make_lookup(&[("HOMEPATH", r"\Users\carol")]);
    assert_eq!(
        resolve_home_dir_with(&win_homepath_only, true),
        Some(PathBuf::from(r"\Users\carol"))
    );

    let win_homedrive_only_falls_back_to_home =
        make_lookup(&[("HOMEDRIVE", "C:"), ("HOME", "/home/carol")]);
    assert_eq!(
        resolve_home_dir_with(&win_homedrive_only_falls_back_to_home, true),
        Some(PathBuf::from("/home/carol"))
    );

    // When USERPROFILE and HOMEPATH are absent, synthetic HOME fallback works.
    let win_home_fallback = make_lookup(&[("HOME", "/tmp/fake-home")]);
    assert_eq!(
        resolve_home_dir_with(&win_home_fallback, true),
        Some(PathBuf::from("/tmp/fake-home"))
    );

    // Surrounding whitespace on USERPROFILE is trimmed cleanly.
    let win_trimmed = make_lookup(&[("USERPROFILE", "  C:\\Users\\alice  ")]);
    assert_eq!(
        resolve_home_dir_with(&win_trimmed, true),
        Some(PathBuf::from(r"C:\Users\alice"))
    );

    let empty = make_lookup(&[]);
    assert_eq!(resolve_home_dir_with(&empty, true), None);
}

#[test]
fn normalize_resolved_path_handles_non_ascii_utf8_verbatim_and_unc_paths() {
    assert_eq!(
        normalize_resolved_path_with(PathBuf::from(r"\\?\C:\中文\secret.key"), true),
        PathBuf::from(r"C:\中文\secret.key")
    );
    assert_eq!(
        normalize_resolved_path_with(PathBuf::from(r"\\?\C:\é"), true),
        PathBuf::from(r"C:\é")
    );
    assert_eq!(
        normalize_resolved_path_with(PathBuf::from(r"\\?\ab中"), true),
        PathBuf::from(r"\\?\ab中")
    );
    assert_eq!(
        normalize_resolved_path_with(PathBuf::from(r"\\?\UNC\服务器\共享\file.txt"), true),
        PathBuf::from(r"\\服务器\共享\file.txt")
    );
    assert_eq!(
        normalize_resolved_path_with(PathBuf::from(r"\\?\unc\服务器\共享\file.txt"), true),
        PathBuf::from(r"\\服务器\共享\file.txt")
    );
    assert_eq!(
        normalize_resolved_path_with(PathBuf::from(r"\\?\pipe\foo"), true),
        PathBuf::from(r"\\?\pipe\foo")
    );
    // On non-Windows hosts (`windows = false`), verbatim prefix is left untouched.
    assert_eq!(
        normalize_resolved_path_with(PathBuf::from(r"\\?\C:\中文\secret.key"), false),
        PathBuf::from(r"\\?\C:\中文\secret.key")
    );
    // Smoke check host-default wrapper never panics on adversarial UTF-8 input.
    let _ = normalize_resolved_path(PathBuf::from(r"\\?\C:\中文\secret.key"));
}

// ---------------------------------------------------------------------------
// 7. Channel Types & Identifiers
// ---------------------------------------------------------------------------

#[test]
fn channel_address_and_protocol_dtos() {
    assert_eq!(DEFAULT_CHANNEL, "console");
    assert!(BUILTIN_CHANNEL_TYPES.contains(&DEFAULT_CHANNEL));
    let unique: HashSet<&str> = BUILTIN_CHANNEL_TYPES.iter().copied().collect();
    assert_eq!(unique.len(), BUILTIN_CHANNEL_TYPES.len());

    let addr = ChannelAddress::new("discord", "123");
    assert_eq!(addr.to_handle(), "discord:123");

    let overridden = ChannelAddress::with_extra(
        "dm",
        "456",
        BTreeMap::from([("to_handle".into(), json!("discord:ch:999"))]),
    );
    assert_eq!(overridden.to_handle(), "discord:ch:999");

    let numeric_override = ChannelAddress::with_extra(
        "dm",
        "u1",
        BTreeMap::from([("to_handle".into(), json!(42))]),
    );
    assert_eq!(numeric_override.to_handle(), "42");

    let ident = IdentityParams {
        channel_key: "discord".into(),
        instance_id: "inst-1".into(),
        generation: 1,
    };
    assert!(ident.validate().is_ok());

    let ev = InboundEvent {
        event_id: "ev-1".into(),
        channel_key: "discord".into(),
        instance_id: "inst-1".into(),
        generation: 1,
        conversation: ConversationRef {
            id: "c1".into(),
            r#type: "dm".into(),
            thread_id: None,
        },
        sender_id: "u1".into(),
        acl_sender_id: "u1".into(),
        sender_name: "Alice".into(),
        content_parts: vec![json!({"type": "text", "text": "hello"})],
        event_kind: "message".into(),
        metadata: BTreeMap::new(),
        response_handle: None,
        actor_unknown: false,
    };
    let ev_rt: InboundEvent = serde_json::from_str(&serde_json::to_string(&ev).unwrap()).unwrap();
    assert_eq!(ev_rt, ev);

    let ack = EventBatchAck {
        batch_id: Some("b1".into()),
        accepted_event_ids: vec!["ev-1".into()],
        duplicate_event_ids: vec![],
        rejected_events: vec![RejectedEvent {
            event_id: "ev-2".into(),
            reason_code: "SCHEMA_MISMATCH".into(),
            retryable: false,
        }],
    };
    let ack_rt: EventBatchAck =
        serde_json::from_str(&serde_json::to_string(&ack).unwrap()).unwrap();
    assert_eq!(ack_rt, ack);

    let binding = ControlRequestBinding {
        command_request_id: "cmd-1".into(),
        channel_key: "discord".into(),
        instance_id: "inst-1".into(),
        generation: 1,
        response_handle: "rh-1".into(),
        session_id: "discord:u1".into(),
        root_session_id: "discord:u1".into(),
        user_id: "u1".into(),
        agent_id: "default".into(),
        source_request_id: String::new(),
    };
    assert!(binding.validate().is_ok());
}

#[test]
fn identifier_validators_match_python_semantics() {
    assert_eq!(validate_channel_key("a").as_deref(), Ok("a"));
    assert_eq!(validate_channel_key("0").as_deref(), Ok("0"));
    assert_eq!(
        validate_channel_key("my-channel_01").as_deref(),
        Ok("my-channel_01")
    );
    let max64 = format!("a{}z", "0".repeat(62));
    assert_eq!(validate_channel_key(&max64).as_deref(), Ok(max64.as_str()));
    for bad in [
        "",
        "-",
        "_",
        "-a",
        "a-",
        "_a",
        "a_",
        "A",
        "a\n",
        "é",
        &"a".repeat(65),
    ] {
        assert_eq!(
            validate_channel_key(bad).unwrap_err().message,
            "Channel key is not canonical"
        );
    }

    let digest = "0123456789abcdef".repeat(4);
    assert_eq!(
        validate_digest_default(&digest).as_deref(),
        Ok(digest.as_str())
    );
    assert_eq!(
        validate_digest("bad", "sha256").unwrap_err().message,
        "sha256 must be 64 lowercase hex characters"
    );
    assert!(validate_digest_default(&"A".repeat(64)).is_err());

    assert_eq!(
        validate_python_abi("cp312-cp312").as_deref(),
        Ok("cp312-cp312")
    );
    assert_eq!(validate_python_abi("_-_").as_deref(), Ok("_-_"));
    for bad in [
        "",
        "cp312",
        "-a",
        "a-",
        "a-b-c",
        "CP312-cp312",
        "cp312-cp312\n",
    ] {
        assert_eq!(
            validate_python_abi(bad).unwrap_err().message,
            "Python ABI is not canonical"
        );
    }

    assert_eq!(
        validate_platform_tag("manylinux_2_28_x86_64", RELEASE_TARGET_PLATFORM_TAGS).as_deref(),
        Ok("manylinux_2_28_x86_64")
    );
    for alias in PLATFORM_ALIASES {
        assert_eq!(
            validate_platform_tag(alias, PLATFORM_ALIASES)
                .unwrap_err()
                .message,
            "Product platform aliases are not PEP 425 tags"
        );
    }
    assert_eq!(
        validate_platform_tag("linux_x86_64", RELEASE_TARGET_PLATFORM_TAGS)
            .unwrap_err()
            .message,
        "Platform tag is not in the release registry"
    );
    assert_eq!(
        validate_platform_tag("win__amd64", RELEASE_TARGET_PLATFORM_TAGS)
            .unwrap_err()
            .message,
        "Platform tag is not canonical"
    );
}
