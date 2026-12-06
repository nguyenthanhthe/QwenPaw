#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use qwenpaw_storage::backup::{restore_entry_bytes, restore_sqlite_bytes_online};
use qwenpaw_storage::{
    advance_projection_watermark, initialize_database, snapshot_sqlite_db, validate_database,
    AgentStatsStore, BackupManager, BackupScope, BackupSource, ChatRepository, CheckpointRepo,
    ConsolePushStore, ConversationEventStore, InboxStore, InboxTraceStore, JsonChatRepository,
    NewEvent, NotificationStore, ReplayStore, SteerStatus, TokenUsageManager, TranscriptStore,
    TurnStatus, APPLICATION_ID, BACKUP_SIGNING_SCHEME, SCHEMA_VERSION,
};
use qwenpaw_types::{
    ChatGroup, ChatGroupKind, ChatSpec, ContentBlock, Message, QwenPawError, Role, RuntimeSnapshot,
    TextContent,
};
use rusqlite::Connection;
use serde_json::{json, Value};
use tempfile::tempdir;

#[tokio::test]
async fn chat_repo_roundtrip_and_system_groups() {
    let dir = tempdir().unwrap();
    let repo = JsonChatRepository::new(dir.path().join("chats.json"));

    let initial = repo.load().await.unwrap();
    assert_eq!(initial.version, 1);
    assert!(initial.groups.len() >= 3);

    let mut chat1 = ChatSpec::new("console:u1", "u1");
    chat1.name = "First Chat".to_string();
    let saved = repo.upsert_chat(chat1.clone()).await.unwrap();
    assert_eq!(saved.id, chat1.id);

    let found = repo
        .get_chat("console:u1", "u1", "console")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.name, "First Chat");

    let custom_group = ChatGroup {
        id: "work".to_string(),
        name: "Work".to_string(),
        order: 10,
        kind: ChatGroupKind::Custom,
        source: None,
        pinned: false,
    };
    repo.upsert_group(custom_group).await.unwrap();
    assert_eq!(
        repo.assign_group(std::slice::from_ref(&saved.id), Some("work"))
            .await
            .unwrap(),
        1
    );

    // Deleting custom group resets member chats to "default".
    assert!(repo.delete_group("work").await.unwrap());
    let updated = repo.get_chat_by_id(&saved.id).await.unwrap().unwrap();
    assert_eq!(updated.group_id.as_deref(), Some("default"));

    // Deleting built-in group must fail.
    assert!(repo.delete_group("default").await.is_err());

    assert!(repo
        .delete_chats(std::slice::from_ref(&saved.id))
        .await
        .unwrap());
    assert!(repo.list_chats().await.unwrap().is_empty());
}

#[test]
fn event_store_pragma_idempotency_and_watermarks() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("events.db");
    let store = ConversationEventStore::open(&db_path).unwrap();

    // Verify exact SQLite PRAGMA application_id and user_version.
    let raw_conn = Connection::open(&db_path).unwrap();
    let app_id: i32 = raw_conn
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .unwrap();
    let user_ver: i32 = raw_conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(app_id, APPLICATION_ID);
    assert_eq!(user_ver, SCHEMA_VERSION);
    validate_database(&raw_conn).unwrap();

    // Reject foreign SQLite database.
    let bad_conn = Connection::open_in_memory().unwrap();
    bad_conn.execute("CREATE TABLE foo (x INT)", []).unwrap();
    assert!(validate_database(&bad_conn).is_err());

    // Initialize clean in-memory DB directly.
    let mem_conn = Connection::open_in_memory().unwrap();
    initialize_database(&mem_conn).unwrap();
    advance_projection_watermark(&mem_conn, 5, None).unwrap();
    advance_projection_watermark(&mem_conn, 3, None).unwrap(); // monotonic: stays 5
    let wm: i64 = mem_conn
        .query_row(
            "SELECT last_event_seq FROM projection_watermarks WHERE projector_name='conversation'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(wm, 5);

    // Idempotent append on idempotency_key.
    let mut ev1 = NewEvent::new("turn.started", "idem-1", json!({"prompt": "hi"}));
    ev1.turn_id = Some("turn-1".to_string());
    let rec1 = store.append(ev1.clone()).unwrap();
    let rec1_dup = store.append(ev1).unwrap();
    assert_eq!(rec1.seq, rec1_dup.seq);
    assert_eq!(rec1.event_id, rec1_dup.event_id);

    let mut ev2 = NewEvent::new("turn.done", "idem-2", json!({"ok": true}));
    ev2.turn_id = Some("turn-1".to_string());
    let rec2 = store.append(ev2).unwrap();
    assert_eq!(rec2.seq, rec1.seq + 1);

    let queried = store.query_events(0, Some("turn-1"), None, None).unwrap();
    assert_eq!(queried.len(), 2);

    let obj = store.put_object("utf8", b"hello world").unwrap();
    let read = store.read_object(&obj.content_hash).unwrap().unwrap();
    assert_eq!(read.payload, b"hello world");

    store.advance_watermark(rec2.seq).unwrap();
    assert_eq!(store.watermark("conversation").unwrap(), Some(rec2.seq));
}

#[test]
fn transcript_pagination_runtime_snapshot_and_steers() {
    let dir = tempdir().unwrap();
    let store = TranscriptStore::open(dir.path().join("transcript.db")).unwrap();
    store
        .ensure_session("sess-1", "storage-1", "user-1", "console")
        .unwrap();

    for t in 1..=3 {
        let turn_id = format!("turn-{t}");
        let seq = store.begin_turn("sess-1", &turn_id, None).unwrap();
        assert_eq!(seq, t);

        let mut user_msg = Message::new();
        user_msg.role = Some(Role::User);
        user_msg.add_content(ContentBlock::Text(TextContent::new(format!(
            "Question {t}"
        ))));
        store
            .append_message("sess-1", &turn_id, &user_msg, Some(&format!("cmsg-{t}")))
            .unwrap();

        let mut asst_msg = Message::new();
        asst_msg.role = Some(Role::Assistant);
        asst_msg.add_content(ContentBlock::Text(TextContent::new(format!("Answer {t}"))));
        store
            .append_message("sess-1", &turn_id, &asst_msg, None)
            .unwrap();

        store
            .finish_turn("sess-1", &turn_id, TurnStatus::Completed, None)
            .unwrap();
    }

    // Page 1: latest 2 messages (Question 3, Answer 3).
    let page1 = store.page_messages("sess-1", None, 2).unwrap();
    assert!(page1.has_more);
    assert_eq!(page1.messages.len(), 2);
    assert_eq!(page1.messages[0].text_content(), "Question 3");
    assert_eq!(page1.messages[1].text_content(), "Answer 3");

    // Page 2: before page1 cursor -> Question 2, Answer 2.
    let page2 = store
        .page_messages("sess-1", page1.next_before.as_ref(), 2)
        .unwrap();
    assert!(page2.has_more);
    assert_eq!(page2.messages[0].text_content(), "Question 2");
    assert_eq!(page2.messages[1].text_content(), "Answer 2");

    // Page 3: oldest 2 messages -> Question 1, Answer 1, has_more = false.
    let page3 = store
        .page_messages("sess-1", page2.next_before.as_ref(), 2)
        .unwrap();
    assert!(!page3.has_more);
    assert_eq!(page3.messages[0].text_content(), "Question 1");

    // User-message navigation paging.
    let upage = store.page_user_messages("sess-1", None, 2).unwrap();
    assert_eq!(upage.total, 3);
    assert!(upage.has_more);
    assert_eq!(upage.items.len(), 2);
    assert_eq!(upage.items[0].preview, "Question 2");
    assert_eq!(upage.items[1].preview, "Question 3");

    // RuntimeSnapshot round-trip.
    let mut state = BTreeMap::new();
    state.insert("mode".to_string(), json!("coding"));
    let snap = RuntimeSnapshot {
        state,
        context_generation: 7,
        current_usage: Some(BTreeMap::from([("tokens".to_string(), json!(512))])),
    };
    store.save_runtime_snapshot("sess-1", &snap).unwrap();
    let loaded = store.load_runtime_snapshot("sess-1").unwrap().unwrap();
    assert_eq!(loaded, snap);

    // SteerStore lifecycle.
    let steers = store.steers();
    assert!(steers.can_fork_turn("sess-1", "turn-3").unwrap());
    let s1 = steers
        .accept_steer(
            "sess-1",
            "turn-3",
            "client-steer-1",
            vec![json!({"type":"text","text":"wait"})],
        )
        .unwrap();
    let s1_dup = steers
        .accept_steer("sess-1", "turn-3", "client-steer-1", vec![])
        .unwrap();
    assert_eq!(s1.steer_id, s1_dup.steer_id);
    assert!(!steers.can_fork_turn("sess-1", "turn-3").unwrap());
    assert_eq!(steers.list_steers("sess-1", "turn-3").unwrap().len(), 1);
    assert_eq!(
        steers
            .apply_steers(std::slice::from_ref(&s1.steer_id))
            .unwrap(),
        1
    );
    assert!(steers.can_fork_turn("sess-1", "turn-3").unwrap());
    let hist = steers.history_steers("sess-1").unwrap();
    assert_eq!(hist[0].status, SteerStatus::Applied);
}

#[test]
fn inbox_notifications_traces_push_and_replay() {
    let dir = tempdir().unwrap();
    let notifs = NotificationStore::new();
    let inbox = InboxStore::new(dir.path().join("inbox_events.json"), Some(notifs.clone()));

    // Empty/HEARTBEAT_OK successful heartbeat must NOT emit a desktop notification.
    inbox
        .append_event(
            Some("default"),
            "heartbeat",
            Some("hb-1"),
            "run",
            "success",
            "Heartbeat",
            "HEARTBEAT_OK",
            None,
            None,
        )
        .unwrap();
    assert!(notifs.snapshot().is_empty());

    // Cron event DOES emit a desktop notification.
    let ev = inbox
        .append_event(
            Some("default"),
            "cron",
            Some("job-1"),
            "run",
            "success",
            "Daily Digest",
            "Summary ready",
            Some("info"),
            None,
        )
        .unwrap();
    assert_eq!(notifs.snapshot().len(), 1);
    assert_eq!(notifs.snapshot()[0].title, "Daily Digest");

    let unread = inbox
        .list_events(50, 0, Some("cron"), None, Some("default"), true)
        .unwrap();
    assert_eq!(unread.len(), 1);
    assert_eq!(inbox.mark_read(std::slice::from_ref(&ev.id)).unwrap(), 1);
    assert!(inbox
        .list_events(50, 0, Some("cron"), None, Some("default"), true)
        .unwrap()
        .is_empty());
    assert!(inbox.delete_event(&ev.id).unwrap());

    // InboxTraceStore.
    let traces = InboxTraceStore::new(dir.path().join("inbox_traces"));
    traces.create_trace("run-42", None).unwrap();
    traces
        .append_trace_events(
            "run-42",
            &[BTreeMap::from([("kind".to_string(), Value::from("step"))])],
        )
        .unwrap();
    let done = traces.finalize_trace("run-42", "completed").unwrap();
    assert_eq!(done.status, "completed");
    assert_eq!(done.events.len(), 1);
    assert!(traces.get_trace("run-42").unwrap().is_some());
    assert!(traces.delete_trace("run-42").unwrap());

    // ConsolePushStore.
    let push = ConsolePushStore::new();
    push.append("s1", "hello", false);
    push.append("s2", "world", true);
    assert_eq!(push.get_recent(None).unwrap().len(), 2);
    let taken = push.take("s1");
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].text, "hello");
    assert_eq!(push.take_all().len(), 1);

    // ReplayStore eviction & resync check.
    let replay = ReplayStore::new(1024);
    let payload = "x".repeat(600);
    let seq1 = replay.append(payload.clone(), None);
    let seq2 = replay.append(payload.clone(), None);
    let seq3 = replay.append(payload, None);
    assert_eq!(seq1, 1);
    assert_eq!(seq2, 2);
    assert_eq!(seq3, 3);
    assert!(replay.has_evicted());
    assert!(replay.requires_resync(0));
    assert!(!replay.requires_resync(seq2));
    assert_eq!(replay.replay(seq2).len(), 1);
}

#[tokio::test]
async fn token_usage_buffer_and_agent_stats() {
    let dir = tempdir().unwrap();
    let mgr = TokenUsageManager::new(dir.path().join("token_usage.json"));
    mgr.start(Duration::from_millis(50));

    mgr.record(
        "openai",
        "gpt-4o",
        1000,
        250,
        500,
        0,
        1000,
        true,
        Some("default"),
        Some("2026-12-04"),
    );
    mgr.record(
        "openai",
        "gpt-4o",
        500,
        100,
        0,
        0,
        0,
        false,
        Some("default"),
        Some("2026-12-04"),
    );

    // Visible even before flush via merged view.
    let pre = mgr.get_summary(None, None, None, None, None).unwrap();
    assert_eq!(pre.total_prompt_tokens, 1500);
    assert_eq!(pre.total_completion_tokens, 350);
    assert_eq!(pre.total_calls, 2);
    assert_eq!(pre.cache_hit_rate, Some(0.5));

    mgr.stop().await.unwrap();

    // Reload from disk via fresh manager.
    let reloaded = TokenUsageManager::new(dir.path().join("token_usage.json"));
    let post = reloaded.get_summary(None, None, None, None, None).unwrap();
    assert_eq!(post.total_prompt_tokens, 1500);
    assert_eq!(post.total_calls, 2);

    // AgentStatsStore combines chats + token usage + activity counters.
    let stats_store = AgentStatsStore::new(dir.path().join("agent_stats.json"));
    stats_store
        .record_activity(Some("2026-12-04"), "console", 3, 3, 2, 5)
        .unwrap();
    let chats = qwenpaw_types::ChatsFile::default();
    let summary = stats_store
        .get_summary(&chats, &post, Some("2026-12-01"), Some("2026-12-31"))
        .unwrap();
    assert_eq!(summary.total_messages, 6);
    assert_eq!(summary.total_tool_calls, 5);
    assert_eq!(summary.total_prompt_tokens, 1500);
    assert_eq!(
        stats_store
            .get_global_llm_tool_by_date(None, None)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn git2_checkpoints_snapshot_diff_restore_and_gc() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("workspace");
    let repo_dir = dir.path().join("checkpoints.git");
    fs::create_dir_all(ws.join("memory")).unwrap();
    fs::write(ws.join("AGENTS.md"), "v1 agents").unwrap();
    fs::write(ws.join("memory/note.md"), "mem v1").unwrap();

    let repo = CheckpointRepo::init_or_open(&repo_dir, &ws).unwrap();
    let s1 = repo
        .create_snapshot(
            "sess-1",
            "manual",
            "snap-1",
            "Initial state",
            None,
            "console",
        )
        .unwrap();

    // Mutate workspace and take snapshot 2.
    fs::write(ws.join("AGENTS.md"), "v2 agents").unwrap();
    fs::write(ws.join("extra.txt"), "added in v2").unwrap();
    let s2 = repo
        .create_snapshot(
            "sess-1",
            "manual",
            "snap-2",
            "Second state",
            Some("edit"),
            "console",
        )
        .unwrap();
    assert_eq!(s2.parent_commit.as_deref(), Some(s1.commit.as_str()));

    let list = repo.list_checkpoints(Some("sess-1"), None).unwrap();
    assert_eq!(list.len(), 2);

    let diffs = repo.diff_checkpoints(&s1.commit, &s2.commit).unwrap();
    assert_eq!(diffs.len(), 2);
    assert!(diffs
        .iter()
        .any(|d| d.path == "AGENTS.md" && d.status == "modified"));
    assert!(diffs
        .iter()
        .any(|d| d.path == "extra.txt" && d.status == "added"));

    // Restore back to s1 (should revert AGENTS.md and remove extra.txt, plus create pre-restore ref).
    let restored = repo.restore(&s1.r#ref, true, true, false, true).unwrap();
    assert!(restored.pre_restore_ref.is_some());
    assert_eq!(
        fs::read_to_string(ws.join("AGENTS.md")).unwrap(),
        "v1 agents"
    );
    assert!(!ws.join("extra.txt").exists());

    // GC keeping only 1 ref.
    let gc = repo.gc(1, false).unwrap();
    assert_eq!(gc.kept_refs.len(), 1);
    assert!(!gc.deleted_refs.is_empty());
    assert_eq!(repo.list_checkpoints(None, None).unwrap().len(), 1);
}

#[test]
fn backup_tar_gz_sqlite_online_backup_hmac_and_tamper_check() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("workspace");
    let backup_dir = dir.path().join("backups");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("config.json"), r#"{"version":1}"#).unwrap();

    // Live WAL-mode SQLite DB to test online backup API.
    let db_path = ws.join("events.db");
    let ev_store = ConversationEventStore::open(&db_path).unwrap();
    ev_store
        .append(NewEvent::new("msg", "k1", json!({"text": "persisted"})))
        .unwrap();

    // Direct online backup check.
    let direct_snap = dir.path().join("direct_snap.db");
    snapshot_sqlite_db(&db_path, &direct_snap).unwrap();
    let snap_store = ConversationEventStore::open(&direct_snap).unwrap();
    assert_eq!(
        snap_store.query_events(0, None, None, None).unwrap().len(),
        1
    );

    let mgr = BackupManager::new(&backup_dir);
    let key = b"super-secret-local-signing-key-32b";
    let (meta, archive_path) = mgr
        .create_backup(
            "Nightly",
            "Full workspace backup",
            BackupScope::default(),
            1,
            "2.3.1b3",
            &[BackupSource {
                archive_prefix: PathBuf::from("workspace"),
                source_path: ws.clone(),
            }],
            Some(key),
        )
        .unwrap();

    assert!(meta
        .signature
        .as_deref()
        .unwrap()
        .starts_with(&format!("{BACKUP_SIGNING_SCHEME}:")));
    assert_eq!(mgr.list_backups().unwrap().len(), 1);
    assert!(mgr.get_backup(&meta.id).unwrap().is_some());

    // Verify with right key passes, wrong key fails.
    mgr.verify_backup(&archive_path, Some(key)).unwrap();
    assert!(mgr
        .verify_backup(&archive_path, Some(b"wrong-key"))
        .is_err());

    // Restore into clean directory and verify SQLite database survived intact!
    let restore_dir = dir.path().join("restored");
    let summary = mgr
        .restore_backup(&archive_path, &restore_dir, Some(key), false)
        .unwrap();
    assert!(summary.verified_signature);
    assert_eq!(
        fs::read_to_string(restore_dir.join("workspace/config.json")).unwrap(),
        r#"{"version":1}"#
    );
    let restored_ev =
        ConversationEventStore::open(restore_dir.join("workspace/events.db")).unwrap();
    assert_eq!(
        restored_ev.query_events(0, None, None, None).unwrap().len(),
        1
    );

    assert!(mgr.delete_backup(&meta.id).unwrap());
    assert!(mgr.list_backups().unwrap().is_empty());
}

#[test]
fn restore_backup_overwrites_live_open_wal_sqlite_db() {
    let dir = tempdir().unwrap();
    let live_ws = dir.path().join("live_workspace");
    let backup_dir = dir.path().join("backups");
    fs::create_dir_all(&live_ws).unwrap();
    fs::write(live_ws.join("config.json"), r#"{"step":1}"#).unwrap();

    let live_db = live_ws.join("events.db");
    let live_store = ConversationEventStore::open(&live_db).unwrap();
    live_store
        .append(NewEvent::new("msg", "k1", json!({"text": "first"})))
        .unwrap();

    let mgr = BackupManager::new(&backup_dir);
    let key = b"live-restore-signing-key-32bytes";
    let (_meta, archive_path) = mgr
        .create_backup(
            "Snapshot1",
            "Before k2",
            BackupScope::default(),
            1,
            "2.3.1b3",
            &[BackupSource {
                archive_prefix: PathBuf::from("workspace"),
                source_path: live_ws.clone(),
            }],
            Some(key),
        )
        .unwrap();

    // Mutate the live WAL-mode database and config while keeping `live_store` open.
    live_store
        .append(NewEvent::new("msg", "k2", json!({"text": "second"})))
        .unwrap();
    fs::write(live_ws.join("config.json"), r#"{"step":2}"#).unwrap();
    assert_eq!(
        live_store.query_events(0, None, None, None).unwrap().len(),
        2
    );

    // Restore directly into the parent of `workspace/` while `live_store` remains open.
    let summary = mgr
        .restore_backup(
            &archive_path,
            dir.path().join("live_target").as_path(),
            Some(key),
            false,
        )
        .unwrap();
    assert!(summary.verified_signature);

    // Now test restoring directly over the active `live_ws` directory (archive prefix ".").
    let (_meta2, archive_inplace) = mgr
        .create_backup(
            "SnapshotInPlace",
            "Live overwrite",
            BackupScope::default(),
            1,
            "2.3.1b3",
            &[BackupSource {
                archive_prefix: PathBuf::from("events.db"),
                source_path: dir.path().join("live_target/workspace/events.db"),
            }],
            Some(key),
        )
        .unwrap();

    mgr.restore_backup(&archive_inplace, &live_ws, Some(key), false)
        .unwrap();

    // Both the still-open `live_store` handle and a fresh open handle see only the restored k1 event.
    let events_on_open_handle = live_store.query_events(0, None, None, None).unwrap();
    assert_eq!(events_on_open_handle.len(), 1);
    assert_eq!(events_on_open_handle[0].idempotency_key, "k1");

    drop(live_store);
    let reopened = ConversationEventStore::open(&live_db).unwrap();
    let events_reopened = reopened.query_events(0, None, None, None).unwrap();
    assert_eq!(events_reopened.len(), 1);
    assert_eq!(events_reopened[0].idempotency_key, "k1");
}

#[test]
fn sqlite_online_restore_and_snapshot_timeout_under_exclusive_lock() {
    let dir = tempdir().unwrap();
    let target_db = dir.path().join("locked_target.db");
    let source_db = dir.path().join("source.db");
    let scratch_dir = dir.path().join("scratch");
    fs::create_dir_all(&scratch_dir).unwrap();

    // Seed target DB (WAL mode) and source DB (with restored payload).
    {
        let conn = Connection::open(&target_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE kv (v TEXT NOT NULL);
             INSERT INTO kv VALUES ('original');",
        )
        .unwrap();
    }
    {
        let conn = Connection::open(&source_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE kv (v TEXT NOT NULL);
             INSERT INTO kv VALUES ('restored-under-lock');",
        )
        .unwrap();
    }
    let restored_bytes = fs::read(&source_db).unwrap();

    // Hold BEGIN EXCLUSIVE on target_db in a background thread until signaled.
    let (locked_tx, locked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let target_clone = target_db.clone();
    let locker = thread::spawn(move || {
        let conn = Connection::open(&target_clone).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE; INSERT INTO kv VALUES ('locked-tx');")
            .unwrap();
        locked_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(15));
        let _ = conn.execute_batch("ROLLBACK;");
    });
    locked_rx.recv().unwrap();

    // 1. restore_sqlite_bytes_online must abort cleanly within bounded timeout instead of hanging.
    let started = Instant::now();
    let online_err = restore_sqlite_bytes_online(&restored_bytes, &target_db, &scratch_dir)
        .expect_err("expected bounded timeout error under exclusive SQLite write lock");
    let elapsed = started.elapsed();
    assert!(
        matches!(online_err, QwenPawError::BackupConflict(_)),
        "expected BackupConflict, got {online_err:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_millis(3200),
        "restore_sqlite_bytes_online took unexpected duration: {elapsed:?}"
    );
    assert!(
        fs::read_dir(&scratch_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .count()
            == 0,
        "scratch_dir should have no leftover temp files after timeout"
    );

    // 2. restore_entry_bytes reaches fallback cleanly without hanging.
    let entry_started = Instant::now();
    let entry_res = restore_entry_bytes(&target_db, &scratch_dir, &restored_bytes);
    let entry_elapsed = entry_started.elapsed();
    assert!(
        entry_elapsed >= Duration::from_millis(1800) && entry_elapsed < Duration::from_millis(3200),
        "restore_entry_bytes took unexpected duration: {entry_elapsed:?}"
    );
    #[cfg(unix)]
    {
        entry_res.expect("Unix atomic rename fallback should replace target inode cleanly");
        assert!(
            !dir.path().join("locked_target.db-wal").exists()
                && !dir.path().join("locked_target.db-shm").exists(),
            "Unix fallback atomic replace must remove stale pre-replace WAL/SHM sidecars"
        );
        let check = Connection::open(&target_db).unwrap();
        let val: String = check
            .query_row("SELECT v FROM kv LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val, "restored-under-lock");
    }
    #[cfg(windows)]
    {
        assert!(
            matches!(entry_res, Err(QwenPawError::BackupConflict(_))),
            "Windows sharing violation should return BackupConflict, got {entry_res:?}"
        );
    }

    release_tx.send(()).unwrap();
    locker.join().unwrap();

    // 3. snapshot_sqlite_db also aborts cleanly under exclusive DELETE-mode lock and leaves no partial output.
    let delete_db = dir.path().join("delete_locked.db");
    {
        let conn = Connection::open(&delete_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE;
             CREATE TABLE kv (v TEXT NOT NULL);
             INSERT INTO kv VALUES ('v1');",
        )
        .unwrap();
    }
    let (snap_locked_tx, snap_locked_rx) = mpsc::channel();
    let (snap_release_tx, snap_release_rx) = mpsc::channel();
    let delete_clone = delete_db.clone();
    let snap_locker = thread::spawn(move || {
        let conn = Connection::open(&delete_clone).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE; INSERT INTO kv VALUES ('held');")
            .unwrap();
        snap_locked_tx.send(()).unwrap();
        let _ = snap_release_rx.recv_timeout(Duration::from_secs(15));
        let _ = conn.execute_batch("ROLLBACK;");
    });
    snap_locked_rx.recv().unwrap();

    let failed_snap = dir.path().join("failed_snap.db");
    let snap_started = Instant::now();
    let snap_err = snapshot_sqlite_db(&delete_db, &failed_snap)
        .expect_err("expected bounded timeout on exclusively locked snapshot source");
    let snap_elapsed = snap_started.elapsed();
    assert!(
        matches!(snap_err, QwenPawError::BackupConflict(_)),
        "expected BackupConflict, got {snap_err:?}"
    );
    assert!(
        snap_elapsed >= Duration::from_millis(1800) && snap_elapsed < Duration::from_millis(3200),
        "snapshot_sqlite_db took unexpected duration: {snap_elapsed:?}"
    );
    assert!(
        !failed_snap.exists()
            && !dir.path().join("failed_snap.db-wal").exists()
            && !dir.path().join("failed_snap.db-shm").exists(),
        "failed snapshot output file and sidecars should be cleaned up"
    );

    snap_release_tx.send(()).unwrap();
    snap_locker.join().unwrap();
}

#[test]
fn restore_wal_mode_sqlite_bytes_leaves_zero_orphan_sidecars() {
    let dir = tempdir().unwrap();
    let wal_src = dir.path().join("wal_source.db");
    {
        let conn = Connection::open(&wal_src).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE items (val TEXT NOT NULL);
             INSERT INTO items VALUES ('restored-wal-bytes');
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
    }
    let wal_bytes = fs::read(&wal_src).unwrap();
    assert_eq!(
        &wal_bytes[18..20],
        &[2, 2],
        "expected WAL header format version bytes [2, 2]"
    );

    // Prepare destination DB and use dest_dir itself as scratch_dir (matching BackupManager::restore_backup).
    let dest_dir = dir.path().join("dest");
    fs::create_dir_all(&dest_dir).unwrap();
    let target = dest_dir.join("chat.db");
    {
        let conn = Connection::open(&target).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE items (val TEXT NOT NULL);
             INSERT INTO items VALUES ('stale');",
        )
        .unwrap();
    }

    restore_entry_bytes(&target, &dest_dir, &wal_bytes).unwrap();

    let mut entries_after_restore: Vec<String> = fs::read_dir(&dest_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    entries_after_restore.sort();
    assert_eq!(
        entries_after_restore,
        vec!["chat.db"],
        "expected zero .sqlite-restore-* / -wal / -shm orphan files immediately after restore, found: {entries_after_restore:?}"
    );

    {
        let check = Connection::open(&target).unwrap();
        let val: String = check
            .query_row("SELECT val FROM items LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val, "restored-wal-bytes");
    }

    let mut entries_after_close: Vec<String> = fs::read_dir(&dest_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    entries_after_close.sort();
    assert_eq!(
        entries_after_close,
        vec!["chat.db"],
        "expected zero .sqlite-restore-* / -wal / -shm orphan files after reopen/close, found: {entries_after_close:?}"
    );
}

#[test]
fn restore_entry_bytes_preserves_sidecars_when_atomic_replace_fails() {
    let dir = tempdir().unwrap();
    let src_db = dir.path().join("src.db");
    {
        let conn = Connection::open(&src_db).unwrap();
        conn.execute_batch("CREATE TABLE kv (v TEXT); INSERT INTO kv VALUES ('ok');")
            .unwrap();
    }
    let db_bytes = fs::read(&src_db).unwrap();

    let dest_dir = dir.path().join("dest");
    let target = dest_dir.join("chat.db");
    // Make `target` a directory so SQLite online restore fails and atomic rename over `target` fails.
    fs::create_dir_all(&target).unwrap();
    let wal_sidecar = dest_dir.join("chat.db-wal");
    let shm_sidecar = dest_dir.join("chat.db-shm");
    fs::write(&wal_sidecar, b"live-wal-bytes").unwrap();
    fs::write(&shm_sidecar, b"live-shm-bytes").unwrap();

    let err = restore_entry_bytes(&target, &dest_dir, &db_bytes)
        .expect_err("restoring over an unreplaceable target path must fail");
    let _ = err;
    assert_eq!(
        fs::read(&wal_sidecar).unwrap(),
        b"live-wal-bytes",
        "-wal sidecar must NOT be deleted if atomic replacement fails"
    );
    assert_eq!(
        fs::read(&shm_sidecar).unwrap(),
        b"live-shm-bytes",
        "-shm sidecar must NOT be deleted if atomic replacement fails"
    );
}
