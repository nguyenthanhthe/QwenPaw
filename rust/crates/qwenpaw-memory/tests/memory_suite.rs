//! Comprehensive integration tests for `qwenpaw-memory`:
//! - FTS5 BM25 lexical search + CJK substring search + tag filtering
//! - Cosine vector similarity + RRF/weighted hybrid search + reranking
//! - YAML frontmatter, `#tag`, wiki-link, and markdown-link graph extraction
//! - `reindex` + `undo_reindex` snapshot restore
//! - `auto_memory` + `auto_memory_search`
//! - Live `notify` filesystem watcher updating SQLite automatically
//! - `ProactiveMemoryTrigger` and `MemoryBackendRegistry`

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use qwenpaw_memory::{
    MemoryBackendRegistry, MemoryConfig, MemoryEmbedder, MemoryReranker, MemorySearchQuery,
    MemoryStore, ProactiveMemoryTrigger, ReMeMemoryStore,
};
use qwenpaw_types::{Message, Result};
use uuid::Uuid;

struct DeterministicEmbedder;

#[async_trait]
impl MemoryEmbedder for DeterministicEmbedder {
    async fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        Ok(texts
            .iter()
            .map(|t| {
                let lower = t.to_lowercase();
                let rust_dim = if lower.contains("rust")
                    || lower.contains("cargo")
                    || lower.contains("borrow")
                {
                    1.0
                } else {
                    0.0
                };
                let db_dim = if lower.contains("sqlite")
                    || lower.contains("fts5")
                    || lower.contains("vector")
                {
                    1.0
                } else {
                    0.0
                };
                let cook_dim = if lower.contains("pasta")
                    || lower.contains("espresso")
                    || lower.contains("recipe")
                {
                    1.0
                } else {
                    0.0
                };
                vec![rust_dim, db_dim, cook_dim, 0.1]
            })
            .collect())
    }
}

struct BoostTargetReranker {
    needle: String,
}

#[async_trait]
impl MemoryReranker for BoostTargetReranker {
    async fn rerank(
        &self,
        _query: &str,
        docs: &[String],
        top_k: usize,
    ) -> Result<Vec<(usize, f32)>> {
        let mut scored: Vec<(usize, f32)> = docs
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let score = if d.contains(&self.needle) { 0.99 } else { 0.10 };
                (i, score)
            })
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1));
        scored.truncate(top_k);
        Ok(scored)
    }
}

fn temp_workspace(prefix: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("qp-mem-{prefix}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir workspace");
    dir
}

#[tokio::test]
async fn fts5_search_tag_filter_and_cjk_recall() {
    let ws = temp_workspace("fts5");
    let store = ReMeMemoryStore::new(MemoryConfig::new(&ws)).expect("new store");
    store.start().await.expect("start");

    store
        .write_note(
            "architecture.md",
            "QwenPaw uses SQLite FTS5 for fast BM25 memory retrieval. #architecture #sqlite",
            &["Core".into()],
        )
        .await
        .expect("write architecture");
    store
        .write_note(
            "preferences.md",
            "用户喜欢喝美式咖啡并且偏好深色主题。 #偏好",
            &[],
        )
        .await
        .expect("write preferences");

    let hits = store
        .search(MemorySearchQuery::new("SQLite BM25").with_max_results(5))
        .await
        .expect("search");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].path.ends_with("architecture.md"));
    assert!(hits[0].tags.contains(&"core".to_string()));
    assert!(hits[0].tags.contains(&"sqlite".to_string()));

    // Tag filter excludes untagged/other files.
    let filtered = store
        .search(MemorySearchQuery::new("SQLite").with_tags(["nonexistent"]))
        .await
        .expect("filtered search");
    assert!(filtered.is_empty());

    // CJK substring query recalls Chinese note cleanly.
    let cjk_hits = store
        .search(MemorySearchQuery::new("美式咖啡"))
        .await
        .expect("cjk search");
    assert_eq!(cjk_hits.len(), 1);
    assert!(cjk_hits[0].path.ends_with("preferences.md"));

    // Verify guidance prompt generation.
    let prompt = store.memory_prompt();
    assert!(prompt.contains("memory_search"));
    assert!(prompt.contains("memory_list_tags"));

    store.close().await.expect("close");
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn hybrid_cosine_vector_search_and_reranker() {
    let ws = temp_workspace("hybrid");
    let store = ReMeMemoryStore::new(MemoryConfig::new(&ws))
        .expect("new store")
        .with_embedder(Arc::new(DeterministicEmbedder));
    store.start().await.expect("start");

    store
        .write_note(
            "rust_tips.md",
            "Ownership and borrow checker guidelines.",
            &[],
        )
        .await
        .expect("write rust_tips");
    store
        .write_note("coffee.md", "How to dial in an espresso recipe.", &[])
        .await
        .expect("write coffee");

    // Semantic query "cargo" shares no lexical words with "Ownership and borrow checker",
    // yet vector similarity matches `rust_tips.md` via DeterministicEmbedder!
    let hits = store
        .search(MemorySearchQuery::new("cargo").with_hybrid_alpha(1.0))
        .await
        .expect("vector search");
    assert!(!hits.is_empty());
    assert!(hits[0].path.ends_with("rust_tips.md"));
    assert!(hits[0].metadata.contains_key("vector_score"));

    // Verify reranker reorders results.
    let reranked_store = ReMeMemoryStore::new(MemoryConfig::new(&ws))
        .expect("new store 2")
        .with_embedder(Arc::new(DeterministicEmbedder))
        .with_reranker(Arc::new(BoostTargetReranker {
            needle: "espresso".into(),
        }));
    let reranked = reranked_store
        .search(MemorySearchQuery::new("cargo").with_hybrid_alpha(0.5))
        .await
        .expect("rerank search");
    assert!(!reranked.is_empty());
    assert!(reranked[0].path.ends_with("coffee.md"));
    assert!((reranked[0].score - 0.99).abs() < 0.01);

    store.close().await.expect("close");
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn tags_and_wikilink_graph_extraction() {
    let ws = temp_workspace("graph");
    let store = ReMeMemoryStore::new(MemoryConfig::new(&ws)).expect("new store");
    store.start().await.expect("start");

    store
        .write_note(
            "design.md",
            "---\nname: System Design\ndescription: High-level plan\ntags: [Architecture, Backend]\n---\nLinks to [[Storage]] and [Bench](./bench.md) #rust",
            &[],
        )
        .await
        .expect("write design");
    store
        .write_note(
            "storage.md",
            "SQLite WAL details #sqlite #architecture",
            &[],
        )
        .await
        .expect("write storage");
    store
        .write_note("bench.md", "Benchmark numbers #rust", &[])
        .await
        .expect("write bench");

    let tags = store.list_tags().await.expect("list_tags");
    assert!(tags.contains(&"architecture".to_string()));
    assert!(tags.contains(&"rust".to_string()));

    let arch_files = store.tag_files("ARCHITECTURE").await.expect("tag_files");
    assert_eq!(arch_files.len(), 2);

    let graph = store.graph().await.expect("graph");
    assert!(graph
        .nodes
        .iter()
        .any(|n| n.kind == "file" && n.id == "memory/design.md"));
    assert!(graph.edges.iter().any(|e| e.source == "memory/design.md"
        && e.target == "memory/storage.md"
        && e.kind == "wikilink"));
    assert!(graph.edges.iter().any(|e| e.source == "memory/design.md"
        && e.target == "memory/bench.md"
        && e.kind == "markdown_link"));
    assert!(graph
        .edges
        .iter()
        .any(|e| e.source == "memory/design.md" && e.target == "tag:rust" && e.kind == "has_tag"));

    store.close().await.expect("close");
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn reindex_and_undo_reindex_restores_previous_index_snapshot() {
    let ws = temp_workspace("undo");
    let store = ReMeMemoryStore::new(MemoryConfig::new(&ws)).expect("new store");
    store.start().await.expect("start");

    store
        .write_note(
            "alpha.md",
            "Original alpha memory content.",
            &["alpha".into()],
        )
        .await
        .expect("write alpha");
    let before = store.status().await.expect("status before");
    assert_eq!(before.indexed_files, 1);

    // Delete file on disk directly (without watcher by closing first), then reindex -> 0 files.
    store.close().await.expect("close");
    std::fs::remove_file(ws.join("memory/alpha.md")).expect("remove alpha");

    let after_reindex = store.reindex(true).await.expect("full reindex");
    assert_eq!(after_reindex.indexed_files, 0);

    // Undo reindex restores the snapshot containing `alpha.md`!
    store.undo_reindex().await.expect("undo_reindex");
    let restored = store.status().await.expect("status restored");
    assert_eq!(restored.indexed_files, 1);
    let hits = store
        .search(MemorySearchQuery::new("Original alpha"))
        .await
        .expect("search restored");
    assert_eq!(hits.len(), 1);

    // Second undo fails cleanly because snapshot was consumed.
    assert!(store.undo_reindex().await.is_err());

    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn auto_memory_and_auto_memory_search_round_trip() {
    let ws = temp_workspace("auto");
    let store = ReMeMemoryStore::new(MemoryConfig::new(&ws)).expect("new store");
    store.start().await.expect("start");

    let msgs = vec![
        Message::user("Remember that our production Kubernetes cluster uses Cilium eBPF."),
        Message::assistant("Noted, saved Cilium eBPF networking preference."),
    ];
    let persisted = store.auto_memory(&msgs).await.expect("auto_memory");
    assert!(persisted.contains("Persisted 2 message(s)"));

    let recall = store
        .auto_memory_search(&[Message::user("Cilium eBPF")], "default")
        .await
        .expect("auto_memory_search");
    let recall_text = recall.expect("should recall memory");
    assert!(recall_text.contains("<auto_memory_recall>"));
    assert!(recall_text.contains("Cilium eBPF"));

    store.close().await.expect("close");
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn live_notify_file_watcher_indexes_external_edits_and_deletes() {
    let ws = temp_workspace("watch");
    let mut cfg = MemoryConfig::new(&ws);
    cfg.watch_debounce_ms = 25;
    let store = ReMeMemoryStore::new(cfg).expect("new store");
    store.start().await.expect("start");

    let external_file = ws.join("memory/external_note.md");
    std::fs::write(
        &external_file,
        "Zephyr telemetry pipeline uses OpenTelemetry #ops",
    )
    .expect("write external note");

    let deadline = Instant::now() + Duration::from_secs(4);
    let mut found = false;
    while Instant::now() < deadline {
        let hits = store
            .search(MemorySearchQuery::new("Zephyr OpenTelemetry"))
            .await
            .expect("search");
        if !hits.is_empty() {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        found,
        "notify watcher should index newly written markdown file"
    );

    // Delete file externally and verify watcher removes it from index.
    std::fs::remove_file(&external_file).expect("remove external note");
    let del_deadline = Instant::now() + Duration::from_secs(4);
    let mut removed = false;
    while Instant::now() < del_deadline {
        let hits = store
            .search(MemorySearchQuery::new("Zephyr OpenTelemetry"))
            .await
            .expect("search after remove");
        if hits.is_empty() {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(removed, "notify watcher should prune deleted markdown file");

    store.close().await.expect("close");
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn proactive_trigger_and_backend_registry() {
    let registry = MemoryBackendRegistry::with_builtin_defaults();
    let backends = registry.describe();
    assert!(backends
        .iter()
        .any(|b| b.id == "remelight" && b.source == "core"));
    assert!(backends
        .iter()
        .any(|b| b.id == "dummy" && b.source == "core"));

    registry
        .register_backend("my_plugin", "custom-mem", "Custom Mem", BTreeMap::new())
        .expect("register plugin backend");
    assert!(registry.get("CUSTOM-MEM").is_some());
    registry.track_agent("my_plugin", "agent-1");
    assert_eq!(registry.begin_owner_unload("my_plugin"), vec!["agent-1"]);
    registry.release_agent("my_plugin", "agent-1");
    assert!(registry.begin_owner_unload("my_plugin").is_empty());
    assert!(registry.get("custom-mem").is_none());
    registry.cancel_owner_unload("my_plugin");
    assert!(registry.get("custom-mem").is_some());
    assert_eq!(registry.unregister_owner("my_plugin"), vec!["custom-mem"]);

    let trigger = ProactiveMemoryTrigger::new();
    let msg = trigger.enable_session("sess-1", 10);
    assert!(msg.contains("10 minute"));
    let now = Utc::now();
    assert!(!trigger.should_trigger("sess-1", now));
    let later = now + ChronoDuration::minutes(11);
    assert!(trigger.should_trigger("sess-1", later));

    trigger.mark_triggered("sess-1", "task-1", later);
    assert!(!trigger.should_trigger("sess-1", later + ChronoDuration::seconds(30)));
    trigger.complete_trigger("sess-1");
    // Cooldown of 60s still active at +30s, cleared at +65s.
    assert!(!trigger.should_trigger("sess-1", later + ChronoDuration::seconds(30)));
    assert!(trigger.should_trigger("sess-1", later + ChronoDuration::seconds(65)));
    assert!(ProactiveMemoryTrigger::is_last_message_proactive(&[
        Message::assistant("[PROACTIVE] Checking in!")
    ]));
}
