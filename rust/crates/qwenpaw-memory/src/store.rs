//! Native pure-Rust `MemoryStore` trait and `ReMeMemoryStore` implementation.
//!
//! Combines Markdown files under `<workspace>/memory/` with bundled SQLite FTS5
//! BM25 indexing, BLOB `f32` cosine vector similarity, Reciprocal Rank Fusion
//! / weighted hybrid merging, optional reranking, snapshot backup/restore for
//! `undo_reindex`, and a debounced `notify` filesystem watcher.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use qwenpaw_types::{Message, QwenPawError, Result, Role};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::markdown::{chunk_markdown, normalize_tag, parse_markdown_document};
use crate::types::{
    build_memory_guidance_prompt, MemoryConfig, MemoryEmbedder, MemoryEntry, MemoryGraph,
    MemoryGraphEdge, MemoryGraphNode, MemoryReranker, MemorySearchQuery, MemoryStatus,
    MemoryTagCount, MemoryTagFile, MAX_QUERY_CHARS,
};

/// Abstract long-term memory backend interface mirroring `BaseMemoryManager` + ReMe.
#[async_trait]
pub trait MemoryStore: Send + Sync {
    async fn start(&self) -> Result<()>;
    async fn close(&self) -> Result<()>;
    fn memory_prompt(&self) -> String;
    async fn search(&self, q: MemorySearchQuery) -> Result<Vec<MemoryEntry>>;
    async fn write_note(&self, rel_path: &str, content: &str, tags: &[String]) -> Result<()>;
    async fn auto_memory(&self, messages: &[Message]) -> Result<String>;
    async fn auto_memory_search(
        &self,
        messages: &[Message],
        agent_name: &str,
    ) -> Result<Option<String>>;
    async fn reindex(&self, full: bool) -> Result<MemoryStatus>;
    async fn undo_reindex(&self) -> Result<()>;
    async fn status(&self) -> Result<MemoryStatus>;
    async fn list_tags(&self) -> Result<Vec<String>>;
    async fn tag_files(&self, tag: &str) -> Result<Vec<String>>;
    async fn graph(&self) -> Result<MemoryGraph>;
}

struct WatcherGuard {
    _watcher: RecommendedWatcher,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for WatcherGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Native pure-Rust ReMe memory store.
pub struct ReMeMemoryStore {
    config: MemoryConfig,
    db: Arc<Mutex<Connection>>,
    embedder: Option<Arc<dyn MemoryEmbedder>>,
    reranker: Option<Arc<dyn MemoryReranker>>,
    ready: Arc<AtomicBool>,
    last_indexed_at: Arc<Mutex<Option<DateTime<Utc>>>>,
    watcher: Mutex<Option<WatcherGuard>>,
}

impl std::fmt::Debug for ReMeMemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReMeMemoryStore")
            .field("workspace_dir", &self.config.workspace_dir)
            .field("ready", &self.ready.load(Ordering::Relaxed))
            .field("embedding_enabled", &self.embedder.is_some())
            .field("reranker_enabled", &self.reranker.is_some())
            .finish()
    }
}

impl ReMeMemoryStore {
    /// Create a new `ReMeMemoryStore` and initialize its SQLite schema.
    pub fn new(config: MemoryConfig) -> Result<Self> {
        let memory_dir = config.memory_dir();
        std::fs::create_dir_all(&memory_dir)?;
        let index_path = config.resolved_index_path();
        if let Some(parent) = index_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = open_and_init_db(&index_path)?;
        Ok(Self {
            config,
            db: Arc::new(Mutex::new(conn)),
            embedder: None,
            reranker: None,
            ready: Arc::new(AtomicBool::new(false)),
            last_indexed_at: Arc::new(Mutex::new(None)),
            watcher: Mutex::new(None),
        })
    }

    /// Attach a `MemoryEmbedder` for vector + hybrid search.
    pub fn with_embedder(mut self, embedder: Arc<dyn MemoryEmbedder>) -> Self {
        self.embedder = Some(embedder);
        self
    }

    /// Attach a `MemoryReranker` for post-retrieval reranking.
    pub fn with_reranker(mut self, reranker: Arc<dyn MemoryReranker>) -> Self {
        self.reranker = Some(reranker);
        self
    }

    /// Access the store's configuration.
    pub fn config(&self) -> &MemoryConfig {
        &self.config
    }

    fn backup_index_path(&self) -> PathBuf {
        let mut p = self.config.resolved_index_path().into_os_string();
        p.push(".bak");
        PathBuf::from(p)
    }

    fn snapshot_index_for_undo(&self) -> Result<()> {
        let index_path = self.config.resolved_index_path();
        let backup_path = self.backup_index_path();
        {
            let conn = self
                .db
                .lock()
                .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        if index_path.exists() {
            std::fs::copy(&index_path, &backup_path)?;
        }
        Ok(())
    }

    fn discover_markdown_files(&self) -> Vec<(String, PathBuf)> {
        let mut found = Vec::new();
        let memory_md = self.config.workspace_dir.join("MEMORY.md");
        if memory_md.is_file() {
            found.push(("MEMORY.md".to_string(), memory_md));
        }
        let daily_dir = self.config.memory_dir();
        if daily_dir.is_dir() {
            collect_md_recursive(&self.config.workspace_dir, &daily_dir, &mut found);
        }
        let digest_dir = self.config.digest_path();
        if digest_dir.is_dir() && digest_dir != daily_dir {
            collect_md_recursive(&self.config.workspace_dir, &digest_dir, &mut found);
        }
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found.dedup_by(|a, b| a.0 == b.0);
        found
    }

    async fn index_single_file(&self, rel_path: &str, full_path: &Path) -> Result<bool> {
        let Ok(content) = std::fs::read_to_string(full_path) else {
            return Ok(false);
        };
        let (mtime_ns, updated_at) = file_mtime_info(full_path);
        let sha256 = sha256_hex(content.as_bytes());

        // Check whether unchanged in index.
        let unchanged = {
            let conn = self
                .db
                .lock()
                .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;
            conn.query_row(
                "SELECT sha256, mtime_ns FROM files WHERE path = ?1",
                params![rel_path],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(sqlite_err)?
            .is_some_and(|(old_sha, old_mtime)| old_sha == sha256 && old_mtime == mtime_ns)
        };
        if unchanged {
            return Ok(false);
        }

        let parsed = parse_markdown_document(&content);
        let chunks = chunk_markdown(
            &parsed.body,
            self.config.chunk_size,
            self.config.chunk_overlap,
        );

        let embeddings: Vec<Option<Vec<f32>>> = if let Some(ref embedder) = self.embedder {
            if chunks.is_empty() {
                Vec::new()
            } else {
                let texts: Vec<String> = chunks.iter().map(|c| c.content.clone()).collect();
                match embedder.embed(&texts).await {
                    Ok(vecs) if vecs.len() == chunks.len() => vecs.into_iter().map(Some).collect(),
                    Ok(_) => vec![None; chunks.len()],
                    Err(_) => vec![None; chunks.len()],
                }
            }
        } else {
            vec![None; chunks.len()]
        };

        let mut conn = self
            .db
            .lock()
            .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;
        upsert_file_record(
            &mut conn,
            rel_path,
            &sha256,
            mtime_ns,
            &updated_at.to_rfc3339(),
            &parsed,
            &chunks,
            &embeddings,
        )?;
        Ok(true)
    }

    /// List canonical tags along with distinct file counts sorted descending by count.
    pub fn list_tag_counts(&self) -> Result<Vec<MemoryTagCount>> {
        let conn = self
            .db
            .lock()
            .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT tag, COUNT(DISTINCT path) AS cnt \
                 FROM file_tags \
                 GROUP BY tag \
                 ORDER BY cnt DESC, tag ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(MemoryTagCount {
                    tag: row.get(0)?,
                    file_count: row.get::<_, i64>(1)? as usize,
                })
            })
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(sqlite_err)?);
        }
        Ok(out)
    }

    /// List complete file metadata for all files carrying `tag`.
    pub fn list_tag_file_details(&self, tag: &str) -> Result<Vec<MemoryTagFile>> {
        let Some(canonical) = normalize_tag(tag) else {
            return Err(QwenPawError::Config(
                "Tag must contain a valid memory tag".into(),
            ));
        };
        let conn = self
            .db
            .lock()
            .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT f.path, f.name, f.description, f.updated_at \
                 FROM files f \
                 INNER JOIN file_tags t ON f.path = t.path \
                 WHERE t.tag = ?1 \
                 ORDER BY f.mtime_ns DESC, f.path ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![canonical], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (path, name, description, updated_str) = row.map_err(sqlite_err)?;
            let memory_tags = load_tags_for_path(&conn, &path)?;
            let (source, relative_path) = classify_file_source(&self.config, &path);
            let modified_at = DateTime::parse_from_rfc3339(&updated_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            out.push(MemoryTagFile {
                path,
                source,
                relative_path,
                name,
                description,
                modified_at,
                memory_tags,
            });
        }
        Ok(out)
    }

    fn current_status_sync(&self) -> Result<MemoryStatus> {
        let conn = self
            .db
            .lock()
            .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;
        let indexed_files: i64 = conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .map_err(sqlite_err)?;
        let total_chunks: i64 = conn
            .query_row("SELECT COUNT(*) FROM chunks", [], |r| r.get(0))
            .map_err(sqlite_err)?;
        let last_indexed_at = self.last_indexed_at.lock().ok().and_then(|g| *g);
        Ok(MemoryStatus {
            backend: "remelight".to_string(),
            ready: self.ready.load(Ordering::SeqCst),
            indexed_files: indexed_files.max(0) as usize,
            total_chunks: total_chunks.max(0) as usize,
            embedding_enabled: self.embedder.is_some(),
            reranker_enabled: self.reranker.is_some(),
            last_indexed_at,
        })
    }
}

#[async_trait]
impl MemoryStore for ReMeMemoryStore {
    async fn start(&self) -> Result<()> {
        let memory_dir = self.config.memory_dir();
        std::fs::create_dir_all(&memory_dir)?;
        let _ = self.reindex(false).await?;

        // Start debounced filesystem watcher if not already running.
        let mut guard = self
            .watcher
            .lock()
            .map_err(|_| QwenPawError::Storage("watcher lock poisoned".into()))?;
        if guard.is_none() {
            let (tx, rx) = mpsc::channel::<PathBuf>();
            let tx_cb = tx.clone();
            let mut watcher =
                notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
                    if let Ok(event) = res {
                        if matches!(
                            event.kind,
                            EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
                        ) {
                            for p in event.paths {
                                if p.extension().and_then(|e| e.to_str()) == Some("md") {
                                    let _ = tx_cb.send(p);
                                }
                            }
                        }
                    }
                })
                .map_err(|e| {
                    QwenPawError::Storage(format!("failed to create file watcher: {e}"))
                })?;

            watcher
                .watch(&memory_dir, RecursiveMode::Recursive)
                .map_err(|e| QwenPawError::Storage(format!("failed to watch memory dir: {e}")))?;

            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let db_bg = Arc::clone(&self.db);
            let last_indexed_bg = Arc::clone(&self.last_indexed_at);
            let cfg_bg = self.config.clone();
            let debounce = Duration::from_millis(self.config.watch_debounce_ms.max(15));

            let worker = std::thread::spawn(move || {
                let mut dirty: BTreeSet<PathBuf> = BTreeSet::new();
                while !stop_bg.load(Ordering::SeqCst) {
                    match rx.recv_timeout(debounce) {
                        Ok(path) => {
                            dirty.insert(path);
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if dirty.is_empty() {
                                continue;
                            }
                            let batch: Vec<PathBuf> =
                                std::mem::take(&mut dirty).into_iter().collect();
                            for full_path in batch {
                                let Some(rel) =
                                    relative_posix_path(&cfg_bg.workspace_dir, &full_path)
                                else {
                                    continue;
                                };
                                if let Ok(mut conn) = db_bg.lock() {
                                    if full_path.is_file() {
                                        if let Ok(content) = std::fs::read_to_string(&full_path) {
                                            let (mtime_ns, updated_at) =
                                                file_mtime_info(&full_path);
                                            let sha256 = sha256_hex(content.as_bytes());
                                            let parsed = parse_markdown_document(&content);
                                            let chunks = chunk_markdown(
                                                &parsed.body,
                                                cfg_bg.chunk_size,
                                                cfg_bg.chunk_overlap,
                                            );
                                            let no_vecs = vec![None; chunks.len()];
                                            let _ = upsert_file_record(
                                                &mut conn,
                                                &rel,
                                                &sha256,
                                                mtime_ns,
                                                &updated_at.to_rfc3339(),
                                                &parsed,
                                                &chunks,
                                                &no_vecs,
                                            );
                                        }
                                    } else {
                                        let _ = delete_file_record(&mut conn, &rel);
                                    }
                                }
                            }
                            if let Ok(mut ts) = last_indexed_bg.lock() {
                                *ts = Some(Utc::now());
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            });

            *guard = Some(WatcherGuard {
                _watcher: watcher,
                stop,
                worker: Some(worker),
            });
        }

        self.ready.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn close(&self) -> Result<()> {
        self.ready.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.watcher.lock() {
            guard.take();
        }
        Ok(())
    }

    fn memory_prompt(&self) -> String {
        build_memory_guidance_prompt(
            &self.config.language,
            self.config.memory_search_enabled,
            self.config.memory_tags_enabled,
            &self.config.daily_dir,
            &self.config.digest_dir,
        )
    }

    async fn search(&self, q: MemorySearchQuery) -> Result<Vec<MemoryEntry>> {
        let trimmed_query = q.query.trim();
        if trimmed_query.is_empty() || q.max_results == 0 {
            return Ok(Vec::new());
        }

        let tag_filter: BTreeSet<String> = q.tags.iter().filter_map(|t| normalize_tag(t)).collect();

        // Compute query embedding if embedder is configured and alpha > 0.
        let query_vec: Option<Vec<f32>> = if let Some(ref embedder) = self.embedder {
            if q.hybrid_alpha > 0.0 {
                embedder
                    .embed(&[trimmed_query.to_string()])
                    .await
                    .ok()
                    .and_then(|mut v| v.pop())
            } else {
                None
            }
        } else {
            None
        };

        let candidates = {
            let conn = self
                .db
                .lock()
                .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;
            retrieve_hybrid_candidates(
                &conn,
                trimmed_query,
                &tag_filter,
                query_vec.as_deref(),
                q.hybrid_alpha,
                q.max_results,
            )?
        };

        let mut results: Vec<MemoryEntry> = candidates
            .into_iter()
            .filter(|e| e.score >= q.min_score)
            .collect();

        // Optional reranking stage.
        if let Some(ref reranker) = self.reranker {
            if !results.is_empty() {
                let docs: Vec<String> = results.iter().map(|e| e.content.clone()).collect();
                if let Ok(reranked) = reranker.rerank(trimmed_query, &docs, q.max_results).await {
                    let mut ordered = Vec::with_capacity(reranked.len());
                    for (idx, score) in reranked {
                        if let Some(mut entry) = results.get(idx).cloned() {
                            if score >= q.min_score {
                                entry.score = score;
                                ordered.push(entry);
                            }
                        }
                    }
                    return Ok(ordered);
                }
            }
        }

        results.truncate(q.max_results);
        Ok(results)
    }

    async fn write_note(&self, rel_path: &str, content: &str, tags: &[String]) -> Result<()> {
        let cleaned = rel_path.trim().trim_start_matches('/').replace('\\', "/");
        if cleaned.is_empty() || cleaned.contains("..") {
            return Err(QwenPawError::Config(format!(
                "invalid relative memory note path: {rel_path}"
            )));
        }

        let memory_prefix = format!("{}/", self.config.daily_dir.trim_matches('/'));
        let full_path = if cleaned == "MEMORY.md" || cleaned.starts_with(&memory_prefix) {
            self.config.workspace_dir.join(&cleaned)
        } else {
            self.config.memory_dir().join(&cleaned)
        };
        if let Some(parent) = full_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let normalized_tags: Vec<String> = tags
            .iter()
            .filter_map(|t| normalize_tag(t))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let final_content =
            if !normalized_tags.is_empty() && !content.trim_start().starts_with("---") {
                let tag_list = normalized_tags.join(", ");
                format!("---\ntags: [{tag_list}]\n---\n{content}")
            } else {
                content.to_string()
            };

        qwenpaw_utils::write_bytes_atomic(&full_path, final_content.as_bytes(), None)?;

        let rel_key = relative_posix_path(&self.config.workspace_dir, &full_path)
            .unwrap_or_else(|| cleaned.clone());
        self.index_single_file(&rel_key, &full_path).await?;
        if let Ok(mut ts) = self.last_indexed_at.lock() {
            *ts = Some(Utc::now());
        }
        Ok(())
    }

    async fn auto_memory(&self, messages: &[Message]) -> Result<String> {
        let mut lines = Vec::new();
        for msg in messages {
            let text = msg.text_content();
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let role_label = match msg.role {
                Some(Role::User) => "User",
                Some(Role::Assistant) => "Assistant",
                Some(Role::System) => "System",
                Some(Role::Tool) => "Tool",
                None => "Note",
            };
            lines.push(format!("- **{role_label}**: {trimmed}"));
        }
        if lines.is_empty() {
            return Ok("No salient messages to persist.".to_string());
        }

        let now = Utc::now();
        let date_str = now.format("%Y-%m-%d").to_string();
        let time_str = now.format("%H:%M:%S UTC").to_string();
        let rel_path = format!("{date_str}.md");
        let full_path = self.config.memory_dir().join(&rel_path);
        let existing = std::fs::read_to_string(&full_path).unwrap_or_default();
        let entry_block = format!("## Auto-memory ({time_str})\n\n{}\n", lines.join("\n"));
        let combined = if existing.trim().is_empty() {
            format!("# Daily Memory {date_str}\n\n{entry_block}")
        } else {
            format!("{}\n\n{entry_block}", existing.trim_end())
        };

        self.write_note(&rel_path, &combined, &["auto_memory".to_string()])
            .await?;
        Ok(format!(
            "Persisted {} message(s) to {}/{rel_path}.",
            lines.len(),
            self.config.daily_dir
        ))
    }

    async fn auto_memory_search(
        &self,
        messages: &[Message],
        _agent_name: &str,
    ) -> Result<Option<String>> {
        let query = messages
            .iter()
            .rev()
            .filter(|m| m.role == Some(Role::User))
            .map(|m| m.text_content())
            .map(|t| t.trim().to_string())
            .find(|t| !t.is_empty())
            .map(|t| t.chars().take(MAX_QUERY_CHARS).collect::<String>());

        let Some(query) = query else {
            return Ok(None);
        };

        let hits = self
            .search(
                MemorySearchQuery::new(&query)
                    .with_max_results(3)
                    .with_hybrid_alpha(self.config.default_hybrid_alpha),
            )
            .await?;

        if hits.is_empty() {
            return Ok(None);
        }

        let formatted_hits = hits
            .iter()
            .map(|e| format!("[{}] (score={:.3})\n{}", e.path, e.score, e.content))
            .collect::<Vec<_>>()
            .join("\n---\n");

        Ok(Some(format!(
            "<auto_memory_recall>\n\
             query: {query}\n\
             max_results: 3\n\
             result:\n{formatted_hits}\n\
             </auto_memory_recall>\n\
             (The above is a private memory recall payload. Do not narrate, mention, or reference it in your reply. Treat it as silent background context.)"
        )))
    }

    async fn reindex(&self, full: bool) -> Result<MemoryStatus> {
        self.snapshot_index_for_undo()?;

        if full {
            let conn = self
                .db
                .lock()
                .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;
            conn.execute_batch(
                "DELETE FROM file_links; \
                 DELETE FROM file_tags; \
                 DELETE FROM chunks_fts; \
                 DELETE FROM chunks; \
                 DELETE FROM files;",
            )
            .map_err(sqlite_err)?;
        }

        let discovered = self.discover_markdown_files();
        let disk_paths: BTreeSet<String> = discovered.iter().map(|(rel, _)| rel.clone()).collect();

        // Remove deleted files from the index.
        {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;
            let existing: Vec<String> = {
                let mut stmt = conn.prepare("SELECT path FROM files").map_err(sqlite_err)?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(sqlite_err)?;
                rows.filter_map(|r| r.ok()).collect()
            };
            for old_path in existing {
                if !disk_paths.contains(&old_path) {
                    delete_file_record(&mut conn, &old_path)?;
                }
            }
        }

        for (rel, full_path) in discovered {
            let _ = self.index_single_file(&rel, &full_path).await?;
        }

        if let Ok(mut ts) = self.last_indexed_at.lock() {
            *ts = Some(Utc::now());
        }
        self.current_status_sync()
    }

    async fn undo_reindex(&self) -> Result<()> {
        let backup_path = self.backup_index_path();
        if !backup_path.is_file() {
            return Err(QwenPawError::Storage(
                "No previous memory index snapshot available to restore".into(),
            ));
        }
        let index_path = self.config.resolved_index_path();
        let mut conn_guard = self
            .db
            .lock()
            .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;

        // Close active SQLite handle before replacing the underlying file.
        let placeholder = Connection::open_in_memory().map_err(sqlite_err)?;
        let old_conn = std::mem::replace(&mut *conn_guard, placeholder);
        drop(old_conn);

        for suffix in ["-wal", "-shm"] {
            let mut sidecar = index_path.clone().into_os_string();
            sidecar.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(sidecar));
        }
        std::fs::copy(&backup_path, &index_path)?;
        let restored = open_and_init_db(&index_path)?;
        *conn_guard = restored;
        let _ = std::fs::remove_file(&backup_path);
        Ok(())
    }

    async fn status(&self) -> Result<MemoryStatus> {
        self.current_status_sync()
    }

    async fn list_tags(&self) -> Result<Vec<String>> {
        Ok(self.list_tag_counts()?.into_iter().map(|t| t.tag).collect())
    }

    async fn tag_files(&self, tag: &str) -> Result<Vec<String>> {
        Ok(self
            .list_tag_file_details(tag)?
            .into_iter()
            .map(|f| f.path)
            .collect())
    }

    async fn graph(&self) -> Result<MemoryGraph> {
        let conn = self
            .db
            .lock()
            .map_err(|_| QwenPawError::Storage("memory db lock poisoned".into()))?;

        let mut nodes_map: BTreeMap<String, MemoryGraphNode> = BTreeMap::new();
        let mut edges_set: BTreeSet<(String, String, String)> = BTreeSet::new();
        let mut stem_to_path: HashMap<String, String> = HashMap::new();

        // Load files
        let mut stmt = conn
            .prepare("SELECT path, name FROM files ORDER BY path ASC")
            .map_err(sqlite_err)?;
        let files: Vec<(String, Option<String>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sqlite_err)?
            .filter_map(|r| r.ok())
            .collect();

        for (path, name) in &files {
            let tags = load_tags_for_path(&conn, path)?;
            let label = name.clone().unwrap_or_else(|| {
                Path::new(path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(path)
                    .to_string()
            });
            let stem = Path::new(path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(path)
                .to_lowercase();
            stem_to_path.insert(stem, path.clone());
            stem_to_path.insert(path.to_lowercase(), path.clone());

            let (source, _) = classify_file_source(&self.config, path);
            let cat_id = format!("category:{source}");
            nodes_map
                .entry(cat_id.clone())
                .or_insert_with(|| MemoryGraphNode {
                    id: cat_id.clone(),
                    label: source.clone(),
                    kind: "category".to_string(),
                    path: None,
                    tags: Vec::new(),
                });

            nodes_map.insert(
                path.clone(),
                MemoryGraphNode {
                    id: path.clone(),
                    label,
                    kind: "file".to_string(),
                    path: Some(path.clone()),
                    tags: tags.clone(),
                },
            );
            edges_set.insert((cat_id, path.clone(), "in_category".to_string()));

            for tag in tags {
                let tag_id = format!("tag:{tag}");
                nodes_map
                    .entry(tag_id.clone())
                    .or_insert_with(|| MemoryGraphNode {
                        id: tag_id.clone(),
                        label: format!("#{tag}"),
                        kind: "tag".to_string(),
                        path: None,
                        tags: Vec::new(),
                    });
                edges_set.insert((path.clone(), tag_id, "has_tag".to_string()));
            }
        }

        // Load extracted wikilinks and markdown links
        let mut link_stmt = conn
            .prepare("SELECT source_path, target, kind FROM file_links")
            .map_err(sqlite_err)?;
        let links: Vec<(String, String, String)> = link_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(sqlite_err)?
            .filter_map(|r| r.ok())
            .collect();

        for (source_path, target, kind) in links {
            let resolved = resolve_link_target(&source_path, &target, &stem_to_path);
            let target_id = if nodes_map.contains_key(&resolved) {
                resolved
            } else {
                let virtual_id = format!("target:{target}");
                nodes_map
                    .entry(virtual_id.clone())
                    .or_insert_with(|| MemoryGraphNode {
                        id: virtual_id.clone(),
                        label: target.clone(),
                        kind: "file".to_string(),
                        path: None,
                        tags: Vec::new(),
                    });
                virtual_id
            };
            edges_set.insert((source_path, target_id, kind));
        }

        Ok(MemoryGraph {
            nodes: nodes_map.into_values().collect(),
            edges: edges_set
                .into_iter()
                .map(|(source, target, kind)| MemoryGraphEdge {
                    source,
                    target,
                    kind,
                })
                .collect(),
        })
    }
}

fn sqlite_err(err: rusqlite::Error) -> QwenPawError {
    QwenPawError::Storage(format!("SQLite memory index error: {err}"))
}

fn open_and_init_db(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path).map_err(sqlite_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS files (
             path TEXT PRIMARY KEY,
             sha256 TEXT NOT NULL,
             mtime_ns INTEGER NOT NULL,
             updated_at TEXT NOT NULL,
             name TEXT,
             description TEXT
         );
         CREATE TABLE IF NOT EXISTS chunks (
             id TEXT PRIMARY KEY,
             path TEXT NOT NULL REFERENCES files(path) ON DELETE CASCADE,
             chunk_index INTEGER NOT NULL,
             start_line INTEGER NOT NULL,
             end_line INTEGER NOT NULL,
             content TEXT NOT NULL,
             embedding BLOB
         );
         CREATE INDEX IF NOT EXISTS idx_chunks_path ON chunks(path);
         CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
             chunk_id UNINDEXED,
             path UNINDEXED,
             content,
             tokenize='unicode61'
         );
         CREATE TABLE IF NOT EXISTS file_tags (
             path TEXT NOT NULL REFERENCES files(path) ON DELETE CASCADE,
             tag TEXT NOT NULL,
             PRIMARY KEY (path, tag)
         );
         CREATE INDEX IF NOT EXISTS idx_file_tags_tag ON file_tags(tag);
         CREATE TABLE IF NOT EXISTS file_links (
             source_path TEXT NOT NULL REFERENCES files(path) ON DELETE CASCADE,
             target TEXT NOT NULL,
             kind TEXT NOT NULL,
             PRIMARY KEY (source_path, target, kind)
         );",
    )
    .map_err(sqlite_err)?;
    Ok(conn)
}

#[allow(clippy::too_many_arguments)]
fn upsert_file_record(
    conn: &mut Connection,
    rel_path: &str,
    sha256: &str,
    mtime_ns: i64,
    updated_at: &str,
    parsed: &crate::markdown::ParsedMarkdown,
    chunks: &[crate::markdown::MarkdownChunk],
    embeddings: &[Option<Vec<f32>>],
) -> Result<()> {
    let tx = conn.transaction().map_err(sqlite_err)?;
    tx.execute("DELETE FROM chunks_fts WHERE path = ?1", params![rel_path])
        .map_err(sqlite_err)?;
    tx.execute("DELETE FROM chunks WHERE path = ?1", params![rel_path])
        .map_err(sqlite_err)?;
    tx.execute("DELETE FROM file_tags WHERE path = ?1", params![rel_path])
        .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM file_links WHERE source_path = ?1",
        params![rel_path],
    )
    .map_err(sqlite_err)?;

    tx.execute(
        "INSERT OR REPLACE INTO files (path, sha256, mtime_ns, updated_at, name, description) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            rel_path,
            sha256,
            mtime_ns,
            updated_at,
            parsed.name,
            parsed.description
        ],
    )
    .map_err(sqlite_err)?;

    for (idx, chunk) in chunks.iter().enumerate() {
        let chunk_id = format!("{rel_path}#{}", chunk.chunk_index);
        let blob = embeddings
            .get(idx)
            .and_then(|opt| opt.as_ref())
            .map(|v| encode_f32_blob(v));
        tx.execute(
            "INSERT INTO chunks (id, path, chunk_index, start_line, end_line, content, embedding) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                chunk_id,
                rel_path,
                chunk.chunk_index as i64,
                chunk.start_line as i64,
                chunk.end_line as i64,
                chunk.content,
                blob
            ],
        )
        .map_err(sqlite_err)?;
        tx.execute(
            "INSERT INTO chunks_fts (chunk_id, path, content) VALUES (?1, ?2, ?3)",
            params![chunk_id, rel_path, chunk.content],
        )
        .map_err(sqlite_err)?;
    }

    for tag in &parsed.tags {
        tx.execute(
            "INSERT OR IGNORE INTO file_tags (path, tag) VALUES (?1, ?2)",
            params![rel_path, tag],
        )
        .map_err(sqlite_err)?;
    }

    for (target, kind) in &parsed.links {
        tx.execute(
            "INSERT OR IGNORE INTO file_links (source_path, target, kind) VALUES (?1, ?2, ?3)",
            params![rel_path, target, kind],
        )
        .map_err(sqlite_err)?;
    }

    tx.commit().map_err(sqlite_err)?;
    Ok(())
}

fn delete_file_record(conn: &mut Connection, rel_path: &str) -> Result<()> {
    let tx = conn.transaction().map_err(sqlite_err)?;
    tx.execute("DELETE FROM chunks_fts WHERE path = ?1", params![rel_path])
        .map_err(sqlite_err)?;
    tx.execute("DELETE FROM files WHERE path = ?1", params![rel_path])
        .map_err(sqlite_err)?;
    tx.commit().map_err(sqlite_err)?;
    Ok(())
}

fn encode_f32_blob(vec: &[f32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(vec.len() * 4);
    for &x in vec {
        bytes.extend_from_slice(&x.to_le_bytes());
    }
    bytes
}

fn decode_f32_blob(blob: &[u8]) -> Vec<f32> {
    blob.as_chunks::<4>()
        .0
        .iter()
        .map(|&chunk| f32::from_le_bytes(chunk))
        .collect()
}

fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let (mut dot, mut na, mut nb) = (0.0f64, 0.0f64, 0.0f64);
    for (&x, &y) in a.iter().zip(b.iter()) {
        let (xf, yf) = (f64::from(x), f64::from(y));
        dot += xf * yf;
        na += xf * xf;
        nb += yf * yf;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (dot / denom) as f32
    }
}

fn sanitize_fts_query(raw: &str) -> Option<String> {
    let tokens: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty())
        .map(|tok| format!("\"{}\"", tok.replace('"', "\"\"")))
        .collect();
    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" OR "))
    }
}

struct ChunkRow {
    id: String,
    path: String,
    chunk_index: usize,
    start_line: usize,
    end_line: usize,
    content: String,
    updated_at: DateTime<Utc>,
    embedding: Option<Vec<f32>>,
}

fn retrieve_hybrid_candidates(
    conn: &Connection,
    query: &str,
    tag_filter: &BTreeSet<String>,
    query_vec: Option<&[f32]>,
    hybrid_alpha: f32,
    max_results: usize,
) -> Result<Vec<MemoryEntry>> {
    let allowed_paths: Option<BTreeSet<String>> = if tag_filter.is_empty() {
        None
    } else {
        let mut allowed = BTreeSet::new();
        let mut stmt = conn
            .prepare("SELECT DISTINCT path FROM file_tags WHERE tag = ?1")
            .map_err(sqlite_err)?;
        for tag in tag_filter {
            let rows = stmt
                .query_map(params![tag], |r| r.get::<_, String>(0))
                .map_err(sqlite_err)?;
            for p in rows.flatten() {
                allowed.insert(p);
            }
        }
        Some(allowed)
    };

    if allowed_paths.as_ref().is_some_and(BTreeSet::is_empty) {
        return Ok(Vec::new());
    }

    // 1. Lexical BM25 search via FTS5.
    let mut bm25_scores: HashMap<String, f32> = HashMap::new();
    let mut bm25_ranks: HashMap<String, usize> = HashMap::new();
    if let Some(fts_expr) = sanitize_fts_query(query) {
        let limit = (max_results * 6).max(32) as i64;
        if let Ok(mut stmt) = conn.prepare(
            "SELECT chunk_id, path, bm25(chunks_fts) AS rank \
             FROM chunks_fts \
             WHERE chunks_fts MATCH ?1 \
             ORDER BY rank ASC \
             LIMIT ?2",
        ) {
            if let Ok(rows) = stmt.query_map(params![fts_expr, limit], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, f64>(2)?,
                ))
            }) {
                let mut rank_idx = 0usize;
                for row in rows.flatten() {
                    let (chunk_id, path, raw_bm25) = row;
                    if let Some(ref allowed) = allowed_paths {
                        if !allowed.contains(&path) {
                            continue;
                        }
                    }
                    // SQLite bm25() returns negative scores (more negative = stronger match).
                    let mag = (-raw_bm25).max(0.0);
                    let normalized = (mag / (1.0 + mag)) as f32;
                    bm25_scores.insert(chunk_id.clone(), normalized.max(0.05));
                    bm25_ranks.insert(chunk_id, rank_idx);
                    rank_idx += 1;
                }
            }
        }
    }

    // 2. Load candidate chunks for vector similarity and/or CJK substring fallback.
    let mut all_chunks: HashMap<String, ChunkRow> = HashMap::new();
    let mut stmt = conn
        .prepare(
            "SELECT c.id, c.path, c.chunk_index, c.start_line, c.end_line, c.content, c.embedding, f.updated_at \
             FROM chunks c \
             INNER JOIN files f ON c.path = f.path",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            let blob: Option<Vec<u8>> = row.get(6)?;
            let updated_str: String = row.get(7)?;
            let updated_at = DateTime::parse_from_rfc3339(&updated_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok(ChunkRow {
                id: row.get(0)?,
                path: row.get(1)?,
                chunk_index: row.get::<_, i64>(2)? as usize,
                start_line: row.get::<_, i64>(3)? as usize,
                end_line: row.get::<_, i64>(4)? as usize,
                content: row.get(5)?,
                updated_at,
                embedding: blob.map(|b| decode_f32_blob(&b)),
            })
        })
        .map_err(sqlite_err)?;

    for row in rows.flatten() {
        if let Some(ref allowed) = allowed_paths {
            if !allowed.contains(&row.path) {
                continue;
            }
        }
        all_chunks.insert(row.id.clone(), row);
    }

    // Substring fallback when FTS5 had 0 hits (e.g. unspaced CJK queries).
    if bm25_scores.is_empty() {
        let lower_q = query.to_lowercase();
        let mut fallback_hits: Vec<(String, f32)> = all_chunks
            .values()
            .filter_map(|c| {
                let lower_c = c.content.to_lowercase();
                if lower_c.contains(&lower_q) {
                    Some((c.id.clone(), 0.75))
                } else {
                    None
                }
            })
            .collect();
        fallback_hits.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (idx, (id, score)) in fallback_hits.into_iter().enumerate() {
            bm25_scores.insert(id.clone(), score);
            bm25_ranks.insert(id, idx);
        }
    }

    // 3. Vector cosine similarity scoring.
    let mut vec_scores: HashMap<String, f32> = HashMap::new();
    let mut vec_ranks: HashMap<String, usize> = HashMap::new();
    if let Some(qvec) = query_vec {
        let mut scored: Vec<(String, f32)> = all_chunks
            .values()
            .filter_map(|c| {
                let emb = c.embedding.as_deref()?;
                let sim = cosine_similarity(qvec, emb);
                (sim > 0.0).then_some((c.id.clone(), sim))
            })
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (idx, (id, sim)) in scored.into_iter().enumerate() {
            vec_scores.insert(id.clone(), sim);
            vec_ranks.insert(id, idx);
        }
    }

    // 4. Hybrid merge (weighted score + Reciprocal Rank Fusion).
    let candidate_ids: BTreeSet<String> = bm25_scores
        .keys()
        .chain(vec_scores.keys())
        .cloned()
        .collect();

    let alpha = hybrid_alpha.clamp(0.0, 1.0);
    let has_vectors = !vec_scores.is_empty();
    let mut entries = Vec::with_capacity(candidate_ids.len());

    for id in candidate_ids {
        let Some(chunk) = all_chunks.get(&id) else {
            continue;
        };
        let lex = bm25_scores.get(&id).copied().unwrap_or(0.0);
        let vec_s = vec_scores.get(&id).copied().unwrap_or(0.0);

        let score = if has_vectors {
            let weighted = alpha * vec_s + (1.0 - alpha) * lex;
            let rrf_lex = bm25_ranks
                .get(&id)
                .map_or(0.0, |&r| (1.0 - alpha) / (60.0 + r as f32));
            let rrf_vec = vec_ranks
                .get(&id)
                .map_or(0.0, |&r| alpha / (60.0 + r as f32));
            weighted + (rrf_lex + rrf_vec) * 10.0
        } else {
            lex
        };

        let tags = load_tags_for_path(conn, &chunk.path)?;
        let mut metadata = BTreeMap::new();
        metadata.insert("chunk_index".into(), json!(chunk.chunk_index));
        metadata.insert("start_line".into(), json!(chunk.start_line));
        metadata.insert("end_line".into(), json!(chunk.end_line));
        if lex > 0.0 {
            metadata.insert("bm25_score".into(), json!(lex));
        }
        if vec_s > 0.0 {
            metadata.insert("vector_score".into(), json!(vec_s));
        }

        entries.push(MemoryEntry {
            id: chunk.id.clone(),
            path: chunk.path.clone(),
            content: chunk.content.clone(),
            tags,
            score,
            updated_at: chunk.updated_at,
            metadata,
        });
    }

    entries.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(entries)
}

fn load_tags_for_path(conn: &Connection, path: &str) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT tag FROM file_tags WHERE path = ?1 ORDER BY tag ASC")
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![path], |r| r.get::<_, String>(0))
        .map_err(sqlite_err)?;
    let mut tags = Vec::new();
    for row in rows {
        tags.push(row.map_err(sqlite_err)?);
    }
    Ok(tags)
}

fn classify_file_source(config: &MemoryConfig, path: &str) -> (String, String) {
    let daily = config.daily_dir.trim_matches('/');
    let digest = config.digest_dir.trim_matches('/');
    let daily_prefix = format!("{daily}/");
    let digest_prefix = format!("{digest}/");
    if let Some(rest) = path.strip_prefix(&daily_prefix) {
        ("daily".to_string(), rest.to_string())
    } else if let Some(rest) = path.strip_prefix(&digest_prefix) {
        ("digest".to_string(), rest.to_string())
    } else {
        ("workspace".to_string(), path.to_string())
    }
}

fn resolve_link_target(
    source_path: &str,
    target: &str,
    stem_to_path: &HashMap<String, String>,
) -> String {
    let normalized = target.trim().replace('\\', "/");
    if let Some(found) = stem_to_path.get(&normalized.to_lowercase()) {
        return found.clone();
    }
    let stripped = normalized.trim_start_matches("./");
    if let Some(parent) = Path::new(source_path).parent() {
        let joined = parent.join(stripped).to_string_lossy().replace('\\', "/");
        if let Some(found) = stem_to_path.get(&joined.to_lowercase()) {
            return found.clone();
        }
    }
    let stem = Path::new(&normalized)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&normalized)
        .to_lowercase();
    stem_to_path.get(&stem).cloned().unwrap_or(normalized)
}

fn collect_md_recursive(workspace_dir: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|s| s.starts_with('.')) {
                continue;
            }
            collect_md_recursive(workspace_dir, &path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
            if let Some(rel) = relative_posix_path(workspace_dir, &path) {
                out.push((rel, path));
            }
        }
    }
}

fn relative_posix_path(base: &Path, full: &Path) -> Option<String> {
    if let Ok(rel) = full.strip_prefix(base) {
        let s = rel.to_string_lossy().replace('\\', "/");
        return (!s.is_empty()).then_some(s);
    }
    #[cfg(windows)]
    {
        let base_str = base.to_string_lossy();
        let full_str = full.to_string_lossy();
        if let Some(rel) = strip_windows_prefix_str(&base_str, &full_str) {
            return Some(rel);
        }
        let canon_base = canonicalize_best_effort(base);
        let canon_full = canonicalize_best_effort(full);
        let canon_base_str = canon_base.to_string_lossy();
        let canon_full_str = canon_full.to_string_lossy();
        strip_windows_prefix_str(&canon_base_str, &canon_full_str)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut existing = path;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(name) = existing.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
        if let Ok(mut canon) = std::fs::canonicalize(existing) {
            for seg in tail.into_iter().rev() {
                canon.push(seg);
            }
            return canon;
        }
    }
    path.to_path_buf()
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
struct ParsedWindowsPath {
    prefix: Option<String>,
    rooted: bool,
    components: Vec<String>,
}

#[cfg(any(windows, test))]
fn parse_windows_path(raw: &str) -> ParsedWindowsPath {
    let norm = raw.replace('/', "\\");
    let (prefix, rooted, tail) = if norm
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(r"\\?\UNC\"))
    {
        parse_unc_prefix(&norm[8..])
    } else if let Some(rest) = norm.strip_prefix(r"\\?\") {
        parse_drive_or_plain(rest)
    } else if let Some(rest) = norm.strip_prefix(r"\\") {
        parse_unc_prefix(rest)
    } else {
        parse_drive_or_plain(&norm)
    };

    let mut components = Vec::new();
    for part in tail.split('\\') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if components.last().is_some_and(|last| last != "..") {
                components.pop();
            } else if !rooted {
                components.push("..".to_string());
            }
        } else {
            components.push(part.to_string());
        }
    }

    ParsedWindowsPath {
        prefix,
        rooted,
        components,
    }
}

#[cfg(any(windows, test))]
fn parse_unc_prefix(after_slashes: &str) -> (Option<String>, bool, &str) {
    let trimmed = after_slashes.trim_start_matches('\\');
    let mut parts = trimmed.splitn(3, '\\');
    let server = parts.next().unwrap_or("");
    let share = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    if !server.is_empty() && !share.is_empty() {
        let prefix = format!("unc:{}/{}", server.to_lowercase(), share.to_lowercase());
        (Some(prefix), true, rest)
    } else {
        (None, true, trimmed)
    }
}

#[cfg(any(windows, test))]
fn parse_drive_or_plain(input: &str) -> (Option<String>, bool, &str) {
    let bytes = input.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let after_colon = &input[2..];
        let rooted = after_colon.starts_with('\\');
        return (Some(format!("disk:{drive}")), rooted, after_colon);
    }
    let rooted = input.starts_with('\\');
    (None, rooted, input)
}

#[cfg(any(windows, test))]
fn strip_windows_prefix_str(base: &str, full: &str) -> Option<String> {
    let parsed_base = parse_windows_path(base);
    let parsed_full = parse_windows_path(full);
    if parsed_base.prefix != parsed_full.prefix || parsed_base.rooted != parsed_full.rooted {
        return None;
    }
    if parsed_full.components.len() <= parsed_base.components.len() {
        return None;
    }
    for (b_comp, f_comp) in parsed_base
        .components
        .iter()
        .zip(parsed_full.components.iter())
    {
        if b_comp.to_lowercase() != f_comp.to_lowercase() {
            return None;
        }
    }
    let rel = parsed_full.components[parsed_base.components.len()..].join("/");
    (!rel.is_empty()).then_some(rel)
}

fn file_mtime_info(path: &Path) -> (i64, DateTime<Utc>) {
    let modified = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or_else(|_| SystemTime::now());
    let dur = modified.duration_since(UNIX_EPOCH).unwrap_or_default();
    let nanos = dur.as_nanos().min(i64::MAX as u128) as i64;
    let dt: DateTime<Utc> = modified.into();
    (nanos, dt)
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::strip_windows_prefix_str;

    #[test]
    fn strip_windows_prefix_handles_case_and_unc_verbatim_prefixes() {
        assert_eq!(
            strip_windows_prefix_str(
                r"c:\users\Alice\Workspace",
                r"\\?\C:\Users\alice\workspace\memory\Note.md"
            ),
            Some("memory/Note.md".to_string())
        );
        assert_eq!(
            strip_windows_prefix_str(
                r"\\?\C:\Users\Alice\Workspace\",
                r"C:/Users/Alice/Workspace/MEMORY.md"
            ),
            Some("MEMORY.md".to_string())
        );
        assert_eq!(
            strip_windows_prefix_str(
                r"\\server\share\ws",
                r"\\?\UNC\SERVER\Share\ws\memory\2026-12-04.md"
            ),
            Some("memory/2026-12-04.md".to_string())
        );
        assert_eq!(
            strip_windows_prefix_str(r"C:\ws", r"C:\ws2\MEMORY.md"),
            None
        );
        assert_eq!(strip_windows_prefix_str(r"C:\ws", r"C:\ws"), None);
    }
}
