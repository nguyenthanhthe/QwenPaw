//! Chat metadata repository (`chats.json`) matching `app/chats/repo/`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::{
    ChatGroup, ChatGroupKind, ChatSpec, ChatsFile, QwenPawError, Result, DEFAULT_CHAT_GROUP_ID,
};
use tokio::sync::Mutex;

use crate::io::{read_json_or_default, with_file_lock, write_json_atomic};

/// Repository abstraction for chat specs and console chat groups.
#[async_trait]
pub trait ChatRepository: Send + Sync {
    /// Load the full `ChatsFile` (`version`, `chats`, `groups`), restoring any missing
    /// built-in system groups (`default`, `cron`, `subagents`).
    async fn load(&self) -> Result<ChatsFile>;

    /// Persist the full `ChatsFile`, ensuring built-in system groups are present.
    async fn save(&self, file: &ChatsFile) -> Result<()>;

    /// Return all chats in persisted order.
    async fn list_chats(&self) -> Result<Vec<ChatSpec>> {
        Ok(self.load().await?.chats)
    }

    /// Look up a chat by `(session_id, user_id, channel)`.
    async fn get_chat(
        &self,
        session_id: &str,
        user_id: &str,
        channel: &str,
    ) -> Result<Option<ChatSpec>> {
        let cf = self.load().await?;
        Ok(cf
            .chats
            .into_iter()
            .find(|c| c.session_id == session_id && c.user_id == user_id && c.channel == channel))
    }

    /// Look up a chat by its UUID `id`.
    async fn get_chat_by_id(&self, chat_id: &str) -> Result<Option<ChatSpec>> {
        let cf = self.load().await?;
        Ok(cf.chats.into_iter().find(|c| c.id == chat_id))
    }

    /// Insert or replace a chat spec by `id`, returning the validated stored spec.
    async fn upsert_chat(&self, mut spec: ChatSpec) -> Result<ChatSpec> {
        spec.validate()?;
        let mut cf = self.load().await?;
        if let Some(existing) = cf.chats.iter_mut().find(|c| c.id == spec.id) {
            *existing = spec.clone();
        } else {
            cf.chats.push(spec.clone());
        }
        self.save(&cf).await?;
        Ok(spec)
    }

    /// Delete all chats whose `id` is in `chat_ids`. Returns `true` if any were deleted.
    async fn delete_chats(&self, chat_ids: &[String]) -> Result<bool> {
        if chat_ids.is_empty() {
            return Ok(false);
        }
        let target: HashSet<&str> = chat_ids.iter().map(String::as_str).collect();
        let mut cf = self.load().await?;
        let before = cf.chats.len();
        cf.chats.retain(|c| !target.contains(c.id.as_str()));
        if cf.chats.len() == before {
            return Ok(false);
        }
        self.save(&cf).await?;
        Ok(true)
    }

    /// Filter chats by optional `user_id`, `channel`, and `archived` state.
    async fn filter_chats(
        &self,
        user_id: Option<&str>,
        channel: Option<&str>,
        archived: Option<bool>,
    ) -> Result<Vec<ChatSpec>> {
        let cf = self.load().await?;
        Ok(cf
            .chats
            .into_iter()
            .filter(|c| user_id.is_none_or(|u| c.user_id == u))
            .filter(|c| channel.is_none_or(|ch| c.channel == ch))
            .filter(|c| archived.is_none_or(|a| c.archived() == a))
            .collect())
    }

    /// List all chat groups ordered by `order` ascending.
    async fn list_groups(&self) -> Result<Vec<ChatGroup>> {
        let mut groups = self.load().await?.groups;
        groups.sort_by_key(|g| g.order);
        Ok(groups)
    }

    /// Insert or update a chat group.
    async fn upsert_group(&self, group: ChatGroup) -> Result<ChatGroup> {
        if group.name.trim().is_empty() {
            return Err(QwenPawError::Validation(
                "chat group name must not be empty".to_string(),
            ));
        }
        let mut cf = self.load().await?;
        if let Some(existing) = cf.groups.iter_mut().find(|g| g.id == group.id) {
            *existing = group.clone();
        } else {
            cf.groups.push(group.clone());
        }
        self.save(&cf).await?;
        Ok(group)
    }

    /// Delete a custom chat group, moving any member chats back to the default group.
    async fn delete_group(&self, group_id: &str) -> Result<bool> {
        let mut cf = self.load().await?;
        let Some(pos) = cf.groups.iter().position(|g| g.id == group_id) else {
            return Ok(false);
        };
        if cf.groups[pos].kind != ChatGroupKind::Custom {
            return Err(QwenPawError::Validation(format!(
                "cannot delete built-in chat group '{group_id}'"
            )));
        }
        cf.groups.remove(pos);
        let now = Utc::now();
        for chat in &mut cf.chats {
            if chat.group_id.as_deref() == Some(group_id) {
                chat.group_id = Some(DEFAULT_CHAT_GROUP_ID.to_string());
                chat.updated_at = now;
            }
        }
        self.save(&cf).await?;
        Ok(true)
    }

    /// Reorder groups by explicit ID order; unlisted groups preserve relative order at the end.
    async fn reorder_groups(&self, ordered_ids: &[String]) -> Result<Vec<ChatGroup>> {
        let mut cf = self.load().await?;
        let mut rank: std::collections::HashMap<&str, usize> = ordered_ids
            .iter()
            .enumerate()
            .map(|(i, id)| (id.as_str(), i))
            .collect();
        let tail_base = ordered_ids.len();
        for (idx, g) in cf.groups.iter().enumerate() {
            rank.entry(g.id.as_str()).or_insert(tail_base + idx);
        }
        let mut sorted: Vec<ChatGroup> = cf.groups.clone();
        sorted.sort_by_key(|g| rank.get(g.id.as_str()).copied().unwrap_or(usize::MAX));
        for (idx, g) in sorted.iter_mut().enumerate() {
            g.order = idx as u64;
        }
        cf.groups = sorted.clone();
        self.save(&cf).await?;
        Ok(sorted)
    }

    /// Move `chat_ids` into `group_id` (or `None` to clear). Returns number of updated chats.
    async fn assign_group(&self, chat_ids: &[String], group_id: Option<&str>) -> Result<usize> {
        let mut cf = self.load().await?;
        if let Some(gid) = group_id {
            if !cf.groups.iter().any(|g| g.id == gid) {
                return Err(QwenPawError::NotFound(format!(
                    "chat group '{gid}' not found"
                )));
            }
        }
        let target: HashSet<&str> = chat_ids.iter().map(String::as_str).collect();
        let mut touched = 0usize;
        let now = Utc::now();
        for chat in &mut cf.chats {
            if target.contains(chat.id.as_str()) {
                chat.group_id = group_id.map(ToOwned::to_owned);
                chat.updated_at = now;
                touched += 1;
            }
        }
        if touched > 0 {
            self.save(&cf).await?;
        }
        Ok(touched)
    }
}

/// JSON file-backed `ChatRepository` (`chats.json`) using `fs2` advisory locks
/// and atomic rename writes.
#[derive(Debug, Clone)]
pub struct JsonChatRepository {
    path: PathBuf,
    in_process_lock: Arc<Mutex<()>>,
}

impl JsonChatRepository {
    /// Create a repository targeting `path` (e.g., `<workspace>/chats.json`).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            in_process_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Physical path to the `chats.json` file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_sync(path: &Path) -> Result<ChatsFile> {
        with_file_lock(path, || {
            let mut cf: ChatsFile = read_json_or_default(path)?;
            cf.ensure_system_groups();
            Ok(cf)
        })
    }

    fn save_sync(path: &Path, file: &ChatsFile) -> Result<()> {
        let mut normalized = file.clone();
        if normalized.version == 0 {
            normalized.version = 1;
        }
        normalized.ensure_system_groups();
        with_file_lock(path, || write_json_atomic(path, &normalized))
    }

    /// Perform an atomic read-modify-write mutation under both in-process and cross-process locks.
    pub async fn mutate<T, F>(&self, mutator: F) -> Result<T>
    where
        F: FnOnce(&mut ChatsFile) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let _guard = self.in_process_lock.lock().await;
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            with_file_lock(&path, || {
                let mut cf: ChatsFile = read_json_or_default(&path)?;
                cf.ensure_system_groups();
                let out = mutator(&mut cf)?;
                if cf.version == 0 {
                    cf.version = 1;
                }
                cf.ensure_system_groups();
                write_json_atomic(&path, &cf)?;
                Ok(out)
            })
        })
        .await
        .map_err(|e| QwenPawError::Storage(format!("chat repo task panicked: {e}")))?
    }
}

#[async_trait]
impl ChatRepository for JsonChatRepository {
    async fn load(&self) -> Result<ChatsFile> {
        let _guard = self.in_process_lock.lock().await;
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || Self::load_sync(&path))
            .await
            .map_err(|e| QwenPawError::Storage(format!("chat repo load panicked: {e}")))?
    }

    async fn save(&self, file: &ChatsFile) -> Result<()> {
        let _guard = self.in_process_lock.lock().await;
        let path = self.path.clone();
        let file = file.clone();
        tokio::task::spawn_blocking(move || Self::save_sync(&path, &file))
            .await
            .map_err(|e| QwenPawError::Storage(format!("chat repo save panicked: {e}")))?
    }

    async fn upsert_chat(&self, mut spec: ChatSpec) -> Result<ChatSpec> {
        spec.validate()?;
        self.mutate(move |cf| {
            if let Some(existing) = cf.chats.iter_mut().find(|c| c.id == spec.id) {
                *existing = spec.clone();
            } else {
                cf.chats.push(spec.clone());
            }
            Ok(spec)
        })
        .await
    }

    async fn delete_chats(&self, chat_ids: &[String]) -> Result<bool> {
        if chat_ids.is_empty() {
            return Ok(false);
        }
        let ids: HashSet<String> = chat_ids.iter().cloned().collect();
        self.mutate(move |cf| {
            let before = cf.chats.len();
            cf.chats.retain(|c| !ids.contains(&c.id));
            Ok(cf.chats.len() < before)
        })
        .await
    }
}
