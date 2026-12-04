//! Bounded, runtime-owned interactive terminals independent of HTTP clients.
//!
//! Mirrors `src/qwenpaw/services/terminal.py` and `src/qwenpaw/app/routers/terminal.py`
//! with a bounded character ring buffer, resumable cursor long-polling,
//! per-owner and global capacity limits, and detached-session reaping.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::spawner::{InteractiveProcess, PortablePtySpawner, ProcessSpawner, SpawnSpec};

/// Maximum buffered output characters retained per terminal session (256 KiB).
pub const MAX_BUFFER: usize = 262_144;
/// Maximum output characters returned per poll chunk (32 KiB).
pub const MAX_CHUNK: usize = 32_768;
/// Idle duration (seconds) after which detached terminals are reaped (1 hour).
pub const DETACHED_TTL_SECS: u64 = 3_600;
/// Maximum concurrent terminals per owner.
pub const MAX_TERMINALS_PER_OWNER: usize = 8;
/// Maximum concurrent terminals across the entire runtime.
pub const MAX_TERMINALS_GLOBAL: usize = 32;
/// Maximum input payload size per write request (16 KiB).
pub const MAX_INPUT_BYTES: usize = 16_384;

/// Public metadata for a terminal session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalInfo {
    pub id: String,
    pub owner: String,
    pub title: String,
    pub cwd: String,
    pub cols: u16,
    pub rows: u16,
    pub alive: bool,
    pub exited: bool,
    pub exit_code: Option<i32>,
    pub created_at: DateTime<Utc>,
}

/// Resumable long-poll output chunk matching `TerminalSession.output`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalOutputChunk {
    pub data: String,
    pub cursor: usize,
    pub reset: bool,
    pub exited: bool,
    pub exit_code: Option<i32>,
}

/// Status payload matching `GET /api/terminals/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalStatus {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub active_sessions: usize,
    pub max_sessions: usize,
}

/// Select an installed interactive shell matching `src/qwenpaw/services/terminal.py:shell_command`.
pub fn default_shell_command() -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        if let Some(pwsh) = crate::policy::find_on_path("pwsh") {
            return (pwsh.to_string_lossy().into_owned(), vec!["-NoLogo".into()]);
        }
        if let Some(ps) = crate::policy::find_on_path("powershell.exe") {
            return (ps.to_string_lossy().into_owned(), vec!["-NoLogo".into()]);
        }
        let comspec = std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".into());
        (comspec, Vec::new())
    }
    #[cfg(not(windows))]
    {
        let shell = std::env::var("SHELL")
            .ok()
            .filter(|s| !s.is_empty() && Path::new(s).is_file())
            .unwrap_or_else(|| "/bin/sh".to_string());
        (shell, vec!["-i".to_string()])
    }
}

struct SessionState {
    title: String,
    cols: u16,
    rows: u16,
    buffer: VecDeque<char>,
    cursor: usize,
    exited: bool,
    closed: bool,
    exit_code: Option<i32>,
    last_seen: Instant,
}

struct TerminalSession {
    id: String,
    owner: String,
    cwd: String,
    created_at: DateTime<Utc>,
    state: Mutex<SessionState>,
    process: Arc<Mutex<Box<dyn InteractiveProcess>>>,
    changed: Arc<Notify>,
    reader: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl TerminalSession {
    fn info(&self) -> TerminalInfo {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        TerminalInfo {
            id: self.id.clone(),
            owner: self.owner.clone(),
            title: st.title.clone(),
            cwd: self.cwd.clone(),
            cols: st.cols,
            rows: st.rows,
            alive: !st.exited && !st.closed,
            exited: st.exited,
            exit_code: st.exit_code,
            created_at: self.created_at,
        }
    }

    fn touch(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.last_seen = Instant::now();
        }
    }

    fn append_output(&self, text: &str) {
        if let Ok(mut st) = self.state.lock() {
            for ch in text.chars() {
                if st.buffer.len() == MAX_BUFFER {
                    st.buffer.pop_front();
                }
                st.buffer.push_back(ch);
                st.cursor += 1;
            }
        }
        self.changed.notify_waiters();
    }

    fn mark_exited(&self, code: Option<i32>) {
        if let Ok(mut st) = self.state.lock() {
            st.exited = true;
            if code.is_some() {
                st.exit_code = code;
            }
        }
        self.changed.notify_waiters();
    }

    fn snapshot_output(&self, after: usize) -> TerminalOutputChunk {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let buf_len = st.buffer.len();
        let start = st.cursor.saturating_sub(buf_len);
        let reset = after < start || after > st.cursor;
        let offset = if reset {
            0
        } else {
            after.saturating_sub(start)
        };
        let take_len = buf_len.saturating_sub(offset).min(MAX_CHUNK);
        let data: String = st.buffer.iter().skip(offset).take(take_len).collect();
        let cursor = start + offset + take_len;
        TerminalOutputChunk {
            data,
            cursor,
            reset,
            exited: st.exited && cursor == st.cursor,
            exit_code: st.exit_code,
        }
    }

    async fn wait_output(&self, after: usize, timeout: Duration) -> TerminalOutputChunk {
        self.touch();
        let needs_wait = {
            let st = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            after == st.cursor && !st.exited && !st.closed
        };
        if needs_wait {
            let notified = self.changed.notified();
            // Re-check after registering the waiter to avoid missing a concurrent notification.
            let still_idle = {
                let st = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                after == st.cursor && !st.exited && !st.closed
            };
            if still_idle {
                let _ = tokio::time::timeout(timeout, notified).await;
            }
        }
        self.snapshot_output(after)
    }

    fn write(&self, data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() > MAX_INPUT_BYTES {
            return Err(QwenPawError::Config(format!(
                "terminal input must be 1..={MAX_INPUT_BYTES} bytes"
            )));
        }
        {
            let mut st = self
                .state
                .lock()
                .map_err(|_| QwenPawError::CommandExecution("terminal state poisoned".into()))?;
            if st.closed || st.exited {
                return Err(QwenPawError::CommandExecution("Terminal has exited".into()));
            }
            st.last_seen = Instant::now();
        }
        let mut proc = self
            .process
            .lock()
            .map_err(|_| QwenPawError::CommandExecution("terminal process lock poisoned".into()))?;
        proc.write(data)
    }

    fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        if !(2..=500).contains(&rows) || !(2..=500).contains(&cols) {
            return Err(QwenPawError::Config(
                "terminal dimensions must be within 2..=500".into(),
            ));
        }
        {
            let mut st = self
                .state
                .lock()
                .map_err(|_| QwenPawError::CommandExecution("terminal state poisoned".into()))?;
            if st.closed || st.exited {
                return Ok(());
            }
            st.rows = rows;
            st.cols = cols;
            st.last_seen = Instant::now();
        }
        let mut proc = self
            .process
            .lock()
            .map_err(|_| QwenPawError::CommandExecution("terminal process lock poisoned".into()))?;
        proc.resize(rows, cols)
    }

    fn rename(&self, title: &str) -> Result<TerminalInfo> {
        let trimmed = title.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 64 {
            return Err(QwenPawError::Config(
                "Terminal title must be 1..=64 non-empty characters".into(),
            ));
        }
        {
            let mut st = self
                .state
                .lock()
                .map_err(|_| QwenPawError::CommandExecution("terminal state poisoned".into()))?;
            st.title = trimmed.to_string();
            st.last_seen = Instant::now();
        }
        Ok(self.info())
    }

    fn is_idle_past(&self, ttl: Duration) -> bool {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.last_seen.elapsed() > ttl
    }

    fn close(&self) {
        let already_closed = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let prev = st.closed;
            st.closed = true;
            prev
        };
        if already_closed {
            return;
        }
        if let Ok(mut proc) = self.process.lock() {
            let _ = proc.kill();
        }
        if let Ok(mut handle) = self.reader.lock() {
            if let Some(join) = handle.take() {
                let _ = join.join();
            }
        }
        self.mark_exited(None);
    }
}

struct ManagerInner {
    sessions: HashMap<String, Arc<TerminalSession>>,
    creating: BTreeMap<String, usize>,
    stopping: bool,
}

/// Thread-safe manager owning per-owner interactive terminals and reaping idle ones.
#[derive(Clone)]
pub struct TerminalManager {
    spawner: Arc<dyn ProcessSpawner>,
    inner: Arc<RwLock<ManagerInner>>,
    detached_ttl: Duration,
}

impl Default for TerminalManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalManager {
    /// Construct a `TerminalManager` backed by `PortablePtySpawner`.
    pub fn new() -> Self {
        Self::with_spawner(Arc::new(PortablePtySpawner::new()))
    }

    /// Construct a `TerminalManager` with a custom `ProcessSpawner`.
    pub fn with_spawner(spawner: Arc<dyn ProcessSpawner>) -> Self {
        Self {
            spawner,
            inner: Arc::new(RwLock::new(ManagerInner {
                sessions: HashMap::new(),
                creating: BTreeMap::new(),
                stopping: false,
            })),
            detached_ttl: Duration::from_secs(DETACHED_TTL_SECS),
        }
    }

    /// Override the detached-session idle TTL (useful for tests).
    pub fn with_detached_ttl(mut self, ttl: Duration) -> Self {
        self.detached_ttl = ttl;
        self
    }

    /// Return status metadata matching `GET /api/terminals/status`.
    pub fn status(&self, auth_enabled: bool) -> TerminalStatus {
        let active_sessions = self.inner.read().map(|g| g.sessions.len()).unwrap_or(0);
        if !auth_enabled {
            return TerminalStatus {
                enabled: false,
                reason: None,
                active_sessions,
                max_sessions: MAX_TERMINALS_GLOBAL,
            };
        }
        TerminalStatus {
            enabled: true,
            reason: None,
            active_sessions,
            max_sessions: MAX_TERMINALS_GLOBAL,
        }
    }

    /// List all terminals owned by `owner`.
    pub fn list(&self, owner: &str) -> Vec<TerminalInfo> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        guard
            .sessions
            .values()
            .filter(|s| s.owner == owner)
            .map(|s| {
                s.touch();
                s.info()
            })
            .collect()
    }

    /// Create a new interactive shell terminal for `owner` in `cwd`.
    pub async fn create(
        &self,
        owner: &str,
        cwd: &Path,
        cols: u16,
        rows: u16,
    ) -> Result<TerminalInfo> {
        let (program, args) = default_shell_command();
        let spec = SpawnSpec::new(program, args)
            .with_cwd(cwd)
            .with_env("TERM", "xterm-256color")
            .with_env("COLORTERM", "truecolor");
        self.create_with_spec(owner, spec, cols, rows).await
    }

    /// Create a new interactive terminal running a custom `SpawnSpec`.
    pub async fn create_with_spec(
        &self,
        owner: &str,
        mut spec: SpawnSpec,
        cols: u16,
        rows: u16,
    ) -> Result<TerminalInfo> {
        let cols = cols.clamp(2, 500);
        let rows = rows.clamp(2, 500);

        // Reserve capacity under write lock before spawning the PTY.
        {
            let mut guard = self.inner.write().map_err(|_| {
                QwenPawError::CommandExecution("terminal manager lock poisoned".into())
            })?;
            if guard.stopping {
                return Err(QwenPawError::CommandExecution(
                    "Terminal service is shutting down".into(),
                ));
            }
            let owned_count = guard.sessions.values().filter(|s| s.owner == owner).count()
                + guard.creating.get(owner).copied().unwrap_or(0);
            if owned_count >= MAX_TERMINALS_PER_OWNER {
                return Err(QwenPawError::CommandExecution(
                    "Terminal limit reached for this conversation".into(),
                ));
            }
            let total = guard.sessions.len() + guard.creating.values().sum::<usize>();
            if total >= MAX_TERMINALS_GLOBAL {
                return Err(QwenPawError::CommandExecution(
                    "Terminal service capacity reached; try again later".into(),
                ));
            }
            *guard.creating.entry(owner.to_string()).or_insert(0) += 1;
        }

        let cwd_str = spec
            .cwd
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| ".".to_string());
        let title = Path::new(&spec.program)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("shell")
            .to_string();

        spec.env
            .entry("TERM".to_string())
            .or_insert_with(|| "xterm-256color".to_string());
        spec.env
            .entry("COLORTERM".to_string())
            .or_insert_with(|| "truecolor".to_string());

        let spawned = self.spawner.spawn_interactive(spec, cols, rows).await;
        let process = match spawned {
            Ok(p) => p,
            Err(err) => {
                self.release_creation(owner);
                return Err(err);
            }
        };

        let proc_arc = Arc::new(Mutex::new(process));
        let session = Arc::new(TerminalSession {
            id: Uuid::new_v4().to_string(),
            owner: owner.to_string(),
            cwd: cwd_str,
            created_at: Utc::now(),
            state: Mutex::new(SessionState {
                title,
                cols,
                rows,
                buffer: VecDeque::new(),
                cursor: 0,
                exited: false,
                closed: false,
                exit_code: None,
                last_seen: Instant::now(),
            }),
            process: Arc::clone(&proc_arc),
            changed: Arc::new(Notify::new()),
            reader: Mutex::new(None),
        });

        let session_bg = Arc::clone(&session);
        let reader_handle = std::thread::spawn(move || {
            loop {
                let closed = session_bg.state.lock().map(|s| s.closed).unwrap_or(true);
                if closed {
                    break;
                }
                let next = {
                    let Ok(mut proc) = session_bg.process.lock() else {
                        break;
                    };
                    proc.read_chunk_timeout(Duration::from_millis(50))
                };
                match next {
                    Ok(Some(bytes)) if !bytes.is_empty() => {
                        let text = String::from_utf8_lossy(&bytes);
                        session_bg.append_output(&text);
                    }
                    Ok(Some(_)) => {
                        // Poll exit status periodically while idle.
                        let exited = session_bg
                            .process
                            .lock()
                            .ok()
                            .and_then(|mut p| p.try_wait().ok().flatten());
                        if let Some(code) = exited {
                            session_bg.mark_exited(Some(code));
                            break;
                        }
                    }
                    Ok(None) | Err(_) => {
                        let mut code = None;
                        for _ in 0..20 {
                            if let Ok(mut p) = session_bg.process.lock() {
                                if let Ok(Some(c)) = p.try_wait() {
                                    code = Some(c);
                                    break;
                                }
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        session_bg.mark_exited(code);
                        break;
                    }
                }
            }
        });

        if let Ok(mut r) = session.reader.lock() {
            *r = Some(reader_handle);
        }

        let should_close = {
            let mut guard = self.inner.write().map_err(|_| {
                QwenPawError::CommandExecution("terminal manager lock poisoned".into())
            })?;
            Self::release_creation_locked(&mut guard, owner);
            if guard.stopping {
                true
            } else {
                guard
                    .sessions
                    .insert(session.id.clone(), Arc::clone(&session));
                false
            }
        };

        if should_close {
            session.close();
            return Err(QwenPawError::CommandExecution(
                "Terminal service is shutting down".into(),
            ));
        }

        Ok(session.info())
    }

    fn release_creation(&self, owner: &str) {
        if let Ok(mut guard) = self.inner.write() {
            Self::release_creation_locked(&mut guard, owner);
        }
    }

    fn release_creation_locked(guard: &mut ManagerInner, owner: &str) {
        if let Some(count) = guard.creating.get_mut(owner) {
            if *count > 1 {
                *count -= 1;
            } else {
                guard.creating.remove(owner);
            }
        }
    }

    fn get_owned(&self, owner: &str, terminal_id: &str) -> Result<Arc<TerminalSession>> {
        let guard = self
            .inner
            .read()
            .map_err(|_| QwenPawError::CommandExecution("terminal manager lock poisoned".into()))?;
        let Some(session) = guard.sessions.get(terminal_id) else {
            return Err(QwenPawError::Config(format!(
                "Terminal not found: {terminal_id}"
            )));
        };
        if session.owner != owner {
            // Hide foreign terminal IDs behind the same not-found response.
            return Err(QwenPawError::Config(format!(
                "Terminal not found: {terminal_id}"
            )));
        }
        session.touch();
        Ok(Arc::clone(session))
    }

    /// Return metadata for a single owned terminal.
    pub fn get(&self, owner: &str, terminal_id: &str) -> Result<TerminalInfo> {
        Ok(self.get_owned(owner, terminal_id)?.info())
    }

    /// Rename an owned terminal tab without restarting its process.
    pub fn rename(&self, owner: &str, terminal_id: &str, title: &str) -> Result<TerminalInfo> {
        self.get_owned(owner, terminal_id)?.rename(title)
    }

    /// Write raw input bytes to an owned terminal.
    pub fn write(&self, owner: &str, terminal_id: &str, data: &[u8]) -> Result<()> {
        self.get_owned(owner, terminal_id)?.write(data)
    }

    /// Long-poll terminal output starting at character `after`.
    pub async fn output(
        &self,
        owner: &str,
        terminal_id: &str,
        after: usize,
        wait_timeout: Duration,
    ) -> Result<TerminalOutputChunk> {
        let session = self.get_owned(owner, terminal_id)?;
        Ok(session.wait_output(after, wait_timeout).await)
    }

    /// Resize an owned terminal's PTY dimensions.
    pub fn resize(&self, owner: &str, terminal_id: &str, rows: u16, cols: u16) -> Result<()> {
        self.get_owned(owner, terminal_id)?.resize(rows, cols)
    }

    /// Remove and terminate a single owned terminal.
    pub fn close(&self, owner: &str, terminal_id: &str) -> Result<()> {
        let session = {
            let mut guard = self.inner.write().map_err(|_| {
                QwenPawError::CommandExecution("terminal manager lock poisoned".into())
            })?;
            let valid = guard
                .sessions
                .get(terminal_id)
                .is_some_and(|s| s.owner == owner);
            if !valid {
                return Err(QwenPawError::Config(format!(
                    "Terminal not found: {terminal_id}"
                )));
            }
            guard.sessions.remove(terminal_id)
        };
        if let Some(sess) = session {
            sess.close();
        }
        Ok(())
    }

    /// Reclaim sessions that have been idle longer than `detached_ttl`.
    pub fn reap(&self) -> usize {
        let expired: Vec<Arc<TerminalSession>> = {
            let Ok(mut guard) = self.inner.write() else {
                return 0;
            };
            let ids: Vec<String> = guard
                .sessions
                .iter()
                .filter(|(_, s)| s.is_idle_past(self.detached_ttl))
                .map(|(id, _)| id.clone())
                .collect();
            ids.into_iter()
                .filter_map(|id| guard.sessions.remove(&id))
                .collect()
        };
        let count = expired.len();
        for sess in expired {
            sess.close();
        }
        count
    }

    /// Close all active terminals and prevent new ones from being created.
    pub fn shutdown(&self) {
        let sessions: Vec<Arc<TerminalSession>> = {
            let Ok(mut guard) = self.inner.write() else {
                return;
            };
            guard.stopping = true;
            guard.sessions.drain().map(|(_, s)| s).collect()
        };
        for sess in sessions {
            sess.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn terminal_status_and_shutdown_rejects_create() {
        let manager = TerminalManager::new();
        assert!(!manager.status(false).enabled);
        assert!(manager.status(true).enabled);
        assert!(manager.list("owner1").is_empty());

        manager.shutdown();
        let err = manager
            .create("owner1", &std::env::temp_dir(), 80, 24)
            .await;
        assert!(err.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_lifecycle_create_write_output_resize_rename_close() {
        let manager = TerminalManager::new();
        assert!(!manager.status(false).enabled);
        assert!(manager.status(true).enabled);

        let spec = SpawnSpec::new("/bin/cat", Vec::<String>::new()).with_cwd("/tmp");
        let info = manager
            .create_with_spec("alice:default:g1", spec, 80, 24)
            .await
            .expect("create terminal");
        assert!(info.alive);
        assert_eq!(manager.list("alice:default:g1").len(), 1);
        assert!(manager.get("bob:default:g1", &info.id).is_err());

        let renamed = manager
            .rename("alice:default:g1", &info.id, "dev-shell")
            .expect("rename");
        assert_eq!(renamed.title, "dev-shell");

        manager
            .resize("alice:default:g1", &info.id, 40, 120)
            .expect("resize");
        assert_eq!(
            manager.get("alice:default:g1", &info.id).expect("get").cols,
            120
        );

        manager
            .write("alice:default:g1", &info.id, b"hello-term\n")
            .expect("write");

        let mut cursor = 0usize;
        let mut combined = String::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !combined.contains("hello-term") {
            let chunk = manager
                .output(
                    "alice:default:g1",
                    &info.id,
                    cursor,
                    Duration::from_millis(200),
                )
                .await
                .expect("output");
            cursor = chunk.cursor;
            combined.push_str(&chunk.data);
        }
        assert!(combined.contains("hello-term"));

        manager.close("alice:default:g1", &info.id).expect("close");
        assert!(manager.list("alice:default:g1").is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_reap_and_shutdown() {
        let manager = TerminalManager::new().with_detached_ttl(Duration::from_millis(20));
        let spec = SpawnSpec::new("/bin/cat", Vec::<String>::new()).with_cwd("/tmp");
        let _info = manager
            .create_with_spec("owner1", spec, 80, 24)
            .await
            .expect("create");
        tokio::time::sleep(Duration::from_millis(40)).await;
        let reaped = manager.reap();
        assert_eq!(reaped, 1);
        assert!(manager.list("owner1").is_empty());

        manager.shutdown();
        let err = manager.create("owner1", Path::new("/tmp"), 80, 24).await;
        assert!(err.is_err());
    }
}
