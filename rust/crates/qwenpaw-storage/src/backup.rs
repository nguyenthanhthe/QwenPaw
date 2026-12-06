//! Signed `.tar.gz` backup manager with SQLite online backup (`rusqlite::backup`)
//! and canonical HMAC-SHA256 verification matching `backup/{models,_utils/signing/digest}.py`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::raw::c_int;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hmac::{Hmac, Mac};
use qwenpaw_types::{QwenPawError, Result};
use rusqlite::backup::{Backup, StepResult};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tar::{Archive, Builder, Header};
use uuid::Uuid;

use crate::event_store::sqlite_err;
use crate::io::{
    ensure_safe_relative_path, rename_with_retry, write_bytes_atomic, write_json_atomic,
};

type HmacSha256 = Hmac<Sha256>;

/// Signing scheme identifier matching `backup/_utils/signing/digest.py`.
pub const BACKUP_SIGNING_SCHEME: &str = "hmac-sha256-v1";

const MANIFEST_ENTRY_NAME: &str = "manifest.json";
const META_ENTRY_NAME: &str = "meta.json";

/// Scope flags recorded inside [`BackupMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupScope {
    #[serde(default = "default_true")]
    pub include_agents: bool,
    #[serde(default = "default_true")]
    pub include_global_config: bool,
    #[serde(default)]
    pub include_secrets: bool,
    #[serde(default = "default_true")]
    pub include_skill_pool: bool,
}

fn default_true() -> bool {
    true
}

impl Default for BackupScope {
    fn default() -> Self {
        Self {
            include_agents: true,
            include_global_config: true,
            include_secrets: false,
            include_skill_pool: true,
        }
    }
}

/// Metadata accompanying a backup archive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupMeta {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub created_at: DateTime<Utc>,
    #[serde(default = "default_backup_version")]
    pub version: String,
    #[serde(default)]
    pub scope: BackupScope,
    #[serde(default)]
    pub agent_count: usize,
    #[serde(default)]
    pub qwenpaw_version: String,
    #[serde(default)]
    pub system_info: BTreeMap<String, Value>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub accepted_via_trust: Option<bool>,
}

fn default_backup_version() -> String {
    "1.0".to_string()
}

/// Lifecycle state of an asynchronous backup/restore job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupJobStatus {
    Pending,
    Running,
    Completed,
    Failed,
}

/// Execution phase of a backup job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupJobPhase {
    Preparing,
    Snapshotting,
    Archiving,
    Signing,
    Verifying,
    Restoring,
    Done,
}

/// Progress snapshot for a running backup job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupJobSnapshot {
    pub job_id: String,
    pub backup_id: String,
    pub status: BackupJobStatus,
    pub phase: BackupJobPhase,
    pub percent: u8,
    #[serde(default)]
    pub current_agent: Option<String>,
    #[serde(default)]
    pub agent_index: usize,
    #[serde(default)]
    pub total_agents: usize,
    #[serde(default)]
    pub result: Option<BackupMeta>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Extended backup metadata with archive file stats.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupDetail {
    pub meta: BackupMeta,
    pub archive_size_bytes: u64,
    pub file_count: usize,
    #[serde(default)]
    pub workspace_stats: BTreeMap<String, BTreeMap<String, Value>>,
}

/// Source entry to include in a backup archive.
#[derive(Debug, Clone)]
pub struct BackupSource {
    /// Archive-relative destination path (e.g. `"config.json"` or `"agents/default"`).
    pub archive_prefix: PathBuf,
    /// Host file or directory path to snapshot.
    pub source_path: PathBuf,
}

/// Outcome returned by [`BackupManager::restore_backup`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestoreSummary {
    pub meta: BackupMeta,
    pub restored_files: Vec<String>,
    pub verified_signature: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArchiveManifest {
    version: u32,
    files: BTreeMap<String, String>,
}

const SQLITE_BACKUP_PAGES_PER_STEP: c_int = 100;
const SQLITE_BACKUP_STEP_PAUSE: Duration = Duration::from_millis(5);
const SQLITE_BACKUP_CONN_BUSY_TIMEOUT: Duration = Duration::from_millis(50);
const SQLITE_BACKUP_BUSY_TIMEOUT: Duration = Duration::from_secs(2);

fn run_backup_with_timeout(
    backup: &Backup<'_, '_>,
    pages_per_step: c_int,
    pause_between_steps: Duration,
    busy_timeout: Duration,
) -> Result<()> {
    let mut busy_since: Option<Instant> = None;
    loop {
        let attempt_started = Instant::now();
        match backup.step(pages_per_step) {
            Ok(StepResult::Done) => return Ok(()),
            Ok(StepResult::More) => {
                busy_since = None;
                thread::sleep(pause_between_steps);
            }
            Ok(StepResult::Busy | StepResult::Locked) => {
                let start = *busy_since.get_or_insert(attempt_started);
                if start.elapsed() >= busy_timeout {
                    return Err(QwenPawError::BackupConflict(format!(
                        "SQLite online backup timed out after {busy_timeout:?} due to active lock contention"
                    )));
                }
                thread::sleep(pause_between_steps);
            }
            Ok(other) => {
                return Err(QwenPawError::Storage(format!(
                    "unexpected SQLite backup step result: {other:?}"
                )));
            }
            Err(rusqlite::Error::SqliteFailure(err, _))
                if matches!(
                    err.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) =>
            {
                let start = *busy_since.get_or_insert(attempt_started);
                if start.elapsed() >= busy_timeout {
                    return Err(QwenPawError::BackupConflict(format!(
                        "SQLite online backup timed out after {busy_timeout:?} due to active lock contention"
                    )));
                }
                thread::sleep(pause_between_steps);
            }
            Err(err) => return Err(sqlite_err(err)),
        }
    }
}

/// Create a consistent live snapshot of a SQLite database using the SQLite Online Backup API
/// (`rusqlite::backup::Backup`), safe even while WAL writers are active, with bounded lock retry.
pub fn snapshot_sqlite_db(src_path: &Path, dst_path: &Path) -> Result<()> {
    if !src_path.is_file() {
        return Err(QwenPawError::NotFound(format!(
            "sqlite source database '{}' not found",
            src_path.display()
        )));
    }
    if let Some(parent) = dst_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let existed = dst_path.exists();
    let res = (|| -> Result<()> {
        let src_conn = Connection::open_with_flags(
            src_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite_err)?;
        src_conn
            .busy_timeout(SQLITE_BACKUP_CONN_BUSY_TIMEOUT)
            .map_err(sqlite_err)?;

        let mut dst_conn = Connection::open(dst_path).map_err(sqlite_err)?;
        dst_conn
            .busy_timeout(SQLITE_BACKUP_CONN_BUSY_TIMEOUT)
            .map_err(sqlite_err)?;
        let backup = Backup::new(&src_conn, &mut dst_conn).map_err(sqlite_err)?;
        run_backup_with_timeout(
            &backup,
            SQLITE_BACKUP_PAGES_PER_STEP,
            SQLITE_BACKUP_STEP_PAUSE,
            SQLITE_BACKUP_BUSY_TIMEOUT,
        )
    })();
    if res.is_err() && !existed {
        let _ = fs::remove_file(dst_path);
        remove_sqlite_sidecars(dst_path);
    }
    res
}

/// Signed `.tar.gz` backup manager storing archives under `backup_dir`.
#[derive(Debug, Clone)]
pub struct BackupManager {
    backup_dir: PathBuf,
}

impl BackupManager {
    pub fn new(backup_dir: impl Into<PathBuf>) -> Self {
        Self {
            backup_dir: backup_dir.into(),
        }
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    /// Archive path for a given backup ID.
    pub fn archive_path(&self, backup_id: &str) -> Result<PathBuf> {
        validate_backup_id(backup_id)?;
        Ok(self.backup_dir.join(format!("{backup_id}.tar.gz")))
    }

    fn sidecar_meta_path(&self, backup_id: &str) -> Result<PathBuf> {
        validate_backup_id(backup_id)?;
        Ok(self.backup_dir.join(format!("{backup_id}.meta.json")))
    }

    /// Create a signed `.tar.gz` backup from `sources`.
    ///
    /// Any `.db`, `.sqlite`, or `.sqlite3` file encountered is safely snapshotted
    /// through [`snapshot_sqlite_db`] before archiving.
    #[allow(clippy::too_many_arguments)]
    pub fn create_backup(
        &self,
        name: impl Into<String>,
        description: impl Into<String>,
        scope: BackupScope,
        agent_count: usize,
        qwenpaw_version: impl Into<String>,
        sources: &[BackupSource],
        signing_key: Option<&[u8]>,
    ) -> Result<(BackupMeta, PathBuf)> {
        fs::create_dir_all(&self.backup_dir)?;
        let backup_id = format!(
            "backup-{}-{}",
            Utc::now().format("%Y%m%dT%H%M%SZ"),
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let archive_path = self.archive_path(&backup_id)?;

        // Gather deterministic sorted archive entries (archive_name -> bytes).
        let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for src in sources {
            collect_backup_source(src, &self.backup_dir, &mut entries)?;
        }

        let mut file_digests: BTreeMap<String, String> = BTreeMap::new();
        for (rel_name, bytes) in &entries {
            file_digests.insert(rel_name.clone(), sha256_hex(bytes));
        }

        let manifest = ArchiveManifest {
            version: 1,
            files: file_digests,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        entries.insert(MANIFEST_ENTRY_NAME.to_string(), manifest_bytes);

        let mut meta = BackupMeta {
            id: backup_id.clone(),
            name: name.into(),
            description: description.into(),
            created_at: Utc::now(),
            version: default_backup_version(),
            scope,
            agent_count,
            qwenpaw_version: qwenpaw_version.into(),
            system_info: BTreeMap::new(),
            signature: None,
            accepted_via_trust: None,
        };

        if let Some(key) = signing_key {
            meta.signature = Some(compute_archive_signature(key, &meta, &entries)?);
        }

        let meta_bytes = serde_json::to_vec_pretty(&meta)?;

        // Write `.tar.gz` atomically via temp file + rename.
        let tmp_archive = self
            .backup_dir
            .join(format!(".{backup_id}.{}.tmp", Uuid::new_v4().simple()));
        let write_result = (|| -> Result<()> {
            let file = File::create(&tmp_archive)?;
            let encoder = GzEncoder::new(file, Compression::default());
            let mut builder = Builder::new(encoder);

            append_tar_bytes(&mut builder, META_ENTRY_NAME, &meta_bytes)?;
            for (rel_name, bytes) in &entries {
                append_tar_bytes(&mut builder, rel_name, bytes)?;
            }

            let encoder = builder.into_inner()?;
            let mut file = encoder.finish()?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_archive);
            return Err(err);
        }
        if let Err(err) = rename_with_retry(&tmp_archive, &archive_path) {
            let _ = fs::remove_file(&tmp_archive);
            return Err(err.into());
        }

        let sidecar = self.sidecar_meta_path(&backup_id)?;
        write_json_atomic(&sidecar, &meta)?;

        Ok((meta, archive_path))
    }

    /// Verify archive integrity (every SHA-256 digest in `manifest.json`) and, if
    /// `signing_key` is provided, verify the canonical `hmac-sha256-v1` signature.
    pub fn verify_backup(
        &self,
        archive_path: &Path,
        signing_key: Option<&[u8]>,
    ) -> Result<BackupMeta> {
        let (meta, entries) = read_tar_gz_entries(archive_path)?;
        verify_manifest_digests(&entries)?;
        if let Some(key) = signing_key {
            verify_archive_signature(key, &meta, &entries)?;
        }
        Ok(meta)
    }

    /// List all backup metadata entries under `backup_dir`, newest first.
    pub fn list_backups(&self) -> Result<Vec<BackupMeta>> {
        if !self.backup_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.backup_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("gz")
                && path.to_string_lossy().ends_with(".tar.gz")
            {
                if let Ok((meta, _)) = read_tar_gz_entries(&path) {
                    out.push(meta);
                }
            }
        }
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Inspect detailed stats for one backup by ID.
    pub fn get_backup(&self, backup_id: &str) -> Result<Option<BackupDetail>> {
        let path = self.archive_path(backup_id)?;
        if !path.is_file() {
            return Ok(None);
        }
        let archive_size_bytes = fs::metadata(&path)?.len();
        let (meta, entries) = read_tar_gz_entries(&path)?;
        let file_count = entries
            .keys()
            .filter(|k| k.as_str() != MANIFEST_ENTRY_NAME)
            .count();
        Ok(Some(BackupDetail {
            meta,
            archive_size_bytes,
            file_count,
            workspace_stats: BTreeMap::new(),
        }))
    }

    /// Verify and extract a `.tar.gz` backup into `dest_dir`, rejecting any unsafe path traversal.
    pub fn restore_backup(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        signing_key: Option<&[u8]>,
        allow_untrusted: bool,
    ) -> Result<RestoreSummary> {
        let (meta, entries) = read_tar_gz_entries(archive_path)?;
        verify_manifest_digests(&entries)?;

        let verified_signature = match signing_key {
            Some(key) => match verify_archive_signature(key, &meta, &entries) {
                Ok(()) => true,
                Err(_) if allow_untrusted => false,
                Err(err) => return Err(err),
            },
            None => {
                if !allow_untrusted && meta.signature.is_some() {
                    return Err(QwenPawError::BackupValidation(
                        "signing key required to verify signed backup".to_string(),
                    ));
                }
                false
            }
        };

        fs::create_dir_all(dest_dir)?;
        let mut restored_files = Vec::new();
        for (rel_name, bytes) in &entries {
            if rel_name == MANIFEST_ENTRY_NAME || rel_name == META_ENTRY_NAME {
                continue;
            }
            let safe_rel = ensure_safe_relative_path(Path::new(rel_name))?;
            let target = dest_dir.join(&safe_rel);
            restore_entry_bytes(&target, dest_dir, bytes)?;
            restored_files.push(rel_name.clone());
        }
        restored_files.sort();

        Ok(RestoreSummary {
            meta,
            restored_files,
            verified_signature,
        })
    }

    /// Delete one backup archive and its sidecar metadata file. Returns `true` if deleted.
    pub fn delete_backup(&self, backup_id: &str) -> Result<bool> {
        let archive = self.archive_path(backup_id)?;
        let sidecar = self.sidecar_meta_path(backup_id)?;
        let mut deleted = false;
        if archive.is_file() {
            fs::remove_file(&archive)?;
            deleted = true;
        }
        if sidecar.is_file() {
            let _ = fs::remove_file(&sidecar);
        }
        Ok(deleted)
    }
}

fn validate_backup_id(backup_id: &str) -> Result<()> {
    if backup_id.is_empty()
        || backup_id.contains('/')
        || backup_id.contains('\\')
        || backup_id.contains("..")
    {
        return Err(QwenPawError::BackupValidation(format!(
            "invalid backup id: '{backup_id}'"
        )));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

fn is_sqlite_file(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("db")
                || ext.eq_ignore_ascii_case("sqlite")
                || ext.eq_ignore_ascii_case("sqlite3")
        })
}

fn remove_sqlite_sidecars(db_path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let _ = fs::remove_file(PathBuf::from(os));
    }
}

/// Restore raw SQLite database bytes into an existing (possibly live/WAL-open)
/// target database using SQLite's Online Backup API (`rusqlite::backup::Backup`)
/// with bounded lock contention retry followed by `PRAGMA wal_checkpoint(TRUNCATE)`.
pub fn restore_sqlite_bytes_online(bytes: &[u8], target: &Path, scratch_dir: &Path) -> Result<()> {
    if !scratch_dir.as_os_str().is_empty() {
        fs::create_dir_all(scratch_dir)?;
    }
    let tmp_src = scratch_dir.join(format!(".sqlite-restore-{}.db", Uuid::new_v4().simple()));
    fs::write(&tmp_src, bytes)?;
    let res = (|| -> Result<()> {
        let src_conn = Connection::open_with_flags(
            &tmp_src,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite_err)?;
        src_conn
            .busy_timeout(SQLITE_BACKUP_CONN_BUSY_TIMEOUT)
            .map_err(sqlite_err)?;
        let mut dst_conn = Connection::open(target).map_err(sqlite_err)?;
        dst_conn
            .busy_timeout(SQLITE_BACKUP_CONN_BUSY_TIMEOUT)
            .map_err(sqlite_err)?;
        {
            let backup = Backup::new(&src_conn, &mut dst_conn).map_err(sqlite_err)?;
            run_backup_with_timeout(
                &backup,
                SQLITE_BACKUP_PAGES_PER_STEP,
                SQLITE_BACKUP_STEP_PAUSE,
                SQLITE_BACKUP_BUSY_TIMEOUT,
            )?;
        }
        let _ = dst_conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(())
    })();
    // Both `src_conn` and `dst_conn` are dropped above before deleting the scratch file and sidecars.
    let _ = fs::remove_file(&tmp_src);
    remove_sqlite_sidecars(&tmp_src);
    res
}

fn is_windows_sharing_err(err: &QwenPawError) -> bool {
    #[cfg(windows)]
    {
        if let QwenPawError::Io(io_err) = err {
            return io_err.kind() == std::io::ErrorKind::PermissionDenied
                || matches!(io_err.raw_os_error(), Some(5 | 32));
        }
    }
    #[cfg(not(windows))]
    let _ = err;
    false
}

/// Safely write restored bytes to `target`, using SQLite online backup when
/// overwriting an existing SQLite database and cleaning stale WAL/SHM sidecars.
pub fn restore_entry_bytes(target: &Path, scratch_dir: &Path, bytes: &[u8]) -> Result<()> {
    restore_entry_bytes_with(target, scratch_dir, bytes, write_bytes_atomic)
}

fn restore_entry_bytes_with<F>(
    target: &Path,
    scratch_dir: &Path,
    bytes: &[u8],
    atomic_writer: F,
) -> Result<()>
where
    F: FnOnce(&Path, &[u8]) -> Result<()>,
{
    if !is_sqlite_file(target) {
        return atomic_writer(target, bytes);
    }
    if target.exists() && bytes.starts_with(SQLITE_HEADER_MAGIC) {
        match restore_sqlite_bytes_online(bytes, target, scratch_dir) {
            Ok(()) => return Ok(()),
            Err(online_err) => {
                atomic_writer(target, bytes).map_err(|write_err| {
                    if is_windows_sharing_err(&write_err) {
                        QwenPawError::BackupConflict(format!(
                            "target SQLite database '{}' is locked by an active connection ({online_err}; {write_err})",
                            target.display()
                        ))
                    } else {
                        write_err
                    }
                })?;
                remove_sqlite_sidecars(target);
                return Ok(());
            }
        }
    }
    atomic_writer(target, bytes).map_err(|err| {
        if is_windows_sharing_err(&err) {
            QwenPawError::BackupConflict(format!(
                "target SQLite database '{}' is locked by an active connection ({err})",
                target.display()
            ))
        } else {
            err
        }
    })?;
    remove_sqlite_sidecars(target);
    Ok(())
}

fn read_source_bytes(src_path: &Path, scratch_dir: &Path) -> Result<Vec<u8>> {
    if is_sqlite_file(src_path) {
        let tmp_db = scratch_dir.join(format!(".sqlite-snap-{}.db", Uuid::new_v4().simple()));
        let res = snapshot_sqlite_db(src_path, &tmp_db).and_then(|()| {
            let bytes = fs::read(&tmp_db)?;
            Ok(bytes)
        });
        let _ = fs::remove_file(&tmp_db);
        remove_sqlite_sidecars(&tmp_db);
        return res;
    }
    Ok(fs::read(src_path)?)
}

fn collect_backup_source(
    src: &BackupSource,
    scratch_dir: &Path,
    entries: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    if !src.source_path.exists() {
        return Ok(());
    }
    let clean_prefix = ensure_safe_relative_path(&src.archive_prefix)?;
    if src.source_path.is_file() {
        let rel_name = clean_prefix.to_string_lossy().replace('\\', "/");
        let bytes = read_source_bytes(&src.source_path, scratch_dir)?;
        entries.insert(rel_name, bytes);
        return Ok(());
    }
    if src.source_path.is_dir() {
        collect_dir_for_backup(
            &src.source_path,
            &src.source_path,
            &clean_prefix,
            scratch_dir,
            entries,
        )?;
    }
    Ok(())
}

fn collect_dir_for_backup(
    root: &Path,
    dir: &Path,
    prefix: &Path,
    scratch_dir: &Path,
    entries: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let fname = entry.file_name();
        let name_str = fname.to_string_lossy();
        if ft.is_dir() {
            if matches!(name_str.as_ref(), ".git" | "__pycache__" | "target") {
                continue;
            }
            collect_dir_for_backup(root, &path, prefix, scratch_dir, entries)?;
        } else if ft.is_file() {
            if name_str.ends_with("-wal")
                || name_str.ends_with("-shm")
                || name_str.ends_with(".tmp")
                || name_str.ends_with(".lock")
            {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(root) {
                let archive_path = ensure_safe_relative_path(&prefix.join(rel))?;
                let rel_name = archive_path.to_string_lossy().replace('\\', "/");
                let bytes = read_source_bytes(&path, scratch_dir)?;
                entries.insert(rel_name, bytes);
            }
        }
    }
    Ok(())
}

fn append_tar_bytes<W: Write>(builder: &mut Builder<W>, name: &str, bytes: &[u8]) -> Result<()> {
    let mut header = Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, name, bytes)?;
    Ok(())
}

fn read_tar_gz_entries(archive_path: &Path) -> Result<(BackupMeta, BTreeMap<String, Vec<u8>>)> {
    let file = File::open(archive_path)?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);

    let mut meta: Option<BackupMeta> = None;
    let mut entries = BTreeMap::new();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        if entry.header().entry_type().is_dir() {
            continue;
        }
        if entry.header().entry_type().is_symlink() || entry.header().entry_type().is_hard_link() {
            return Err(QwenPawError::BackupValidation(
                "backup archive contains disallowed symlink or hardlink entry".to_string(),
            ));
        }
        let raw_path = entry.path()?.into_owned();
        let safe_rel = ensure_safe_relative_path(&raw_path)?;
        let rel_name = safe_rel.to_string_lossy().replace('\\', "/");
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        if rel_name == META_ENTRY_NAME {
            meta = Some(serde_json::from_slice(&buf)?);
        } else {
            entries.insert(rel_name, buf);
        }
    }

    let meta = meta.ok_or_else(|| {
        QwenPawError::BackupValidation("backup archive missing meta.json".to_string())
    })?;
    Ok((meta, entries))
}

fn verify_manifest_digests(entries: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    let manifest_bytes = entries.get(MANIFEST_ENTRY_NAME).ok_or_else(|| {
        QwenPawError::BackupValidation("backup archive missing manifest.json".to_string())
    })?;
    let manifest: ArchiveManifest = serde_json::from_slice(manifest_bytes)?;
    for (rel_name, expected_digest) in &manifest.files {
        let bytes = entries.get(rel_name).ok_or_else(|| {
            QwenPawError::BackupValidation(format!(
                "backup archive missing file listed in manifest: '{rel_name}'"
            ))
        })?;
        let actual = sha256_hex(bytes);
        if actual
            .as_bytes()
            .ct_eq(expected_digest.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(QwenPawError::BackupValidation(format!(
                "SHA-256 digest mismatch for backup file '{rel_name}'"
            )));
        }
    }
    Ok(())
}

/// Canonical JSON bytes for signed fields of `BackupMeta` (sorted keys, compact separators,
/// excluding `signature`), matching `backup/_utils/signing/digest.py`.
fn canonical_meta_bytes(meta: &BackupMeta) -> Result<Vec<u8>> {
    let mut unsigned = meta.clone();
    unsigned.signature = None;
    let raw = serde_json::to_value(&unsigned)?;
    let obj = raw
        .as_object()
        .ok_or_else(|| QwenPawError::BackupValidation("meta did not serialize as object".into()))?;
    let mut ordered: BTreeMap<String, Value> = BTreeMap::new();
    for field in [
        "accepted_via_trust",
        "agent_count",
        "created_at",
        "description",
        "id",
        "name",
        "qwenpaw_version",
        "scope",
        "system_info",
        "version",
    ] {
        ordered.insert(
            field.to_string(),
            obj.get(field).cloned().unwrap_or(Value::Null),
        );
    }
    Ok(serde_json::to_vec(&ordered)?)
}

/// Compute canonical `hmac-sha256-v1:<hex>` archive signature matching Python's transcript format.
pub fn compute_archive_signature(
    signing_key: &[u8],
    meta: &BackupMeta,
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<String> {
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|e| QwenPawError::BackupValidation(format!("invalid signing key: {e}")))?;
    mac.update(b"META\0");
    mac.update(&canonical_meta_bytes(meta)?);
    mac.update(b"\0");
    for (filename, bytes) in entries {
        if filename == META_ENTRY_NAME {
            continue;
        }
        mac.update(b"ENTRY\0");
        mac.update(filename.as_bytes());
        mac.update(b"\0");
        mac.update(bytes);
        mac.update(b"\0");
        mac.update(&(bytes.len() as u64).to_be_bytes());
        mac.update(b"\0");
    }
    let digest = hex::encode(mac.finalize().into_bytes());
    Ok(format!("{BACKUP_SIGNING_SCHEME}:{digest}"))
}

fn verify_archive_signature(
    signing_key: &[u8],
    meta: &BackupMeta,
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let Some(sig) = meta.signature.as_deref() else {
        return Err(QwenPawError::BackupValidation(
            "backup_legacy_unsigned: backup has no local signature".to_string(),
        ));
    };
    let Some((scheme, _hex)) = sig.split_once(':') else {
        return Err(QwenPawError::BackupValidation(
            "backup_unknown_signature_scheme".to_string(),
        ));
    };
    if scheme != BACKUP_SIGNING_SCHEME {
        return Err(QwenPawError::BackupValidation(format!(
            "backup_unknown_signature_scheme: '{scheme}'"
        )));
    }
    let expected = compute_archive_signature(signing_key, meta, entries)?;
    if sig.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
        return Err(QwenPawError::BackupValidation(
            "backup_signature_mismatch: signature does not match this instance".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use tempfile::tempdir;

    #[test]
    fn run_backup_with_timeout_resets_deadline_on_step_progress_and_bounds_contention() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("large_src.db");
        let dst_path = dir.path().join("large_dst.db");

        // Build a multi-page SQLite DB (~120 pages) so stepping 1 page at a time with a 5ms pause
        // takes > 150ms total while busy_timeout is only 40ms.
        {
            let conn = Connection::open(&src_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=DELETE;
                 CREATE TABLE big (id INTEGER PRIMARY KEY, body TEXT NOT NULL);",
            )
            .unwrap();
            let payload = "x".repeat(3000);
            let mut stmt = conn.prepare("INSERT INTO big (body) VALUES (?1)").unwrap();
            for _ in 0..120 {
                stmt.execute([&payload]).unwrap();
            }
        }

        let started = Instant::now();
        {
            let src_conn = Connection::open_with_flags(
                &src_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .unwrap();
            src_conn
                .busy_timeout(SQLITE_BACKUP_CONN_BUSY_TIMEOUT)
                .unwrap();
            let mut dst_conn = Connection::open(&dst_path).unwrap();
            dst_conn
                .busy_timeout(SQLITE_BACKUP_CONN_BUSY_TIMEOUT)
                .unwrap();
            let backup = Backup::new(&src_conn, &mut dst_conn).unwrap();
            run_backup_with_timeout(
                &backup,
                1,
                Duration::from_millis(3),
                Duration::from_millis(40),
            )
            .expect("multi-step uncontended backup must reset contention deadline on More");
        }
        assert!(
            started.elapsed() > Duration::from_millis(60),
            "expected multi-step backup to span beyond single busy_timeout window"
        );
        let check = Connection::open(&dst_path).unwrap();
        let count: i64 = check
            .query_row("SELECT COUNT(*) FROM big", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 120);

        // Under continuous BEGIN EXCLUSIVE lock on DELETE-mode DB, a 250ms timeout must abort
        // accurately around ~250ms..450ms (not ~500ms+ from SQLITE_BACKUP_CONN_BUSY_TIMEOUT=50ms).
        let (locked_tx, locked_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let src_clone = src_path.clone();
        let locker = thread::spawn(move || {
            let conn = Connection::open(&src_clone).unwrap();
            conn.execute_batch("BEGIN EXCLUSIVE; INSERT INTO big (body) VALUES ('locked');")
                .unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
            let _ = conn.execute_batch("ROLLBACK;");
        });
        locked_rx.recv().unwrap();

        let dst_locked = dir.path().join("locked_dst.db");
        let src_conn = Connection::open_with_flags(
            &src_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        src_conn
            .busy_timeout(SQLITE_BACKUP_CONN_BUSY_TIMEOUT)
            .unwrap();
        let mut dst_conn = Connection::open(&dst_locked).unwrap();
        let backup = Backup::new(&src_conn, &mut dst_conn).unwrap();
        let lock_started = Instant::now();
        let err = run_backup_with_timeout(
            &backup,
            SQLITE_BACKUP_PAGES_PER_STEP,
            SQLITE_BACKUP_STEP_PAUSE,
            Duration::from_millis(250),
        )
        .expect_err("expected BackupConflict under exclusive lock");
        let lock_elapsed = lock_started.elapsed();
        assert!(matches!(err, QwenPawError::BackupConflict(_)));
        assert!(
            lock_elapsed >= Duration::from_millis(240) && lock_elapsed < Duration::from_millis(450),
            "expected ~250ms contention timeout, got {lock_elapsed:?}"
        );

        release_tx.send(()).unwrap();
        locker.join().unwrap();
    }

    #[test]
    fn restore_entry_bytes_preserves_sidecars_on_atomic_fallback_error() {
        let dir = tempdir().unwrap();
        let scratch = dir.path().join("scratch");
        fs::create_dir_all(&scratch).unwrap();

        let source_db = dir.path().join("source.db");
        {
            let conn = Connection::open(&source_db).unwrap();
            conn.execute_batch("CREATE TABLE kv (v TEXT); INSERT INTO kv VALUES ('new');")
                .unwrap();
        }
        let source_bytes = fs::read(&source_db).unwrap();

        let target_db = dir.path().join("chat.db");
        {
            let conn = Connection::open(&target_db).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE kv (v TEXT);
                 INSERT INTO kv VALUES ('live');",
            )
            .unwrap();
        }
        let wal_sidecar = dir.path().join("chat.db-wal");
        let shm_sidecar = dir.path().join("chat.db-shm");

        // Hold BEGIN EXCLUSIVE on WAL target so sidecars are live AND online backup hits BackupConflict.
        let (locked_tx, locked_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let target_clone = target_db.clone();
        let locker = thread::spawn(move || {
            let conn = Connection::open(&target_clone).unwrap();
            conn.execute_batch("BEGIN EXCLUSIVE; INSERT INTO kv VALUES ('held');")
                .unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(15));
            let _ = conn.execute_batch("ROLLBACK;");
        });
        locked_rx.recv().unwrap();
        assert!(wal_sidecar.is_file());
        assert!(shm_sidecar.is_file());

        // 1. Failing atomic fallback after online backup conflict MUST preserve live -wal/-shm.
        let err = restore_entry_bytes_with(&target_db, &scratch, &source_bytes, |_, _| {
            Err(QwenPawError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "simulated Windows sharing violation",
            )))
        })
        .expect_err("expected fallback failure when atomic writer fails");
        #[cfg(windows)]
        assert!(matches!(err, QwenPawError::BackupConflict(_)));
        #[cfg(not(windows))]
        assert!(matches!(err, QwenPawError::Io(_)));
        assert!(
            wal_sidecar.is_file(),
            "failed fallback must NOT delete live -wal sidecar"
        );
        assert!(
            shm_sidecar.is_file(),
            "failed fallback must NOT delete live -shm sidecar"
        );

        // 2. Non-SQLite-header branch with failing atomic writer MUST also preserve sidecars.
        let non_sqlite_err = restore_entry_bytes_with(&target_db, &scratch, b"corrupt", |_, _| {
            Err(QwenPawError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "simulated sharing violation",
            )))
        })
        .expect_err("expected failure when atomic writer fails");
        #[cfg(windows)]
        assert!(matches!(non_sqlite_err, QwenPawError::BackupConflict(_)));
        #[cfg(not(windows))]
        assert!(matches!(non_sqlite_err, QwenPawError::Io(_)));
        assert!(wal_sidecar.is_file());
        assert!(shm_sidecar.is_file());

        release_tx.send(()).unwrap();
        locker.join().unwrap();

        // 3. Once target is writable again, ensure sidecars exist and are cleaned AFTER atomic write succeeds.
        fs::write(&wal_sidecar, b"stale-wal").unwrap();
        fs::write(&shm_sidecar, b"stale-shm").unwrap();
        restore_entry_bytes_with(&target_db, &scratch, b"replaced", |_, _| Ok(())).unwrap();
        assert!(
            !wal_sidecar.exists(),
            "successful atomic replace must remove stale -wal sidecar"
        );
        assert!(
            !shm_sidecar.exists(),
            "successful atomic replace must remove stale -shm sidecar"
        );
    }
}
