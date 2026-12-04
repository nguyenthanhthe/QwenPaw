//! File-locked JSON repository for scheduled cron jobs (`jobs.json`, version 2)
//! and per-job execution history.
//!
//! Mirrors `src/qwenpaw/app/crons/repo/{base,json_repo}.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use qwenpaw_storage::io::{with_file_lock, write_json_atomic};
use qwenpaw_types::{CronExecutionRecord, CronJobSpec, JobsFile, QwenPawError, Result};

/// Maximum execution history records retained per job.
pub const MAX_HISTORY_PER_JOB: usize = 50;

/// Async persistence contract for scheduled cron jobs.
#[async_trait]
pub trait JobsRepository: Send + Sync {
    async fn load(&self) -> Result<JobsFile>;
    async fn save(&self, jobs_file: &JobsFile) -> Result<()>;
    async fn list_jobs(&self) -> Result<Vec<CronJobSpec>>;
    async fn get_job(&self, job_id: &str) -> Result<Option<CronJobSpec>>;
    async fn upsert_job(&self, job: CronJobSpec) -> Result<CronJobSpec>;
    async fn delete_job(&self, job_id: &str) -> Result<bool>;
    async fn append_history(&self, job_id: &str, record: CronExecutionRecord) -> Result<()>;
    async fn get_history(&self, job_id: &str, limit: usize) -> Result<Vec<CronExecutionRecord>>;
    async fn prune_orphan_history(&self, valid_job_ids: &HashSet<String>) -> Result<()>;
}

/// File-locked JSON repository storing `JobsFile` (`version: 2`) in `jobs.json`
/// and execution history in a sibling `jobs_history.json` file.
#[derive(Debug, Clone)]
pub struct JsonJobsRepository {
    path: PathBuf,
    history_path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl JsonJobsRepository {
    /// Construct a repository backed by `path` (e.g. `<working_dir>/jobs.json`).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let history_path = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("jobs_history.json");
        Self {
            path,
            history_path,
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn history_path(&self) -> &Path {
        &self.history_path
    }

    fn load_unlocked(&self) -> Result<JobsFile> {
        if !self.path.exists() {
            return Ok(JobsFile::default());
        }
        let raw = std::fs::read_to_string(&self.path)?;
        if raw.trim().is_empty() {
            return Ok(JobsFile::default());
        }
        let mut parsed: JobsFile = serde_json::from_str(&raw)?;
        if parsed.version == 0 {
            parsed.version = 2;
        }
        Ok(parsed)
    }

    fn save_unlocked(&self, jobs_file: &JobsFile) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut normalized = jobs_file.clone();
        normalized.version = 2;
        write_json_atomic(&self.path, &normalized)
    }

    fn load_history_unlocked(&self) -> BTreeMap<String, Vec<CronExecutionRecord>> {
        if !self.history_path.exists() {
            return BTreeMap::new();
        }
        std::fs::read_to_string(&self.history_path)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_history_unlocked(
        &self,
        history: &BTreeMap<String, Vec<CronExecutionRecord>>,
    ) -> Result<()> {
        if let Some(parent) = self.history_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_json_atomic(&self.history_path, history)
    }
}

#[async_trait]
impl JobsRepository for JsonJobsRepository {
    async fn load(&self) -> Result<JobsFile> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("jobs repo mutex poisoned".into()))?;
        with_file_lock(&self.path, || self.load_unlocked())
    }

    async fn save(&self, jobs_file: &JobsFile) -> Result<()> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("jobs repo mutex poisoned".into()))?;
        with_file_lock(&self.path, || self.save_unlocked(jobs_file))
    }

    async fn list_jobs(&self) -> Result<Vec<CronJobSpec>> {
        Ok(self.load().await?.jobs)
    }

    async fn get_job(&self, job_id: &str) -> Result<Option<CronJobSpec>> {
        let jobs = self.load().await?.jobs;
        Ok(jobs.into_iter().find(|j| j.id.as_deref() == Some(job_id)))
    }

    async fn upsert_job(&self, mut job: CronJobSpec) -> Result<CronJobSpec> {
        job.validate_and_normalize()?;
        if job.id.as_deref().is_none_or(|s| s.trim().is_empty()) {
            job.id = Some(uuid::Uuid::new_v4().to_string());
        }
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("jobs repo mutex poisoned".into()))?;
        with_file_lock(&self.path, || {
            let mut file = self.load_unlocked()?;
            if let Some(existing) = file.jobs.iter_mut().find(|j| j.id == job.id) {
                *existing = job.clone();
            } else {
                file.jobs.push(job.clone());
            }
            self.save_unlocked(&file)?;
            Ok(job)
        })
    }

    async fn delete_job(&self, job_id: &str) -> Result<bool> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("jobs repo mutex poisoned".into()))?;
        let removed = with_file_lock(&self.path, || {
            let mut file = self.load_unlocked()?;
            let before = file.jobs.len();
            file.jobs.retain(|j| j.id.as_deref() != Some(job_id));
            let changed = file.jobs.len() != before;
            if changed {
                self.save_unlocked(&file)?;
            }
            Ok(changed)
        })?;
        if removed {
            let _ = with_file_lock(&self.history_path, || {
                let mut hist = self.load_history_unlocked();
                if hist.remove(job_id).is_some() {
                    self.save_history_unlocked(&hist)?;
                }
                Ok(())
            });
        }
        Ok(removed)
    }

    async fn append_history(&self, job_id: &str, record: CronExecutionRecord) -> Result<()> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("jobs repo mutex poisoned".into()))?;
        with_file_lock(&self.history_path, || {
            let mut hist = self.load_history_unlocked();
            let list = hist.entry(job_id.to_string()).or_default();
            list.insert(0, record.clone());
            list.truncate(MAX_HISTORY_PER_JOB);
            self.save_history_unlocked(&hist)
        })
    }

    async fn get_history(&self, job_id: &str, limit: usize) -> Result<Vec<CronExecutionRecord>> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("jobs repo mutex poisoned".into()))?;
        with_file_lock(&self.history_path, || {
            let hist = self.load_history_unlocked();
            let mut entries = hist.get(job_id).cloned().unwrap_or_default();
            if limit > 0 && entries.len() > limit {
                entries.truncate(limit);
            }
            Ok(entries)
        })
    }

    async fn prune_orphan_history(&self, valid_job_ids: &HashSet<String>) -> Result<()> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("jobs repo mutex poisoned".into()))?;
        with_file_lock(&self.history_path, || {
            let mut hist = self.load_history_unlocked();
            let before = hist.len();
            hist.retain(|id, _| valid_job_ids.contains(id));
            if hist.len() != before {
                self.save_history_unlocked(&hist)?;
            }
            Ok(())
        })
    }
}
