//! Cron job scheduling, concurrency & timeout enforcement, repeat handling,
//! execution history, and inbox integration.
//!
//! Mirrors `src/qwenpaw/app/crons/manager.py` and `executor.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use chrono_tz::Tz;
use cron::Schedule;
use qwenpaw_storage::InboxStore;
use qwenpaw_types::{
    normalize_cron_5_fields, CronDispatchTargetItem, CronDispatchTargetsResponse,
    CronExecutionRecord, CronExecutionStatus, CronJobSpec, CronJobState, CronJobView,
    CronTriggerKind, QwenPawError, RepeatEndType, Result, ScheduleSpec, ScheduleType, TaskType,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, Notify, RwLock, Semaphore};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::jobs_repo::JobsRepository;

/// Maximum per-job execution history entries kept in memory & persisted.
pub const CRON_HISTORY_LIMIT: usize = 50;

/// Result returned by a [`JobDispatcher`] when executing a cron job or heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchOutcome {
    pub summary: String,
    #[serde(default)]
    pub delivered: bool,
}

impl DispatchOutcome {
    pub fn ok(summary: impl Into<String>) -> Self {
        Self {
            summary: summary.into(),
            delivered: true,
        }
    }
}

/// Callback trait decoupling `qwenpaw-scheduler` from `qwenpaw-agent` and `qwenpaw-channels`.
#[async_trait]
pub trait JobDispatcher: Send + Sync {
    /// Execute a scheduled or manually triggered [`CronJobSpec`].
    async fn dispatch_job(
        &self,
        job: &CronJobSpec,
        trigger: CronTriggerKind,
    ) -> Result<DispatchOutcome>;

    /// Execute a heartbeat prompt (used by [`crate::heartbeat::HeartbeatService`]).
    async fn dispatch_heartbeat(
        &self,
        agent_id: &str,
        query: &str,
        target: &str,
        channel: Option<&str>,
        user_id: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<DispatchOutcome> {
        let _ = (agent_id, query, target, channel, user_id, session_id);
        Ok(DispatchOutcome::ok("HEARTBEAT_OK"))
    }
}

/// Parse an IANA timezone string (defaults to `Tz::UTC` if empty).
pub fn parse_timezone(tz: &str) -> Result<Tz> {
    let trimmed = tz.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("UTC") {
        return Ok(Tz::UTC);
    }
    Tz::from_str(trimmed)
        .map_err(|_| QwenPawError::Validation(format!("Invalid IANA timezone: {trimmed}")))
}

/// Parse a 5-field (or 3/4-field normalizable) cron expression into a `cron::Schedule`.
pub fn parse_cron_5_fields(expr: &str) -> Result<Schedule> {
    let normalized = normalize_cron_5_fields(expr)?;
    let six_field = format!("0 {normalized}");
    Schedule::from_str(&six_field)
        .map_err(|e| QwenPawError::Validation(format!("Invalid cron expression '{expr}': {e}")))
}

/// Compute the next UTC run time strictly after `after` for `schedule`,
/// honoring IANA timezones, `once`, `repeat_every_days`, `repeat_until`, and
/// `repeat_count` (given `completed_runs` already executed).
pub fn compute_next_run_at(
    schedule: &ScheduleSpec,
    after: DateTime<Utc>,
    completed_runs: u32,
) -> Result<Option<DateTime<Utc>>> {
    let tz = parse_timezone(&schedule.timezone)?;
    match schedule.r#type {
        ScheduleType::Cron => {
            let expr = schedule.cron.as_deref().ok_or_else(|| {
                QwenPawError::Validation("schedule.type is cron but cron is empty".into())
            })?;
            let parsed = parse_cron_5_fields(expr)?;
            let after_tz = after.with_timezone(&tz);
            Ok(parsed
                .after(&after_tz)
                .next()
                .map(|dt| dt.with_timezone(&Utc)))
        }
        ScheduleType::Once => {
            let run_at = schedule.run_at.ok_or_else(|| {
                QwenPawError::Validation("schedule.type is once but run_at is missing".into())
            })?;
            let Some(every_days) = schedule.repeat_every_days else {
                // Plain one-shot: only due if never run yet and run_at > after (or within grace handled by caller).
                return Ok((completed_runs == 0 && run_at > after).then_some(run_at));
            };

            let end_type = schedule.repeat_end_type.unwrap_or(RepeatEndType::Never);
            if end_type == RepeatEndType::Count {
                let limit = schedule.repeat_count.unwrap_or(1);
                if completed_runs >= limit {
                    return Ok(None);
                }
            }

            let step = ChronoDuration::days(i64::from(every_days.max(1)));
            let mut candidate = run_at + step * (completed_runs as i32);
            let mut occurrence_idx = completed_runs;
            while candidate <= after {
                occurrence_idx = occurrence_idx.saturating_add(1);
                if end_type == RepeatEndType::Count
                    && occurrence_idx >= schedule.repeat_count.unwrap_or(1)
                {
                    return Ok(None);
                }
                candidate += step;
            }
            if end_type == RepeatEndType::Until {
                if let Some(until) = schedule.repeat_until {
                    if candidate > until {
                        return Ok(None);
                    }
                }
            }
            Ok(Some(candidate))
        }
    }
}

struct JobRuntime {
    semaphore: Arc<Semaphore>,
    max_concurrency: u32,
    completed_runs: u32,
}

struct SchedulerInner {
    jobs: BTreeMap<String, CronJobSpec>,
    states: HashMap<String, CronJobState>,
    history: HashMap<String, Vec<CronExecutionRecord>>,
    runtimes: HashMap<String, JobRuntime>,
    started: bool,
}

/// Async cron scheduler managing persisted jobs, concurrency limits, timeouts,
/// misfire grace windows, history, and inbox notifications.
#[derive(Clone)]
pub struct CronManager {
    repo: Arc<dyn JobsRepository>,
    dispatcher: Arc<dyn JobDispatcher>,
    inbox: Option<InboxStore>,
    agent_id: String,
    inner: Arc<RwLock<SchedulerInner>>,
    wakeup: Arc<Notify>,
    loop_handle: Arc<Mutex<Option<JoinHandle<()>>>>,
    tick_interval: Duration,
}

impl std::fmt::Debug for CronManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CronManager")
            .field("agent_id", &self.agent_id)
            .finish()
    }
}

impl CronManager {
    /// Construct a new `CronManager` for `agent_id`.
    pub fn new(
        repo: Arc<dyn JobsRepository>,
        dispatcher: Arc<dyn JobDispatcher>,
        agent_id: impl Into<String>,
    ) -> Self {
        Self {
            repo,
            dispatcher,
            inbox: None,
            agent_id: agent_id.into(),
            inner: Arc::new(RwLock::new(SchedulerInner {
                jobs: BTreeMap::new(),
                states: HashMap::new(),
                history: HashMap::new(),
                runtimes: HashMap::new(),
                started: false,
            })),
            wakeup: Arc::new(Notify::new()),
            loop_handle: Arc::new(Mutex::new(None)),
            tick_interval: Duration::from_secs(1),
        }
    }

    /// Attach an [`InboxStore`] so job completions/errors emit inbox events when `save_result_to_inbox` is true.
    pub fn with_inbox(mut self, inbox: InboxStore) -> Self {
        self.inbox = Some(inbox);
        self
    }

    /// Override the internal scheduler polling cadence (useful for fast tests).
    pub fn with_tick_interval(mut self, interval: Duration) -> Self {
        self.tick_interval = interval.max(Duration::from_millis(10));
        self
    }

    /// Load jobs from repository, prune orphaned history, compute initial `next_run_at`,
    /// and spawn the background scheduling loop.
    pub async fn start(&self) -> Result<()> {
        {
            let guard = self.inner.read().await;
            if guard.started {
                return Ok(());
            }
        }

        let jobs_file = self.repo.load().await?;
        let valid_ids: HashSet<String> =
            jobs_file.jobs.iter().filter_map(|j| j.id.clone()).collect();
        self.repo.prune_orphan_history(&valid_ids).await?;

        let now = Utc::now();
        {
            let mut guard = self.inner.write().await;
            guard.jobs.clear();
            guard.states.clear();
            guard.runtimes.clear();
            for mut job in jobs_file.jobs {
                if job.id.as_deref().is_none_or(|s| s.is_empty()) {
                    job.id = Some(Uuid::new_v4().to_string());
                }
                let id = job.id.clone().unwrap_or_default();
                let hist = self.repo.get_history(&id, CRON_HISTORY_LIMIT).await?;
                let completed_runs = hist
                    .iter()
                    .filter(|r| r.trigger == CronTriggerKind::Scheduled)
                    .count() as u32;
                let next_run_at = if job.enabled {
                    compute_next_run_at(&job.schedule, now, completed_runs)
                        .ok()
                        .flatten()
                } else {
                    None
                };
                let last = hist.first();
                guard.states.insert(
                    id.clone(),
                    CronJobState {
                        next_run_at,
                        last_run_at: last.map(|r| r.run_at),
                        last_status: last.map(|r| r.status),
                        last_error: last.and_then(|r| r.error.clone()),
                    },
                );
                let max_conc = job.runtime.max_concurrency.max(1);
                guard.runtimes.insert(
                    id.clone(),
                    JobRuntime {
                        semaphore: Arc::new(Semaphore::new(max_conc as usize)),
                        max_concurrency: max_conc,
                        completed_runs,
                    },
                );
                guard.history.insert(id.clone(), hist);
                guard.jobs.insert(id, job);
            }
            guard.started = true;
        }

        let mgr = self.clone();
        let handle = tokio::spawn(async move {
            mgr.scheduler_loop().await;
        });
        *self.loop_handle.lock().await = Some(handle);
        Ok(())
    }

    /// Stop the background scheduling loop cleanly.
    pub async fn stop(&self) {
        {
            let mut guard = self.inner.write().await;
            guard.started = false;
        }
        self.wakeup.notify_waiters();
        if let Some(handle) = self.loop_handle.lock().await.take() {
            handle.abort();
            let _ = handle.await;
        }
    }

    async fn scheduler_loop(self) {
        loop {
            let started = self.inner.read().await.started;
            if !started {
                break;
            }
            self.poll_due_jobs(Utc::now()).await;
            tokio::select! {
                _ = tokio::time::sleep(self.tick_interval) => {}
                _ = self.wakeup.notified() => {}
            }
        }
    }

    /// Inspect all enabled jobs and spawn executions for any that are due at `now`,
    /// honoring `misfire_grace_seconds` and advancing `next_run_at`.
    pub async fn poll_due_jobs(&self, now: DateTime<Utc>) {
        let mut due_jobs: Vec<(CronJobSpec, bool)> = Vec::new();
        {
            let mut guard = self.inner.write().await;
            let job_ids: Vec<String> = guard.jobs.keys().cloned().collect();
            for id in job_ids {
                let Some(job) = guard.jobs.get(&id).cloned() else {
                    continue;
                };
                if !job.enabled {
                    continue;
                }
                let scheduled_at = guard.states.get(&id).and_then(|s| s.next_run_at);
                let Some(due_at) = scheduled_at else {
                    continue;
                };
                if due_at > now {
                    continue;
                }

                let lag_secs = (now - due_at).num_seconds().max(0) as u64;
                let misfired = lag_secs > job.runtime.misfire_grace_seconds;

                let completed_runs = {
                    let rt = guard
                        .runtimes
                        .entry(id.clone())
                        .or_insert_with(|| JobRuntime {
                            semaphore: Arc::new(Semaphore::new(
                                job.runtime.max_concurrency.max(1) as usize
                            )),
                            max_concurrency: job.runtime.max_concurrency.max(1),
                            completed_runs: 0,
                        });
                    rt.completed_runs = rt.completed_runs.saturating_add(1);
                    rt.completed_runs
                };

                let next = compute_next_run_at(&job.schedule, now, completed_runs)
                    .ok()
                    .flatten();
                if let Some(st) = guard.states.get_mut(&id) {
                    st.next_run_at = next;
                }
                due_jobs.push((job, misfired));
            }
        }

        for (job, misfired) in due_jobs {
            if misfired {
                let Some(id) = job.id.as_deref() else {
                    continue;
                };
                let rec = CronExecutionRecord {
                    run_at: now,
                    status: CronExecutionStatus::Skipped,
                    error: Some(format!(
                        "misfired beyond grace window ({}s)",
                        job.runtime.misfire_grace_seconds
                    )),
                    trigger: CronTriggerKind::Scheduled,
                };
                let _ = self.record_execution(id, &job, rec, None).await;
            } else {
                let mgr = self.clone();
                tokio::spawn(async move {
                    let _ = mgr
                        .execute_job_internal(job, CronTriggerKind::Scheduled)
                        .await;
                });
            }
        }
    }

    /// List all persisted jobs along with their live runtime states.
    pub async fn list_jobs(&self) -> Result<Vec<CronJobView>> {
        let guard = self.inner.read().await;
        if guard.started || !guard.jobs.is_empty() {
            return Ok(guard
                .jobs
                .iter()
                .map(|(id, spec)| CronJobView {
                    spec: spec.clone(),
                    state: guard.states.get(id).cloned().unwrap_or_default(),
                })
                .collect());
        }
        drop(guard);
        let jobs = self.repo.list_jobs().await?;
        Ok(jobs
            .into_iter()
            .map(|spec| CronJobView {
                spec,
                state: CronJobState::default(),
            })
            .collect())
    }

    /// Look up one job by `job_id`.
    pub async fn get_job(&self, job_id: &str) -> Result<Option<CronJobSpec>> {
        {
            let guard = self.inner.read().await;
            if let Some(job) = guard.jobs.get(job_id) {
                return Ok(Some(job.clone()));
            }
        }
        self.repo.get_job(job_id).await
    }

    /// Create and persist a new job, registering its schedule if enabled.
    pub async fn create_job(&self, mut spec: CronJobSpec) -> Result<CronJobSpec> {
        spec.validate_and_normalize()?;
        if spec.id.as_deref().is_none_or(|s| s.trim().is_empty()) {
            spec.id = Some(Uuid::new_v4().to_string());
        }
        // Validate cron expression & timezone up front.
        let now = Utc::now();
        let next_run_at = if spec.enabled {
            compute_next_run_at(&spec.schedule, now, 0)?
        } else {
            let _ = compute_next_run_at(&spec.schedule, now, 0)?;
            None
        };

        let saved = self.repo.upsert_job(spec).await?;
        let id = saved.id.clone().unwrap_or_default();
        {
            let mut guard = self.inner.write().await;
            let max_conc = saved.runtime.max_concurrency.max(1);
            guard.jobs.insert(id.clone(), saved.clone());
            guard.states.insert(
                id.clone(),
                CronJobState {
                    next_run_at,
                    ..CronJobState::default()
                },
            );
            guard.runtimes.insert(
                id,
                JobRuntime {
                    semaphore: Arc::new(Semaphore::new(max_conc as usize)),
                    max_concurrency: max_conc,
                    completed_runs: 0,
                },
            );
        }
        self.wakeup.notify_waiters();
        Ok(saved)
    }

    /// Update an existing job by `job_id`.
    pub async fn update_job(&self, job_id: &str, mut spec: CronJobSpec) -> Result<CronJobSpec> {
        if self.get_job(job_id).await?.is_none() {
            return Err(QwenPawError::Config(format!(
                "Cron job '{job_id}' not found"
            )));
        }
        spec.id = Some(job_id.to_string());
        spec.validate_and_normalize()?;
        let now = Utc::now();
        let next_run_at = if spec.enabled {
            compute_next_run_at(&spec.schedule, now, 0)?
        } else {
            let _ = compute_next_run_at(&spec.schedule, now, 0)?;
            None
        };

        let saved = self.repo.upsert_job(spec).await?;
        {
            let mut guard = self.inner.write().await;
            guard.jobs.insert(job_id.to_string(), saved.clone());
            let entry = guard.states.entry(job_id.to_string()).or_default();
            entry.next_run_at = next_run_at;

            let max_conc = saved.runtime.max_concurrency.max(1);
            let needs_new_rt = guard
                .runtimes
                .get(job_id)
                .is_none_or(|rt| rt.max_concurrency != max_conc);
            if needs_new_rt {
                guard.runtimes.insert(
                    job_id.to_string(),
                    JobRuntime {
                        semaphore: Arc::new(Semaphore::new(max_conc as usize)),
                        max_concurrency: max_conc,
                        completed_runs: 0,
                    },
                );
            }
        }
        self.wakeup.notify_waiters();
        Ok(saved)
    }

    /// Delete a job and clean up its runtime state & history.
    pub async fn delete_job(&self, job_id: &str) -> Result<bool> {
        let removed = self.repo.delete_job(job_id).await?;
        {
            let mut guard = self.inner.write().await;
            guard.jobs.remove(job_id);
            guard.states.remove(job_id);
            guard.history.remove(job_id);
            guard.runtimes.remove(job_id);
        }
        self.wakeup.notify_waiters();
        Ok(removed)
    }

    /// Pause (disable) an existing job.
    pub async fn pause_job(&self, job_id: &str) -> Result<CronJobSpec> {
        let mut job = self
            .get_job(job_id)
            .await?
            .ok_or_else(|| QwenPawError::Config(format!("Cron job '{job_id}' not found")))?;
        job.enabled = false;
        self.update_job(job_id, job).await
    }

    /// Resume (enable) an existing job and recompute its `next_run_at`.
    pub async fn resume_job(&self, job_id: &str) -> Result<CronJobSpec> {
        let mut job = self
            .get_job(job_id)
            .await?
            .ok_or_else(|| QwenPawError::Config(format!("Cron job '{job_id}' not found")))?;
        job.enabled = true;
        self.update_job(job_id, job).await
    }

    /// Promote a disabled/imported job (clears any portability review marker and enables it).
    pub async fn promote_job(&self, job_id: &str) -> Result<CronJobSpec> {
        let mut job = self
            .get_job(job_id)
            .await?
            .ok_or_else(|| QwenPawError::Config(format!("Cron job '{job_id}' not found")))?;
        job.meta.remove("portability_review_required");
        job.enabled = true;
        self.update_job(job_id, job).await
    }

    /// Trigger immediate manual execution of `job_id` and return the execution record.
    pub async fn run_job_now(&self, job_id: &str) -> Result<CronExecutionRecord> {
        let job = self
            .get_job(job_id)
            .await?
            .ok_or_else(|| QwenPawError::Config(format!("Cron job '{job_id}' not found")))?;
        self.execute_job_internal(job, CronTriggerKind::Manual)
            .await
    }

    /// Return current [`CronJobState`] for `job_id`.
    pub async fn get_state(&self, job_id: &str) -> Result<CronJobState> {
        let guard = self.inner.read().await;
        if let Some(st) = guard.states.get(job_id) {
            return Ok(st.clone());
        }
        if self.repo.get_job(job_id).await?.is_none() {
            return Err(QwenPawError::Config(format!(
                "Cron job '{job_id}' not found"
            )));
        }
        Ok(CronJobState::default())
    }

    /// Return execution history records for `job_id` (newest first).
    pub async fn get_history(
        &self,
        job_id: &str,
        limit: usize,
    ) -> Result<Vec<CronExecutionRecord>> {
        let limit = if limit == 0 {
            CRON_HISTORY_LIMIT
        } else {
            limit
        };
        {
            let guard = self.inner.read().await;
            if let Some(list) = guard.history.get(job_id) {
                return Ok(list.iter().take(limit).cloned().collect());
            }
        }
        self.repo.get_history(job_id, limit).await
    }

    /// List unique dispatch targets configured across all jobs matching `/api/cron/dispatch-targets`.
    pub async fn list_dispatch_targets(&self) -> Result<CronDispatchTargetsResponse> {
        let views = self.list_jobs().await?;
        let mut channels = BTreeSet::new();
        let mut seen_targets = BTreeSet::new();
        let mut items = Vec::new();
        for view in views {
            let ch = view.spec.dispatch.channel;
            let uid = view.spec.dispatch.target.user_id;
            let sid = view.spec.dispatch.target.session_id;
            channels.insert(ch.clone());
            if seen_targets.insert((ch.clone(), uid.clone(), sid.clone())) {
                items.push(CronDispatchTargetItem {
                    channel: ch,
                    user_id: uid,
                    session_id: sid,
                });
            }
        }
        Ok(CronDispatchTargetsResponse {
            channels: channels.into_iter().collect(),
            items,
        })
    }

    async fn execute_job_internal(
        &self,
        job: CronJobSpec,
        trigger: CronTriggerKind,
    ) -> Result<CronExecutionRecord> {
        let job_id = job.id.clone().unwrap_or_else(|| Uuid::new_v4().to_string());
        let sem = {
            let mut guard = self.inner.write().await;
            let max_conc = job.runtime.max_concurrency.max(1);
            let rt = guard
                .runtimes
                .entry(job_id.clone())
                .or_insert_with(|| JobRuntime {
                    semaphore: Arc::new(Semaphore::new(max_conc as usize)),
                    max_concurrency: max_conc,
                    completed_runs: 0,
                });
            Arc::clone(&rt.semaphore)
        };

        let run_at = Utc::now();
        let Ok(_permit) = sem.try_acquire_owned() else {
            let record = CronExecutionRecord {
                run_at,
                status: CronExecutionStatus::Skipped,
                error: Some(format!(
                    "max_concurrency ({}) reached",
                    job.runtime.max_concurrency
                )),
                trigger,
            };
            self.record_execution(&job_id, &job, record.clone(), None)
                .await?;
            return Ok(record);
        };

        {
            let mut guard = self.inner.write().await;
            let st = guard.states.entry(job_id.clone()).or_default();
            st.last_run_at = Some(run_at);
            st.last_status = Some(CronExecutionStatus::Running);
            st.last_error = None;
        }

        let timeout = Duration::from_secs(job.runtime.timeout_seconds.max(1));
        let dispatch_fut = self.dispatcher.dispatch_job(&job, trigger);
        let outcome = tokio::time::timeout(timeout, dispatch_fut).await;

        let (record, summary) = match outcome {
            Ok(Ok(out)) => (
                CronExecutionRecord {
                    run_at,
                    status: CronExecutionStatus::Success,
                    error: None,
                    trigger,
                },
                Some(out.summary),
            ),
            Ok(Err(err)) => (
                CronExecutionRecord {
                    run_at,
                    status: CronExecutionStatus::Error,
                    error: Some(err.to_string()),
                    trigger,
                },
                None,
            ),
            Err(_) => (
                CronExecutionRecord {
                    run_at,
                    status: CronExecutionStatus::Error,
                    error: Some(format!(
                        "job timed out after {}s",
                        job.runtime.timeout_seconds
                    )),
                    trigger,
                },
                None,
            ),
        };

        self.record_execution(&job_id, &job, record.clone(), summary.as_deref())
            .await?;
        Ok(record)
    }

    async fn record_execution(
        &self,
        job_id: &str,
        job: &CronJobSpec,
        record: CronExecutionRecord,
        summary: Option<&str>,
    ) -> Result<()> {
        self.repo.append_history(job_id, record.clone()).await?;
        {
            let mut guard = self.inner.write().await;
            let st = guard.states.entry(job_id.to_string()).or_default();
            st.last_run_at = Some(record.run_at);
            st.last_status = Some(record.status);
            st.last_error = record.error.clone();

            let hist = guard.history.entry(job_id.to_string()).or_default();
            hist.insert(0, record.clone());
            hist.truncate(CRON_HISTORY_LIMIT);
        }

        let should_save_inbox = job.save_result_to_inbox.unwrap_or(
            !(job.task_type == TaskType::Text && job.schedule.r#type == ScheduleType::Cron),
        );
        if should_save_inbox {
            if let Some(ref inbox) = self.inbox {
                let (event_type, status_str, severity, body) = match record.status {
                    CronExecutionStatus::Success => (
                        "cron_result",
                        "success",
                        "info",
                        summary
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or("Cron job completed successfully.")
                            .to_string(),
                    ),
                    CronExecutionStatus::Skipped => (
                        "cron_skipped",
                        "skipped",
                        "warning",
                        record
                            .error
                            .clone()
                            .unwrap_or_else(|| "Cron job skipped.".to_string()),
                    ),
                    _ => (
                        "cron_error",
                        "error",
                        "error",
                        record
                            .error
                            .clone()
                            .unwrap_or_else(|| "Cron job failed.".to_string()),
                    ),
                };
                let mut payload: BTreeMap<String, Value> = BTreeMap::new();
                payload.insert("job_id".into(), json!(job_id));
                payload.insert("job_name".into(), json!(job.name));
                let _ = inbox.append_event(
                    Some(&self.agent_id),
                    "cron",
                    Some(job_id),
                    event_type,
                    status_str,
                    format!("Cron: {}", job.name),
                    body,
                    Some(severity),
                    Some(payload),
                );
            }
        }
        Ok(())
    }
}
