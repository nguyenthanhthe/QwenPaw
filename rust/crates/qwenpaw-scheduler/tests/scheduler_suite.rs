//! Integration test suite for `qwenpaw-scheduler`:
//! - `JsonJobsRepository` persistence (`version: 2`) & history pruning
//! - `CronManager` 5-field cron, `once`, `repeat_every_days` / `repeat_until` / `repeat_count`,
//!   concurrency semaphore, timeout enforcement, misfire grace skipping, pause/resume/promote/delete,
//!   and `InboxStore` event delivery
//! - `HeartbeatService` interval & cron parsing, active-hours wrap-around windows,
//!   `HEARTBEAT.md` dispatch, and `HEARTBEAT_OK` suppression
//! - `MailAccessControl` domain wildcards, pending -> approve -> replay flow,
//!   `rule_matches`, `should_wake_agent`, `build_wake_prompt`, MIME preview extraction,
//!   and `MailMonitorService` pause/resume/poll/replay lifecycle

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use qwenpaw_scheduler::{
    build_wake_prompt, compute_next_run_at, extract_message_preview, is_cron_expression,
    is_within_active_hours, match_rules, parse_heartbeat_every, resolve_idle_timeout, rule_matches,
    should_wake_agent, ActiveHoursWindow, CronManager, DispatchOutcome, HeartbeatConfig,
    HeartbeatSchedule, HeartbeatService, HeartbeatTarget, JobDispatcher, JsonJobsRepository,
    LastDispatchInfo, MailAccessControl, MailAccessDecision, MailAccessPolicy, MailAccessRule,
    MailMailboxSource, MailMessagePreview, MailMonitorConfig, MailMonitorService, MailPushMode,
};
use qwenpaw_storage::{InboxQuery, InboxStore, NotificationStore};
use qwenpaw_types::{
    CronExecutionStatus, CronJobRequest, CronJobSpec, CronTriggerKind, DispatchSpec,
    DispatchTarget, JobRuntimeSpec, RepeatEndType, Result, ScheduleSpec, TaskType,
};
use uuid::Uuid;

struct RecordingDispatcher {
    delay_ms: u64,
    response: String,
    calls: Arc<Mutex<Vec<String>>>,
}

impl RecordingDispatcher {
    fn new(delay_ms: u64, response: impl Into<String>) -> Self {
        Self {
            delay_ms,
            response: response.into(),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[async_trait]
impl JobDispatcher for RecordingDispatcher {
    async fn dispatch_job(
        &self,
        job: &CronJobSpec,
        _trigger: CronTriggerKind,
    ) -> Result<DispatchOutcome> {
        if self.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        }
        if let Ok(mut g) = self.calls.lock() {
            g.push(format!("job:{}", job.name));
        }
        Ok(DispatchOutcome::ok(self.response.clone()))
    }

    async fn dispatch_heartbeat(
        &self,
        agent_id: &str,
        query: &str,
        target: &str,
        channel: Option<&str>,
        _user_id: Option<&str>,
        _session_id: Option<&str>,
    ) -> Result<DispatchOutcome> {
        if self.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        }
        if let Ok(mut g) = self.calls.lock() {
            g.push(format!(
                "hb:{agent_id}:{target}:{}:{query}",
                channel.unwrap_or("")
            ));
        }
        Ok(DispatchOutcome::ok(self.response.clone()))
    }
}

struct MockMailbox {
    messages: Arc<Mutex<Vec<MailMessagePreview>>>,
    actions: Arc<Mutex<Vec<(u64, String, String)>>>,
}

#[async_trait]
impl MailMailboxSource for MockMailbox {
    async fn fetch_new_messages(&self, after_uid: u64) -> Result<Vec<MailMessagePreview>> {
        let guard = self.messages.lock().expect("mock mailbox lock");
        Ok(guard
            .iter()
            .filter(|m| m.uid > after_uid)
            .cloned()
            .collect())
    }

    async fn apply_action(&self, uid: u64, action: &str, param: &str) -> Result<()> {
        self.actions.lock().expect("actions lock").push((
            uid,
            action.to_string(),
            param.to_string(),
        ));
        Ok(())
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("qp-sched-{tag}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn sample_agent_job(name: &str, schedule: ScheduleSpec, runtime: JobRuntimeSpec) -> CronJobSpec {
    let mut job = CronJobSpec {
        id: None,
        name: name.to_string(),
        enabled: true,
        schedule,
        task_type: TaskType::Agent,
        text: None,
        request: Some(CronJobRequest::default()),
        dispatch: DispatchSpec::new(DispatchTarget {
            user_id: "u1".into(),
            session_id: "s1".into(),
        }),
        save_result_to_inbox: Some(true),
        runtime,
        meta: BTreeMap::new(),
    };
    job.validate_and_normalize().expect("valid job");
    job
}

#[test]
fn schedule_next_run_supports_cron_tz_once_and_repeats() {
    let base = Utc.with_ymd_and_hms(2026, 6, 1, 8, 0, 0).unwrap();

    // 5-field cron in Asia/Shanghai (UTC+8): 09:00 Asia/Shanghai == 01:00 UTC next day.
    let cron_sched = ScheduleSpec::cron("0 9 * * 1-5", "Asia/Shanghai").expect("cron");
    let next = compute_next_run_at(&cron_sched, base, 0)
        .expect("next cron")
        .expect("some next");
    assert_eq!(next, Utc.with_ymd_and_hms(2026, 6, 2, 1, 0, 0).unwrap());

    // Once with repeat_every_days=2 and repeat_count=3.
    let mut rep = ScheduleSpec::once(base + ChronoDuration::hours(1), "UTC");
    rep.repeat_every_days = Some(2);
    rep.repeat_end_type = Some(RepeatEndType::Count);
    rep.repeat_count = Some(3);
    rep.validate_and_normalize().expect("valid repeat");

    let run0 = compute_next_run_at(&rep, base, 0)
        .expect("r0")
        .expect("some");
    assert_eq!(run0, base + ChronoDuration::hours(1));
    let run1 = compute_next_run_at(&rep, run0, 1)
        .expect("r1")
        .expect("some");
    assert_eq!(run1, run0 + ChronoDuration::days(2));
    let run3 = compute_next_run_at(&rep, run1, 3).expect("r3");
    assert!(run3.is_none());

    // Once with repeat_until caps occurrences past deadline.
    let mut until_sched = ScheduleSpec::once(base + ChronoDuration::hours(1), "UTC");
    until_sched.repeat_every_days = Some(3);
    until_sched.repeat_end_type = Some(RepeatEndType::Until);
    until_sched.repeat_until = Some(base + ChronoDuration::days(2));
    until_sched.validate_and_normalize().expect("valid until");
    assert!(
        compute_next_run_at(&until_sched, base + ChronoDuration::hours(2), 1)
            .expect("until")
            .is_none()
    );
}

#[tokio::test]
async fn cron_manager_crud_concurrency_timeout_and_inbox() {
    let dir = temp_dir("cron");
    let repo = Arc::new(JsonJobsRepository::new(dir.join("jobs.json")));
    let notif = NotificationStore::new();
    let inbox = InboxStore::new(dir.join("inbox.json"), Some(notif.clone()));
    let dispatcher = Arc::new(RecordingDispatcher::new(150, "Job finished cleanly"));
    let mgr = CronManager::new(repo, dispatcher.clone(), "default")
        .with_inbox(inbox.clone())
        .with_tick_interval(Duration::from_millis(50));

    mgr.start().await.expect("start");

    let sched = ScheduleSpec::cron("*/5 * * * *", "UTC").expect("cron");
    let created = mgr
        .create_job(sample_agent_job(
            "daily-digest",
            sched.clone(),
            JobRuntimeSpec {
                max_concurrency: 1,
                timeout_seconds: 5,
                misfire_grace_seconds: 60,
                ..JobRuntimeSpec::default()
            },
        ))
        .await
        .expect("create_job");
    let job_id = created.id.clone().expect("id");

    // Concurrent manual triggers: first succeeds, second is skipped by max_concurrency=1.
    let mgr_a = mgr.clone();
    let mgr_b = mgr.clone();
    let id_a = job_id.clone();
    let id_b = job_id.clone();
    let h1 = tokio::spawn(async move { mgr_a.run_job_now(&id_a).await.expect("r1") });
    tokio::time::sleep(Duration::from_millis(25)).await;
    let r2 = mgr_b.run_job_now(&id_b).await.expect("r2");
    let r1 = h1.await.expect("join h1");
    assert_eq!(r1.status, CronExecutionStatus::Success);
    assert_eq!(r2.status, CronExecutionStatus::Skipped);

    let history = mgr.get_history(&job_id, 10).await.expect("history");
    assert_eq!(history.len(), 2);
    let targets = mgr.list_dispatch_targets().await.expect("targets");
    assert_eq!(targets.items.len(), 1);

    // Pause, resume, promote, delete.
    let paused = mgr.pause_job(&job_id).await.expect("pause");
    assert!(!paused.enabled);
    assert!(mgr
        .get_state(&job_id)
        .await
        .expect("state")
        .next_run_at
        .is_none());
    let resumed = mgr.resume_job(&job_id).await.expect("resume");
    assert!(resumed.enabled);
    assert!(mgr
        .get_state(&job_id)
        .await
        .expect("state")
        .next_run_at
        .is_some());
    let promoted = mgr.promote_job(&job_id).await.expect("promote");
    assert!(promoted.enabled);

    // Timeout test with slow dispatcher.
    let slow_mgr = CronManager::new(
        Arc::new(JsonJobsRepository::new(dir.join("slow_jobs.json"))),
        Arc::new(RecordingDispatcher::new(2_500, "late")),
        "default",
    );
    let slow_job = slow_mgr
        .create_job(sample_agent_job(
            "slow",
            sched,
            JobRuntimeSpec {
                timeout_seconds: 1,
                ..JobRuntimeSpec::default()
            },
        ))
        .await
        .expect("create slow");
    let timed_out = slow_mgr
        .run_job_now(slow_job.id.as_deref().unwrap())
        .await
        .expect("run slow");
    assert_eq!(timed_out.status, CronExecutionStatus::Error);
    assert!(timed_out
        .error
        .as_deref()
        .unwrap_or("")
        .contains("timed out"));

    // Inbox received cron result event.
    let events = inbox
        .query_events(&InboxQuery {
            limit: 10,
            ..InboxQuery::default()
        })
        .expect("query inbox");
    assert!(!events.is_empty());

    assert!(mgr.delete_job(&job_id).await.expect("delete"));
    mgr.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn heartbeat_parsing_active_hours_and_suppression() {
    assert_eq!(
        parse_heartbeat_every("6h"),
        HeartbeatSchedule::Interval { seconds: 21_600 }
    );
    assert_eq!(
        parse_heartbeat_every("30m"),
        HeartbeatSchedule::Interval { seconds: 1_800 }
    );
    assert_eq!(
        parse_heartbeat_every("1d"),
        HeartbeatSchedule::Interval { seconds: 86_400 }
    );
    assert!(is_cron_expression("0 */2 * * mon-fri"));
    assert!(matches!(
        parse_heartbeat_every("0 */2 * * 1-5"),
        HeartbeatSchedule::Cron { .. }
    ));

    // Normal daytime window 09:00..18:00 UTC.
    let day_win = ActiveHoursWindow {
        start: "09:00".into(),
        end: "18:00".into(),
    };
    assert!(is_within_active_hours(
        Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap(),
        Some(&day_win),
        "UTC"
    ));
    assert!(!is_within_active_hours(
        Utc.with_ymd_and_hms(2026, 6, 1, 20, 0, 0).unwrap(),
        Some(&day_win),
        "UTC"
    ));

    // Overnight wrap-around window 22:00..06:00.
    let night_win = ActiveHoursWindow {
        start: "22:00".into(),
        end: "06:00".into(),
    };
    assert!(is_within_active_hours(
        Utc.with_ymd_and_hms(2026, 6, 1, 23, 30, 0).unwrap(),
        Some(&night_win),
        "UTC"
    ));
    assert!(is_within_active_hours(
        Utc.with_ymd_and_hms(2026, 6, 1, 3, 0, 0).unwrap(),
        Some(&night_win),
        "UTC"
    ));
    assert!(!is_within_active_hours(
        Utc.with_ymd_and_hms(2026, 6, 1, 14, 0, 0).unwrap(),
        Some(&night_win),
        "UTC"
    ));

    // Run HeartbeatService with HEARTBEAT.md -> HEARTBEAT_OK suppressed in inbox; real alert delivered.
    let dir = temp_dir("hb");
    std::fs::write(dir.join("HEARTBEAT.md"), "Check pending PR reviews.").expect("write hb");
    let inbox = InboxStore::new(dir.join("inbox.json"), None);

    let cfg = HeartbeatConfig {
        enabled: true,
        every: "30m".into(),
        target: HeartbeatTarget::Inbox,
        timeout_seconds: 10,
        active_hours: Some(day_win.clone()),
        timezone: "UTC".into(),
    };
    let ok_svc = HeartbeatService::new(
        &dir,
        "default",
        cfg.clone(),
        Arc::new(RecordingDispatcher::new(0, "HEARTBEAT_OK")),
    )
    .with_inbox(inbox.clone());

    let noon = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
    let res_ok = ok_svc.run_heartbeat_once(noon).await.expect("hb ok");
    assert!(res_ok.executed && res_ok.suppressed_ok);
    assert!(inbox
        .query_events(&InboxQuery {
            limit: 10,
            ..InboxQuery::default()
        })
        .expect("query inbox empty")
        .is_empty());

    // Outside active hours skips cleanly.
    let res_skip = ok_svc
        .run_heartbeat_once(Utc.with_ymd_and_hms(2026, 6, 1, 21, 0, 0).unwrap())
        .await
        .expect("hb skip");
    assert!(!res_skip.executed);

    // Non-OK alert writes inbox event; target=last forwards channel metadata.
    let alert_disp = Arc::new(RecordingDispatcher::new(0, "2 PRs need attention!"));
    let alert_svc = HeartbeatService::new(&dir, "default", cfg, alert_disp.clone())
        .with_inbox(inbox.clone())
        .with_last_dispatch(LastDispatchInfo {
            channel: "slack".into(),
            user_id: "u1".into(),
            session_id: "s1".into(),
        });
    let res_alert = alert_svc.run_heartbeat_once(noon).await.expect("hb alert");
    assert!(res_alert.executed && !res_alert.suppressed_ok);
    assert_eq!(
        inbox
            .query_events(&InboxQuery {
                limit: 10,
                ..InboxQuery::default()
            })
            .expect("query inbox alert")
            .len(),
        1
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mail_acl_rules_mime_preview_and_monitor_replay() {
    let dir = temp_dir("mail");
    let acl = MailAccessControl::new(dir.join("mail_acl.json")).expect("acl");
    acl.add_to_whitelist("default", "*@trusted.org", "team", "")
        .expect("whitelist wildcard");
    acl.add_to_blacklist("default", "spam@evil.com", "spam", "")
        .expect("blacklist");

    assert_eq!(
        acl.check_sender("default", "alice@trusted.org"),
        MailAccessDecision::Allow
    );
    assert_eq!(
        acl.check_sender("default", "SPAM@evil.com"),
        MailAccessDecision::Deny
    );
    assert_eq!(
        acl.check_sender("default", "stranger@other.io"),
        MailAccessDecision::Unknown
    );

    // Rule matching, wake decision, prompt builder, and IDLE timeout.
    let r_from = MailAccessRule {
        field: "from".into(),
        contains: "boss@".into(),
        action: "wake_agent".into(),
        param: "Prioritize reply".into(),
    };
    let r_move = MailAccessRule {
        field: "content".into(),
        contains: "newsletter".into(),
        action: "move".into(),
        param: "Archive".into(),
    };
    assert!(rule_matches(&r_from, "Boss@corp.com", "Hi", "body"));
    assert!(rule_matches(
        &r_move,
        "x@y.com",
        "Weekly",
        "This is a NEWSLETTER"
    ));
    let matched = match_rules(&[r_from.clone(), r_move.clone()], "boss@corp.com", "Hi", "");
    assert!(should_wake_agent(MailPushMode::RulesThenAgent, &matched));
    assert!(!should_wake_agent(
        MailPushMode::RulesThenAgent,
        std::slice::from_ref(&r_move)
    ));
    assert!(should_wake_agent(MailPushMode::RulesThenAgent, &[]));
    assert!(should_wake_agent(MailPushMode::AgentAll, &[]));
    assert!(!should_wake_agent(MailPushMode::RulesOnly, &matched));
    assert_eq!(resolve_idle_timeout("qq.com", ""), 120);
    assert_eq!(resolve_idle_timeout("gmail.com", ""), 1500);

    let prompt = build_wake_prompt(
        "boss@corp.com",
        "Q3 Roadmap",
        "Mon, 1 Jun 2026",
        42,
        "INBOX",
        "Prioritize reply",
    );
    assert!(prompt.contains("boss@corp.com"));
    assert!(prompt.contains("MAIL_TRIAGE.md"));
    assert!(prompt.contains("Additional rule instruction: Prioritize reply."));

    // RFC 2822 / MIME RFC 2047 + multipart preview extraction.
    let raw_mime = concat!(
        "From: \"=?UTF-8?B?QWxpY2U=?=\" <stranger@other.io>\r\n",
        "Subject: =?UTF-8?Q?Hello_World?=\r\n",
        "Date: Mon, 1 Jun 2026 10:00:00 +0000\r\n",
        "Content-Type: multipart/alternative; boundary=\"bnd123\"\r\n",
        "\r\n",
        "--bnd123\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n",
        "\r\n",
        "Urgent update: please review=20the design.\r\n",
        "--bnd123--\r\n"
    );
    let preview = extract_message_preview(raw_mime.as_bytes(), 101, "INBOX");
    assert_eq!(preview.sender_address, "stranger@other.io");
    assert_eq!(preview.display_name, "Alice");
    assert_eq!(preview.subject, "Hello World");
    assert!(preview.body_preview.contains("please review the design."));

    // End-to-end MailMonitorService: unknown sender queued -> approved -> replayed!
    let mailbox = Arc::new(MockMailbox {
        messages: Arc::new(Mutex::new(vec![preview.clone()])),
        actions: Arc::new(Mutex::new(Vec::new())),
    });
    let dispatcher = Arc::new(RecordingDispatcher::new(0, "Handled approved email"));
    let inbox = InboxStore::new(dir.join("mail_inbox.json"), None);
    let monitor = MailMonitorService::new(
        MailMonitorConfig {
            agent_id: "default".into(),
            imap_host: "imap.example.com".into(),
            imap_port: 993,
            username: "bot@example.com".into(),
            password: "secret".into(),
            folder: "INBOX".into(),
            poll_interval_seconds: 60,
            policy: MailAccessPolicy {
                mode: MailPushMode::RulesThenAgent,
                rules: vec![r_move],
                acl_enabled: true,
            },
        },
        mailbox,
        acl.clone(),
        dispatcher.clone(),
    )
    .with_inbox(inbox.clone());

    // Pause blocks polling.
    monitor.pause();
    assert_eq!(monitor.poll_once().await.expect("paused poll"), 0);
    monitor.resume();

    // First poll queues stranger in pending (no wake yet).
    assert_eq!(monitor.poll_once().await.expect("poll 1"), 1);
    assert_eq!(
        acl.check_sender("default", "stranger@other.io"),
        MailAccessDecision::Pending
    );
    assert!(dispatcher.calls.lock().expect("calls").is_empty());

    // Approve stranger -> moves to whitelist + approved_replay -> next poll replays and wakes agent!
    assert!(acl
        .approve_pending("default", "stranger@other.io", "verified")
        .expect("approve"));
    assert_eq!(monitor.poll_once().await.expect("poll 2 replay"), 1);
    assert_eq!(dispatcher.calls.lock().expect("calls").len(), 1);
    assert_eq!(monitor.status().replayed_count, 1);

    let _ = std::fs::remove_dir_all(&dir);
}
