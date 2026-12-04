//! Resilience middleware for `ChatModel`: error classification, retry with
//! exponential backoff + jitter, ordered cross-model fallback, and per-model
//! concurrency + QPM sliding-window rate limiting.
//!
//! Mirrors `src/qwenpaw/providers/{model_error_policy,retry_chat_model,fallback_chat_model,rate_limiter}.py`.

#![forbid(unsafe_code)]

use crate::types::{ChatModel, ChatRequest, ChatResponse, ChatStream};
use async_trait::async_trait;
use qwenpaw_types::{QwenPawError, Result};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

// ===========================================================================
// 1. Error classification (`src/qwenpaw/providers/model_error_policy.py`)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModelErrorKind {
    Authentication,
    BadRequest,
    ContextOverflow,
    RequestBodyOverflow,
    ContentSafety,
    ModelNotFound,
    QuotaExceeded,
    RateLimited,
    Transient,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelErrorDecision {
    pub kind: ModelErrorKind,
    pub status_code: Option<u16>,
    pub retryable: bool,
    pub fallback_eligible: bool,
}

/// Classify a [`QwenPawError`] to decide whether same-model retry or cross-model
/// fallback is appropriate.
pub fn classify_model_error(err: &QwenPawError) -> ModelErrorDecision {
    let status = Some(err.http_status());
    let msg = err.to_string().to_lowercase();

    let kind = match err {
        QwenPawError::UnauthorizedModelAccess(_) | QwenPawError::Auth(_) => {
            ModelErrorKind::Authentication
        }
        QwenPawError::ModelNotFound(_) => ModelErrorKind::ModelNotFound,
        QwenPawError::ModelQuotaExceeded(_) => {
            if msg.contains("insufficient quota") || msg.contains("insufficient_quota") {
                ModelErrorKind::QuotaExceeded
            } else {
                ModelErrorKind::RateLimited
            }
        }
        QwenPawError::RateLimitExceeded(_) => ModelErrorKind::RateLimited,
        QwenPawError::ModelContextLengthExceeded(_) => ModelErrorKind::ContextOverflow,
        QwenPawError::ModelTimeout(_) | QwenPawError::ExternalService(_) => {
            ModelErrorKind::Transient
        }
        QwenPawError::ModelExecution(_) | QwenPawError::Provider(_) => {
            if msg.contains("model not found") {
                ModelErrorKind::ModelNotFound
            } else if msg.contains("request entity too large") || msg.contains("payload too large")
            {
                ModelErrorKind::RequestBodyOverflow
            } else if msg.contains("context length")
                || msg.contains("context_length")
                || msg.contains("maximum context")
                || msg.contains("too many tokens")
            {
                ModelErrorKind::ContextOverflow
            } else if msg.contains("content policy")
                || msg.contains("content_policy")
                || msg.contains("content safety")
                || msg.contains("moderation")
                || msg.contains("data_inspection_failed")
            {
                ModelErrorKind::ContentSafety
            } else if msg.contains("insufficient quota") || msg.contains("quota exceeded") {
                ModelErrorKind::QuotaExceeded
            } else if msg.contains("rate limit") || msg.contains("too many requests") {
                ModelErrorKind::RateLimited
            } else if msg.contains("400") || msg.contains("bad request") {
                ModelErrorKind::BadRequest
            } else {
                ModelErrorKind::Transient
            }
        }
        QwenPawError::Validation(_) | QwenPawError::ModelFormatter(_) | QwenPawError::Json(_) => {
            ModelErrorKind::BadRequest
        }
        _ => ModelErrorKind::Unknown,
    };

    let retryable = matches!(
        kind,
        ModelErrorKind::RateLimited | ModelErrorKind::Transient
    );
    let fallback_eligible = retryable
        || matches!(
            kind,
            ModelErrorKind::ModelNotFound | ModelErrorKind::QuotaExceeded
        );

    ModelErrorDecision {
        kind,
        status_code: status,
        retryable,
        fallback_eligible,
    }
}

pub fn is_retryable_same_model(err: &QwenPawError) -> bool {
    classify_model_error(err).retryable
}

pub fn is_fallback_eligible(err: &QwenPawError) -> bool {
    classify_model_error(err).fallback_eligible
}

// ===========================================================================
// 2. RetryChatModel (`src/qwenpaw/providers/retry_chat_model.py`)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_retries: u32,
    pub backoff_base: Duration,
    pub backoff_cap: Duration,
    pub max_jitter: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            backoff_base: Duration::from_secs(1),
            backoff_cap: Duration::from_secs(10),
            max_jitter: Duration::from_millis(250),
        }
    }
}

impl RetryPolicy {
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let factor = 1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX);
        let base_ms = self
            .backoff_base
            .as_millis()
            .saturating_mul(u128::from(factor));
        let capped_ms = base_ms.min(self.backoff_cap.as_millis());
        let jitter_ms = if self.max_jitter.as_millis() > 0 {
            let rand_bits = Uuid::new_v4().as_u128();
            rand_bits % (self.max_jitter.as_millis() + 1)
        } else {
            0
        };
        Duration::from_millis((capped_ms + jitter_ms) as u64)
    }
}

/// [`ChatModel`] decorator retrying transient and rate-limit failures with
/// exponential backoff and random jitter.
pub struct RetryChatModel {
    inner: Arc<dyn ChatModel>,
    policy: RetryPolicy,
}

impl RetryChatModel {
    pub fn new(inner: Arc<dyn ChatModel>, policy: RetryPolicy) -> Self {
        Self { inner, policy }
    }

    pub fn inner(&self) -> &Arc<dyn ChatModel> {
        &self.inner
    }
}

#[async_trait]
impl ChatModel for RetryChatModel {
    fn model_id(&self) -> &str {
        self.inner.model_id()
    }

    fn provider_id(&self) -> &str {
        self.inner.provider_id()
    }

    fn context_window(&self) -> u32 {
        self.inner.context_window()
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        let mut attempt = 0u32;
        loop {
            match self.inner.complete(req.clone()).await {
                Ok(resp) => return Ok(resp),
                Err(err) if attempt < self.policy.max_retries && is_retryable_same_model(&err) => {
                    let delay = self.policy.delay_for_attempt(attempt);
                    attempt += 1;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn stream(&self, req: ChatRequest) -> Result<ChatStream> {
        let mut attempt = 0u32;
        loop {
            match self.inner.stream(req.clone()).await {
                Ok(stream) => return Ok(stream),
                Err(err) if attempt < self.policy.max_retries && is_retryable_same_model(&err) => {
                    let delay = self.policy.delay_for_attempt(attempt);
                    attempt += 1;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }
}

// ===========================================================================
// 3. FallbackChatModel (`src/qwenpaw/providers/fallback_chat_model.py`)
// ===========================================================================

/// [`ChatModel`] decorator that fails over across an ordered chain of candidate models.
pub struct FallbackChatModel {
    models: Vec<Arc<dyn ChatModel>>,
}

impl FallbackChatModel {
    pub fn new(models: Vec<Arc<dyn ChatModel>>) -> Result<Self> {
        if models.is_empty() {
            return Err(QwenPawError::Config(
                "FallbackChatModel requires at least one candidate model".to_string(),
            ));
        }
        Ok(Self { models })
    }

    pub fn candidates(&self) -> &[Arc<dyn ChatModel>] {
        &self.models
    }
}

#[async_trait]
impl ChatModel for FallbackChatModel {
    fn model_id(&self) -> &str {
        self.models[0].model_id()
    }

    fn provider_id(&self) -> &str {
        self.models[0].provider_id()
    }

    fn context_window(&self) -> u32 {
        self.models[0].context_window()
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        let mut last_err: Option<QwenPawError> = None;
        for (idx, candidate) in self.models.iter().enumerate() {
            let mut candidate_req = req.clone();
            if idx > 0 {
                candidate_req.model = candidate.model_id().to_string();
            }
            match candidate.complete(candidate_req).await {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    let has_next = idx + 1 < self.models.len();
                    if has_next && is_fallback_eligible(&err) {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_err
            .unwrap_or_else(|| QwenPawError::Provider("No fallback model succeeded".to_string())))
    }

    async fn stream(&self, req: ChatRequest) -> Result<ChatStream> {
        let mut last_err: Option<QwenPawError> = None;
        for (idx, candidate) in self.models.iter().enumerate() {
            let mut candidate_req = req.clone();
            if idx > 0 {
                candidate_req.model = candidate.model_id().to_string();
            }
            match candidate.stream(candidate_req).await {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    let has_next = idx + 1 < self.models.len();
                    if has_next && is_fallback_eligible(&err) {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_err
            .unwrap_or_else(|| QwenPawError::Provider("No fallback model succeeded".to_string())))
    }
}

// ===========================================================================
// 4. RateLimitedChatModel (`src/qwenpaw/providers/rate_limiter.py`)
// ===========================================================================

#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    pub max_concurrent: usize,
    pub max_qpm: u32,
    pub default_pause: Duration,
    pub max_pause: Duration,
    pub acquire_timeout: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_concurrent: 10,
            max_qpm: 600,
            default_pause: Duration::from_secs(5),
            max_pause: Duration::from_secs(60),
            acquire_timeout: Duration::from_secs(300),
        }
    }
}

/// Shared concurrency semaphore + 60-second sliding-window QPM limiter + 429 cooldown.
pub struct ModelRateLimiter {
    semaphore: Arc<Semaphore>,
    max_qpm: usize,
    default_pause: Duration,
    max_pause: Duration,
    acquire_timeout: Duration,
    window: Mutex<VecDeque<Instant>>,
    pause_until: Mutex<Option<Instant>>,
}

impl ModelRateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(config.max_concurrent.max(1))),
            max_qpm: config.max_qpm as usize,
            default_pause: config.default_pause,
            max_pause: config.max_pause,
            acquire_timeout: config.acquire_timeout,
            window: Mutex::new(VecDeque::new()),
            pause_until: Mutex::new(None),
        }
    }

    pub async fn record_rate_limit(&self, retry_after: Option<Duration>) {
        let pause = retry_after
            .unwrap_or(self.default_pause)
            .min(self.max_pause);
        let target = Instant::now() + pause;
        let mut guard = self.pause_until.lock().await;
        if guard.is_none_or(|existing| target > existing) {
            *guard = Some(target);
        }
    }

    pub async fn clear_pause_if_older_than(&self, acquired_at: Instant) {
        let mut guard = self.pause_until.lock().await;
        if let Some(until) = *guard {
            if until <= acquired_at {
                *guard = None;
            }
        }
    }

    async fn acquire_inner(&self) -> Result<(tokio::sync::OwnedSemaphorePermit, Instant)> {
        let acquired_at = Instant::now();

        // 1. Wait out any active 429 cooldown.
        loop {
            let sleep_dur = {
                let guard = self.pause_until.lock().await;
                guard.and_then(|until| until.checked_duration_since(Instant::now()))
            };
            match sleep_dur {
                Some(dur) if !dur.is_zero() => tokio::time::sleep(dur).await,
                _ => break,
            }
        }

        // 2. Enforce 60-second sliding QPM window.
        if self.max_qpm > 0 {
            let window_span = Duration::from_secs(60);
            loop {
                let wait = {
                    let mut times = self.window.lock().await;
                    let now = Instant::now();
                    while let Some(&front) = times.front() {
                        if now.duration_since(front) >= window_span {
                            times.pop_front();
                        } else {
                            break;
                        }
                    }
                    if times.len() < self.max_qpm {
                        times.push_back(now);
                        None
                    } else {
                        let oldest = times[0];
                        Some(
                            window_span
                                .saturating_sub(now.duration_since(oldest))
                                .max(Duration::from_millis(5)),
                        )
                    }
                };
                match wait {
                    Some(dur) => tokio::time::sleep(dur).await,
                    None => break,
                }
            }
        }

        // 3. Acquire concurrency slot.
        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| QwenPawError::RateLimitExceeded("Rate limiter closed".to_string()))?;

        Ok((permit, acquired_at))
    }

    /// Acquire a permit subject to `acquire_timeout`.
    pub async fn acquire(&self) -> Result<(tokio::sync::OwnedSemaphorePermit, Instant)> {
        tokio::time::timeout(self.acquire_timeout, self.acquire_inner())
            .await
            .map_err(|_| {
                QwenPawError::RateLimitExceeded("Timed out waiting for LLM rate-limit slot".into())
            })?
    }
}

/// [`ChatModel`] decorator enforcing concurrency & QPM limits via [`ModelRateLimiter`].
pub struct RateLimitedChatModel {
    inner: Arc<dyn ChatModel>,
    limiter: Arc<ModelRateLimiter>,
}

impl RateLimitedChatModel {
    pub fn new(inner: Arc<dyn ChatModel>, limiter: Arc<ModelRateLimiter>) -> Self {
        Self { inner, limiter }
    }

    pub fn with_config(inner: Arc<dyn ChatModel>, config: RateLimitConfig) -> Self {
        Self::new(inner, Arc::new(ModelRateLimiter::new(config)))
    }
}

#[async_trait]
impl ChatModel for RateLimitedChatModel {
    fn model_id(&self) -> &str {
        self.inner.model_id()
    }

    fn provider_id(&self) -> &str {
        self.inner.provider_id()
    }

    fn context_window(&self) -> u32 {
        self.inner.context_window()
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        let (_permit, acquired_at) = self.limiter.acquire().await?;
        let res = self.inner.complete(req).await;
        match &res {
            Ok(_) => self.limiter.clear_pause_if_older_than(acquired_at).await,
            Err(QwenPawError::ModelQuotaExceeded(_)) | Err(QwenPawError::RateLimitExceeded(_)) => {
                self.limiter.record_rate_limit(None).await;
            }
            Err(_) => {}
        }
        res
    }

    async fn stream(&self, req: ChatRequest) -> Result<ChatStream> {
        let (permit, acquired_at) = self.limiter.acquire().await?;
        let res = self.inner.stream(req).await;
        match res {
            Ok(inner_stream) => {
                self.limiter.clear_pause_if_older_than(acquired_at).await;
                // Keep the semaphore permit alive for the full lifetime of the stream.
                let wrapped = futures_util::stream::unfold(
                    (inner_stream, permit),
                    |(mut stream, permit)| async move {
                        let item = futures_util::StreamExt::next(&mut stream).await?;
                        Some((item, (stream, permit)))
                    },
                );
                Ok(Box::pin(wrapped))
            }
            Err(err) => {
                if matches!(
                    err,
                    QwenPawError::ModelQuotaExceeded(_) | QwenPawError::RateLimitExceeded(_)
                ) {
                    self.limiter.record_rate_limit(None).await;
                }
                Err(err)
            }
        }
    }
}
