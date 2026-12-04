//! Owner-scoped browser execution kernel, `BrowserService` trait, and idle TTL watchdog.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use qwenpaw_types::{QwenPawError, Result};
use serde_json::{json, Value};
use tokio::sync::{oneshot, RwLock};
use uuid::Uuid;

use crate::cdp::CdpClient;
use crate::chrome_bridge::ChromeBridgeHub;
use crate::contracts::{
    ActionLevel, ActionResult, BrowserActionRequest, BrowserActionResponse, BrowserError,
    BrowserOwner, BrowserRuntimeConfig, Context, CurrentSurface, PageRef, SessionStatus, Variant,
};
use crate::screenshot::{DesktopScreenshotter, ScreenshotFormat};

/// Unified browser service interface consumed by `qwenpaw-tools` and `qwenpaw-http`.
#[async_trait]
pub trait BrowserService: Send + Sync {
    async fn execute(&self, owner: &BrowserOwner, action_json: Value) -> Result<Value>;
    async fn status(&self, owner: &BrowserOwner) -> Result<SessionStatus>;
    async fn reset_session(&self, owner: &BrowserOwner) -> Result<()>;
    async fn close_session(&self, owner: &BrowserOwner) -> Result<()>;
    async fn close_workspace(&self, workspace_id: &str) -> Result<()>;
    async fn discard_idle_workers(&self) -> Result<usize>;
}

struct ManagedSession {
    owner: BrowserOwner,
    variant: Variant,
    context: Context,
    identity: String,
    cdp_client: Option<Arc<CdpClient>>,
    cdp_session_id: Option<String>,
    pages: Vec<PageRef>,
    active_page_id: Option<String>,
    last_activity: Instant,
    pinned: bool,
    created_at: DateTime<Utc>,
}

impl ManagedSession {
    fn new(owner: BrowserOwner, config: &BrowserRuntimeConfig, chrome_connected: bool) -> Self {
        let variant = match config.backend.as_str() {
            "connect_cdp" | "managed_cdp" => Variant::Cdp,
            "launch" => Variant::Playwright,
            _ if config.cdp_url.as_deref().is_some_and(|u| !u.is_empty()) => Variant::Cdp,
            _ if chrome_connected => Variant::Chrome,
            _ => Variant::Cdp,
        };
        let identity = if config.identity == "auto" {
            if chrome_connected {
                "user".to_string()
            } else {
                "guest".to_string()
            }
        } else {
            config.identity.clone()
        };
        Self {
            owner,
            variant,
            context: Context::from_str_lossy(&config.context),
            identity,
            cdp_client: None,
            cdp_session_id: None,
            pages: Vec::new(),
            active_page_id: None,
            last_activity: Instant::now(),
            pinned: false,
            created_at: Utc::now(),
        }
    }

    fn is_connected(&self, chrome_connected: bool) -> bool {
        match self.variant {
            Variant::Chrome => chrome_connected,
            Variant::Cdp | Variant::Playwright => self
                .cdp_client
                .as_ref()
                .is_some_and(|client| client.is_connected()),
        }
    }

    fn to_status(&self, chrome_connected: bool) -> SessionStatus {
        SessionStatus {
            owner: self.owner.clone(),
            variant: self.variant,
            context: self.context,
            identity: self.identity.clone(),
            connected: self.is_connected(chrome_connected),
        }
    }

    fn current_surface(&self) -> Option<CurrentSurface> {
        let active_id = self.active_page_id.as_deref()?;
        let page = self.pages.iter().find(|p| p.id == active_id)?;
        Some(CurrentSurface {
            url: page.url.clone(),
            title: page.title.clone(),
            page_id: page.id.clone(),
            load_state: "complete".to_string(),
        })
    }
}

/// Handle returned by [`BrowserKernelManager::start_idle_watchdog`] to stop the
/// background idle-reaper task cleanly.
pub struct WatchdogHandle {
    stop_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl WatchdogHandle {
    /// Stop the idle watchdog task and wait for it to finish.
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for WatchdogHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Owner-scoped browser session lifecycle manager implementing [`BrowserService`].
#[derive(Clone)]
pub struct BrowserKernelManager {
    config: Arc<BrowserRuntimeConfig>,
    chrome_bridge: Arc<ChromeBridgeHub>,
    screenshotter: Arc<DesktopScreenshotter>,
    sessions: Arc<RwLock<HashMap<BrowserOwner, ManagedSession>>>,
}

impl std::fmt::Debug for BrowserKernelManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserKernelManager")
            .field("config", &self.config)
            .finish()
    }
}

impl Default for BrowserKernelManager {
    fn default() -> Self {
        Self::new(
            BrowserRuntimeConfig::default(),
            Arc::new(ChromeBridgeHub::new()),
        )
    }
}

impl BrowserKernelManager {
    pub fn new(config: BrowserRuntimeConfig, chrome_bridge: Arc<ChromeBridgeHub>) -> Self {
        Self {
            config: Arc::new(config),
            chrome_bridge,
            screenshotter: Arc::new(DesktopScreenshotter::new()),
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn with_screenshotter(mut self, screenshotter: Arc<DesktopScreenshotter>) -> Self {
        self.screenshotter = screenshotter;
        self
    }

    pub fn config(&self) -> &BrowserRuntimeConfig {
        &self.config
    }

    pub fn chrome_bridge(&self) -> &Arc<ChromeBridgeHub> {
        &self.chrome_bridge
    }

    /// Return the current number of active managed sessions.
    pub async fn active_session_count(&self) -> usize {
        self.sessions.read().await.len()
    }

    /// Attach a live [`CdpClient`] (and optional CDP target session ID) to an owner.
    pub async fn attach_cdp_client(
        &self,
        owner: &BrowserOwner,
        client: Arc<CdpClient>,
        cdp_session_id: Option<String>,
    ) -> Result<()> {
        validate_owner(owner)?;
        let chrome_connected = self.chrome_bridge.is_connected().await;
        let mut sessions = self.sessions.write().await;
        let entry = sessions
            .entry(owner.clone())
            .or_insert_with(|| ManagedSession::new(owner.clone(), &self.config, chrome_connected));
        entry.variant = Variant::Cdp;
        entry.cdp_client = Some(client);
        entry.cdp_session_id = cdp_session_id;
        entry.last_activity = Instant::now();
        Ok(())
    }

    /// Protect a browser session from idle eviction while a human owns its browser.
    pub async fn mark_handoff_pending(&self, owner: &BrowserOwner) -> Result<()> {
        validate_owner(owner)?;
        let chrome_connected = self.chrome_bridge.is_connected().await;
        let mut sessions = self.sessions.write().await;
        let entry = sessions
            .entry(owner.clone())
            .or_insert_with(|| ManagedSession::new(owner.clone(), &self.config, chrome_connected));
        entry.pinned = true;
        entry.last_activity = Instant::now();
        Ok(())
    }

    /// Remove handoff pin so a session can be reclaimed once idle.
    pub async fn unpin_session(&self, owner: &BrowserOwner) {
        let mut sessions = self.sessions.write().await;
        if let Some(session) = sessions.get_mut(owner) {
            session.pinned = false;
            session.last_activity = Instant::now();
        }
    }

    /// Spawn a background watchdog that periodically calls [`BrowserService::discard_idle_workers`].
    pub fn start_idle_watchdog(&self, interval: Duration) -> WatchdogHandle {
        let (stop_tx, mut stop_rx) = oneshot::channel();
        let manager = self.clone();
        let join = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    _ = ticker.tick() => {
                        let _ = manager.discard_idle_workers().await;
                    }
                }
            }
        });
        WatchdogHandle {
            stop_tx: Some(stop_tx),
            join: Some(join),
        }
    }

    /// Backdate a session's last-activity timestamp (useful for deterministic TTL tests).
    pub async fn set_last_activity_for_idle_check(&self, owner: &BrowserOwner, at: Instant) {
        let mut sessions = self.sessions.write().await;
        if let Some(session) = sessions.get_mut(owner) {
            session.last_activity = at;
        }
    }

    /// Return session creation timestamp if tracked.
    pub async fn session_created_at(&self, owner: &BrowserOwner) -> Option<DateTime<Utc>> {
        self.sessions.read().await.get(owner).map(|s| s.created_at)
    }

    async fn ensure_cdp_client(
        &self,
        owner: &BrowserOwner,
    ) -> Result<(Arc<CdpClient>, Option<String>)> {
        {
            let sessions = self.sessions.read().await;
            if let Some(s) = sessions.get(owner) {
                if let Some(client) = &s.cdp_client {
                    if client.is_connected() {
                        return Ok((Arc::clone(client), s.cdp_session_id.clone()));
                    }
                }
            }
        }
        let Some(url) = self
            .config
            .cdp_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(QwenPawError::from(BrowserError::fatal(
                "No connected CDP endpoint or Chrome extension bridge is available",
                "Set browser.cdp_url or connect the Chrome extension bridge",
            )));
        };
        let client = Arc::new(CdpClient::connect(url).await?);
        self.attach_cdp_client(owner, Arc::clone(&client), None)
            .await?;
        Ok((client, None))
    }

    async fn dispatch_action(
        &self,
        owner: &BrowserOwner,
        req: BrowserActionRequest,
    ) -> Result<BrowserActionResponse> {
        let action_name = req.action.trim().to_ascii_lowercase();
        let timeout = req.timeout_ms.map(Duration::from_millis);
        match action_name.as_str() {
            "status" => {
                let status = self.status(owner).await?;
                Ok(BrowserActionResponse {
                    ok: true,
                    action: req.action,
                    data: serde_json::to_value(&status)?,
                    result: None,
                    surface: self
                        .sessions
                        .read()
                        .await
                        .get(owner)
                        .and_then(|s| s.current_surface()),
                    error: None,
                })
            }
            "navigate" | "goto" => {
                let url = req
                    .params
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        QwenPawError::ExternalService(
                            "navigate action requires string 'url'".into(),
                        )
                    })?;
                if self.should_use_chrome_bridge(owner).await {
                    let tab_id = req
                        .params
                        .get("tab_id")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    let res = self
                        .chrome_bridge
                        .send_cdp(tab_id, "Page.navigate", json!({ "url": url }))
                        .await?;
                    self.record_page_url(owner, url).await;
                    return Ok(BrowserActionResponse {
                        ok: true,
                        action: req.action,
                        data: res,
                        result: Some(ActionResult {
                            level: ActionLevel::Dispatched,
                            evidence: format!("navigated chrome tab {tab_id} to {url}"),
                            pending_dialog: None,
                            pending_file_chooser: None,
                        }),
                        surface: self
                            .sessions
                            .read()
                            .await
                            .get(owner)
                            .and_then(|s| s.current_surface()),
                        error: None,
                    });
                }
                let (client, sid) = self.ensure_cdp_client(owner).await?;
                let nav = client.page_navigate(url, sid.as_deref()).await?;
                self.record_page_url(owner, url).await;
                Ok(BrowserActionResponse {
                    ok: nav.error_text.is_none(),
                    action: req.action,
                    data: serde_json::to_value(&nav)?,
                    result: Some(ActionResult {
                        level: ActionLevel::Dispatched,
                        evidence: format!("Page.navigate frameId={}", nav.frame_id),
                        pending_dialog: None,
                        pending_file_chooser: None,
                    }),
                    surface: self
                        .sessions
                        .read()
                        .await
                        .get(owner)
                        .and_then(|s| s.current_surface()),
                    error: nav.error_text,
                })
            }
            "evaluate" | "eval" => {
                let expr = req
                    .params
                    .get("expression")
                    .or_else(|| req.params.get("code"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        QwenPawError::ExternalService(
                            "evaluate action requires string 'expression'".into(),
                        )
                    })?;
                let await_promise = req
                    .params
                    .get("await_promise")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let return_by_value = req
                    .params
                    .get("return_by_value")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if self.should_use_chrome_bridge(owner).await {
                    let tab_id = req
                        .params
                        .get("tab_id")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    let res = self
                        .chrome_bridge
                        .send_cdp(
                            tab_id,
                            "Runtime.evaluate",
                            json!({
                                "expression": expr,
                                "awaitPromise": await_promise,
                                "returnByValue": return_by_value,
                            }),
                        )
                        .await?;
                    return Ok(BrowserActionResponse {
                        ok: true,
                        action: req.action,
                        data: res,
                        result: Some(ActionResult {
                            level: ActionLevel::Received,
                            evidence: "Runtime.evaluate via chrome bridge".to_string(),
                            pending_dialog: None,
                            pending_file_chooser: None,
                        }),
                        surface: None,
                        error: None,
                    });
                }
                let (client, sid) = self.ensure_cdp_client(owner).await?;
                let eval_res = client
                    .runtime_evaluate(expr, await_promise, return_by_value, sid.as_deref())
                    .await?;
                Ok(BrowserActionResponse {
                    ok: true,
                    action: req.action,
                    data: eval_res,
                    result: Some(ActionResult {
                        level: ActionLevel::Received,
                        evidence: "Runtime.evaluate completed".to_string(),
                        pending_dialog: None,
                        pending_file_chooser: None,
                    }),
                    surface: self
                        .sessions
                        .read()
                        .await
                        .get(owner)
                        .and_then(|s| s.current_surface()),
                    error: None,
                })
            }
            "screenshot" => {
                let format_str = req
                    .params
                    .get("format")
                    .and_then(Value::as_str)
                    .unwrap_or("png");
                let quality = req
                    .params
                    .get("quality")
                    .and_then(Value::as_u64)
                    .map(|q| q.min(100) as u8);
                let (client, sid) = self.ensure_cdp_client(owner).await?;
                let b64 = client
                    .capture_screenshot(format_str, quality, true, sid.as_deref())
                    .await?;
                let saved_path = if let Some(dest) = req.params.get("path").and_then(Value::as_str)
                {
                    let fmt = if format_str.eq_ignore_ascii_case("jpeg")
                        || format_str.eq_ignore_ascii_case("jpg")
                    {
                        ScreenshotFormat::Jpeg
                    } else {
                        ScreenshotFormat::Png
                    };
                    let base = req
                        .params
                        .get("base_dir")
                        .and_then(Value::as_str)
                        .map(PathBuf::from)
                        .unwrap_or_else(std::env::temp_dir);
                    let saved = self
                        .screenshotter
                        .save_base64_screenshot(&b64, Some(dest), &base, fmt)
                        .await?;
                    saved.path.map(|p| p.to_string_lossy().into_owned())
                } else {
                    None
                };
                Ok(BrowserActionResponse {
                    ok: true,
                    action: req.action,
                    data: json!({
                        "format": format_str,
                        "data_base64": b64,
                        "path": saved_path,
                    }),
                    result: Some(ActionResult {
                        level: ActionLevel::Received,
                        evidence: "Page.captureScreenshot completed".to_string(),
                        pending_dialog: None,
                        pending_file_chooser: None,
                    }),
                    surface: self
                        .sessions
                        .read()
                        .await
                        .get(owner)
                        .and_then(|s| s.current_surface()),
                    error: None,
                })
            }
            "snapshot" | "observe" => {
                let depth = req
                    .params
                    .get("depth")
                    .and_then(Value::as_u64)
                    .map(|d| d as u32);
                let (client, sid) = self.ensure_cdp_client(owner).await?;
                let obs = client.accessibility_snapshot(depth, sid.as_deref()).await?;
                Ok(BrowserActionResponse {
                    ok: true,
                    action: req.action,
                    data: serde_json::to_value(&obs)?,
                    result: Some(ActionResult {
                        level: ActionLevel::Received,
                        evidence: format!("captured {} accessibility nodes", obs.elements.len()),
                        pending_dialog: None,
                        pending_file_chooser: None,
                    }),
                    surface: self
                        .sessions
                        .read()
                        .await
                        .get(owner)
                        .and_then(|s| s.current_surface()),
                    error: None,
                })
            }
            "tabs" | "list_pages" => {
                if self.should_use_chrome_bridge(owner).await {
                    let tabs = self.chrome_bridge.discover_tabs().await?;
                    return Ok(BrowserActionResponse {
                        ok: true,
                        action: req.action,
                        data: Value::Array(tabs),
                        result: None,
                        surface: None,
                        error: None,
                    });
                }
                let (client, _) = self.ensure_cdp_client(owner).await?;
                let targets = client.target_list().await?;
                let active_id = self
                    .sessions
                    .read()
                    .await
                    .get(owner)
                    .and_then(|s| s.active_page_id.clone());
                let pages: Vec<PageRef> = targets
                    .into_iter()
                    .filter(|t| t.target_type == "page")
                    .map(|t| PageRef {
                        active: active_id.as_deref() == Some(t.target_id.as_str()) || t.attached,
                        id: t.target_id,
                        url: t.url,
                        title: t.title,
                    })
                    .collect();
                {
                    let mut sessions = self.sessions.write().await;
                    if let Some(s) = sessions.get_mut(owner) {
                        s.pages = pages.clone();
                    }
                }
                Ok(BrowserActionResponse {
                    ok: true,
                    action: req.action,
                    data: serde_json::to_value(&pages)?,
                    result: None,
                    surface: self
                        .sessions
                        .read()
                        .await
                        .get(owner)
                        .and_then(|s| s.current_surface()),
                    error: None,
                })
            }
            "new_page" => {
                let url = req
                    .params
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("about:blank");
                let (client, _) = self.ensure_cdp_client(owner).await?;
                let target_id = client.target_create(url).await?;
                let session_id = client.target_attach(&target_id).await?;
                {
                    let mut sessions = self.sessions.write().await;
                    if let Some(s) = sessions.get_mut(owner) {
                        for p in &mut s.pages {
                            p.active = false;
                        }
                        s.pages.push(PageRef {
                            id: target_id.clone(),
                            url: url.to_string(),
                            title: String::new(),
                            active: true,
                        });
                        s.active_page_id = Some(target_id.clone());
                        s.cdp_session_id = Some(session_id.clone());
                    }
                }
                Ok(BrowserActionResponse {
                    ok: true,
                    action: req.action,
                    data: json!({ "target_id": target_id, "session_id": session_id }),
                    result: Some(ActionResult {
                        level: ActionLevel::Dispatched,
                        evidence: format!("created target {target_id}"),
                        pending_dialog: None,
                        pending_file_chooser: None,
                    }),
                    surface: self
                        .sessions
                        .read()
                        .await
                        .get(owner)
                        .and_then(|s| s.current_surface()),
                    error: None,
                })
            }
            "close_page" => {
                let target_id = req
                    .params
                    .get("target_id")
                    .or_else(|| req.params.get("page_id"))
                    .and_then(Value::as_str)
                    .or(req.page_id.as_deref())
                    .ok_or_else(|| {
                        QwenPawError::ExternalService("close_page requires 'target_id'".into())
                    })?;
                let (client, _) = self.ensure_cdp_client(owner).await?;
                let closed = client.target_close(target_id).await?;
                {
                    let mut sessions = self.sessions.write().await;
                    if let Some(s) = sessions.get_mut(owner) {
                        s.pages.retain(|p| p.id != target_id);
                        if s.active_page_id.as_deref() == Some(target_id) {
                            s.active_page_id = s.pages.first().map(|p| p.id.clone());
                        }
                    }
                }
                Ok(BrowserActionResponse {
                    ok: closed,
                    action: req.action,
                    data: json!({ "target_id": target_id, "closed": closed }),
                    result: None,
                    surface: None,
                    error: None,
                })
            }
            "cdp" => {
                let method = req
                    .params
                    .get("method")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        QwenPawError::ExternalService("cdp action requires 'method'".into())
                    })?;
                let params = req
                    .params
                    .get("params")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let (client, sid) = self.ensure_cdp_client(owner).await?;
                let result = client.send(method, params, sid.as_deref(), timeout).await?;
                Ok(BrowserActionResponse {
                    ok: true,
                    action: req.action,
                    data: result,
                    result: Some(ActionResult {
                        level: ActionLevel::Received,
                        evidence: format!("CDP {method}"),
                        pending_dialog: None,
                        pending_file_chooser: None,
                    }),
                    surface: None,
                    error: None,
                })
            }
            other => Err(QwenPawError::ExternalService(format!(
                "unsupported browser action '{other}'"
            ))),
        }
    }

    async fn should_use_chrome_bridge(&self, owner: &BrowserOwner) -> bool {
        let sessions = self.sessions.read().await;
        if let Some(s) = sessions.get(owner) {
            if s.cdp_client.as_ref().is_some_and(|c| c.is_connected()) {
                return false;
            }
        }
        self.chrome_bridge.is_connected().await
    }

    async fn record_page_url(&self, owner: &BrowserOwner, url: &str) {
        let mut sessions = self.sessions.write().await;
        if let Some(s) = sessions.get_mut(owner) {
            if let Some(active_id) = s.active_page_id.clone() {
                if let Some(page) = s.pages.iter_mut().find(|p| p.id == active_id) {
                    page.url = url.to_string();
                    return;
                }
            }
            let page_id = Uuid::new_v4().simple().to_string();
            s.pages.push(PageRef {
                id: page_id.clone(),
                url: url.to_string(),
                title: String::new(),
                active: true,
            });
            s.active_page_id = Some(page_id);
        }
    }
}

#[async_trait]
impl BrowserService for BrowserKernelManager {
    async fn execute(&self, owner: &BrowserOwner, action_json: Value) -> Result<Value> {
        validate_owner(owner)?;
        let _ = self.discard_idle_workers().await;

        let chrome_connected = self.chrome_bridge.is_connected().await;
        {
            let mut sessions = self.sessions.write().await;
            let entry = sessions.entry(owner.clone()).or_insert_with(|| {
                ManagedSession::new(owner.clone(), &self.config, chrome_connected)
            });
            entry.last_activity = Instant::now();
        }

        let req: BrowserActionRequest = serde_json::from_value(action_json)?;
        let response = self.dispatch_action(owner, req).await?;
        {
            let mut sessions = self.sessions.write().await;
            if let Some(s) = sessions.get_mut(owner) {
                s.last_activity = Instant::now();
            }
        }
        Ok(serde_json::to_value(&response)?)
    }

    async fn status(&self, owner: &BrowserOwner) -> Result<SessionStatus> {
        validate_owner(owner)?;
        let chrome_connected = self.chrome_bridge.is_connected().await;
        let sessions = self.sessions.read().await;
        if let Some(session) = sessions.get(owner) {
            Ok(session.to_status(chrome_connected))
        } else {
            let ephemeral = ManagedSession::new(owner.clone(), &self.config, chrome_connected);
            Ok(ephemeral.to_status(chrome_connected))
        }
    }

    async fn reset_session(&self, owner: &BrowserOwner) -> Result<()> {
        validate_owner(owner)?;
        let old = self.sessions.write().await.remove(owner);
        if let Some(session) = old {
            if let Some(client) = session.cdp_client {
                client.close().await;
            }
        }
        Ok(())
    }

    async fn close_session(&self, owner: &BrowserOwner) -> Result<()> {
        self.reset_session(owner).await
    }

    async fn close_workspace(&self, workspace_id: &str) -> Result<()> {
        if workspace_id.trim().is_empty() {
            return Err(QwenPawError::ExternalService(
                "workspace_id must not be empty".into(),
            ));
        }
        let removed: Vec<ManagedSession> = {
            let mut sessions = self.sessions.write().await;
            let keys: Vec<BrowserOwner> = sessions
                .keys()
                .filter(|owner| owner.workspace_id == workspace_id)
                .cloned()
                .collect();
            keys.into_iter()
                .filter_map(|k| sessions.remove(&k))
                .collect()
        };
        for session in removed {
            if let Some(client) = session.cdp_client {
                client.close().await;
            }
        }
        Ok(())
    }

    async fn discard_idle_workers(&self) -> Result<usize> {
        let ttl = Duration::from_secs_f64(self.config.idle_ttl_seconds.max(0.0));
        let now = Instant::now();
        let expired: Vec<ManagedSession> = {
            let mut sessions = self.sessions.write().await;
            let keys: Vec<BrowserOwner> = sessions
                .iter()
                .filter(|(_, s)| !s.pinned && now.saturating_duration_since(s.last_activity) >= ttl)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| sessions.remove(&k))
                .collect()
        };
        let count = expired.len();
        for session in expired {
            if let Some(client) = session.cdp_client {
                client.close().await;
            }
        }
        Ok(count)
    }
}

fn validate_owner(owner: &BrowserOwner) -> Result<()> {
    if !owner.is_valid() {
        return Err(QwenPawError::ExternalService(
            "BrowserOwner requires non-empty workspace_id and session_id".into(),
        ));
    }
    Ok(())
}
