//! Public tunnel lifecycle abstractions (`TunnelManager`, `TunnelDriver`).
//!
//! Mirrors `src/qwenpaw/tunnel/cloudflare.py` without spawning subprocesses in
//! library code (concrete drivers can be injected at the application edge).

#![forbid(unsafe_code)]

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelKind {
    #[default]
    CloudflareQuick,
    ReverseWs,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    #[default]
    Stopped,
    Starting,
    Running,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelConfig {
    #[serde(default)]
    pub kind: TunnelKind,
    pub local_port: u16,
    #[serde(default)]
    pub custom_public_url: Option<String>,
    #[serde(default = "default_tunnel_timeout")]
    pub timeout_secs: u64,
}

fn default_tunnel_timeout() -> u64 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelInfo {
    pub public_url: String,
    pub public_wss_url: String,
    pub started_at: DateTime<Utc>,
    pub local_port: u16,
    pub kind: TunnelKind,
}

impl TunnelInfo {
    pub fn from_public_url(
        public_url: impl Into<String>,
        local_port: u16,
        kind: TunnelKind,
    ) -> Self {
        let public_url = public_url.into();
        let public_wss_url = if let Some(rest) = public_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = public_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            public_url.clone()
        };
        Self {
            public_url,
            public_wss_url,
            started_at: Utc::now(),
            local_port,
            kind,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub state: TunnelState,
    pub info: Option<TunnelInfo>,
    pub last_error: Option<String>,
}

/// Extract a `https://<slug>.trycloudflare.com` URL from cloudflared output.
pub fn extract_trycloudflare_url(text: &str) -> Option<String> {
    const PREFIX: &str = "https://";
    const SUFFIX: &str = ".trycloudflare.com";
    let mut offset = 0;
    while let Some(rel) = text[offset..].find(PREFIX) {
        let start = offset + rel;
        let host_start = start + PREFIX.len();
        let rest = &text[host_start..];
        let slug_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .count();
        if slug_len > 0 && rest[slug_len..].starts_with(SUFFIX) {
            let end = host_start + slug_len + SUFFIX.len();
            return Some(text[start..end].to_string());
        }
        offset = host_start;
    }
    None
}

#[async_trait]
pub trait TunnelDriver: Send + Sync {
    async fn start(&self, config: &TunnelConfig) -> Result<TunnelInfo>;
    async fn stop(&self) -> Result<()>;
    async fn health_check(&self) -> bool;
}

/// Static/reverse-proxy tunnel driver returning a configured public URL.
pub struct StaticTunnelDriver {
    running: Mutex<bool>,
}

impl StaticTunnelDriver {
    pub fn new() -> Self {
        Self {
            running: Mutex::new(false),
        }
    }
}

impl Default for StaticTunnelDriver {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl TunnelDriver for StaticTunnelDriver {
    async fn start(&self, config: &TunnelConfig) -> Result<TunnelInfo> {
        let url = config
            .custom_public_url
            .clone()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| {
                QwenPawError::Config("StaticTunnelDriver requires custom_public_url".to_string())
            })?;
        *self.running.lock().unwrap_or_else(|e| e.into_inner()) = true;
        Ok(TunnelInfo::from_public_url(
            url,
            config.local_port,
            config.kind,
        ))
    }

    async fn stop(&self) -> Result<()> {
        *self.running.lock().unwrap_or_else(|e| e.into_inner()) = false;
        Ok(())
    }

    async fn health_check(&self) -> bool {
        *self.running.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Lifecycle manager coordinating one active [`TunnelDriver`].
pub struct TunnelManager {
    driver: Arc<dyn TunnelDriver>,
    status: Mutex<TunnelStatus>,
}

impl TunnelManager {
    pub fn new(driver: Arc<dyn TunnelDriver>) -> Self {
        Self {
            driver,
            status: Mutex::new(TunnelStatus::default()),
        }
    }

    pub async fn start(&self, config: &TunnelConfig) -> Result<TunnelInfo> {
        {
            let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
            st.state = TunnelState::Starting;
            st.last_error = None;
        }
        match self.driver.start(config).await {
            Ok(info) => {
                let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
                st.state = TunnelState::Running;
                st.info = Some(info.clone());
                st.last_error = None;
                Ok(info)
            }
            Err(err) => {
                let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
                st.state = TunnelState::Error;
                st.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    pub async fn stop(&self) -> Result<()> {
        self.driver.stop().await?;
        let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
        st.state = TunnelState::Stopped;
        st.info = None;
        st.last_error = None;
        Ok(())
    }

    pub fn status(&self) -> TunnelStatus {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn public_url(&self) -> Option<String> {
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .info
            .as_ref()
            .map(|i| i.public_url.clone())
    }

    pub async fn health_check(&self) -> bool {
        self.driver.health_check().await
    }
}
