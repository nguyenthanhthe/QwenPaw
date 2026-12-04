//! Runtime provisioners (`LocalProvisioner` and pure-HTTP `DockerProvisioner`).
//!
//! Strictly EscapeScan-safe: communicates with Docker Engine directly over HTTP
//! or Unix domain sockets (`tokio::net::UnixStream`), never shelling out to `docker`.

#![forbid(unsafe_code)]

use crate::control::{HubRuntime, RuntimeStartPolicy, RuntimeState};
use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::http::trust_env_for_url;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeProvisionerAvailability {
    pub available: bool,
    pub reason: Option<String>,
}

/// Logical runtime deployment request independent of provisioner backend.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeSpec {
    pub runtime_id: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

/// Lifecycle contract for provisioning and controlling QwenPaw runtimes.
#[async_trait]
pub trait RuntimeProvisioner: Send + Sync {
    fn name(&self) -> &str;
    fn security_level(&self) -> &str;
    async fn preflight(&self) -> RuntimeProvisionerAvailability;
    async fn provision(&self, spec: &RuntimeSpec) -> Result<HubRuntime>;
    async fn start(&self, runtime: &HubRuntime) -> Result<HubRuntime>;
    async fn stop(&self, runtime: &HubRuntime) -> Result<HubRuntime>;
    async fn destroy(&self, runtime: &HubRuntime) -> Result<()>;
    async fn status(&self, runtime: &HubRuntime) -> Result<HubRuntime>;
    async fn logs(&self, runtime: &HubRuntime, tail: usize) -> Result<String>;
}

// ===========================================================================
// 1. LocalProvisioner (pure filesystem + in-process lifecycle management)
// ===========================================================================

/// Local directory-isolated provisioner (zero subprocess spawns).
pub struct LocalProvisioner {
    root_dir: PathBuf,
    states: Mutex<HashMap<String, RuntimeState>>,
}

impl LocalProvisioner {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            states: Mutex::new(HashMap::new()),
        }
    }

    fn runtime_root(&self, runtime_id: &str) -> PathBuf {
        self.root_dir.join(runtime_id)
    }
}

#[async_trait]
impl RuntimeProvisioner for LocalProvisioner {
    fn name(&self) -> &str {
        "local"
    }

    fn security_level(&self) -> &str {
        "local_workspace"
    }

    async fn preflight(&self) -> RuntimeProvisionerAvailability {
        match fs::create_dir_all(&self.root_dir) {
            Ok(()) => RuntimeProvisionerAvailability {
                available: true,
                reason: None,
            },
            Err(e) => RuntimeProvisionerAvailability {
                available: false,
                reason: Some(format!("Cannot prepare local root_dir: {e}")),
            },
        }
    }

    async fn provision(&self, spec: &RuntimeSpec) -> Result<HubRuntime> {
        let base = self.runtime_root(&spec.runtime_id);
        let working_dir = base.join("working");
        let secret_dir = base.join("secret");
        let backup_dir = base.join("backups");
        let log_file = base.join("runtime.log");
        fs::create_dir_all(&working_dir)?;
        fs::create_dir_all(&secret_dir)?;
        fs::create_dir_all(&backup_dir)?;
        if !log_file.exists() {
            fs::write(
                &log_file,
                format!("[{}] provisioned\n", Utc::now().to_rfc3339()),
            )?;
        }
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(spec.runtime_id.clone(), RuntimeState::Created);
        let now = Utc::now().to_rfc3339();
        Ok(HubRuntime {
            runtime_id: spec.runtime_id.clone(),
            tenant_id: spec.tenant_id.clone(),
            owner_user_id: spec.owner_user_id.clone(),
            provisioner: self.name().to_string(),
            host: spec.host.clone().unwrap_or_else(|| "127.0.0.1".to_string()),
            port: spec.port.unwrap_or(8088),
            state: RuntimeState::Created,
            desired_state: RuntimeState::Created,
            start_policy: RuntimeStartPolicy::OwnerAllowed,
            runtime_type: "qwenpaw".to_string(),
            working_dir: working_dir.display().to_string(),
            secret_dir: secret_dir.display().to_string(),
            backup_dir: backup_dir.display().to_string(),
            log_file: log_file.display().to_string(),
            pid: None,
            revision: 1,
            created_at: now.clone(),
            updated_at: now.clone(),
            observed_at: now,
            last_error: None,
            metadata: spec.metadata.clone(),
        })
    }

    async fn start(&self, runtime: &HubRuntime) -> Result<HubRuntime> {
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(runtime.runtime_id.clone(), RuntimeState::Running);
        let log_path = PathBuf::from(&runtime.log_file);
        if let Some(parent) = log_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut existing = fs::read_to_string(&log_path).unwrap_or_default();
        existing.push_str(&format!("[{}] started\n", Utc::now().to_rfc3339()));
        let _ = fs::write(&log_path, existing);
        let mut updated = runtime.clone();
        let now = Utc::now().to_rfc3339();
        updated.state = RuntimeState::Running;
        updated.desired_state = RuntimeState::Running;
        updated.updated_at = now.clone();
        updated.observed_at = now;
        Ok(updated)
    }

    async fn stop(&self, runtime: &HubRuntime) -> Result<HubRuntime> {
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(runtime.runtime_id.clone(), RuntimeState::Stopped);
        let mut updated = runtime.clone();
        let now = Utc::now().to_rfc3339();
        updated.state = RuntimeState::Stopped;
        updated.desired_state = RuntimeState::Stopped;
        updated.updated_at = now.clone();
        updated.observed_at = now;
        Ok(updated)
    }

    async fn destroy(&self, runtime: &HubRuntime) -> Result<()> {
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&runtime.runtime_id);
        let base = self.runtime_root(&runtime.runtime_id);
        if base.exists() {
            fs::remove_dir_all(&base)?;
        }
        Ok(())
    }

    async fn status(&self, runtime: &HubRuntime) -> Result<HubRuntime> {
        let observed = self
            .states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&runtime.runtime_id)
            .copied()
            .unwrap_or(runtime.state);
        let mut updated = runtime.clone();
        updated.state = observed;
        updated.observed_at = Utc::now().to_rfc3339();
        Ok(updated)
    }

    async fn logs(&self, runtime: &HubRuntime, tail: usize) -> Result<String> {
        let raw = fs::read_to_string(&runtime.log_file).unwrap_or_default();
        if tail == 0 {
            return Ok(raw);
        }
        let lines: Vec<&str> = raw.lines().collect();
        let start = lines.len().saturating_sub(tail);
        Ok(lines[start..].join("\n"))
    }
}

// ===========================================================================
// 2. DockerProvisioner (pure HTTP / Unix socket Docker Engine API client)
// ===========================================================================

/// Raw response returned by a Docker Engine API call.
#[derive(Debug, Clone)]
pub struct DockerApiResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Transport abstraction allowing `DockerProvisioner` to speak over TCP HTTP,
/// Unix domain sockets, or custom test doubles with zero CLI spawns.
#[async_trait]
pub trait DockerEngineTransport: Send + Sync {
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<DockerApiResponse>;
}

/// HTTP/TCP transport targeting a Docker Engine endpoint (`http://127.0.0.1:2375`).
pub struct HttpDockerTransport {
    base_url: String,
    client: Client,
}

impl HttpDockerTransport {
    pub fn new(base_url: impl Into<String>) -> Result<Self> {
        let base_url = base_url.into();
        let mut builder = Client::builder().timeout(Duration::from_secs(30));
        if !trust_env_for_url(&base_url).unwrap_or(true) {
            builder = builder.no_proxy();
        }
        let client = builder
            .build()
            .map_err(|e| QwenPawError::ExternalService(format!("Docker HTTP client error: {e}")))?;
        Ok(Self { base_url, client })
    }
}

#[async_trait]
impl DockerEngineTransport for HttpDockerTransport {
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<DockerApiResponse> {
        let url = format!(
            "{}/{}",
            self.base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        );
        let http_method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| QwenPawError::Validation(format!("Invalid HTTP method: {e}")))?;
        let mut req = self.client.request(http_method, &url);
        if let Some(payload) = body {
            req = req.json(payload);
        }
        let resp = req.send().await.map_err(|e| {
            QwenPawError::ExternalService(format!(
                "Docker Engine request {method} {url} failed: {e}"
            ))
        })?;
        let status = resp.status().as_u16();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| QwenPawError::ExternalService(format!("Docker body read failed: {e}")))?;
        Ok(DockerApiResponse {
            status,
            body: bytes.to_vec(),
        })
    }
}

/// Pure-Rust Unix domain socket HTTP/1.1 client for `/var/run/docker.sock` (zero subprocesses).
#[cfg(unix)]
pub struct UnixSocketDockerTransport {
    socket_path: PathBuf,
}

#[cfg(unix)]
impl UnixSocketDockerTransport {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }
}

#[cfg(unix)]
#[async_trait]
impl DockerEngineTransport for UnixSocketDockerTransport {
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<DockerApiResponse> {
        let mut stream = tokio::net::UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| {
                QwenPawError::ExternalService(format!(
                    "Failed to connect to Docker socket {}: {e}",
                    self.socket_path.display()
                ))
            })?;
        let payload = body
            .map(serde_json::to_vec)
            .transpose()?
            .unwrap_or_default();
        let path_norm = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let mut req =
            format!("{method} {path_norm} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
        if !payload.is_empty() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            ));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;
        if !payload.is_empty() {
            stream.write_all(&payload).await?;
        }
        stream.flush().await?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(QwenPawError::ExternalService(
                "Malformed HTTP response from Docker socket".to_string(),
            ));
        };
        let headers = String::from_utf8_lossy(&raw[..split]);
        let status = headers
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(500);
        let raw_body = &raw[split + 4..];
        let is_chunked = headers
            .to_lowercase()
            .contains("transfer-encoding: chunked");
        let body = if is_chunked {
            decode_http_chunked(raw_body)
        } else {
            raw_body.to_vec()
        };
        Ok(DockerApiResponse { status, body })
    }
}

#[cfg(unix)]
fn decode_http_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let size_str = String::from_utf8_lossy(&input[..pos]);
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        input = &input[pos + 2..];
        if size == 0 || input.len() < size {
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    out
}

/// Strip Docker Engine's 8-byte multiplexed stdout/stderr frame headers when present.
pub fn decode_docker_log_stream(raw: &[u8]) -> String {
    let mut i = 0;
    let mut decoded = Vec::new();
    let mut framed = false;
    while i + 8 <= raw.len() {
        let stream_type = raw[i];
        if matches!(stream_type, 1 | 2) && raw[i + 1] == 0 && raw[i + 2] == 0 && raw[i + 3] == 0 {
            let len = u32::from_be_bytes([raw[i + 4], raw[i + 5], raw[i + 6], raw[i + 7]]) as usize;
            if i + 8 + len <= raw.len() {
                framed = true;
                decoded.extend_from_slice(&raw[i + 8..i + 8 + len]);
                i += 8 + len;
                continue;
            }
        }
        break;
    }
    if framed {
        String::from_utf8_lossy(&decoded).into_owned()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

/// Pure-HTTP Docker Engine runtime provisioner (zero `docker` CLI spawns).
pub struct DockerProvisioner {
    transport: Arc<dyn DockerEngineTransport>,
    default_image: String,
    root_dir: PathBuf,
}

impl DockerProvisioner {
    pub fn new(
        transport: Arc<dyn DockerEngineTransport>,
        default_image: impl Into<String>,
        root_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            transport,
            default_image: default_image.into(),
            root_dir: root_dir.into(),
        }
    }

    pub fn from_http(
        base_url: impl Into<String>,
        default_image: impl Into<String>,
        root_dir: impl Into<PathBuf>,
    ) -> Result<Self> {
        let transport = Arc::new(HttpDockerTransport::new(base_url)?);
        Ok(Self::new(transport, default_image, root_dir))
    }

    fn container_id(runtime: &HubRuntime) -> String {
        runtime
            .metadata
            .get("container_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("qwenpaw-{}", runtime.runtime_id))
    }
}

#[async_trait]
impl RuntimeProvisioner for DockerProvisioner {
    fn name(&self) -> &str {
        "docker"
    }

    fn security_level(&self) -> &str {
        "container_isolated"
    }

    async fn preflight(&self) -> RuntimeProvisionerAvailability {
        match self.transport.request("GET", "/_ping", None).await {
            Ok(resp) if (200..300).contains(&resp.status) => RuntimeProvisionerAvailability {
                available: true,
                reason: None,
            },
            Ok(resp) => RuntimeProvisionerAvailability {
                available: false,
                reason: Some(format!("Docker Engine ping returned HTTP {}", resp.status)),
            },
            Err(e) => RuntimeProvisionerAvailability {
                available: false,
                reason: Some(e.to_string()),
            },
        }
    }

    async fn provision(&self, spec: &RuntimeSpec) -> Result<HubRuntime> {
        let image = spec
            .image
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.default_image);
        let container_name = format!("qwenpaw-{}", spec.runtime_id);
        let env_list: Vec<String> = spec.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let host_port = spec.port.unwrap_or(8088);
        let body = json!({
            "Image": image,
            "Env": env_list,
            "Labels": {
                "qwenpaw.runtime_id": spec.runtime_id,
                "qwenpaw.tenant_id": spec.tenant_id,
                "qwenpaw.owner_user_id": spec.owner_user_id,
            },
            "ExposedPorts": {"8088/tcp": {}},
            "HostConfig": {
                "PortBindings": {
                    "8088/tcp": [{"HostIp": "127.0.0.1", "HostPort": host_port.to_string()}]
                }
            }
        });
        let resp = self
            .transport
            .request(
                "POST",
                &format!("/containers/create?name={container_name}"),
                Some(&body),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(QwenPawError::ExternalService(format!(
                "Docker create container failed (HTTP {}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )));
        }
        let parsed: Value = serde_json::from_slice(&resp.body)?;
        let cid = parsed
            .get("Id")
            .and_then(Value::as_str)
            .unwrap_or(&container_name)
            .to_string();

        let base = self.root_dir.join(&spec.runtime_id);
        let mut metadata = spec.metadata.clone();
        metadata.insert("container_id".to_string(), Value::String(cid));
        metadata.insert("image".to_string(), Value::String(image.to_string()));
        let now = Utc::now().to_rfc3339();
        Ok(HubRuntime {
            runtime_id: spec.runtime_id.clone(),
            tenant_id: spec.tenant_id.clone(),
            owner_user_id: spec.owner_user_id.clone(),
            provisioner: self.name().to_string(),
            host: spec.host.clone().unwrap_or_else(|| "127.0.0.1".to_string()),
            port: host_port,
            state: RuntimeState::Created,
            desired_state: RuntimeState::Created,
            start_policy: RuntimeStartPolicy::OwnerAllowed,
            runtime_type: "qwenpaw".to_string(),
            working_dir: base.join("working").display().to_string(),
            secret_dir: base.join("secret").display().to_string(),
            backup_dir: base.join("backups").display().to_string(),
            log_file: base.join("runtime.log").display().to_string(),
            pid: None,
            revision: 1,
            created_at: now.clone(),
            updated_at: now.clone(),
            observed_at: now,
            last_error: None,
            metadata,
        })
    }

    async fn start(&self, runtime: &HubRuntime) -> Result<HubRuntime> {
        let cid = Self::container_id(runtime);
        let resp = self
            .transport
            .request("POST", &format!("/containers/{cid}/start"), None)
            .await?;
        if !(200..300).contains(&resp.status) && resp.status != 304 {
            return Err(QwenPawError::ExternalService(format!(
                "Docker start failed (HTTP {}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )));
        }
        let mut updated = runtime.clone();
        let now = Utc::now().to_rfc3339();
        updated.state = RuntimeState::Running;
        updated.desired_state = RuntimeState::Running;
        updated.updated_at = now.clone();
        updated.observed_at = now;
        Ok(updated)
    }

    async fn stop(&self, runtime: &HubRuntime) -> Result<HubRuntime> {
        let cid = Self::container_id(runtime);
        let resp = self
            .transport
            .request("POST", &format!("/containers/{cid}/stop?t=10"), None)
            .await?;
        if !(200..300).contains(&resp.status) && resp.status != 304 {
            return Err(QwenPawError::ExternalService(format!(
                "Docker stop failed (HTTP {}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )));
        }
        let mut updated = runtime.clone();
        let now = Utc::now().to_rfc3339();
        updated.state = RuntimeState::Stopped;
        updated.desired_state = RuntimeState::Stopped;
        updated.updated_at = now.clone();
        updated.observed_at = now;
        Ok(updated)
    }

    async fn destroy(&self, runtime: &HubRuntime) -> Result<()> {
        let cid = Self::container_id(runtime);
        let resp = self
            .transport
            .request("DELETE", &format!("/containers/{cid}?force=true"), None)
            .await?;
        if !(200..300).contains(&resp.status) && resp.status != 404 {
            return Err(QwenPawError::ExternalService(format!(
                "Docker remove failed (HTTP {}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )));
        }
        Ok(())
    }

    async fn status(&self, runtime: &HubRuntime) -> Result<HubRuntime> {
        let cid = Self::container_id(runtime);
        let resp = self
            .transport
            .request("GET", &format!("/containers/{cid}/json"), None)
            .await?;
        if resp.status == 404 {
            let mut updated = runtime.clone();
            updated.state = RuntimeState::Stopped;
            updated.observed_at = Utc::now().to_rfc3339();
            return Ok(updated);
        }
        if !(200..300).contains(&resp.status) {
            return Err(QwenPawError::ExternalService(format!(
                "Docker inspect failed (HTTP {})",
                resp.status
            )));
        }
        let parsed: Value = serde_json::from_slice(&resp.body)?;
        let status_str = parsed
            .get("State")
            .and_then(|s| s.get("Status"))
            .and_then(Value::as_str)
            .unwrap_or("created");
        let mapped = match status_str {
            "running" => RuntimeState::Running,
            "restarting" => RuntimeState::Starting,
            "exited" | "paused" => RuntimeState::Stopped,
            "dead" => RuntimeState::Failed,
            _ => RuntimeState::Created,
        };
        let mut updated = runtime.clone();
        updated.state = mapped;
        updated.pid = parsed
            .get("State")
            .and_then(|s| s.get("Pid"))
            .and_then(Value::as_u64)
            .filter(|&p| p > 0)
            .map(|p| p as u32);
        updated.observed_at = Utc::now().to_rfc3339();
        Ok(updated)
    }

    async fn logs(&self, runtime: &HubRuntime, tail: usize) -> Result<String> {
        let cid = Self::container_id(runtime);
        let tail_arg = if tail == 0 {
            "all".to_string()
        } else {
            tail.to_string()
        };
        let resp = self
            .transport
            .request(
                "GET",
                &format!("/containers/{cid}/logs?stdout=true&stderr=true&tail={tail_arg}"),
                None,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(QwenPawError::ExternalService(format!(
                "Docker logs failed (HTTP {})",
                resp.status
            )));
        }
        Ok(decode_docker_log_stream(&resp.body))
    }
}
