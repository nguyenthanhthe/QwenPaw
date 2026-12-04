//! Pure-Rust RFC 3261 SIP/SDP signaling & RTP codec negotiation adapter.
//!
//! Mirrors `plugins/channel/sip/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::schemas::ContentBlock;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::RwLock;

use crate::base::{
    build_agent_request, extract_reply_text_from_events, Channel, ChannelDescriptor, ChannelHealth,
    ChannelRenderer, ChannelStatus, ChannelTarget, ProcessHandler, WebhookRequest, WebhookResponse,
};

/// Configuration for [`SipChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SipConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_sip_domain")]
    pub sip_domain: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_local_ip")]
    pub local_ip: String,
    #[serde(default = "default_rtp_port")]
    pub rtp_port: u16,
    #[serde(default = "default_livekit_url")]
    pub livekit_url: String,
}

fn default_sip_domain() -> String {
    "sip.local".to_string()
}
fn default_local_ip() -> String {
    "127.0.0.1".to_string()
}
fn default_rtp_port() -> u16 {
    10_000
}
fn default_livekit_url() -> String {
    String::new()
}

impl Default for SipConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sip_domain: default_sip_domain(),
            username: String::new(),
            password: String::new(),
            local_ip: default_local_ip(),
            rtp_port: default_rtp_port(),
            livekit_url: default_livekit_url(),
        }
    }
}

/// Parsed RFC 3261 SIP request or response message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SipMessage {
    pub start_line: String,
    pub method: Option<String>,
    pub request_uri: Option<String>,
    pub status_code: Option<u16>,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl SipMessage {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_str())
    }
}

/// Parsed SDP audio media offer extracted from a SIP `INVITE` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdpOffer {
    pub connection_ip: String,
    pub audio_port: u16,
    pub payload_types: Vec<u8>,
}

/// Parse an RFC 3261 SIP text message (`\r\n\r\n` or `\n\n` separated).
pub fn parse_sip_message(raw: &str) -> Result<SipMessage> {
    let (head, body) = if let Some((h, b)) = raw.split_once("\r\n\r\n") {
        (h, b)
    } else if let Some((h, b)) = raw.split_once("\n\n") {
        (h, b)
    } else {
        (raw, "")
    };

    let mut lines = head.lines();
    let start_line = lines
        .next()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .ok_or_else(|| QwenPawError::Validation("Empty SIP message".to_string()))?
        .to_string();

    let parts: Vec<&str> = start_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(QwenPawError::Validation(format!(
            "Invalid SIP start-line: {start_line}"
        )));
    }

    let (method, request_uri, status_code) = if parts[0].starts_with("SIP/") {
        let code = parts[1].parse::<u16>().map_err(|_| {
            QwenPawError::Validation(format!("Invalid SIP status code: {}", parts[1]))
        })?;
        (None, None, Some(code))
    } else {
        (Some(parts[0].to_string()), Some(parts[1].to_string()), None)
    };

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    Ok(SipMessage {
        start_line,
        method,
        request_uri,
        status_code,
        headers,
        body: body.to_string(),
    })
}

/// Parse an SDP body for connection IP, audio RTP port, and offered codecs.
pub fn parse_sdp_offer(sdp: &str) -> Option<SdpOffer> {
    let mut connection_ip = String::new();
    let mut audio_port = 0u16;
    let mut payload_types = Vec::new();

    for line in sdp.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("c=") {
            // e.g. c=IN IP4 192.0.2.10
            if let Some(ip) = rest.split_whitespace().nth(2) {
                connection_ip = ip.to_string();
            }
        } else if let Some(rest) = trimmed.strip_prefix("m=audio ") {
            let mut parts = rest.split_whitespace();
            if let Some(port_str) = parts.next() {
                audio_port = port_str.parse::<u16>().unwrap_or(0);
            }
            let _proto = parts.next();
            for pt in parts {
                if let Ok(num) = pt.parse::<u8>() {
                    payload_types.push(num);
                }
            }
        }
    }
    if audio_port == 0 {
        return None;
    }
    Some(SdpOffer {
        connection_ip,
        audio_port,
        payload_types,
    })
}

/// Build an SDP answer negotiating PCMU (0) or PCMA (8) RTP payload type.
pub fn build_sdp_answer(local_ip: &str, rtp_port: u16, offer: Option<&SdpOffer>) -> String {
    let chosen_pt = offer
        .and_then(|o| {
            if o.payload_types.contains(&0) {
                Some((0u8, "PCMU/8000"))
            } else if o.payload_types.contains(&8) {
                Some((8u8, "PCMA/8000"))
            } else {
                o.payload_types.first().copied().map(|p| (p, "PCMU/8000"))
            }
        })
        .unwrap_or((0, "PCMU/8000"));

    format!(
        "v=0\r\n\
         o=qwenpaw 1 1 IN IP4 {local_ip}\r\n\
         s=QwenPaw RTP Session\r\n\
         c=IN IP4 {local_ip}\r\n\
         t=0 0\r\n\
         m=audio {rtp_port} RTP/AVP {}\r\n\
         a=rtpmap:{} {}\r\n\
         a=sendrecv\r\n",
        chosen_pt.0, chosen_pt.0, chosen_pt.1
    )
}

/// Format an RFC 3261 SIP response echoing mandatory dialog headers (`Via`, `From`, `To`, `Call-ID`, `CSeq`).
pub fn format_sip_response(
    req: &SipMessage,
    status_code: u16,
    reason_phrase: &str,
    content_type: Option<&str>,
    body: &str,
) -> String {
    let mut out = format!("SIP/2.0 {status_code} {reason_phrase}\r\n");
    for hdr in ["Via", "From", "To", "Call-ID", "CSeq"] {
        if let Some(val) = req.header(hdr) {
            out.push_str(&format!("{hdr}: {val}\r\n"));
        }
    }
    if let Some(ct) = content_type {
        out.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n{}", body.len(), body));
    out
}

/// Native async SIP/SDP signaling channel adapter.
pub struct SipChannel {
    config: SipConfig,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    active_calls: RwLock<BTreeMap<String, String>>,
    outbound_log: RwLock<Vec<(String, String)>>,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for SipChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SipChannel")
            .field("sip_domain", &self.config.sip_domain)
            .finish_non_exhaustive()
    }
}

impl SipChannel {
    pub fn new(config: SipConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            process,
            renderer: ChannelRenderer::plain_text(),
            active_calls: RwLock::new(BTreeMap::new()),
            outbound_log: RwLock::new(Vec::new()),
            health: RwLock::new(ChannelHealth::stopped("sip")),
        }
    }

    /// Process a raw RFC 3261 SIP signaling packet (`INVITE`, `OPTIONS`, `BYE`, `MESSAGE`, `REGISTER`).
    pub async fn handle_sip_packet(&self, raw: &str) -> Result<String> {
        let msg = parse_sip_message(raw)?;
        let method = msg.method.as_deref().unwrap_or("");
        let call_id = msg.header("Call-ID").unwrap_or("call-0").to_string();
        let from = msg.header("From").unwrap_or("caller").to_string();

        let response = match method {
            "INVITE" => {
                let offer = parse_sdp_offer(&msg.body);
                let sdp =
                    build_sdp_answer(&self.config.local_ip, self.config.rtp_port, offer.as_ref());
                self.active_calls.write().await.insert(call_id, from);
                format_sip_response(&msg, 200, "OK", Some("application/sdp"), &sdp)
            }
            "BYE" => {
                self.active_calls.write().await.remove(&call_id);
                format_sip_response(&msg, 200, "OK", None, "")
            }
            "OPTIONS" | "REGISTER" | "ACK" => format_sip_response(&msg, 200, "OK", None, ""),
            "MESSAGE" => {
                let text = msg.body.trim();
                let reply = if !text.is_empty() {
                    let req = build_agent_request(
                        "sip",
                        &format!("sip:{call_id}"),
                        &from,
                        vec![ContentBlock::text(text)],
                        BTreeMap::new(),
                    );
                    match &self.process {
                        Some(h) => extract_reply_text_from_events(&h.process(req).await?),
                        None => String::new(),
                    }
                } else {
                    String::new()
                };
                format_sip_response(&msg, 200, "OK", Some("text/plain"), &reply)
            }
            _ => format_sip_response(&msg, 405, "Method Not Allowed", None, ""),
        };

        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(response)
    }

    pub async fn active_call_count(&self) -> usize {
        self.active_calls.read().await.len()
    }

    pub async fn take_outbound_messages(&self) -> Vec<(String, String)> {
        std::mem::take(&mut *self.outbound_log.write().await)
    }
}

#[async_trait]
impl Channel for SipChannel {
    fn key(&self) -> &str {
        "sip"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "sip".to_string(),
            label: "SIP".to_string(),
            description: "RFC 3261 SIP/SDP signaling & RTP negotiation adapter".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec![],
        }
    }

    async fn start(&self) -> Result<()> {
        let mut h = self.health.write().await;
        h.status = ChannelStatus::Running;
        h.connected = true;
        h.last_error = None;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        self.active_calls.write().await.clear();
        let mut h = self.health.write().await;
        h.status = ChannelStatus::Stopped;
        h.connected = false;
        Ok(())
    }

    async fn health(&self) -> ChannelHealth {
        let mut h = self.health.read().await.clone();
        h.metrics.insert(
            "active_calls".to_string(),
            json!(self.active_calls.read().await.len()),
        );
        h
    }

    async fn send(
        &self,
        to: &ChannelTarget,
        content: &[ContentBlock],
        _meta: &Value,
    ) -> Result<()> {
        let text = self.renderer.render_plain_text(content);
        self.outbound_log.write().await.push((to.to_handle(), text));
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        let raw = req.body_str();
        let sip_resp = self.handle_sip_packet(&raw).await?;
        Ok(WebhookResponse::ok_text(sip_resp))
    }
}
