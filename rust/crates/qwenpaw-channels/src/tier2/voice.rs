//! Twilio Voice channel: TwiML XML generation, `X-Twilio-Signature` HMAC-SHA1
//! validation, Twilio Media Streams WebSocket JSON frame codec, and outbound
//! Calls REST API.
//!
//! Mirrors `plugins/channel/voice/`.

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
    build_agent_request, build_http_client, ct_eq_str, extract_reply_text_from_events,
    hmac_sha1_base64, Channel, ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus,
    ChannelTarget, ProcessHandler, WebhookRequest, WebhookResponse,
};

const DEFAULT_TWILIO_API_BASE: &str = "https://api.twilio.com";

/// Configuration for [`VoiceChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub account_sid: String,
    #[serde(default)]
    pub auth_token: String,
    #[serde(default)]
    pub phone_number: String,
    #[serde(default)]
    pub phone_number_sid: String,
    #[serde(default)]
    pub media_stream_ws_url: String,
    #[serde(default = "default_greeting")]
    pub greeting: String,
    #[serde(default = "default_twilio_api")]
    pub api_base: String,
}

fn default_greeting() -> String {
    "Hello, you are connected to QwenPaw.".to_string()
}
fn default_twilio_api() -> String {
    DEFAULT_TWILIO_API_BASE.to_string()
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            account_sid: String::new(),
            auth_token: String::new(),
            phone_number: String::new(),
            phone_number_sid: String::new(),
            media_stream_ws_url: String::new(),
            greeting: default_greeting(),
            api_base: default_twilio_api(),
        }
    }
}

/// Typed Twilio Media Streams WebSocket JSON frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "lowercase")]
pub enum TwilioMediaFrame {
    Connected {
        protocol: String,
        version: String,
    },
    Start {
        #[serde(rename = "streamSid")]
        stream_sid: String,
        #[serde(default)]
        start: Value,
    },
    Media {
        #[serde(rename = "streamSid")]
        stream_sid: String,
        media: TwilioMediaPayload,
    },
    Mark {
        #[serde(rename = "streamSid")]
        stream_sid: String,
        mark: TwilioMarkPayload,
    },
    Stop {
        #[serde(rename = "streamSid")]
        stream_sid: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwilioMediaPayload {
    #[serde(default)]
    pub track: Option<String>,
    #[serde(default)]
    pub chunk: Option<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
    pub payload: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwilioMarkPayload {
    pub name: String,
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Build TwiML XML connecting an incoming call to a bidirectional Media Stream WS.
pub fn build_stream_twiml(greeting: &str, ws_url: &str, call_sid: Option<&str>) -> String {
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Response>");
    if !greeting.is_empty() {
        xml.push_str(&format!("\n  <Say>{}</Say>", xml_escape(greeting)));
    }
    if !ws_url.is_empty() {
        xml.push_str("\n  <Connect>\n    <Stream url=\"");
        xml.push_str(&xml_escape(ws_url));
        xml.push_str("\">");
        if let Some(sid) = call_sid {
            xml.push_str(&format!(
                "\n      <Parameter name=\"callSid\" value=\"{}\" />",
                xml_escape(sid)
            ));
        }
        xml.push_str("\n    </Stream>\n  </Connect>");
    }
    xml.push_str("\n</Response>");
    xml
}

/// Build TwiML XML speaking text back to the caller.
pub fn build_say_twiml(text: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Response>\n  <Say>{}</Say>\n</Response>",
        xml_escape(text)
    )
}

/// Compute Twilio webhook `X-Twilio-Signature` (`base64(hmac_sha1(auth_token, url + sorted_params))`).
pub fn compute_twilio_signature(
    auth_token: &str,
    full_url: &str,
    form_params: &BTreeMap<String, String>,
) -> String {
    let mut data = full_url.to_string();
    for (k, v) in form_params {
        data.push_str(k);
        data.push_str(v);
    }
    hmac_sha1_base64(auth_token.as_bytes(), data.as_bytes())
}

fn parse_form_urlencoded(body: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let text = String::from_utf8_lossy(body);
    for pair in text.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(percent_decode(k), percent_decode(v));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let replaced = s.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Native async Twilio Voice channel adapter.
pub struct VoiceChannel {
    config: VoiceConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for VoiceChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceChannel")
            .field("account_sid", &self.config.account_sid)
            .finish_non_exhaustive()
    }
}

impl VoiceChannel {
    pub fn new(config: VoiceConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::plain_text(),
            health: RwLock::new(ChannelHealth::stopped("voice")),
        }
    }

    /// Verify a Twilio webhook signature in constant time.
    pub fn verify_twilio_signature(
        &self,
        full_url: &str,
        params: &BTreeMap<String, String>,
        signature: &str,
    ) -> bool {
        if self.config.auth_token.is_empty() {
            return true;
        }
        let expected = compute_twilio_signature(&self.config.auth_token, full_url, params);
        ct_eq_str(signature.trim(), &expected)
    }

    /// Decode a Twilio Media Streams WS JSON text frame.
    pub fn parse_media_frame(raw: &str) -> Result<TwilioMediaFrame> {
        serde_json::from_str(raw).map_err(QwenPawError::from)
    }

    /// Encode an outbound μ-law base64 audio media frame for Twilio Media Streams WS.
    pub fn encode_outbound_media_frame(stream_sid: &str, mulaw_base64: &str) -> String {
        let frame = TwilioMediaFrame::Media {
            stream_sid: stream_sid.to_string(),
            media: TwilioMediaPayload {
                track: None,
                chunk: None,
                timestamp: None,
                payload: mulaw_base64.to_string(),
            },
        };
        serde_json::to_string(&frame).unwrap_or_else(|_| "{}".to_string())
    }
}

#[async_trait]
impl Channel for VoiceChannel {
    fn key(&self) -> &str {
        "voice"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "voice".to_string(),
            label: "Voice (Twilio)".to_string(),
            description: "Twilio TwiML XML + Media Streams WebSocket voice channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["phone_number_sid".to_string()],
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
        let mut h = self.health.write().await;
        h.status = ChannelStatus::Stopped;
        h.connected = false;
        Ok(())
    }

    async fn health(&self) -> ChannelHealth {
        self.health.read().await.clone()
    }

    async fn send(
        &self,
        to: &ChannelTarget,
        content: &[ContentBlock],
        _meta: &Value,
    ) -> Result<()> {
        let text = self.renderer.render_plain_text(content);
        let twiml = build_say_twiml(&text);
        let url = format!(
            "{}/2010-04-01/Accounts/{}/Calls.json",
            self.config.api_base.trim_end_matches('/'),
            self.config.account_sid
        );
        let resp = self
            .http
            .post(&url)
            .basic_auth(&self.config.account_sid, Some(&self.config.auth_token))
            .form(&[
                ("To", to.to_handle()),
                ("From", self.config.phone_number.clone()),
                ("Twiml", twiml),
            ])
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Twilio Calls API failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "Twilio Calls API HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        let form = parse_form_urlencoded(&req.body);
        if !self.config.auth_token.is_empty() {
            if let Some(sig) = req.header("x-twilio-signature") {
                let url = req.header("x-original-url").unwrap_or(&req.path);
                if !self.verify_twilio_signature(url, &form, sig) {
                    return Ok(WebhookResponse::unauthorized("Invalid Twilio signature"));
                }
            }
        }

        if req.path.contains("status-callback") {
            return Ok(WebhookResponse::ok_json(&json!({
                "ok": true,
                "call_sid": form.get("CallSid"),
                "call_status": form.get("CallStatus"),
            })));
        }

        let call_sid = form.get("CallSid").map(String::as_str);
        if let Some(speech) = form.get("SpeechResult").filter(|s| !s.trim().is_empty()) {
            let from = form.get("From").map(String::as_str).unwrap_or("caller");
            let session_id = format!("voice:{}", call_sid.unwrap_or(from));
            let agent_req = build_agent_request(
                "voice",
                &session_id,
                from,
                vec![ContentBlock::text(speech.clone())],
                BTreeMap::new(),
            );
            if let Some(ref handler) = self.process {
                let reply = extract_reply_text_from_events(&handler.process(agent_req).await?);
                if !reply.is_empty() {
                    return Ok(WebhookResponse::ok_xml(build_say_twiml(&reply)));
                }
            }
        }

        let twiml = build_stream_twiml(
            &self.config.greeting,
            &self.config.media_stream_ws_url,
            call_sid,
        );
        Ok(WebhookResponse::ok_xml(twiml))
    }
}
