//! Native pure-Rust async MQTT 3.1.1 wire codec and TCP broker channel.
//!
//! Implements real MQTT 3.1.1 variable-length framing (`CONNECT`, `CONNACK`,
//! `PUBLISH`, `PUBACK`, `SUBSCRIBE`, `SUBACK`, `PINGREQ`, `PINGRESP`,
//! `DISCONNECT`) directly over `tokio::net::TcpStream` with zero `unsafe`.
//!
//! Mirrors `plugins/channel/mqtt/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::schemas::ContentBlock;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;

use crate::base::{
    build_agent_request, extract_reply_text_from_events, Channel, ChannelDescriptor, ChannelHealth,
    ChannelRenderer, ChannelStatus, ChannelTarget, ProcessHandler,
};

/// Configuration for [`MqttChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MqttConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_client_id")]
    pub client_id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_sub_topic")]
    pub subscribe_topic: String,
    #[serde(default = "default_pub_topic")]
    pub publish_topic: String,
    #[serde(default = "default_keep_alive")]
    pub keep_alive_secs: u16,
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}
fn default_port() -> u16 {
    1883
}
fn default_client_id() -> String {
    "qwenpaw-mqtt".to_string()
}
fn default_sub_topic() -> String {
    "qwenpaw/inbound/#".to_string()
}
fn default_pub_topic() -> String {
    "qwenpaw/outbound".to_string()
}
fn default_keep_alive() -> u16 {
    60
}

impl Default for MqttConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: default_host(),
            port: default_port(),
            client_id: default_client_id(),
            username: String::new(),
            password: String::new(),
            subscribe_topic: default_sub_topic(),
            publish_topic: default_pub_topic(),
            keep_alive_secs: default_keep_alive(),
        }
    }
}

// ---------------------------------------------------------------------------
// MQTT 3.1.1 Packet Codec
// ---------------------------------------------------------------------------

/// Decoded MQTT 3.1.1 control packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MqttPacket {
    Connect {
        client_id: String,
        username: Option<String>,
        password: Option<String>,
        keep_alive: u16,
    },
    ConnAck {
        session_present: bool,
        return_code: u8,
    },
    Publish {
        topic: String,
        payload: Vec<u8>,
        qos: u8,
        packet_id: Option<u16>,
    },
    PubAck {
        packet_id: u16,
    },
    Subscribe {
        packet_id: u16,
        topic_filter: String,
        qos: u8,
    },
    SubAck {
        packet_id: u16,
        return_codes: Vec<u8>,
    },
    PingReq,
    PingResp,
    Disconnect,
}

fn encode_remaining_len(mut len: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
}

fn encode_mqtt_str(s: &str, out: &mut Vec<u8>) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Encode an [`MqttPacket`] into MQTT 3.1.1 wire bytes.
pub fn encode_mqtt_packet(pkt: &MqttPacket) -> Vec<u8> {
    let mut var_and_payload = Vec::new();
    let header_byte: u8 = match pkt {
        MqttPacket::Connect {
            client_id,
            username,
            password,
            keep_alive,
        } => {
            encode_mqtt_str("MQTT", &mut var_and_payload);
            var_and_payload.push(4); // Protocol level 4 (MQTT 3.1.1)
            let mut flags = 0x02u8; // Clean session
            if username.is_some() {
                flags |= 0x80;
            }
            if password.is_some() {
                flags |= 0x40;
            }
            var_and_payload.push(flags);
            var_and_payload.extend_from_slice(&keep_alive.to_be_bytes());
            encode_mqtt_str(client_id, &mut var_and_payload);
            if let Some(u) = username {
                encode_mqtt_str(u, &mut var_and_payload);
            }
            if let Some(p) = password {
                encode_mqtt_str(p, &mut var_and_payload);
            }
            0x10
        }
        MqttPacket::ConnAck {
            session_present,
            return_code,
        } => {
            var_and_payload.push(u8::from(*session_present));
            var_and_payload.push(*return_code);
            0x20
        }
        MqttPacket::Publish {
            topic,
            payload,
            qos,
            packet_id,
        } => {
            encode_mqtt_str(topic, &mut var_and_payload);
            if *qos > 0 {
                let pid = packet_id.unwrap_or(1);
                var_and_payload.extend_from_slice(&pid.to_be_bytes());
            }
            var_and_payload.extend_from_slice(payload);
            0x30 | ((*qos & 0x03) << 1)
        }
        MqttPacket::PubAck { packet_id } => {
            var_and_payload.extend_from_slice(&packet_id.to_be_bytes());
            0x40
        }
        MqttPacket::Subscribe {
            packet_id,
            topic_filter,
            qos,
        } => {
            var_and_payload.extend_from_slice(&packet_id.to_be_bytes());
            encode_mqtt_str(topic_filter, &mut var_and_payload);
            var_and_payload.push(*qos & 0x03);
            0x82
        }
        MqttPacket::SubAck {
            packet_id,
            return_codes,
        } => {
            var_and_payload.extend_from_slice(&packet_id.to_be_bytes());
            var_and_payload.extend_from_slice(return_codes);
            0x90
        }
        MqttPacket::PingReq => 0xC0,
        MqttPacket::PingResp => 0xD0,
        MqttPacket::Disconnect => 0xE0,
    };

    let mut frame = Vec::with_capacity(1 + 4 + var_and_payload.len());
    frame.push(header_byte);
    encode_remaining_len(var_and_payload.len(), &mut frame);
    frame.extend_from_slice(&var_and_payload);
    frame
}

/// Read and decode one MQTT 3.1.1 packet from an async byte stream.
pub async fn read_mqtt_packet<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<MqttPacket> {
    let first = reader
        .read_u8()
        .await
        .map_err(|e| QwenPawError::Channel(format!("MQTT read header failed: {e}")))?;

    let mut multiplier: usize = 1;
    let mut rem_len: usize = 0;
    loop {
        let encoded = reader
            .read_u8()
            .await
            .map_err(|e| QwenPawError::Channel(format!("MQTT read length failed: {e}")))?;
        rem_len += usize::from(encoded & 0x7F) * multiplier;
        if (encoded & 0x80) == 0 {
            break;
        }
        multiplier *= 128;
        if multiplier > 128 * 128 * 128 {
            return Err(QwenPawError::Channel(
                "Malformed MQTT remaining length".to_string(),
            ));
        }
    }

    let mut body = vec![0u8; rem_len];
    if rem_len > 0 {
        reader
            .read_exact(&mut body)
            .await
            .map_err(|e| QwenPawError::Channel(format!("MQTT read body failed: {e}")))?;
    }

    decode_mqtt_body(first, &body)
}

fn read_str(buf: &[u8], pos: &mut usize) -> Result<String> {
    if *pos + 2 > buf.len() {
        return Err(QwenPawError::Channel(
            "Truncated MQTT string length".to_string(),
        ));
    }
    let len = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]) as usize;
    *pos += 2;
    if *pos + len > buf.len() {
        return Err(QwenPawError::Channel(
            "Truncated MQTT string body".to_string(),
        ));
    }
    let s = String::from_utf8_lossy(&buf[*pos..*pos + len]).into_owned();
    *pos += len;
    Ok(s)
}

fn decode_mqtt_body(first: u8, body: &[u8]) -> Result<MqttPacket> {
    let packet_type = first >> 4;
    match packet_type {
        1 => {
            let mut pos = 0;
            let _proto = read_str(body, &mut pos)?;
            if pos + 4 > body.len() {
                return Err(QwenPawError::Channel("Truncated MQTT CONNECT".to_string()));
            }
            let _level = body[pos];
            let flags = body[pos + 1];
            let keep_alive = u16::from_be_bytes([body[pos + 2], body[pos + 3]]);
            pos += 4;
            let client_id = read_str(body, &mut pos)?;
            let username = if (flags & 0x80) != 0 {
                Some(read_str(body, &mut pos)?)
            } else {
                None
            };
            let password = if (flags & 0x40) != 0 {
                Some(read_str(body, &mut pos)?)
            } else {
                None
            };
            Ok(MqttPacket::Connect {
                client_id,
                username,
                password,
                keep_alive,
            })
        }
        2 => {
            if body.len() < 2 {
                return Err(QwenPawError::Channel("Truncated MQTT CONNACK".to_string()));
            }
            Ok(MqttPacket::ConnAck {
                session_present: (body[0] & 0x01) != 0,
                return_code: body[1],
            })
        }
        3 => {
            let qos = (first >> 1) & 0x03;
            let mut pos = 0;
            let topic = read_str(body, &mut pos)?;
            let packet_id = if qos > 0 {
                if pos + 2 > body.len() {
                    return Err(QwenPawError::Channel(
                        "Truncated MQTT PUBLISH id".to_string(),
                    ));
                }
                let pid = u16::from_be_bytes([body[pos], body[pos + 1]]);
                pos += 2;
                Some(pid)
            } else {
                None
            };
            Ok(MqttPacket::Publish {
                topic,
                payload: body[pos..].to_vec(),
                qos,
                packet_id,
            })
        }
        4 => {
            if body.len() < 2 {
                return Err(QwenPawError::Channel("Truncated MQTT PUBACK".to_string()));
            }
            Ok(MqttPacket::PubAck {
                packet_id: u16::from_be_bytes([body[0], body[1]]),
            })
        }
        8 => {
            if body.len() < 2 {
                return Err(QwenPawError::Channel(
                    "Truncated MQTT SUBSCRIBE".to_string(),
                ));
            }
            let mut pos = 2;
            let packet_id = u16::from_be_bytes([body[0], body[1]]);
            let topic_filter = read_str(body, &mut pos)?;
            let qos = body.get(pos).copied().unwrap_or(0);
            Ok(MqttPacket::Subscribe {
                packet_id,
                topic_filter,
                qos,
            })
        }
        9 => {
            if body.len() < 2 {
                return Err(QwenPawError::Channel("Truncated MQTT SUBACK".to_string()));
            }
            Ok(MqttPacket::SubAck {
                packet_id: u16::from_be_bytes([body[0], body[1]]),
                return_codes: body[2..].to_vec(),
            })
        }
        12 => Ok(MqttPacket::PingReq),
        13 => Ok(MqttPacket::PingResp),
        14 => Ok(MqttPacket::Disconnect),
        other => Err(QwenPawError::Channel(format!(
            "Unsupported MQTT packet type: {other}"
        ))),
    }
}

/// Native async MQTT 3.1.1 channel adapter.
pub struct MqttChannel {
    config: MqttConfig,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    packet_id: AtomicU16,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for MqttChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MqttChannel")
            .field("host", &self.config.host)
            .field("port", &self.config.port)
            .finish_non_exhaustive()
    }
}

impl MqttChannel {
    pub fn new(config: MqttConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            process,
            renderer: ChannelRenderer::plain_text(),
            packet_id: AtomicU16::new(1),
            health: RwLock::new(ChannelHealth::stopped("mqtt")),
        }
    }

    fn connect_packet(&self) -> MqttPacket {
        MqttPacket::Connect {
            client_id: self.config.client_id.clone(),
            username: (!self.config.username.is_empty()).then(|| self.config.username.clone()),
            password: (!self.config.password.is_empty()).then(|| self.config.password.clone()),
            keep_alive: self.config.keep_alive_secs,
        }
    }

    /// Connect to the configured MQTT broker, publish one QoS-0 payload, and disconnect cleanly.
    pub async fn publish_message(&self, topic: &str, payload: &[u8]) -> Result<()> {
        let addr = format!("{}:{}", self.config.host, self.config.port);
        let mut stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| QwenPawError::Channel(format!("MQTT connect {addr} failed: {e}")))?;

        stream
            .write_all(&encode_mqtt_packet(&self.connect_packet()))
            .await
            .map_err(|e| QwenPawError::Channel(format!("MQTT CONNECT write failed: {e}")))?;

        let ack = read_mqtt_packet(&mut stream).await?;
        match ack {
            MqttPacket::ConnAck { return_code: 0, .. } => {}
            MqttPacket::ConnAck { return_code, .. } => {
                return Err(QwenPawError::Channel(format!(
                    "MQTT broker rejected connection (code={return_code})"
                )));
            }
            other => {
                return Err(QwenPawError::Channel(format!(
                    "Expected MQTT CONNACK, got {other:?}"
                )));
            }
        }

        let pub_pkt = MqttPacket::Publish {
            topic: topic.to_string(),
            payload: payload.to_vec(),
            qos: 0,
            packet_id: None,
        };
        stream
            .write_all(&encode_mqtt_packet(&pub_pkt))
            .await
            .map_err(|e| QwenPawError::Channel(format!("MQTT PUBLISH write failed: {e}")))?;
        let _ = stream
            .write_all(&encode_mqtt_packet(&MqttPacket::Disconnect))
            .await;
        let _ = stream.flush().await;
        Ok(())
    }

    /// Handle a decoded inbound MQTT PUBLISH payload and dispatch it to [`ProcessHandler`].
    pub async fn handle_publish(&self, topic: &str, payload: &[u8]) -> Result<String> {
        let raw_text = String::from_utf8_lossy(payload).trim().to_string();
        if raw_text.is_empty() {
            return Ok(String::new());
        }
        let (sender_id, text) = match serde_json::from_str::<Value>(&raw_text) {
            Ok(v) if v.is_object() => (
                v.get("sender_id")
                    .and_then(Value::as_str)
                    .unwrap_or(topic)
                    .to_string(),
                v.get("text")
                    .and_then(Value::as_str)
                    .unwrap_or(&raw_text)
                    .to_string(),
            ),
            _ => (topic.to_string(), raw_text),
        };
        let mut meta = BTreeMap::new();
        meta.insert("topic".to_string(), json!(topic));
        let req = build_agent_request(
            "mqtt",
            &format!("mqtt:{topic}"),
            &sender_id,
            vec![ContentBlock::text(text)],
            meta,
        );
        let reply = match &self.process {
            Some(h) => extract_reply_text_from_events(&h.process(req).await?),
            None => String::new(),
        };
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(reply)
    }

    /// Connect, subscribe to `subscribe_topic`, receive `max_messages` PUBLISH packets, and disconnect.
    pub async fn subscribe_and_receive(&self, max_messages: usize) -> Result<Vec<String>> {
        let addr = format!("{}:{}", self.config.host, self.config.port);
        let mut stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| QwenPawError::Channel(format!("MQTT connect {addr} failed: {e}")))?;
        stream
            .write_all(&encode_mqtt_packet(&self.connect_packet()))
            .await
            .map_err(|e| QwenPawError::Channel(format!("MQTT CONNECT write failed: {e}")))?;
        let _ = read_mqtt_packet(&mut stream).await?;

        let pid = self.packet_id.fetch_add(1, Ordering::SeqCst).max(1);
        let sub = MqttPacket::Subscribe {
            packet_id: pid,
            topic_filter: self.config.subscribe_topic.clone(),
            qos: 0,
        };
        stream
            .write_all(&encode_mqtt_packet(&sub))
            .await
            .map_err(|e| QwenPawError::Channel(format!("MQTT SUBSCRIBE write failed: {e}")))?;
        let _ = read_mqtt_packet(&mut stream).await?;

        let mut replies = Vec::new();
        while replies.len() < max_messages {
            match read_mqtt_packet(&mut stream).await? {
                MqttPacket::Publish {
                    topic,
                    payload,
                    qos,
                    packet_id,
                } => {
                    if qos == 1 {
                        if let Some(id) = packet_id {
                            let _ = stream
                                .write_all(&encode_mqtt_packet(&MqttPacket::PubAck {
                                    packet_id: id,
                                }))
                                .await;
                        }
                    }
                    let reply = self.handle_publish(&topic, &payload).await?;
                    replies.push(reply);
                }
                MqttPacket::PingReq => {
                    let _ = stream
                        .write_all(&encode_mqtt_packet(&MqttPacket::PingResp))
                        .await;
                }
                MqttPacket::Disconnect => break,
                _ => {}
            }
        }
        let _ = stream
            .write_all(&encode_mqtt_packet(&MqttPacket::Disconnect))
            .await;
        Ok(replies)
    }
}

#[async_trait]
impl Channel for MqttChannel {
    fn key(&self) -> &str {
        "mqtt"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "mqtt".to_string(),
            label: "MQTT".to_string(),
            description: "Native async MQTT 3.1.1 broker pub/sub channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: false,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: false,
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
        let mut h = self.health.write().await;
        h.status = ChannelStatus::Stopped;
        h.connected = false;
        Ok(())
    }

    async fn health(&self) -> ChannelHealth {
        self.health.read().await.clone()
    }

    async fn send(&self, to: &ChannelTarget, content: &[ContentBlock], meta: &Value) -> Result<()> {
        let topic = meta
            .get("topic")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                let handle = to.to_handle();
                if handle.is_empty() {
                    self.config.publish_topic.clone()
                } else {
                    format!(
                        "{}/{}",
                        self.config.publish_topic.trim_end_matches('/'),
                        handle
                    )
                }
            });
        let text = self.renderer.render_plain_text(content);
        let payload = serde_json::to_vec(&json!({
            "to": to.to_handle(),
            "text": text,
        }))?;
        self.publish_message(&topic, &payload).await?;
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }
}
