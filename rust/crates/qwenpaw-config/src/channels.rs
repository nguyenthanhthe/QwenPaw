//! Channel configuration structs (`ChannelConfig` + all 18 built-in channels + `AzureBotConfig`)
//! and schema/type metadata matching `/api/config/channels/{types,schemas}`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::normalizers::NORMALIZER_MARKER;

fn default_true() -> bool {
    true
}
fn default_open() -> String {
    "open".to_string()
}
fn default_tool_call_max_len() -> u32 {
    200
}
fn default_tool_result_max_len() -> u32 {
    500
}
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// Shared configuration fields flattened into every concrete channel config.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaseChannelConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default = "default_true")]
    pub show_tool_calls: bool,
    #[serde(default = "default_true")]
    pub show_tool_results: bool,
    #[serde(default = "default_tool_call_max_len")]
    pub tool_call_max_length: u32,
    #[serde(default = "default_tool_result_max_len")]
    pub tool_result_max_length: u32,
    #[serde(default = "default_true")]
    pub show_thinking: bool,
    #[serde(default = "default_open")]
    pub dm_policy: String,
    #[serde(default = "default_open")]
    pub group_policy: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub allow_from: Vec<String>,
    #[serde(default)]
    pub deny_message: String,
    #[serde(default)]
    pub require_mention: bool,
    #[serde(default = "default_true")]
    pub no_text_debounce: bool,
    #[serde(default)]
    pub access_control_dm: bool,
    #[serde(default)]
    pub access_control_group: bool,
    #[serde(default)]
    pub dm_disabled: bool,
    #[serde(default)]
    pub group_disabled: bool,
}

impl Default for BaseChannelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_prefix: String::new(),
            show_tool_calls: true,
            show_tool_results: true,
            tool_call_max_length: 200,
            tool_result_max_length: 500,
            show_thinking: true,
            dm_policy: "open".to_string(),
            group_policy: "open".to_string(),
            allow_from: Vec::new(),
            deny_message: String::new(),
            require_mention: false,
            no_text_debounce: true,
            access_control_dm: false,
            access_control_group: false,
            dm_disabled: false,
            group_disabled: false,
        }
    }
}

fn default_imessage_db() -> String {
    "~/Library/Messages/chat.db".to_string()
}
fn default_poll_sec() -> f64 {
    1.0
}
fn default_max_decoded_size() -> u64 {
    10 * 1024 * 1024
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IMessageChannelConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default = "default_imessage_db")]
    pub db_path: String,
    #[serde(default = "default_poll_sec")]
    pub poll_sec: f64,
    #[serde(default)]
    pub media_dir: Option<String>,
    #[serde(default = "default_max_decoded_size")]
    pub max_decoded_size: u64,
}

impl Default for IMessageChannelConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            db_path: default_imessage_db(),
            poll_sec: default_poll_sec(),
            media_dir: None,
            max_decoded_size: default_max_decoded_size(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DiscordConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub http_proxy: String,
    #[serde(default)]
    pub http_proxy_auth: String,
    #[serde(default)]
    pub accept_bot_messages: bool,
    #[serde(default)]
    pub streaming_enabled: bool,
    #[serde(default)]
    pub media_dir: Option<String>,
}

fn default_markdown() -> String {
    "markdown".to_string()
}
fn default_content_key() -> String {
    "content".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DingTalkConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "default_markdown")]
    pub message_type: String,
    #[serde(default = "default_markdown")]
    pub cron_message_type: String,
    #[serde(default)]
    pub card_template_id: String,
    #[serde(default = "default_content_key")]
    pub card_template_key: String,
    #[serde(default)]
    pub robot_code: String,
    #[serde(default)]
    pub media_dir: Option<String>,
    #[serde(default)]
    pub card_auto_layout: bool,
    #[serde(default)]
    pub at_sender_on_reply: bool,
    #[serde(default)]
    pub streaming_enabled: bool,
    #[serde(default)]
    pub share_session_in_group: bool,
    #[serde(default)]
    pub endpoint: String,
}

impl Default for DingTalkConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            client_id: String::new(),
            client_secret: String::new(),
            message_type: default_markdown(),
            cron_message_type: default_markdown(),
            card_template_id: String::new(),
            card_template_key: default_content_key(),
            robot_code: String::new(),
            media_dir: None,
            card_auto_layout: false,
            at_sender_on_reply: false,
            streaming_enabled: false,
            share_session_in_group: false,
            endpoint: String::new(),
        }
    }
}

fn default_feishu_domain() -> String {
    "feishu".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeishuConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub app_secret: String,
    #[serde(default)]
    pub encrypt_key: String,
    #[serde(default)]
    pub verification_token: String,
    #[serde(default)]
    pub media_dir: Option<String>,
    #[serde(default = "default_feishu_domain")]
    pub domain: String,
    #[serde(default)]
    pub streaming_enabled: bool,
    #[serde(default)]
    pub share_session_in_group: bool,
    #[serde(default)]
    pub auto_collapse_thinking: bool,
}

impl Default for FeishuConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            app_id: String::new(),
            app_secret: String::new(),
            encrypt_key: String::new(),
            verification_token: String::new(),
            media_dir: None,
            domain: default_feishu_domain(),
            streaming_enabled: false,
            share_session_in_group: false,
            auto_collapse_thinking: false,
        }
    }
}

fn default_qq_reconnect() -> i32 {
    100
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QQConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "default_true")]
    pub markdown_enabled: bool,
    #[serde(default)]
    pub streaming_enabled: bool,
    #[serde(default = "default_qq_reconnect")]
    pub max_reconnect_attempts: i32,
    #[serde(default)]
    pub ack_message: String,
}

impl Default for QQConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            app_id: String::new(),
            client_secret: String::new(),
            markdown_enabled: true,
            streaming_enabled: false,
            max_reconnect_attempts: default_qq_reconnect(),
            ack_message: String::new(),
        }
    }
}

fn default_ws_host() -> String {
    "127.0.0.1".to_string()
}
fn default_onebot_port() -> u16 {
    6199
}
fn default_media_b64_mb() -> u32 {
    10
}
fn default_media_dl_mb() -> u32 {
    50
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OneBotConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default = "default_ws_host")]
    pub ws_host: String,
    #[serde(default = "default_onebot_port")]
    pub ws_port: u16,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub share_session_in_group: bool,
    #[serde(default)]
    pub media_dir: Option<String>,
    #[serde(default)]
    pub media_base64: bool,
    #[serde(default = "default_media_b64_mb")]
    pub media_base64_max_mb: u32,
    #[serde(default = "default_media_dl_mb")]
    pub media_download_max_mb: u32,
}

impl Default for OneBotConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            ws_host: default_ws_host(),
            ws_port: default_onebot_port(),
            access_token: String::new(),
            share_session_in_group: false,
            media_dir: None,
            media_base64: false,
            media_base64_max_mb: default_media_b64_mb(),
            media_download_max_mb: default_media_dl_mb(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TelegramConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub http_proxy: String,
    #[serde(default)]
    pub http_proxy_auth: String,
    #[serde(default)]
    pub show_typing: Option<bool>,
    #[serde(default)]
    pub streaming_enabled: bool,
}

fn default_qos() -> u8 {
    2
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MQTTConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub transport: String,
    #[serde(default = "default_true")]
    pub clean_session: bool,
    #[serde(default = "default_qos")]
    pub qos: u8,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub subscribe_topic: String,
    #[serde(default)]
    pub publish_topic: String,
    #[serde(default)]
    pub tls_enabled: bool,
    #[serde(default)]
    pub tls_ca_certs: Option<String>,
    #[serde(default)]
    pub tls_certfile: Option<String>,
    #[serde(default)]
    pub tls_keyfile: Option<String>,
}

impl Default for MQTTConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            host: String::new(),
            port: None,
            transport: String::new(),
            clean_session: true,
            qos: default_qos(),
            username: None,
            password: None,
            subscribe_topic: String::new(),
            publish_topic: String::new(),
            tls_enabled: false,
            tls_ca_certs: None,
            tls_certfile: None,
            tls_keyfile: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MattermostConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub media_dir: Option<String>,
    #[serde(default)]
    pub show_typing: Option<bool>,
    #[serde(default)]
    pub thread_follow_without_mention: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsoleConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub media_dir: Option<String>,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        let base = BaseChannelConfig {
            enabled: true,
            ..BaseChannelConfig::default()
        };
        Self {
            base,
            media_dir: None,
        }
    }
}

fn default_neg_one() -> i32 {
    -1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WecomConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub bot_id: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub ws_url: String,
    #[serde(default)]
    pub media_dir: Option<String>,
    #[serde(default)]
    pub welcome_text: String,
    #[serde(default = "default_true")]
    pub share_session_in_group: bool,
    #[serde(default = "default_neg_one")]
    pub max_reconnect_attempts: i32,
    #[serde(default)]
    pub streaming_enabled: bool,
}

impl Default for WecomConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            bot_id: String::new(),
            secret: String::new(),
            ws_url: String::new(),
            media_dir: None,
            welcome_text: String::new(),
            share_session_in_group: true,
            max_reconnect_attempts: -1,
            streaming_enabled: false,
        }
    }
}

fn default_matrix_history() -> u32 {
    50
}
fn default_matrix_device() -> String {
    "qwenpaw-worker".to_string()
}
fn default_matrix_sync_ms() -> u32 {
    30_000
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatrixConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub homeserver: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub group_allow_from: Vec<String>,
    #[serde(default)]
    pub groups: BTreeMap<String, Value>,
    #[serde(default)]
    pub encryption: bool,
    #[serde(default = "default_true")]
    pub vision_enabled: bool,
    #[serde(default = "default_matrix_history")]
    pub history_limit: u32,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_matrix_device")]
    pub device_name: String,
    #[serde(default = "default_matrix_sync_ms")]
    pub sync_timeout_ms: u32,
    #[serde(default)]
    pub mention_pill_in_body: bool,
    #[serde(default = "default_true")]
    pub outbound_structured_mentions: bool,
    #[serde(default)]
    pub streaming_enabled: bool,
    #[serde(default = "default_true")]
    pub share_session_in_group: bool,
}

impl Default for MatrixConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            homeserver: String::new(),
            user_id: String::new(),
            access_token: String::new(),
            group_allow_from: Vec::new(),
            groups: BTreeMap::new(),
            encryption: false,
            vision_enabled: true,
            history_limit: default_matrix_history(),
            password: String::new(),
            device_name: default_matrix_device(),
            sync_timeout_ms: default_matrix_sync_ms(),
            mention_pill_in_body: false,
            outbound_structured_mentions: true,
            streaming_enabled: false,
            share_session_in_group: true,
        }
    }
}

fn default_google() -> String {
    "google".to_string()
}
fn default_tts_voice() -> String {
    "en-US-Journey-D".to_string()
}
fn default_deepgram() -> String {
    "deepgram".to_string()
}
fn default_en_us() -> String {
    "en-US".to_string()
}
fn default_voice_greeting() -> String {
    "Hi! This is QwenPaw. How can I help you?".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoiceChannelConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub twilio_account_sid: String,
    #[serde(default)]
    pub twilio_auth_token: String,
    #[serde(default)]
    pub phone_number: String,
    #[serde(default)]
    pub phone_number_sid: String,
    #[serde(default = "default_google")]
    pub tts_provider: String,
    #[serde(default = "default_tts_voice")]
    pub tts_voice: String,
    #[serde(default = "default_deepgram")]
    pub stt_provider: String,
    #[serde(default = "default_en_us")]
    pub language: String,
    #[serde(default = "default_voice_greeting")]
    pub welcome_greeting: String,
}

impl Default for VoiceChannelConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            twilio_account_sid: String::new(),
            twilio_auth_token: String::new(),
            phone_number: String::new(),
            phone_number_sid: String::new(),
            tts_provider: default_google(),
            tts_voice: default_tts_voice(),
            stt_provider: default_deepgram(),
            language: default_en_us(),
            welcome_greeting: default_voice_greeting(),
        }
    }
}

fn default_sip_mode() -> String {
    "dev".to_string()
}
fn default_sip_host() -> String {
    "0.0.0.0".to_string()
}
fn default_sip_port() -> u16 {
    5061
}
fn default_udp() -> String {
    "UDP".to_string()
}
fn default_rtp_low() -> u16 {
    10_000
}
fn default_rtp_high() -> u16 {
    20_000
}
fn default_aliyun() -> String {
    "aliyun".to_string()
}
fn default_zh_cn() -> String {
    "zh-CN".to_string()
}
fn default_sip_greeting() -> String {
    "你好，我是QwenPaw".to_string()
}
fn default_call_timeout() -> f64 {
    120.0
}
fn default_sip_room() -> String {
    "sip-inbound".to_string()
}
fn default_sample_rate() -> u32 {
    24_000
}
fn default_max_calls() -> u32 {
    5
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SIPChannelConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default = "default_sip_mode")]
    pub sip_mode: String,
    #[serde(default = "default_sip_host")]
    pub sip_host: String,
    #[serde(default = "default_sip_port")]
    pub sip_port: u16,
    #[serde(default)]
    pub sip_username: String,
    #[serde(default)]
    pub sip_password: String,
    #[serde(default)]
    pub sip_server: String,
    #[serde(default = "default_udp")]
    pub sip_transport: String,
    #[serde(default = "default_rtp_low")]
    pub rtp_port_low: u16,
    #[serde(default = "default_rtp_high")]
    pub rtp_port_high: u16,
    #[serde(default)]
    pub dashscope_api_key: String,
    #[serde(default = "default_aliyun")]
    pub tts_provider: String,
    #[serde(default)]
    pub tts_voice: String,
    #[serde(default = "default_aliyun")]
    pub stt_provider: String,
    #[serde(default = "default_zh_cn")]
    pub language: String,
    #[serde(default = "default_sip_greeting")]
    pub welcome_greeting: String,
    #[serde(default = "default_call_timeout")]
    pub call_timeout: f64,
    #[serde(default)]
    pub livekit_url: String,
    #[serde(default)]
    pub livekit_api_key: String,
    #[serde(default)]
    pub livekit_api_secret: String,
    #[serde(default)]
    pub livekit_sip_trunk_id: String,
    #[serde(default = "default_sip_room")]
    pub livekit_room_name: String,
    #[serde(default = "default_sample_rate")]
    pub livekit_output_sample_rate: u32,
    #[serde(default = "default_max_calls")]
    pub max_concurrent_calls: u32,
}

impl Default for SIPChannelConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            sip_mode: default_sip_mode(),
            sip_host: default_sip_host(),
            sip_port: default_sip_port(),
            sip_username: String::new(),
            sip_password: String::new(),
            sip_server: String::new(),
            sip_transport: default_udp(),
            rtp_port_low: default_rtp_low(),
            rtp_port_high: default_rtp_high(),
            dashscope_api_key: String::new(),
            tts_provider: default_aliyun(),
            tts_voice: String::new(),
            stt_provider: default_aliyun(),
            language: default_zh_cn(),
            welcome_greeting: default_sip_greeting(),
            call_timeout: default_call_timeout(),
            livekit_url: String::new(),
            livekit_api_key: String::new(),
            livekit_api_secret: String::new(),
            livekit_sip_trunk_id: String::new(),
            livekit_room_name: default_sip_room(),
            livekit_output_sample_rate: default_sample_rate(),
            max_concurrent_calls: default_max_calls(),
        }
    }
}

fn default_xiaoyi_timeout() -> u64 {
    3_600_000
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct XiaoYiConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub ak: String,
    #[serde(default)]
    pub sk: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub ws_url: String,
    #[serde(default = "default_xiaoyi_timeout")]
    pub task_timeout_ms: u64,
    #[serde(default)]
    pub streaming_enabled: bool,
}

impl Default for XiaoYiConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            ak: String::new(),
            sk: String::new(),
            agent_id: String::new(),
            ws_url: String::new(),
            task_timeout_ms: default_xiaoyi_timeout(),
            streaming_enabled: false,
        }
    }
}

fn default_yuanbao_domain() -> String {
    "bot.yuanbao.tencent.com".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct YuanbaoConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub app_secret: String,
    #[serde(default = "default_yuanbao_domain")]
    pub api_domain: String,
    #[serde(default)]
    pub ws_url: String,
    #[serde(default)]
    pub media_dir: Option<String>,
    #[serde(default)]
    pub accept_bot_messages: bool,
}

impl Default for YuanbaoConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            app_id: String::new(),
            app_secret: String::new(),
            api_domain: default_yuanbao_domain(),
            ws_url: String::new(),
            media_dir: None,
            accept_bot_messages: false,
        }
    }
}

fn default_zero_opt() -> Option<u64> {
    Some(0)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WeChatConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub bot_token_file: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub media_dir: Option<String>,
    #[serde(default)]
    pub message_merge_enabled: bool,
    #[serde(default = "default_zero_opt")]
    pub message_merge_delay_ms: Option<u64>,
}

impl Default for WeChatConfig {
    fn default() -> Self {
        Self {
            base: BaseChannelConfig::default(),
            bot_token: String::new(),
            bot_token_file: String::new(),
            base_url: String::new(),
            media_dir: None,
            message_merge_enabled: false,
            message_merge_delay_ms: Some(0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlackConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub app_token: String,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub streaming_enabled: bool,
    #[serde(default)]
    pub media_dir: Option<String>,
}

impl Default for SlackConfig {
    fn default() -> Self {
        let base = BaseChannelConfig {
            require_mention: true,
            ..BaseChannelConfig::default()
        };
        Self {
            base,
            bot_token: String::new(),
            app_token: String::new(),
            proxy: None,
            streaming_enabled: false,
            media_dir: None,
        }
    }
}

/// Optional Azure Bot channel plugin configuration (`plugins/channel/azure_bot`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AzureBotConfig {
    #[serde(flatten)]
    pub base: BaseChannelConfig,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub app_password: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub endpoint: String,
}

/// Container holding all 18 canonical channel configs plus any extra plugin channel entries.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChannelConfig {
    #[serde(default)]
    pub imessage: IMessageChannelConfig,
    #[serde(default)]
    pub discord: DiscordConfig,
    #[serde(default)]
    pub dingtalk: DingTalkConfig,
    #[serde(default)]
    pub feishu: FeishuConfig,
    #[serde(default)]
    pub qq: QQConfig,
    #[serde(default)]
    pub telegram: TelegramConfig,
    #[serde(default)]
    pub mattermost: MattermostConfig,
    #[serde(default)]
    pub mqtt: MQTTConfig,
    #[serde(default)]
    pub console: ConsoleConfig,
    #[serde(default)]
    pub matrix: MatrixConfig,
    #[serde(default)]
    pub voice: VoiceChannelConfig,
    #[serde(default)]
    pub sip: SIPChannelConfig,
    #[serde(default)]
    pub wecom: WecomConfig,
    #[serde(default)]
    pub xiaoyi: XiaoYiConfig,
    #[serde(default)]
    pub yuanbao: YuanbaoConfig,
    #[serde(default)]
    pub wechat: WeChatConfig,
    #[serde(default)]
    pub slack: SlackConfig,
    #[serde(default)]
    pub onebot: OneBotConfig,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Ordered list of all built-in + bundled channel type identifiers.
pub fn channel_types() -> Vec<&'static str> {
    vec![
        "console",
        "dingtalk",
        "feishu",
        "qq",
        "wecom",
        "wechat",
        "discord",
        "telegram",
        "slack",
        "matrix",
        "onebot",
        "mattermost",
        "imessage",
        "mqtt",
        "voice",
        "sip",
        "azure_bot",
        "xiaoyi",
        "yuanbao",
    ]
}

/// Generate JSON Schema descriptors per channel matching `/api/config/channels/schemas`.
pub fn channel_schemas() -> BTreeMap<String, Value> {
    let mut schemas = BTreeMap::new();
    let cfg = ChannelConfig::default();
    if let Ok(Value::Object(map)) = serde_json::to_value(&cfg) {
        for (channel_name, sample) in map {
            schemas.insert(
                channel_name.clone(),
                build_channel_schema(&channel_name, &sample),
            );
        }
    }
    if let Ok(sample) = serde_json::to_value(AzureBotConfig::default()) {
        schemas.insert(
            "azure_bot".to_string(),
            build_channel_schema("azure_bot", &sample),
        );
    }
    schemas
}

fn build_channel_schema(channel_name: &str, sample: &Value) -> Value {
    let mut props = serde_json::Map::new();
    if let Some(obj) = sample.as_object() {
        for (key, val) in obj {
            let mut field = serde_json::Map::new();
            let typ = match val {
                Value::Bool(_) => "boolean",
                Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
                Value::Number(_) => "number",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
                _ => "string",
            };
            field.insert("type".to_string(), Value::String(typ.to_string()));
            field.insert("default".to_string(), val.clone());
            if matches!(
                (channel_name, key.as_str()),
                ("feishu", "domain")
                    | ("matrix", "homeserver")
                    | ("mattermost", "url")
                    | ("telegram", "base_url")
                    | ("wechat", "base_url")
            ) {
                field.insert(
                    NORMALIZER_MARKER.to_string(),
                    Value::String("strip_trailing_slash".to_string()),
                );
            }
            props.insert(key.clone(), Value::Object(field));
        }
    }
    json!({
        "title": channel_name,
        "type": "object",
        "properties": Value::Object(props),
    })
}
