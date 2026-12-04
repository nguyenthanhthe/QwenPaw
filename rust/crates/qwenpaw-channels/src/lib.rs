//! Pure-Rust channel framework, unified per-session queue manager, access
//! control, QR code login sessions, markdown renderer, and 19 native protocol
//! adapters (6 Tier-1 + 13 Tier-2) for QwenPaw.
//!
//! Decoupled from the agent runtime via [`ProcessHandler`] so it compiles and
//! tests independently alongside the rest of the workspace.

#![forbid(unsafe_code)]

pub mod base;
pub mod manager;
pub mod queue;
pub mod tier1;
pub mod tier2;

pub use base::{
    build_agent_request, build_http_client, ct_eq_str, extract_media_from_blocks,
    extract_reply_text_from_events, extract_text_from_blocks, format_approval_body_from_guard,
    hmac_sha1_base64, hmac_sha1_hex, hmac_sha256_base64, hmac_sha256_hex, split_message_chunks,
    strip_basic_markdown, strip_headline, Channel, ChannelDescriptor, ChannelDisplayConfig,
    ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget, EchoProcessHandler,
    FnProcessHandler, MessageRenderer, ProcessHandler, QrLoginState, QrStatus, RenderStyle,
    SemanticContentPart, WebhookRequest, WebhookResponse,
};
pub use manager::{
    builtin_channel_catalog, channel_identity_fields, detect_channel_conflicts,
    get_channel_bot_identity, render_qr_ascii, render_qr_svg, AccessControlStore, AccessDecision,
    ChannelAccessControl, ChannelAcl, ChannelConflict, ChannelManager, ChannelQRCodeSessions,
    ChannelQrSessionStore, PairingCodeRecord, PendingEntry, QrSessionRecord, UserInfo,
};
pub use queue::{
    EnqueueResult, QueueConsumer, QueueKey, QueueMetricEntry, QueueMetrics, QueuePayload,
    UnifiedQueueManager,
};
pub use tier1::{
    ConsoleChannel, ConsoleChannelConfig, ConsoleSseFrame, DingTalkChannel, DingTalkConfig,
    DiscordChannel, DiscordConfig, FeishuChannel, FeishuConfig, SlackChannel, SlackConfig,
    TelegramChannel, TelegramConfig, DEFAULT_DISCORD_INTENTS,
};
pub use tier2::{
    build_say_twiml, build_sdp_answer, build_stream_twiml, compute_twilio_signature,
    content_blocks_to_onebot_segments, decode_onebot_message_text, encode_mqtt_packet,
    format_sip_response, parse_sdp_offer, parse_sip_message, read_mqtt_packet,
    validate_bot_framework_jwt_claims, AzureBotChannel, AzureBotConfig, IMessageChannel,
    IMessageConfig, MatrixChannel, MatrixConfig, MattermostChannel, MattermostConfig, MqttChannel,
    MqttConfig, MqttPacket, OneBotChannel, OneBotConfig, QqChannel, QqConfig, SdpOffer, SipChannel,
    SipConfig, SipMessage, TwilioMarkPayload, TwilioMediaFrame, TwilioMediaPayload, VoiceChannel,
    VoiceConfig, WeChatChannel, WeChatConfig, WeComChannel, WeComConfig, XiaoyiChannel,
    XiaoyiConfig, YuanbaoChannel, YuanbaoConfig,
};
