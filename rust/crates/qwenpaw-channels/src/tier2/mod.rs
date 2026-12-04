//! Tier-2 native protocol adapters (QQ, WeCom, WeChat, iMessage, Matrix,
//! OneBot v11, Mattermost, MQTT 3.1.1, Voice/Twilio, SIP/SDP, Azure Bot,
//! Xiaoyi, Yuanbao).

#![forbid(unsafe_code)]

pub mod azure_bot;
pub mod imessage;
pub mod matrix;
pub mod mattermost;
pub mod mqtt;
pub mod onebot;
pub mod qq;
pub mod sip;
pub mod voice;
pub mod wechat;
pub mod wecom;
pub mod xiaoyi;
pub mod yuanbao;

pub use azure_bot::{validate_bot_framework_jwt_claims, AzureBotChannel, AzureBotConfig};
pub use imessage::{IMessageChannel, IMessageConfig};
pub use matrix::{MatrixChannel, MatrixConfig};
pub use mattermost::{MattermostChannel, MattermostConfig};
pub use mqtt::{encode_mqtt_packet, read_mqtt_packet, MqttChannel, MqttConfig, MqttPacket};
pub use onebot::{
    content_blocks_to_onebot_segments, decode_onebot_message_text, OneBotChannel, OneBotConfig,
};
pub use qq::{QqChannel, QqConfig};
pub use sip::{
    build_sdp_answer, format_sip_response, parse_sdp_offer, parse_sip_message, SdpOffer,
    SipChannel, SipConfig, SipMessage,
};
pub use voice::{
    build_say_twiml, build_stream_twiml, compute_twilio_signature, TwilioMarkPayload,
    TwilioMediaFrame, TwilioMediaPayload, VoiceChannel, VoiceConfig,
};
pub use wechat::{WeChatChannel, WeChatConfig};
pub use wecom::{WeComChannel, WeComConfig};
pub use xiaoyi::{XiaoyiChannel, XiaoyiConfig};
pub use yuanbao::{YuanbaoChannel, YuanbaoConfig};
