//! Tier-1 native async channel implementations (Console, DingTalk, Feishu,
//! Telegram, Discord, Slack).

#![forbid(unsafe_code)]

pub mod console;
pub mod dingtalk;
pub mod discord;
pub mod feishu;
pub mod slack;
pub mod telegram;

pub use console::{ConsoleChannel, ConsoleChannelConfig, ConsoleSseFrame};
pub use dingtalk::{DingTalkChannel, DingTalkConfig};
pub use discord::{DiscordChannel, DiscordConfig, DEFAULT_DISCORD_INTENTS};
pub use feishu::{FeishuChannel, FeishuConfig};
pub use slack::{SlackChannel, SlackConfig};
pub use telegram::{TelegramChannel, TelegramConfig};
