//! Skills management, MCP client transports & registry, plugin manifest
//! registry, skill market client, and the `qwenpawmail-mcp` server core.

#![forbid(unsafe_code)]

pub mod mail_mcp;
pub mod market;
pub mod mcp;
pub mod plugins;
pub mod skills;

pub use mail_mcp::{
    classify_folder, detect_special_folders, normalize_subject, parse_message_ids,
    ImapSmtpTransport, InMemoryMailTransport, MailAccountConfig, MailFolderInfo, MailMcpServer,
    MailMessage, MailProviderSpec, MailThread, MailThreadStore, MailTransport, BUILTIN_PROVIDERS,
    SYSTEM_LABELS,
};
pub use market::{
    HttpMarketProvider, MarketProvider, MarketProviderInfo, MarketProviderPageStats, MarketResult,
    MarketSearchError, MarketSearchResponse, MarketService, StaticCatalogProvider,
};
pub use mcp::{
    McpAccessEffect, McpAccessPolicy, McpAccessPrincipalOption, McpAccessRule, McpAccessSummary,
    McpClient, McpClientCreateRequest, McpClientInfo, McpClientOAuthStatus, McpClientUpdateRequest,
    McpManager, McpToolAccessOverride, McpToolDefaultPolicy, McpToolInfo, McpTransport,
    SseMcpClient, StdioMcpClient, StreamableHttpMcpClient,
};
pub use plugins::{
    PluginCliDecl, PluginEntrySpec, PluginExtensionPoint, PluginInfo, PluginManifest,
    PluginRegistry, PluginSdkSpec, PluginStatus, PluginValidationReport,
};
pub use skills::{
    parse_skill_md, AllowAllSkillScanHook, SkillFrontmatter, SkillInfo, SkillManager,
    SkillManifest, SkillManifestEntry, SkillRequirements, SkillScanHook, SkillScanVerdict,
    SkillSpec, ALL_SKILL_ROUTING_CHANNELS, MAX_TAGS, MAX_TAG_LENGTH,
};
