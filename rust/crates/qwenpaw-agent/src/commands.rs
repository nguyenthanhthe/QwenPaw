//! Slash command registry, built-in 37 default commands, and skill slash
//! fallback resolution (`/<skill_name> [input]`).
//!
//! Mirrors `src/qwenpaw/runtime/{slash_command_registry,builtin_commands}.py`
//! and `55-workspace-commands-available`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use qwenpaw_config::AgentProfileConfig;
use qwenpaw_skills_mcp::{parse_skill_md, SkillManager, SkillManifest};
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::AvailableCommandInfo;

/// Upstream QwenPaw application version (`02-version.body`).
pub const QWENPAW_VERSION: &str = "2.3.1b3";

// ---------------------------------------------------------------------------
// Category, Outcome, Context, Handler types
// ---------------------------------------------------------------------------

/// Origin category for a registered slash command (`slash_command_registry.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandCategory {
    Builtin,
    Control,
    Conversation,
    Daemon,
    Auto,
    #[default]
    User,
}

impl CommandCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Control => "control",
            Self::Conversation => "conversation",
            Self::Daemon => "daemon",
            Self::Auto => "auto",
            Self::User => "user",
        }
    }
}

impl fmt::Display for CommandCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result produced by dispatching a slash command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CommandOutcome {
    /// No registered command or skill matched (or `/plan <args>` passed through).
    #[default]
    PassThrough,
    /// Immediate assistant response returned without invoking the LLM.
    Reply {
        text: String,
        metadata: BTreeMap<String, Value>,
    },
    /// User input was rewritten (e.g. `<skill>` injection) and should proceed to the model.
    RewritePrompt {
        text: String,
        skill_name: Option<String>,
    },
}

impl CommandOutcome {
    pub fn reply(text: impl Into<String>) -> Self {
        Self::Reply {
            text: text.into(),
            metadata: BTreeMap::new(),
        }
    }

    pub fn reply_with_metadata(text: impl Into<String>, metadata: BTreeMap<String, Value>) -> Self {
        Self::Reply {
            text: text.into(),
            metadata,
        }
    }
}

/// Optional runtime hook allowing `Workspace` / `AgentRuntime` to handle
/// stateful commands (`/clear`, `/compact`, `/model`, `/stop`, `/checkpoint`, etc.).
#[async_trait]
pub trait CommandRuntimeHooks: Send + Sync {
    async fn handle_command(
        &self,
        ctx: &CommandContext,
        command: &str,
        args: &str,
    ) -> Result<Option<CommandOutcome>>;
}

/// Execution context supplied to [`SlashCommandRegistry::dispatch`].
#[derive(Clone, Default)]
pub struct CommandContext {
    pub agent_id: String,
    pub session_id: String,
    pub root_session_id: String,
    pub user_id: String,
    pub channel: String,
    pub workspace_dir: PathBuf,
    pub raw_text: String,
    pub agent_config: Option<AgentProfileConfig>,
    pub skill_manager: Option<Arc<SkillManager>>,
    pub runtime: Option<Arc<dyn CommandRuntimeHooks>>,
    pub extras: BTreeMap<String, Value>,
}

impl CommandContext {
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            agent_id: "default".to_string(),
            channel: "console".to_string(),
            workspace_dir: workspace_dir.into(),
            ..Self::default()
        }
    }

    pub fn with_agent_id(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = agent_id.into();
        self
    }

    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        let sid = session_id.into();
        if self.root_session_id.is_empty() {
            self.root_session_id = sid.clone();
        }
        self.session_id = sid;
        self
    }

    pub fn with_channel(mut self, channel: impl Into<String>) -> Self {
        self.channel = channel.into();
        self
    }

    pub fn with_skill_manager(mut self, manager: Arc<SkillManager>) -> Self {
        self.skill_manager = Some(manager);
        self
    }

    pub fn with_runtime(mut self, runtime: Arc<dyn CommandRuntimeHooks>) -> Self {
        self.runtime = Some(runtime);
        self
    }
}

pub type BoxCmdFuture<'a> = Pin<Box<dyn Future<Output = Result<CommandOutcome>> + Send + 'a>>;

pub type CommandHandler =
    Arc<dyn for<'a> Fn(&'a CommandContext, &'a str) -> BoxCmdFuture<'a> + Send + Sync>;

pub type FallbackHandler =
    Arc<dyn for<'a> Fn(&'a CommandContext, &'a str) -> BoxCmdFuture<'a> + Send + Sync>;

/// Declarative definition of one slash command.
#[derive(Clone)]
pub struct CommandSpec {
    pub name: String,
    pub aliases: Vec<String>,
    pub category: CommandCategory,
    pub help_text: String,
    pub owner_plugin_id: String,
    pub metadata: BTreeMap<String, Value>,
    pub handler: CommandHandler,
}

impl std::fmt::Debug for CommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandSpec")
            .field("name", &self.name)
            .field("aliases", &self.aliases)
            .field("category", &self.category)
            .field("help_text", &self.help_text)
            .field("owner_plugin_id", &self.owner_plugin_id)
            .finish()
    }
}

impl CommandSpec {
    pub fn new(
        name: impl Into<String>,
        category: CommandCategory,
        help_text: impl Into<String>,
        handler: CommandHandler,
    ) -> Self {
        Self {
            name: name.into(),
            aliases: Vec::new(),
            category,
            help_text: help_text.into(),
            owner_plugin_id: String::new(),
            metadata: BTreeMap::new(),
            handler,
        }
    }

    pub fn with_aliases<I, S>(mut self, aliases: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.aliases = aliases.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_owner_plugin(mut self, plugin_id: impl Into<String>) -> Self {
        self.owner_plugin_id = plugin_id.into();
        self
    }
}

// ---------------------------------------------------------------------------
// SlashCommandRegistry
// ---------------------------------------------------------------------------

/// Per-workspace slash-command registry unifying daemon, control, conversation,
/// mode, auto-generated, user/plugin commands, and `/<skill_name>` fallback.
#[derive(Clone, Default)]
pub struct SlashCommandRegistry {
    by_name: BTreeMap<String, Arc<CommandSpec>>,
    fallback: Option<FallbackHandler>,
}

impl std::fmt::Debug for SlashCommandRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlashCommandRegistry")
            .field("commands", &self.names())
            .field("has_fallback", &self.fallback.is_some())
            .finish()
    }
}

impl SlashCommandRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a registry pre-populated with all 37 default QwenPaw commands
    /// (`55-workspace-commands-available`) and the skill slash fallback.
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        for spec in builtin_command_specs() {
            reg.register(spec)
                .expect("built-in command specs must not collide");
        }
        let _ = reg.register_fallback(skill_fallback_handler());
        reg
    }

    fn validate_keys(&self, spec: &CommandSpec) -> Result<Vec<String>> {
        let mut keys = Vec::with_capacity(1 + spec.aliases.len());
        let mut seen = HashSet::new();
        for raw in std::iter::once(&spec.name).chain(spec.aliases.iter()) {
            let key = raw.trim().trim_start_matches('/').to_ascii_lowercase();
            if key.is_empty() {
                return Err(QwenPawError::Validation(format!(
                    "Command spec '{}' contains an empty command name or alias",
                    spec.name
                )));
            }
            if !seen.insert(key.clone()) {
                return Err(QwenPawError::Validation(format!(
                    "Command spec '{}' has duplicate name/alias '{key}'",
                    spec.name
                )));
            }
            if let Some(existing) = self.by_name.get(&key) {
                return Err(QwenPawError::Validation(format!(
                    "Slash command '/{key}' is already registered by '{}'",
                    if existing.owner_plugin_id.is_empty() {
                        "core"
                    } else {
                        existing.owner_plugin_id.as_str()
                    }
                )));
            }
            keys.push(key);
        }
        Ok(keys)
    }

    /// Register a new [`CommandSpec`] (and all of its aliases).
    pub fn register(&mut self, spec: CommandSpec) -> Result<()> {
        let keys = self.validate_keys(&spec)?;
        let shared = Arc::new(spec);
        for key in keys {
            self.by_name.insert(key, Arc::clone(&shared));
        }
        Ok(())
    }

    /// Unregister a command (and all its aliases) by name or alias.
    pub fn unregister(&mut self, name: &str) -> bool {
        let key = name.trim().trim_start_matches('/').to_ascii_lowercase();
        let Some(spec) = self.by_name.get(&key).cloned() else {
            return false;
        };
        for raw in std::iter::once(&spec.name).chain(spec.aliases.iter()) {
            let k = raw.trim().trim_start_matches('/').to_ascii_lowercase();
            self.by_name.remove(&k);
        }
        true
    }

    /// Register the fallback handler (called when a `/` query matches no registered command).
    pub fn register_fallback(&mut self, handler: FallbackHandler) -> Result<()> {
        if self.fallback.is_some() {
            return Err(QwenPawError::Validation(
                "Fallback handler already registered; only one allowed".into(),
            ));
        }
        self.fallback = Some(handler);
        Ok(())
    }

    /// Resolve raw text starting with `/` to `(spec, trimmed_args)`.
    pub fn resolve(&self, raw_text: &str) -> Option<(Arc<CommandSpec>, String)> {
        let trimmed = raw_text.trim_start();
        let body = trimmed.strip_prefix('/')?;
        if body.is_empty() {
            return None;
        }
        let (cmd, rest) = match body.find(char::is_whitespace) {
            Some(idx) => (&body[..idx], body[idx..].trim_start()),
            None => (body, ""),
        };
        let key = cmd.to_ascii_lowercase();
        let spec = self.by_name.get(&key)?;
        Some((Arc::clone(spec), rest.to_string()))
    }

    /// Return all registered command keys (including aliases) sorted alphabetically.
    pub fn names(&self) -> Vec<String> {
        self.by_name.keys().cloned().collect()
    }

    /// Return all commands formatted for `GET /api/workspace/commands/available`
    /// (`55-workspace-commands-available`), sorted alphabetically by `name`.
    pub fn available_commands(&self) -> Vec<AvailableCommandInfo> {
        self.by_name
            .iter()
            .map(|(name, spec)| AvailableCommandInfo {
                name: name.clone(),
                description: spec.help_text.clone(),
                category: spec.category.as_str().to_string(),
            })
            .collect()
    }

    /// Return deduplicated `(name, help_text)` pairs for ACP `available_commands_update`.
    ///
    /// Excludes commands with empty `help_text`, and skips any matching
    /// `exclude_categories` or `exclude_names`.
    pub fn advertisable_commands(
        &self,
        exclude_categories: &HashSet<CommandCategory>,
        exclude_names: &HashSet<String>,
    ) -> Vec<(String, String)> {
        let mut seen_canonical = HashSet::new();
        let mut out = Vec::new();
        for (name, spec) in &self.by_name {
            let canonical = spec.name.to_ascii_lowercase();
            if seen_canonical.contains(&canonical) {
                continue;
            }
            if exclude_categories.contains(&spec.category) {
                continue;
            }
            if exclude_names.contains(name) || exclude_names.contains(&canonical) {
                continue;
            }
            if spec.help_text.is_empty() {
                continue;
            }
            seen_canonical.insert(canonical);
            out.push((name.clone(), spec.help_text.clone()));
        }
        out
    }

    /// Resolve and dispatch `raw_text` using registered commands or the skill fallback.
    pub async fn dispatch(&self, raw_text: &str, ctx: &CommandContext) -> Result<CommandOutcome> {
        if let Some((spec, args)) = self.resolve(raw_text) {
            return (spec.handler)(ctx, &args).await;
        }
        if let Some(ref fb) = self.fallback {
            if raw_text.trim_start().starts_with('/') {
                return fb(ctx, raw_text).await;
            }
        }
        Ok(CommandOutcome::PassThrough)
    }
}

// ---------------------------------------------------------------------------
// Default Command Implementations (all 37 entries)
// ---------------------------------------------------------------------------

fn make_default_handler(name: &'static str) -> CommandHandler {
    Arc::new(move |ctx: &CommandContext, args: &str| {
        let args_owned = args.to_string();
        Box::pin(async move {
            // `/plan <prompt>` with non-empty arguments passes through to the model.
            if name == "plan" && !args_owned.trim().is_empty() {
                return Ok(CommandOutcome::PassThrough);
            }

            if let Some(ref runtime) = ctx.runtime {
                if let Some(outcome) = runtime.handle_command(ctx, name, &args_owned).await? {
                    return Ok(outcome);
                }
            }

            Ok(standalone_command_fallback(ctx, name, &args_owned))
        })
    })
}

fn standalone_command_fallback(ctx: &CommandContext, name: &str, args: &str) -> CommandOutcome {
    match name {
        "version" => CommandOutcome::reply(format!("QwenPaw v{QWENPAW_VERSION}")),
        "status" => CommandOutcome::reply(format!(
            "Agent `{}` ready (session `{}`).",
            ctx.agent_id,
            if ctx.session_id.is_empty() {
                "default"
            } else {
                ctx.session_id.as_str()
            }
        )),
        "daemon" => {
            let trimmed = args.trim();
            if trimmed.is_empty() {
                CommandOutcome::reply(
                    "Usage: `/daemon <status|restart|reload-config|version|logs>`",
                )
            } else {
                let sub = trimmed
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                match sub.as_str() {
                    "version" => CommandOutcome::reply(format!("QwenPaw v{QWENPAW_VERSION}")),
                    "status" => standalone_command_fallback(ctx, "status", ""),
                    "reload-config" | "reload_config" => {
                        CommandOutcome::reply("Configuration reload requested.")
                    }
                    "restart" => CommandOutcome::reply("Daemon restart requested."),
                    "logs" => CommandOutcome::reply("No daemon logs captured in standalone mode."),
                    _ => CommandOutcome::reply("Unknown daemon command."),
                }
            }
        }
        "reload-config" => CommandOutcome::reply("Configuration reload requested."),
        "restart" => CommandOutcome::reply("Daemon restart requested."),
        "logs" => CommandOutcome::reply("No daemon logs captured in standalone mode."),
        "skills" => {
            let skills = discover_workspace_skills(&ctx.workspace_dir, &ctx.channel);
            if skills.is_empty() {
                CommandOutcome::reply("No skills available for this workspace.")
            } else {
                let mut lines = vec![format!("Available skills ({}):", skills.len())];
                for s in skills {
                    let desc = if s.description.is_empty() {
                        "No description."
                    } else {
                        s.description.as_str()
                    };
                    lines.push(format!("- `/{}` — {}", s.name, desc));
                }
                CommandOutcome::reply(lines.join("\n"))
            }
        }
        "shell-local" => {
            CommandOutcome::reply("Switched conversation shell execution to the local host shell.")
        }
        "stop" => CommandOutcome::reply("Stop signal recorded."),
        "clear" | "new" => {
            let mut meta = BTreeMap::new();
            meta.insert("context_reset".to_string(), Value::Bool(true));
            CommandOutcome::reply_with_metadata("Conversation context cleared.", meta)
        }
        "compact" => CommandOutcome::reply("Compaction requested."),
        "model" => {
            let model_str = ctx
                .agent_config
                .as_ref()
                .and_then(|c| c.active_model.as_ref())
                .map(|m| format!("{}:{}", m.provider_id, m.model))
                .unwrap_or_else(|| "(global active model)".to_string());
            CommandOutcome::reply(format!("Active model: `{model_str}`"))
        }
        _ => CommandOutcome::reply(format!("Command `/{name}` acknowledged.")),
    }
}

/// Build all 36 default [`CommandSpec`]s (producing 37 keys including alias `reload_config`).
pub fn builtin_command_specs() -> Vec<CommandSpec> {
    vec![
        // Daemon (6 specs -> 7 keys with reload_config alias)
        CommandSpec::new(
            "daemon",
            CommandCategory::Daemon,
            "",
            make_default_handler("daemon"),
        ),
        CommandSpec::new(
            "logs",
            CommandCategory::Daemon,
            "",
            make_default_handler("logs"),
        ),
        CommandSpec::new(
            "reload-config",
            CommandCategory::Daemon,
            "",
            make_default_handler("reload-config"),
        )
        .with_aliases(["reload_config"]),
        CommandSpec::new(
            "restart",
            CommandCategory::Daemon,
            "",
            make_default_handler("restart"),
        ),
        CommandSpec::new(
            "status",
            CommandCategory::Daemon,
            "",
            make_default_handler("status"),
        ),
        CommandSpec::new(
            "version",
            CommandCategory::Daemon,
            "",
            make_default_handler("version"),
        ),
        // Control (11 specs)
        CommandSpec::new(
            "approval",
            CommandCategory::Control,
            "",
            make_default_handler("approval"),
        ),
        CommandSpec::new(
            "approve",
            CommandCategory::Control,
            "",
            make_default_handler("approve"),
        ),
        CommandSpec::new(
            "checkpoint",
            CommandCategory::Control,
            "Inspect and manage conversation checkpoints (auto / timeline / snapshot / restore / gc / reset).",
            make_default_handler("checkpoint"),
        ),
        CommandSpec::new(
            "deny",
            CommandCategory::Control,
            "",
            make_default_handler("deny"),
        ),
        CommandSpec::new(
            "model",
            CommandCategory::Control,
            "Show or switch AI model",
            make_default_handler("model"),
        ),
        CommandSpec::new(
            "shell-local",
            CommandCategory::Control,
            "Use the local shell for this conversation",
            make_default_handler("shell-local"),
        ),
        CommandSpec::new(
            "skills",
            CommandCategory::Control,
            "List chat-available skills and expose explicit skill commands",
            make_default_handler("skills"),
        ),
        CommandSpec::new(
            "stop",
            CommandCategory::Control,
            "",
            make_default_handler("stop"),
        ),
        CommandSpec::new(
            "tool-bg",
            CommandCategory::Control,
            "Move a running tool call to background.",
            make_default_handler("tool-bg"),
        ),
        CommandSpec::new(
            "tool-cancel",
            CommandCategory::Control,
            "Cancel a running tool call.",
            make_default_handler("tool-cancel"),
        ),
        CommandSpec::new(
            "tools",
            CommandCategory::Control,
            "List active tool calls in the current session.",
            make_default_handler("tools"),
        ),
        // Conversation (13 specs)
        CommandSpec::new(
            "auto_memory_status",
            CommandCategory::Conversation,
            "",
            make_default_handler("auto_memory_status"),
        ),
        CommandSpec::new(
            "clear",
            CommandCategory::Conversation,
            "Clear the conversation context",
            make_default_handler("clear"),
        ),
        CommandSpec::new(
            "compact",
            CommandCategory::Conversation,
            "Compact the conversation context; optional instruction supported",
            make_default_handler("compact"),
        ),
        CommandSpec::new(
            "compact_str",
            CommandCategory::Conversation,
            "",
            make_default_handler("compact_str"),
        ),
        CommandSpec::new(
            "dump_history",
            CommandCategory::Conversation,
            "",
            make_default_handler("dump_history"),
        ),
        CommandSpec::new(
            "history",
            CommandCategory::Conversation,
            "",
            make_default_handler("history"),
        ),
        CommandSpec::new(
            "load_history",
            CommandCategory::Conversation,
            "",
            make_default_handler("load_history"),
        ),
        CommandSpec::new(
            "message",
            CommandCategory::Conversation,
            "",
            make_default_handler("message"),
        ),
        CommandSpec::new(
            "new",
            CommandCategory::Conversation,
            "",
            make_default_handler("new"),
        ),
        CommandSpec::new(
            "plan",
            CommandCategory::Conversation,
            "",
            make_default_handler("plan"),
        ),
        CommandSpec::new(
            "proactive",
            CommandCategory::Conversation,
            "",
            make_default_handler("proactive"),
        ),
        CommandSpec::new(
            "reme",
            CommandCategory::Conversation,
            "Run and inspect ReMe memory actions",
            make_default_handler("reme"),
        ),
        CommandSpec::new(
            "system_prompt",
            CommandCategory::Conversation,
            "",
            make_default_handler("system_prompt"),
        ),
        // Builtin mode commands (3 specs)
        CommandSpec::new(
            "advisor",
            CommandCategory::Builtin,
            "Let a stronger model plan and step in while a cheaper one does the work.",
            make_default_handler("advisor"),
        ),
        CommandSpec::new(
            "goal",
            CommandCategory::Builtin,
            "Set a goal — agent works until done.",
            make_default_handler("goal"),
        ),
        CommandSpec::new(
            "mission",
            CommandCategory::Builtin,
            "Launch mission mode — decompose, implement, and verify complex tasks",
            make_default_handler("mission"),
        ),
        // Auto-generated cron commands (3 specs)
        CommandSpec::new(
            "cron-create",
            CommandCategory::Auto,
            "Auto-generated from CronManager.create_or_replace_job",
            make_default_handler("cron-create"),
        ),
        CommandSpec::new(
            "cron-delete",
            CommandCategory::Auto,
            "Auto-generated from CronManager.delete_job",
            make_default_handler("cron-delete"),
        ),
        CommandSpec::new(
            "cron-list",
            CommandCategory::Auto,
            "Auto-generated from CronManager.list_jobs",
            make_default_handler("cron-list"),
        ),
    ]
}

// ---------------------------------------------------------------------------
// Skill slash fallback (`/<skill_name> [input]` or `/[skill name] [input]`)
// ---------------------------------------------------------------------------

/// Parse `/<name> [input]` or `/[name with spaces] [input]`.
pub fn parse_skill_query(query: &str) -> Option<(String, String)> {
    let stripped = query.trim();
    let rest = stripped.strip_prefix('/')?;
    if let Some(after_bracket) = rest.strip_prefix('[') {
        let close = after_bracket.find(']')?;
        let name = after_bracket[..close].trim().to_ascii_lowercase();
        let user_input = after_bracket[close + 1..].trim().to_string();
        return (!name.is_empty()).then_some((name, user_input));
    }
    let mut parts = rest.splitn(2, char::is_whitespace);
    let name = parts.next()?.trim().to_ascii_lowercase();
    let user_input = parts.next().unwrap_or("").trim().to_string();
    (!name.is_empty()).then_some((name, user_input))
}

/// Format `<skill>` injection appended below the typed slash command (`builtin_commands.py`).
pub fn build_skill_injection(
    original_text: &str,
    display_name: &str,
    description: &str,
    skill_dir: &Path,
    skill_body: &str,
) -> String {
    format!(
        "{original_text}\n\n<skill>\n<name>{display_name}</name>\n<description>{description}</description>\n<dir>{}</dir>\n<content>\nThis skill has already been loaded because the user invoked it directly above. Do not call the Skill tool to read it again. Follow the skill instructions to fulfill the user's request above. Relative paths inside the skill (e.g. `scripts/`) resolve against the directory above.\n\n{}\n</content>\n</skill>",
        skill_dir.display(),
        skill_body.trim()
    )
}

struct DiscoveredSkill {
    name: String,
    display_name: String,
    description: String,
    dir: PathBuf,
    body: String,
}

fn discover_workspace_skills(workspace_dir: &Path, channel: &str) -> Vec<DiscoveredSkill> {
    let skills_dir = workspace_dir.join("skills");
    if !skills_dir.is_dir() {
        return Vec::new();
    }
    let manifest: SkillManifest = fs::read_to_string(workspace_dir.join("skill.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let Ok(entries) = fs::read_dir(&skills_dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    let ch = if channel.trim().is_empty() {
        "console"
    } else {
        channel.trim()
    };

    let mut out = Vec::new();
    for dir in paths {
        if !dir.is_dir() {
            continue;
        }
        let Some(folder_name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let skill_md = dir.join("SKILL.md");
        if !skill_md.is_file() {
            continue;
        }
        if let Some(entry) = manifest.skills.get(folder_name) {
            if !entry.enabled {
                continue;
            }
            if !entry.channels.is_empty() && !entry.channels.iter().any(|c| c == "all" || c == ch) {
                continue;
            }
        }
        let Ok(raw) = fs::read_to_string(&skill_md) else {
            continue;
        };
        let Ok((fm, body)) = parse_skill_md(&raw) else {
            continue;
        };
        if !fm.channels.is_empty() && !fm.channels.iter().any(|c| c == "all" || c == ch) {
            continue;
        }
        let display_name = fm
            .name
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| folder_name.to_string());
        out.push(DiscoveredSkill {
            name: folder_name.to_string(),
            display_name,
            description: fm.description,
            dir,
            body,
        });
    }
    out
}

/// Build the `/<skill_name>` fallback handler (`builtin_commands.py::_skill_fallback_handler`).
pub fn skill_fallback_handler() -> FallbackHandler {
    Arc::new(|ctx: &CommandContext, raw_text: &str| {
        let raw_owned = raw_text.to_string();
        Box::pin(async move {
            let Some((skill_name, user_input)) = parse_skill_query(&raw_owned) else {
                return Ok(CommandOutcome::PassThrough);
            };
            if ctx.workspace_dir.as_os_str().is_empty() {
                return Ok(CommandOutcome::PassThrough);
            }

            // Prefer SkillManager if attached; otherwise inspect `<workspace>/skills/` directly.
            let matched = if let Some(ref mgr) = ctx.skill_manager {
                let specs = mgr.list_skills().await.unwrap_or_default();
                let ch = if ctx.channel.trim().is_empty() {
                    "console"
                } else {
                    ctx.channel.trim()
                };
                let candidate = specs.into_iter().find(|s| {
                    s.enabled
                        && (s.channels.is_empty()
                            || s.channels.iter().any(|c| c == "all" || c == ch))
                        && s.name.eq_ignore_ascii_case(&skill_name)
                });
                if let Some(spec) = candidate {
                    if let Ok(Some(info)) = mgr.get_skill(&spec.name).await {
                        let (_, body) = parse_skill_md(&info.content)
                            .unwrap_or_else(|_| (Default::default(), info.content.clone()));
                        let skill_dir = ctx.workspace_dir.join("skills").join(&spec.name);
                        Some(DiscoveredSkill {
                            name: spec.name.clone(),
                            display_name: spec.name,
                            description: info.description,
                            dir: skill_dir,
                            body,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let found = matched.or_else(|| {
                discover_workspace_skills(&ctx.workspace_dir, &ctx.channel)
                    .into_iter()
                    .find(|s| {
                        s.name.eq_ignore_ascii_case(&skill_name)
                            || s.display_name.eq_ignore_ascii_case(&skill_name)
                    })
            });

            let Some(skill) = found else {
                return Ok(CommandOutcome::PassThrough);
            };

            if user_input.is_empty() {
                let desc = if skill.description.is_empty() {
                    "No description."
                } else {
                    skill.description.as_str()
                };
                return Ok(CommandOutcome::reply(format!(
                    "**{}**\n\n- **command**: `/{} <input>` to invoke\n- **name**: {}\n- **description**: {}\n- **path**: `{}`",
                    skill_name,
                    skill_name,
                    skill.display_name,
                    desc,
                    skill.dir.display()
                )));
            }

            let injected = build_skill_injection(
                raw_owned.trim(),
                &skill.display_name,
                &skill.description,
                &skill.dir,
                &skill.body,
            );
            Ok(CommandOutcome::RewritePrompt {
                text: injected,
                skill_name: Some(skill.name),
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AvailableCommandsResponse;
    use tempfile::tempdir;

    #[test]
    fn default_registry_matches_55_workspace_commands_available_byte_for_byte() {
        let reg = SlashCommandRegistry::with_defaults();
        let commands = reg.available_commands();
        assert_eq!(commands.len(), 37);

        let payload = serde_json::to_string(&AvailableCommandsResponse { commands }).unwrap();
        let expected = r#"{"commands":[{"name":"advisor","description":"Let a stronger model plan and step in while a cheaper one does the work.","category":"builtin"},{"name":"approval","description":"","category":"control"},{"name":"approve","description":"","category":"control"},{"name":"auto_memory_status","description":"","category":"conversation"},{"name":"checkpoint","description":"Inspect and manage conversation checkpoints (auto / timeline / snapshot / restore / gc / reset).","category":"control"},{"name":"clear","description":"Clear the conversation context","category":"conversation"},{"name":"compact","description":"Compact the conversation context; optional instruction supported","category":"conversation"},{"name":"compact_str","description":"","category":"conversation"},{"name":"cron-create","description":"Auto-generated from CronManager.create_or_replace_job","category":"auto"},{"name":"cron-delete","description":"Auto-generated from CronManager.delete_job","category":"auto"},{"name":"cron-list","description":"Auto-generated from CronManager.list_jobs","category":"auto"},{"name":"daemon","description":"","category":"daemon"},{"name":"deny","description":"","category":"control"},{"name":"dump_history","description":"","category":"conversation"},{"name":"goal","description":"Set a goal — agent works until done.","category":"builtin"},{"name":"history","description":"","category":"conversation"},{"name":"load_history","description":"","category":"conversation"},{"name":"logs","description":"","category":"daemon"},{"name":"message","description":"","category":"conversation"},{"name":"mission","description":"Launch mission mode — decompose, implement, and verify complex tasks","category":"builtin"},{"name":"model","description":"Show or switch AI model","category":"control"},{"name":"new","description":"","category":"conversation"},{"name":"plan","description":"","category":"conversation"},{"name":"proactive","description":"","category":"conversation"},{"name":"reload-config","description":"","category":"daemon"},{"name":"reload_config","description":"","category":"daemon"},{"name":"reme","description":"Run and inspect ReMe memory actions","category":"conversation"},{"name":"restart","description":"","category":"daemon"},{"name":"shell-local","description":"Use the local shell for this conversation","category":"control"},{"name":"skills","description":"List chat-available skills and expose explicit skill commands","category":"control"},{"name":"status","description":"","category":"daemon"},{"name":"stop","description":"","category":"control"},{"name":"system_prompt","description":"","category":"conversation"},{"name":"tool-bg","description":"Move a running tool call to background.","category":"control"},{"name":"tool-cancel","description":"Cancel a running tool call.","category":"control"},{"name":"tools","description":"List active tool calls in the current session.","category":"control"},{"name":"version","description":"","category":"daemon"}]}"#;
        assert_eq!(payload, expected);
    }

    #[test]
    fn resolve_aliases_advertisable_and_unregister_work() {
        let mut reg = SlashCommandRegistry::with_defaults();
        let (spec, args) = reg.resolve("  /RELOAD_CONFIG  --force ").unwrap();
        assert_eq!(spec.name, "reload-config");
        assert_eq!(args, "--force ");

        let adv = reg.advertisable_commands(&HashSet::new(), &HashSet::new());
        // Must only include commands with non-empty help_text and deduplicate aliases
        assert!(adv.iter().any(|(n, _)| n == "clear"));
        assert!(!adv.iter().any(|(n, _)| n == "reload-config"));
        assert!(!adv.iter().any(|(n, _)| n == "reload_config"));

        // Duplicate registration fails
        let dup = CommandSpec::new(
            "clear",
            CommandCategory::User,
            "dup",
            make_default_handler("clear"),
        );
        assert!(reg.register(dup).is_err());

        // Unregister removes both canonical name and aliases
        assert!(reg.unregister("reload_config"));
        assert!(reg.resolve("/reload-config").is_none());
        assert!(reg.resolve("/reload_config").is_none());
    }

    #[tokio::test]
    async fn plan_passes_through_with_args_and_skill_fallback_injects_xml() {
        let tmp = tempdir().unwrap();
        let ws = tmp.path();
        let skill_dir = ws.join("skills/my-skill");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: My Skill\ndescription: Helper for tasks\n---\n\nFollow step 1 and step 2.\n",
        )
        .unwrap();

        let reg = SlashCommandRegistry::with_defaults();
        let ctx = CommandContext::new(ws);

        // /plan with arguments falls through to model
        let pass = reg.dispatch("/plan build the feature", &ctx).await.unwrap();
        assert_eq!(pass, CommandOutcome::PassThrough);

        // /plan with no arguments handles command
        let bare = reg.dispatch("/plan", &ctx).await.unwrap();
        assert!(matches!(bare, CommandOutcome::Reply { .. }));

        // /version returns current project version
        let ver = reg.dispatch("/version", &ctx).await.unwrap();
        match ver {
            CommandOutcome::Reply { text, .. } => assert!(text.contains(QWENPAW_VERSION)),
            other => panic!("unexpected outcome: {other:?}"),
        }

        // /my-skill without args describes the skill
        let skill_info = reg.dispatch("/my-skill", &ctx).await.unwrap();
        match skill_info {
            CommandOutcome::Reply { text, .. } => {
                assert!(text.contains("**my-skill**"));
                assert!(text.contains("Helper for tasks"));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        // /[my skill] or /my-skill with args injects <skill> XML block
        let skill_run = reg.dispatch("/my-skill analyze data", &ctx).await.unwrap();
        match skill_run {
            CommandOutcome::RewritePrompt { text, skill_name } => {
                assert_eq!(skill_name.as_deref(), Some("my-skill"));
                assert!(text.starts_with("/my-skill analyze data\n\n<skill>"));
                assert!(text.contains("<name>My Skill</name>"));
                assert!(text.contains("<description>Helper for tasks</description>"));
                assert!(text.contains("Follow step 1 and step 2."));
                assert!(text.ends_with("</skill>"));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        assert_eq!(
            parse_skill_query("/[spaced skill] hello world"),
            Some(("spaced skill".to_string(), "hello world".to_string()))
        );
    }
}
