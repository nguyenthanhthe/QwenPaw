//! Built-in shell, web, browser, screenshot, and media tools (8 tools):
//! `execute_shell_command`, `web_search`, `web_fetch`, `browser`,
//! `desktop_screenshot`, `view_image`, `view_video`, `view_audio`.

use std::fs;
use std::path::Path;

use async_trait::async_trait;
use base64::Engine;
use qwenpaw_browser::BrowserOwner;
use qwenpaw_sandbox::SpawnSpec;
use qwenpaw_types::{
    AudioContent, ContentBlock, ImageContent, QwenPawError, Result, TextContent, VideoContent,
};
use qwenpaw_utils::html_to_markdown;
#[cfg(not(windows))]
use qwenpaw_utils::normalize_posix_line_continuations;
use serde_json::{json, Value};

use super::path_to_file_url;
use crate::registry::{Tool, ToolContext, ToolDefinition, ToolOutput};

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| QwenPawError::Validation(format!("missing required parameter '{key}'")))
}

// ---------------------------------------------------------------------------
// 8. execute_shell_command (EscapeScan-clean via qwenpaw_sandbox::ProcessSpawner)
// ---------------------------------------------------------------------------

pub struct ExecuteShellCommandTool;

#[async_trait]
impl Tool for ExecuteShellCommandTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "execute_shell_command".to_string(),
            description: "Execute a shell command inside the configured sandbox spawner and return stdout/stderr/exit code.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string" },
                    "title": { "type": "string", "default": "" },
                    "timeout": { "type": "number", "default": 60.0 },
                    "cwd": { "type": "string" }
                },
                "required": ["command"]
            }),
            enabled_by_default: true,
            tool_type: "shell".to_string(),
            requires_sandbox: vec!["shell_exec".to_string()],
            target_param: Some("command".to_string()),
            policy_name: Some("ExecuteShellCommand".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let raw_command = req_str(&args, "command")?;
        #[cfg(not(windows))]
        let command = normalize_posix_line_continuations(raw_command);
        #[cfg(windows)]
        let command = raw_command.to_string();
        let timeout_secs = args
            .get("timeout")
            .and_then(Value::as_f64)
            .filter(|t| *t > 0.0)
            .unwrap_or(60.0);
        let cwd = args
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|p| ctx.resolve_path(p))
            .unwrap_or_else(|| {
                ctx.project_dir
                    .clone()
                    .unwrap_or_else(|| ctx.workspace_dir.clone())
            });

        #[cfg(not(windows))]
        let spec = SpawnSpec::new("/bin/sh", vec!["-c".to_string(), command])
            .with_cwd(cwd)
            .with_timeout_ms((timeout_secs * 1000.0) as u64);
        #[cfg(windows)]
        let spec = {
            let comspec = std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string());
            SpawnSpec::new(comspec, vec!["/C".to_string(), command])
                .with_cwd(cwd)
                .with_timeout_ms((timeout_secs * 1000.0) as u64)
        };

        let res = ctx.spawner.execute(spec).await?;
        let mut combined = String::new();
        if !res.stdout.is_empty() {
            combined.push_str(&res.stdout);
        }
        if !res.stderr.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&res.stderr);
        }
        if res.timed_out {
            combined.push_str(&format!("\n[timed out after {timeout_secs:.1}s]"));
        }
        if let Some(viol) = &res.sandbox_violation {
            return Err(QwenPawError::SandboxViolation(viol.clone()));
        }

        let mut out = ToolOutput {
            content: vec![ContentBlock::Text(TextContent::new(combined))],
            is_error: res.exit_code != 0 || res.timed_out,
            metadata: std::collections::BTreeMap::new(),
        };
        out.metadata
            .insert("exit_code".to_string(), json!(res.exit_code));
        out.metadata
            .insert("duration_ms".to_string(), json!(res.duration_ms));
        out.metadata
            .insert("timed_out".to_string(), json!(res.timed_out));
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 9. web_search (Tavily / Firecrawl / Anysearch HTTP via reqwest)
// ---------------------------------------------------------------------------

pub struct WebSearchTool;

#[async_trait]
impl Tool for WebSearchTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "web_search".to_string(),
            description:
                "Search the web via the configured provider (Tavily, Firecrawl, or AnySearch)."
                    .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "search_term": { "type": "string" }
                },
                "required": ["search_term"]
            }),
            enabled_by_default: true,
            tool_type: "network".to_string(),
            requires_sandbox: Vec::new(),
            target_param: Some("search_term".to_string()),
            policy_name: Some("WebSearch".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let query = req_str(&args, "search_term")?;
        let cfg = ctx.tool_configs.get("web_search");
        let provider = cfg
            .and_then(|c| c.get("provider"))
            .and_then(Value::as_str)
            .unwrap_or("tavily");
        let api_key = cfg
            .and_then(|c| c.get("api_key"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let endpoint = cfg.and_then(|c| c.get("endpoint")).and_then(Value::as_str);

        let (url, body, bearer) = match provider {
            "firecrawl" => (
                endpoint.unwrap_or("https://api.firecrawl.dev/v1/search"),
                json!({ "query": query, "limit": 5 }),
                Some(api_key),
            ),
            "anysearch" => (
                endpoint.unwrap_or("https://api.anysearch.io/v1/search"),
                json!({ "query": query, "max_results": 5 }),
                (!api_key.is_empty()).then_some(api_key),
            ),
            _ => (
                endpoint.unwrap_or("https://api.tavily.com/search"),
                json!({ "api_key": api_key, "query": query, "max_results": 5 }),
                None,
            ),
        };

        let mut req = ctx.http_client.post(url).json(&body);
        if let Some(tok) = bearer {
            if !tok.is_empty() {
                req = req.bearer_auth(tok);
            }
        }
        let resp = req.send().await.map_err(|e| {
            QwenPawError::ExternalService(format!("web_search request failed: {e}"))
        })?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| QwenPawError::ExternalService(format!("web_search read failed: {e}")))?;
        if !status.is_success() {
            return Ok(ToolOutput::error(format!(
                "web_search failed with HTTP {status}: {text}"
            )));
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
            if let Some(results) = parsed
                .get("results")
                .or_else(|| parsed.get("data"))
                .and_then(Value::as_array)
            {
                let mut formatted = Vec::new();
                for (i, item) in results.iter().enumerate() {
                    let title = item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("(untitled)");
                    let item_url = item.get("url").and_then(Value::as_str).unwrap_or("");
                    let snippet = item
                        .get("content")
                        .or_else(|| item.get("snippet"))
                        .or_else(|| item.get("description"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    formatted.push(format!("{}. {} ({})\n{}", i + 1, title, item_url, snippet));
                }
                if !formatted.is_empty() {
                    return Ok(ToolOutput::text(formatted.join("\n\n")));
                }
            }
        }
        Ok(ToolOutput::text(text))
    }
}

// ---------------------------------------------------------------------------
// 10. web_fetch (reqwest + qwenpaw_utils::html_to_markdown)
// ---------------------------------------------------------------------------

pub struct WebFetchTool;

#[async_trait]
impl Tool for WebFetchTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "web_fetch".to_string(),
            description: "Fetch an HTTP(S) URL and convert HTML bodies to clean Markdown."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string" }
                },
                "required": ["url"]
            }),
            enabled_by_default: true,
            tool_type: "network".to_string(),
            requires_sandbox: Vec::new(),
            target_param: Some("url".to_string()),
            policy_name: Some("WebFetch".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let url = req_str(&args, "url")?;
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Ok(ToolOutput::error(format!(
                "Invalid URL '{url}': only http:// and https:// are supported."
            )));
        }
        let resp = ctx
            .http_client
            .get(url)
            .send()
            .await
            .map_err(|e| QwenPawError::ExternalService(format!("web_fetch failed: {e}")))?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let body = resp.text().await.map_err(|e| {
            QwenPawError::ExternalService(format!("web_fetch body read failed: {e}"))
        })?;
        if !status.is_success() {
            return Ok(ToolOutput::error(format!("HTTP {status} fetching {url}")));
        }
        let rendered = if content_type.contains("html") || body.trim_start().starts_with('<') {
            html_to_markdown(&body)
        } else {
            body
        };
        Ok(ToolOutput::text(rendered))
    }
}

// ---------------------------------------------------------------------------
// 11. browser (delegates to ctx.browser: Arc<dyn BrowserService>)
// ---------------------------------------------------------------------------

pub struct BrowserTool;

#[async_trait]
impl Tool for BrowserTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "browser".to_string(),
            description: "Execute browser automation actions against the workspace's managed CDP or Chrome extension session.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "code": { "type": "string", "description": "JSON action payload or script expression" }
                },
                "required": ["code"]
            }),
            enabled_by_default: true,
            tool_type: "network".to_string(),
            requires_sandbox: Vec::new(),
            target_param: Some("code".to_string()),
            policy_name: Some("Browser".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let code = req_str(&args, "code")?;
        let Some(browser) = &ctx.browser else {
            return Ok(ToolOutput::error(
                "Browser service is not initialized in this runtime context.",
            ));
        };
        let owner = BrowserOwner {
            workspace_id: ctx.agent_id.clone(),
            session_id: ctx.session_id.clone(),
        };
        let action_json: Value = serde_json::from_str(code)
            .unwrap_or_else(|_| json!({ "action": "eval", "expression": code }));
        let res = browser.execute(&owner, action_json).await?;
        Ok(ToolOutput::json(&res))
    }
}

// ---------------------------------------------------------------------------
// 12. desktop_screenshot
// ---------------------------------------------------------------------------

pub struct DesktopScreenshotTool;

#[async_trait]
impl Tool for DesktopScreenshotTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "desktop_screenshot".to_string(),
            description: "Capture a desktop screenshot and save it to a file.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "default": "" },
                    "capture_window": { "type": "boolean", "default": false }
                }
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_write".to_string()],
            target_param: Some("path".to_string()),
            policy_name: Some("DesktopScreenshot".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let req_path = args
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let capture_window = args
            .get("capture_window")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let out_path = qwenpaw_browser::normalize_screenshot_path(req_path, &ctx.workspace_dir);
        let shot = ctx
            .screenshotter
            .capture_to_file(
                Some(&out_path.to_string_lossy()),
                &ctx.workspace_dir,
                capture_window,
            )
            .await?;
        let img = ImageContent {
            image_url: Some(shot.to_data_url()),
            ..Default::default()
        };
        Ok(ToolOutput {
            content: vec![
                ContentBlock::Image(img),
                ContentBlock::Text(TextContent::new(format!(
                    "Captured {}x{} screenshot to {}",
                    shot.width,
                    shot.height,
                    out_path.display()
                ))),
            ],
            is_error: false,
            metadata: std::collections::BTreeMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// 13..=15. view_image / view_video / view_audio
// ---------------------------------------------------------------------------

pub struct ViewImageTool;

#[async_trait]
impl Tool for ViewImageTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "view_image".to_string(),
            description: "Inspect a local image file and return it as a multimodal image block."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": { "image_path": { "type": "string" } },
                "required": ["image_path"]
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_read".to_string()],
            target_param: Some("image_path".to_string()),
            policy_name: Some("ViewImage".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let raw_path = req_str(&args, "image_path")?;
        let path = ctx.resolve_path(raw_path);
        if !path.is_file() {
            return Ok(ToolOutput::error(format!(
                "Image file '{}' not found.",
                path.display()
            )));
        }
        let bytes = fs::read(&path)?;
        let mime = guess_mime(&path, "image/png");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let img = ImageContent {
            image_url: Some(format!("data:{mime};base64,{b64}")),
            ..Default::default()
        };
        Ok(ToolOutput {
            content: vec![
                ContentBlock::Image(img),
                ContentBlock::Text(TextContent::new(format!(
                    "Loaded image '{}' ({} bytes, {mime}).",
                    path.display(),
                    bytes.len()
                ))),
            ],
            is_error: false,
            metadata: std::collections::BTreeMap::new(),
        })
    }
}

pub struct ViewVideoTool;

#[async_trait]
impl Tool for ViewVideoTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "view_video".to_string(),
            description: "Inspect a local video file and return a video content block.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": { "video_path": { "type": "string" } },
                "required": ["video_path"]
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_read".to_string()],
            target_param: Some("video_path".to_string()),
            policy_name: Some("ViewVideo".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let raw_path = req_str(&args, "video_path")?;
        let path = ctx.resolve_path(raw_path);
        if !path.is_file() {
            return Ok(ToolOutput::error(format!(
                "Video file '{}' not found.",
                path.display()
            )));
        }
        let meta = fs::metadata(&path)?;
        let vid = VideoContent {
            video_url: Some(path_to_file_url(&path)),
            ..Default::default()
        };
        Ok(ToolOutput {
            content: vec![
                ContentBlock::Video(vid),
                ContentBlock::Text(TextContent::new(format!(
                    "Loaded video '{}' ({} bytes).",
                    path.display(),
                    meta.len()
                ))),
            ],
            is_error: false,
            metadata: std::collections::BTreeMap::new(),
        })
    }
}

pub struct ViewAudioTool;

#[async_trait]
impl Tool for ViewAudioTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "view_audio".to_string(),
            description: "Inspect a local audio file and return a base64 audio content block."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": { "audio_path": { "type": "string" } },
                "required": ["audio_path"]
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_read".to_string()],
            target_param: Some("audio_path".to_string()),
            policy_name: Some("ViewAudio".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let raw_path = req_str(&args, "audio_path")?;
        let path = ctx.resolve_path(raw_path);
        if !path.is_file() {
            return Ok(ToolOutput::error(format!(
                "Audio file '{}' not found.",
                path.display()
            )));
        }
        let bytes = fs::read(&path)?;
        let fmt = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("wav")
            .to_ascii_lowercase();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let aud = AudioContent {
            data: Some(b64),
            format: Some(fmt.clone()),
            ..Default::default()
        };
        Ok(ToolOutput {
            content: vec![
                ContentBlock::Audio(aud),
                ContentBlock::Text(TextContent::new(format!(
                    "Loaded audio '{}' ({} bytes, format={fmt}).",
                    path.display(),
                    bytes.len()
                ))),
            ],
            is_error: false,
            metadata: std::collections::BTreeMap::new(),
        })
    }
}

fn guess_mime(path: &Path, default_mime: &str) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("bmp") => "image/bmp",
        _ if default_mime == "image/png" => "image/png",
        _ => "application/octet-stream",
    }
}
