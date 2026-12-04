//! Built-in file I/O, search, and file delivery tools (7 tools):
//! `read_file`, `write_file`, `edit_file`, `append_file`, `grep_search`,
//! `glob_search`, `send_file_to_user`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use async_trait::async_trait;
use globset::Glob;
use qwenpaw_storage::io::write_bytes_atomic;
use qwenpaw_types::{ContentBlock, FileContent, QwenPawError, Result, TextContent};
use regex::RegexBuilder;
use serde_json::{json, Value};
use walkdir::WalkDir;

use super::path_to_file_url;
use crate::registry::{Tool, ToolContext, ToolDefinition, ToolOutput};

const SKIPPED_DIRS: &[&str] = &[".git", "node_modules", "__pycache__", ".venv", "target"];

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| QwenPawError::Validation(format!("missing required parameter '{key}'")))
}

fn opt_usize(args: &Value, key: &str) -> Option<usize> {
    match args.get(key) {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| usize::try_from(v).ok()),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 1. read_file
// ---------------------------------------------------------------------------

pub struct ReadFileTool;

#[async_trait]
impl Tool for ReadFileTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "read_file".to_string(),
            description:
                "Read a file's contents, optionally sliced by 1-based start_line and end_line."
                    .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "file_path": { "type": "string", "description": "Path to file" },
                    "start_line": { "type": "integer", "description": "1-based start line (inclusive)" },
                    "end_line": { "type": "integer", "description": "1-based end line (inclusive)" }
                },
                "required": ["file_path"]
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_read".to_string()],
            target_param: Some("file_path".to_string()),
            policy_name: Some("ReadFile".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let raw_path = req_str(&args, "file_path")?;
        let path = ctx.resolve_path(raw_path);
        if !path.is_file() {
            return Ok(ToolOutput::error(format!(
                "Error: file '{}' does not exist.",
                path.display()
            )));
        }
        let content = fs::read_to_string(&path)?;
        let lines: Vec<&str> = content.lines().collect();
        let total = lines.len();
        let start = opt_usize(&args, "start_line").unwrap_or(1).max(1);
        let end = opt_usize(&args, "end_line").unwrap_or(total).min(total);
        if total == 0 || start > total || start > end {
            return Ok(ToolOutput::text(String::new()));
        }
        let mut out = String::new();
        for (idx, line) in lines[(start - 1)..end].iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(&format!("{}: {}", start + idx, line));
        }
        Ok(ToolOutput::text(out))
    }
}

// ---------------------------------------------------------------------------
// 2. write_file
// ---------------------------------------------------------------------------

pub struct WriteFileTool;

#[async_trait]
impl Tool for WriteFileTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "write_file".to_string(),
            description: "Create or overwrite a file atomically with UTF-8 text content."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "file_path": { "type": "string", "description": "Target file path" },
                    "content": { "type": "string", "description": "UTF-8 file content" }
                },
                "required": ["file_path", "content"]
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_write".to_string()],
            target_param: Some("file_path".to_string()),
            policy_name: Some("WriteFile".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let raw_path = req_str(&args, "file_path")?;
        let content = args.get("content").and_then(Value::as_str).ok_or_else(|| {
            QwenPawError::Validation("missing required parameter 'content'".into())
        })?;
        let path = ctx.resolve_path(raw_path);
        write_bytes_atomic(&path, content.as_bytes())?;
        Ok(ToolOutput::text(format!(
            "Wrote {} bytes to {}",
            content.len(),
            path.display()
        )))
    }
}

// ---------------------------------------------------------------------------
// 3. edit_file
// ---------------------------------------------------------------------------

pub struct EditFileTool;

#[async_trait]
impl Tool for EditFileTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "edit_file".to_string(),
            description: "Replace exact text `old_text` with `new_text` in an existing file."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "file_path": { "type": "string" },
                    "old_text": { "type": "string" },
                    "new_text": { "type": "string" }
                },
                "required": ["file_path", "old_text", "new_text"]
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_write".to_string()],
            target_param: Some("file_path".to_string()),
            policy_name: Some("EditFile".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let raw_path = req_str(&args, "file_path")?;
        let old_text = req_str(&args, "old_text")?;
        let new_text = args
            .get("new_text")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                QwenPawError::Validation("missing required parameter 'new_text'".into())
            })?;
        let path = ctx.resolve_path(raw_path);
        if !path.is_file() {
            return Ok(ToolOutput::error(format!(
                "Error: file '{}' does not exist.",
                path.display()
            )));
        }
        let existing = fs::read_to_string(&path)?;
        if !existing.contains(old_text) {
            return Ok(ToolOutput::error(format!(
                "Error: target text not found in '{}'.",
                path.display()
            )));
        }
        let updated = existing.replacen(old_text, new_text, 1);
        write_bytes_atomic(&path, updated.as_bytes())?;
        Ok(ToolOutput::text(format!(
            "Successfully edited {}",
            path.display()
        )))
    }
}

// ---------------------------------------------------------------------------
// 4. append_file
// ---------------------------------------------------------------------------

pub struct AppendFileTool;

#[async_trait]
impl Tool for AppendFileTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "append_file".to_string(),
            description: "Append UTF-8 text content to the end of a file (creating it if absent)."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "file_path": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["file_path", "content"]
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_write".to_string()],
            target_param: Some("file_path".to_string()),
            policy_name: Some("AppendFile".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let raw_path = req_str(&args, "file_path")?;
        let content = args.get("content").and_then(Value::as_str).ok_or_else(|| {
            QwenPawError::Validation("missing required parameter 'content'".into())
        })?;
        let path = ctx.resolve_path(raw_path);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
        f.write_all(content.as_bytes())?;
        f.flush()?;
        Ok(ToolOutput::text(format!(
            "Appended {} bytes to {}",
            content.len(),
            path.display()
        )))
    }
}

// ---------------------------------------------------------------------------
// 5. grep_search
// ---------------------------------------------------------------------------

pub struct GrepSearchTool;

#[async_trait]
impl Tool for GrepSearchTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "grep_search".to_string(),
            description: "Search files recursively by literal substring or regex with optional context lines and include glob.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "pattern": { "type": "string" },
                    "path": { "type": "string" },
                    "is_regex": { "type": "boolean", "default": false },
                    "case_sensitive": { "type": "boolean", "default": true },
                    "context_lines": { "type": "integer", "default": 0 },
                    "include_pattern": { "type": "string" },
                    "show_file": { "type": "boolean", "default": true }
                },
                "required": ["pattern"]
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_read".to_string()],
            target_param: Some("path".to_string()),
            policy_name: Some("GrepSearch".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let pattern = req_str(&args, "pattern")?;
        let search_root = args
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|p| ctx.resolve_path(p))
            .unwrap_or_else(|| ctx.resolve_path("."));
        let is_regex = args
            .get("is_regex")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let case_sensitive = args
            .get("case_sensitive")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let context_lines = opt_usize(&args, "context_lines").unwrap_or(0).min(10);
        let show_file = args
            .get("show_file")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let include_matcher = match args
            .get("include_pattern")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            Some(pat) => Some(
                Glob::new(pat)
                    .map_err(|e| QwenPawError::Validation(format!("invalid include_pattern: {e}")))?
                    .compile_matcher(),
            ),
            None => None,
        };

        let regex_pat = if is_regex {
            pattern.to_string()
        } else {
            regex::escape(pattern)
        };
        let re = RegexBuilder::new(&regex_pat)
            .case_insensitive(!case_sensitive)
            .build()
            .map_err(|e| QwenPawError::Validation(format!("invalid search pattern: {e}")))?;

        let mut hits = Vec::new();
        let max_hits = 500usize;

        if search_root.is_file() {
            grep_one_file(
                &search_root,
                &search_root,
                &re,
                context_lines,
                show_file,
                max_hits,
                &mut hits,
            );
        } else if search_root.is_dir() {
            for entry in WalkDir::new(&search_root)
                .into_iter()
                .filter_entry(|e| !is_skipped_dir(e.path(), &search_root))
                .flatten()
            {
                if hits.len() >= max_hits {
                    break;
                }
                if !entry.file_type().is_file() {
                    continue;
                }
                let p = entry.path();
                if let Some(m) = &include_matcher {
                    let rel = p.strip_prefix(&search_root).unwrap_or(p);
                    let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if !m.is_match(rel) && !m.is_match(fname) {
                        continue;
                    }
                }
                grep_one_file(
                    p,
                    &search_root,
                    &re,
                    context_lines,
                    show_file,
                    max_hits,
                    &mut hits,
                );
            }
        } else {
            return Ok(ToolOutput::error(format!(
                "Error: search path '{}' not found.",
                search_root.display()
            )));
        }

        if hits.is_empty() {
            Ok(ToolOutput::text("No matches found."))
        } else {
            Ok(ToolOutput::text(hits.join("\n")))
        }
    }
}

fn is_skipped_dir(path: &Path, root: &Path) -> bool {
    if path == root {
        return false;
    }
    path.is_dir()
        && path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| SKIPPED_DIRS.contains(&n))
}

fn grep_one_file(
    path: &Path,
    root: &Path,
    re: &regex::Regex,
    context_lines: usize,
    show_file: bool,
    max_hits: usize,
    out: &mut Vec<String>,
) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let lines: Vec<&str> = text.lines().collect();
    let display_path = path
        .strip_prefix(root)
        .ok()
        .filter(|rel| !rel.as_os_str().is_empty())
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");

    for (idx, line) in lines.iter().enumerate() {
        if out.len() >= max_hits {
            break;
        }
        if re.is_match(line) {
            let start = idx.saturating_sub(context_lines);
            let end = (idx + context_lines + 1).min(lines.len());
            for (j, ctx_line) in lines[start..end].iter().enumerate() {
                let line_no = start + j + 1;
                let sep = if start + j == idx { ':' } else { '-' };
                if show_file {
                    out.push(format!("{display_path}:{line_no}{sep}{ctx_line}"));
                } else {
                    out.push(format!("{line_no}{sep}{ctx_line}"));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 6. glob_search
// ---------------------------------------------------------------------------

pub struct GlobSearchTool;

#[async_trait]
impl Tool for GlobSearchTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "glob_search".to_string(),
            description:
                "Find files matching a glob pattern under a workspace or project directory."
                    .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "pattern": { "type": "string" },
                    "path": { "type": "string" }
                },
                "required": ["pattern"]
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_read".to_string()],
            target_param: Some("path".to_string()),
            policy_name: Some("GlobSearch".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let pattern = req_str(&args, "pattern")?;
        let root = args
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|p| ctx.resolve_path(p))
            .unwrap_or_else(|| ctx.resolve_path("."));
        if !root.is_dir() {
            return Ok(ToolOutput::error(format!(
                "Error: directory '{}' does not exist.",
                root.display()
            )));
        }

        let matcher = Glob::new(pattern)
            .map_err(|e| QwenPawError::Validation(format!("invalid glob pattern: {e}")))?
            .compile_matcher();

        let mut matches = Vec::new();
        for entry in WalkDir::new(&root)
            .into_iter()
            .filter_entry(|e| !is_skipped_dir(e.path(), &root))
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry.path().strip_prefix(&root).unwrap_or(entry.path());
            let fname = entry
                .path()
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if matcher.is_match(rel) || (!pattern.contains('/') && matcher.is_match(fname)) {
                matches.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
        matches.sort();
        if matches.is_empty() {
            Ok(ToolOutput::text("No matching files found."))
        } else {
            Ok(ToolOutput::text(matches.join("\n")))
        }
    }
}

// ---------------------------------------------------------------------------
// 7. send_file_to_user
// ---------------------------------------------------------------------------

pub struct SendFileToUserTool;

#[async_trait]
impl Tool for SendFileToUserTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "send_file_to_user".to_string(),
            description: "Deliver a local file attachment back to the user channel.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "file_path": { "type": "string" }
                },
                "required": ["file_path"]
            }),
            enabled_by_default: true,
            tool_type: "file".to_string(),
            requires_sandbox: vec!["file_read".to_string()],
            target_param: Some("file_path".to_string()),
            policy_name: Some("SendFileToUser".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let raw_path = req_str(&args, "file_path")?;
        let path = ctx.resolve_path(raw_path);
        if !path.is_file() {
            return Ok(ToolOutput::error(format!(
                "Error: file '{}' does not exist.",
                path.display()
            )));
        }
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("attachment")
            .to_string();
        let file_url = path_to_file_url(&path);
        let fc = FileContent {
            filename: Some(filename.clone()),
            file_url: Some(file_url.clone()),
            ..Default::default()
        };

        let mut out = ToolOutput {
            content: vec![
                ContentBlock::File(fc),
                ContentBlock::Text(TextContent::new(format!(
                    "Queued file '{filename}' for delivery ({file_url})."
                ))),
            ],
            is_error: false,
            metadata: std::collections::BTreeMap::new(),
        };
        out.metadata.insert(
            "file_path".to_string(),
            json!(path.to_string_lossy().to_string()),
        );
        Ok(out)
    }
}
