//! Markdown frontmatter, `#tag`, wiki-link `[[...]]`, markdown link, and
//! deterministic chunk parsing for ReMe memory files.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;

use crate::types::MAX_MEMORY_TAG_QUERY_LENGTH;

/// Parsed metadata and content extracted from a Markdown memory note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMarkdown {
    pub name: Option<String>,
    pub description: Option<String>,
    pub frontmatter: BTreeMap<String, String>,
    pub tags: Vec<String>,
    /// Extracted `(target, kind)` links where `kind` is `"wikilink"` or `"markdown_link"`.
    pub links: Vec<(String, String)>,
    pub body: String,
}

/// One text chunk produced from a Markdown file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkdownChunk {
    pub chunk_index: usize,
    pub content: String,
    pub start_line: usize,
    pub end_line: usize,
}

/// Normalize a raw tag according to `src/qwenpaw/agents/memory/reme_tags.py`:
/// strip leading `#`, collapse whitespace to `_`, lowercase, and verify length & alnum.
pub fn normalize_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('#').trim();
    let joined = trimmed.split_whitespace().collect::<Vec<_>>().join("_");
    let canonical = joined.to_lowercase();
    if canonical.is_empty()
        || canonical.chars().count() > MAX_MEMORY_TAG_QUERY_LENGTH
        || !canonical.chars().any(char::is_alphanumeric)
    {
        return None;
    }
    Some(canonical)
}

/// Parse optional leading YAML frontmatter delimited by `---` lines.
///
/// Returns `(frontmatter_scalars, frontmatter_tags, body)`.
pub fn extract_frontmatter_and_body(
    content: &str,
) -> (BTreeMap<String, String>, Vec<String>, String) {
    let mut lines = content.lines();
    let Some(first) = lines.next() else {
        return (BTreeMap::new(), Vec::new(), String::new());
    };
    if first.trim() != "---" {
        return (BTreeMap::new(), Vec::new(), content.to_string());
    }

    let mut fm_lines = Vec::new();
    let mut found_end = false;
    let mut body_lines = Vec::new();
    for line in lines {
        if !found_end {
            if line.trim() == "---" || line.trim() == "..." {
                found_end = true;
            } else {
                fm_lines.push(line);
            }
        } else {
            body_lines.push(line);
        }
    }

    if !found_end {
        return (BTreeMap::new(), Vec::new(), content.to_string());
    }

    let mut scalars = BTreeMap::new();
    let mut tags = Vec::new();
    let mut active_list_key: Option<String> = None;

    for raw_line in fm_lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(item) = trimmed.strip_prefix("- ") {
            if matches!(active_list_key.as_deref(), Some("tags" | "memory_tags")) {
                if let Some(tag) = normalize_tag(unquote_yaml_scalar(item)) {
                    tags.push(tag);
                }
            }
            continue;
        }
        active_list_key = None;
        let Some((key_raw, val_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key_raw.trim().to_lowercase();
        let val = val_raw.trim();
        if matches!(key.as_str(), "tags" | "memory_tags") {
            if val.is_empty() {
                active_list_key = Some(key);
            } else if val.starts_with('[') && val.ends_with(']') {
                let inner = &val[1..val.len() - 1];
                for part in inner.split(',') {
                    if let Some(tag) = normalize_tag(unquote_yaml_scalar(part)) {
                        tags.push(tag);
                    }
                }
            } else {
                for part in val.split(',') {
                    if let Some(tag) = normalize_tag(unquote_yaml_scalar(part)) {
                        tags.push(tag);
                    }
                }
            }
        } else if !val.is_empty() {
            scalars.insert(key, unquote_yaml_scalar(val).to_string());
        }
    }

    (scalars, tags, body_lines.join("\n"))
}

fn unquote_yaml_scalar(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

/// Remove fenced code blocks and inline code spans before scanning tags/links.
fn strip_code_spans(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut in_fence = false;
    for line in body.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            out.push('\n');
            continue;
        }
        if in_fence {
            out.push('\n');
            continue;
        }
        let mut in_inline = false;
        for ch in line.chars() {
            if ch == '`' {
                in_inline = !in_inline;
            } else if !in_inline {
                out.push(ch);
            }
        }
        out.push('\n');
    }
    out
}

/// Extract normalized inline `#tag` tokens from Markdown body text.
pub fn extract_tags(body: &str) -> Vec<String> {
    static TAG_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = TAG_RE.get_or_init(|| {
        // Must follow start-of-line or whitespace/opening punctuation (avoid URL fragments).
        Regex::new(r"(?:^|[\s(\[（【，、。;；])#([^\s#`\[\](){}<>.,!?;:，。！？；：]+)").ok()
    });
    let cleaned = strip_code_spans(body);
    let mut set = BTreeSet::new();
    if let Some(re) = re {
        for caps in re.captures_iter(&cleaned) {
            if let Some(m) = caps.get(1) {
                if let Some(tag) = normalize_tag(m.as_str()) {
                    set.insert(tag);
                }
            }
        }
    }
    set.into_iter().collect()
}

/// Extract wiki-links (`[[Target]]` / `[[Target|Alias]]`) and local markdown links
/// (`[label](note.md)`) from Markdown body text.
pub fn extract_links(body: &str) -> Vec<(String, String)> {
    static WIKI_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static MD_LINK_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let wiki_re =
        WIKI_RE.get_or_init(|| Regex::new(r"\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|[^\]]*)?\]\]").ok());
    let md_re = MD_LINK_RE.get_or_init(|| Regex::new(r"\[[^\]]+\]\(([^)\s]+)\)").ok());

    let cleaned = strip_code_spans(body);
    let mut seen = BTreeSet::new();
    let mut links = Vec::new();

    if let Some(re) = wiki_re {
        for caps in re.captures_iter(&cleaned) {
            if let Some(m) = caps.get(1) {
                let target = m.as_str().trim();
                if !target.is_empty() && seen.insert((target.to_string(), "wikilink".to_string())) {
                    links.push((target.to_string(), "wikilink".to_string()));
                }
            }
        }
    }

    if let Some(re) = md_re {
        for caps in re.captures_iter(&cleaned) {
            if let Some(m) = caps.get(1) {
                let raw = m.as_str().trim();
                let lower = raw.to_lowercase();
                if lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("mailto:")
                    || lower.starts_with('#')
                {
                    continue;
                }
                let target = raw.split('#').next().unwrap_or(raw).trim();
                if !target.is_empty()
                    && seen.insert((target.to_string(), "markdown_link".to_string()))
                {
                    links.push((target.to_string(), "markdown_link".to_string()));
                }
            }
        }
    }

    links
}

/// Parse a full Markdown document into metadata, deduplicated tags, links, and body.
pub fn parse_markdown_document(content: &str) -> ParsedMarkdown {
    let (frontmatter, fm_tags, body) = extract_frontmatter_and_body(content);
    let mut all_tags: BTreeSet<String> = fm_tags.into_iter().collect();
    for tag in extract_tags(&body) {
        all_tags.insert(tag);
    }
    let links = extract_links(&body);
    let name = frontmatter
        .get("name")
        .or_else(|| frontmatter.get("title"))
        .cloned();
    let description = frontmatter.get("description").cloned();
    ParsedMarkdown {
        name,
        description,
        frontmatter,
        tags: all_tags.into_iter().collect(),
        links,
        body,
    }
}

/// Split Markdown text into bounded overlapping chunks preserving line ranges.
pub fn chunk_markdown(content: &str, max_chars: usize, overlap_chars: usize) -> Vec<MarkdownChunk> {
    let max_chars = max_chars.max(64);
    let overlap_chars = overlap_chars.min(max_chars / 2);
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }

    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut chunk_index = 0usize;

    while start < lines.len() {
        let mut end = start;
        let mut char_count = 0usize;
        while end < lines.len() {
            let line_len = lines[end].chars().count() + 1;
            if end > start && char_count + line_len > max_chars {
                break;
            }
            char_count += line_len;
            end += 1;
        }
        let slice = lines[start..end].join("\n");
        let trimmed = slice.trim();
        if !trimmed.is_empty() {
            chunks.push(MarkdownChunk {
                chunk_index,
                content: trimmed.to_string(),
                start_line: start + 1,
                end_line: end,
            });
            chunk_index += 1;
        }
        if end >= lines.len() {
            break;
        }
        // Step back for overlap lines without stalling.
        let mut back_chars = 0usize;
        let mut next_start = end;
        while next_start > start + 1 && back_chars < overlap_chars {
            next_start -= 1;
            back_chars += lines[next_start].chars().count() + 1;
        }
        start = next_start;
    }

    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_frontmatter_tags_and_links() {
        let md = "\
---
name: Architecture Notes
description: Core design choices
tags: [Rust, Memory Engine]
---
# Overview
Uses [[SQLite FTS5|FTS5]] and [Storage](./storage.md).
Discusses #hybrid_search and #日本語.
```
#not_a_tag [[NotALink]]
```
See https://example.com/#ignored_frag
";
        let parsed = parse_markdown_document(md);
        assert_eq!(parsed.name.as_deref(), Some("Architecture Notes"));
        assert_eq!(parsed.description.as_deref(), Some("Core design choices"));
        assert!(parsed.tags.contains(&"rust".to_string()));
        assert!(parsed.tags.contains(&"memory_engine".to_string()));
        assert!(parsed.tags.contains(&"hybrid_search".to_string()));
        assert!(parsed.tags.contains(&"日本語".to_string()));
        assert!(!parsed.tags.contains(&"not_a_tag".to_string()));
        assert!(!parsed.tags.contains(&"ignored_frag".to_string()));
        assert!(parsed
            .links
            .contains(&("SQLite FTS5".to_string(), "wikilink".to_string())));
        assert!(parsed
            .links
            .contains(&("./storage.md".to_string(), "markdown_link".to_string())));
        assert!(!parsed.links.iter().any(|(t, _)| t == "NotALink"));
    }
}
