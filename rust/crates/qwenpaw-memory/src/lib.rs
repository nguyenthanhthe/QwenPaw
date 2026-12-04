//! Native pure-Rust ReMe memory engine for QwenPaw.
//!
//! Implements Markdown workspace storage under `<workspace>/memory/`,
//! SQLite FTS5 BM25 full-text search + BLOB `f32` cosine vector hybrid search,
//! YAML frontmatter/`#tag`/wiki-link graph extraction, snapshot backup/restore
//! for `undo_reindex`, live `notify` filesystem watching, proactive memory
//! triggers, and the memory backend registry.

#![forbid(unsafe_code)]

pub mod markdown;
pub mod registry;
pub mod store;
pub mod types;

pub use markdown::{
    chunk_markdown, extract_frontmatter_and_body, extract_links, extract_tags, normalize_tag,
    parse_markdown_document, MarkdownChunk, ParsedMarkdown,
};
pub use registry::{
    MemoryBackendRegistration, MemoryBackendRegistry, ProactiveConfig, ProactiveMemoryTrigger,
    ProactiveQueryResult, ProactiveTask,
};
pub use store::{MemoryStore, ReMeMemoryStore};
pub use types::{
    build_memory_guidance_prompt, MemoryBackendInfo, MemoryConfig, MemoryEmbedder, MemoryEntry,
    MemoryGraph, MemoryGraphEdge, MemoryGraphNode, MemoryReranker, MemorySearchQuery, MemoryStatus,
    MemoryTagCount, MemoryTagFile, OpenAiCompatibleEmbedder, OpenAiCompatibleReranker,
    MAX_MEMORY_TAG_QUERY_LENGTH, MAX_QUERY_CHARS, NO_RELEVANT_MEMORIES,
};
