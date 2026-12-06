//! Safe, boundary-checked workspace file and project-directory service matching
//! `src/qwenpaw/services/{workspace_files,project_directory}.py` and `/api/workspace/*`.

use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use qwenpaw_storage::io::write_bytes_atomic;
use qwenpaw_types::constants::{current_home_dir, expand_tilde, normalize_resolved_path};
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::fs_rules::{probe_name_rules, NameRules};
use serde::{Deserialize, Serialize};

const DEFAULT_PAGE_SIZE: usize = 200;
const MAX_PAGE_SIZE: usize = 500;
const MAX_API_PATH_BYTES: usize = 4096;

const SKIPPED_NAMES: &[&str] = &[
    ".git",
    ".hypothesis",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "node_modules",
];

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "aux", "con", "nul", "prn", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

const TEXT_EXTENSIONS: &[&str] = &[
    "bash", "c", "cc", "cpp", "css", "csv", "go", "h", "htm", "html", "ini", "java", "js", "json",
    "jsx", "less", "log", "md", "mdx", "php", "py", "rb", "rs", "scss", "sh", "sql", "swift",
    "toml", "ts", "tsx", "txt", "xml", "yaml", "yml",
];

const IMAGE_EXTENSIONS: &[&str] = &["bmp", "gif", "ico", "jpeg", "jpg", "png", "svg", "webp"];

/// Markdown file metadata returned by `GET /api/workspace/files` and `/memory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdFileInfo {
    pub filename: String,
    pub path: String,
    pub size: u64,
    pub created_time: String,
    pub modified_time: String,
}

/// Single entry inside a workspace directory tree page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTreeEntry {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub modified_time: String,
    pub is_text: bool,
    pub is_image: bool,
}

/// Paginated directory listing returned by `GET /api/workspace/tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTreePage {
    pub path: String,
    pub entries: Vec<FileTreeEntry>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// File metadata returned by `GET /api/workspace/file-metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataView {
    pub path: String,
    pub exists: bool,
    pub is_dir: bool,
    pub size: u64,
    pub is_text: bool,
    pub is_image: bool,
    pub modified_time: Option<String>,
}

/// Project directory status view returned by `/api/workspace/project-directory*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDirView {
    pub path: String,
    #[serde(default)]
    pub label: Option<String>,
    pub exists: bool,
    pub is_workspace: bool,
}

/// Boundary-safe filesystem manager for one agent workspace.
#[derive(Debug, Clone)]
pub struct WorkspaceFileService {
    workspace_dir: PathBuf,
    name_rules: NameRules,
}

impl WorkspaceFileService {
    /// Create a workspace file service rooted at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        let workspace_dir = workspace_dir.into();
        let name_rules = probe_name_rules(&workspace_dir);
        Self {
            workspace_dir,
            name_rules,
        }
    }

    pub fn workspace_dir(&self) -> &Path {
        &self.workspace_dir
    }

    pub fn name_rules(&self) -> NameRules {
        self.name_rules
    }

    /// Safely resolve `rel_path` strictly inside `self.workspace_dir`, rejecting traversal,
    /// absolute paths, overly long paths, Windows reserved device names, and escaping symlinks.
    pub fn resolve_inside(&self, rel_path: &str) -> Result<PathBuf> {
        if rel_path.len() > MAX_API_PATH_BYTES {
            return Err(QwenPawError::Validation(
                "workspace path exceeds maximum length".to_string(),
            ));
        }
        let cleaned_str = rel_path.trim().trim_start_matches("./");
        let p = Path::new(cleaned_str);
        let mut normalized = PathBuf::new();
        for comp in p.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    let stem = s.split('.').next().unwrap_or("").to_ascii_lowercase();
                    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
                        return Err(QwenPawError::Validation(format!(
                            "reserved filename '{s}' is not permitted"
                        )));
                    }
                    normalized.push(seg);
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(QwenPawError::SandboxViolation(format!(
                        "path '{rel_path}' escapes workspace boundary"
                    )));
                }
            }
        }

        let canonical_root = normalize_resolved_path(
            self.workspace_dir
                .canonicalize()
                .unwrap_or_else(|_| self.workspace_dir.clone()),
        );
        let joined = canonical_root.join(&normalized);

        if joined.exists() {
            let canonical_target = normalize_resolved_path(joined.canonicalize()?);
            if !canonical_target.starts_with(&canonical_root) {
                return Err(QwenPawError::SandboxViolation(format!(
                    "symlink '{rel_path}' escapes workspace boundary"
                )));
            }
            return Ok(canonical_target);
        }

        // Check nearest existing ancestor against symlink escapes.
        let mut cursor = joined.parent();
        while let Some(anc) = cursor {
            if anc.exists() {
                let can_anc = normalize_resolved_path(anc.canonicalize()?);
                if !can_anc.starts_with(&canonical_root) {
                    return Err(QwenPawError::SandboxViolation(format!(
                        "ancestor of '{rel_path}' escapes workspace boundary"
                    )));
                }
                break;
            }
            cursor = anc.parent();
        }
        Ok(joined)
    }

    /// List root-level markdown (`*.md`) files matching `GET /api/workspace/files`.
    pub fn list_md_files(&self) -> Result<Vec<MdFileInfo>> {
        list_md_in_dir(&self.workspace_dir, &self.workspace_dir)
    }

    /// List markdown files under `<workspace>/memory` matching `GET /api/workspace/memory`.
    pub fn list_memory_files(&self) -> Result<Vec<MdFileInfo>> {
        let mem_dir = self.workspace_dir.join("memory");
        if !mem_dir.is_dir() {
            return Ok(Vec::new());
        }
        list_md_in_dir(&mem_dir, &self.workspace_dir)
    }

    /// Read a root-level markdown file by filename (e.g. `AGENTS.md`).
    pub fn read_md_file(&self, md_name: &str) -> Result<String> {
        if md_name.contains('/') || md_name.contains('\\') || !md_name.ends_with(".md") {
            return Err(QwenPawError::Validation(format!(
                "invalid markdown filename '{md_name}'"
            )));
        }
        self.read_file_content(md_name)
    }

    /// Write a root-level markdown file atomically.
    pub fn write_md_file(&self, md_name: &str, content: &str) -> Result<()> {
        if md_name.contains('/') || md_name.contains('\\') || !md_name.ends_with(".md") {
            return Err(QwenPawError::Validation(format!(
                "invalid markdown filename '{md_name}'"
            )));
        }
        self.write_file_content(md_name, content)
    }

    /// Read any text file strictly inside the workspace.
    pub fn read_file_content(&self, rel_path: &str) -> Result<String> {
        let target = self.resolve_inside(rel_path)?;
        if !target.is_file() {
            return Err(QwenPawError::NotFound(format!(
                "workspace file '{rel_path}' not found"
            )));
        }
        Ok(fs::read_to_string(target)?)
    }

    /// Atomically write any text file strictly inside the workspace.
    pub fn write_file_content(&self, rel_path: &str, content: &str) -> Result<()> {
        let target = self.resolve_inside(rel_path)?;
        write_bytes_atomic(&target, content.as_bytes())
    }

    /// Return metadata for a workspace-relative path.
    pub fn file_metadata(&self, rel_path: &str) -> Result<FileMetadataView> {
        let target = self.resolve_inside(rel_path)?;
        if !target.exists() {
            return Ok(FileMetadataView {
                path: rel_path.to_string(),
                exists: false,
                is_dir: false,
                size: 0,
                is_text: is_text_path(&target),
                is_image: is_image_path(&target),
                modified_time: None,
            });
        }
        let meta = fs::metadata(&target)?;
        Ok(FileMetadataView {
            path: rel_path.to_string(),
            exists: true,
            is_dir: meta.is_dir(),
            size: meta.len(),
            is_text: is_text_path(&target),
            is_image: is_image_path(&target),
            modified_time: meta.modified().ok().map(format_sys_time),
        })
    }

    /// Paginated single-directory listing matching `GET /api/workspace/tree`.
    pub fn tree(
        &self,
        rel_dir: &str,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<FileTreePage> {
        let canonical_root = normalize_resolved_path(
            self.workspace_dir
                .canonicalize()
                .unwrap_or_else(|_| self.workspace_dir.clone()),
        );
        let dir_path = if rel_dir.trim().is_empty() || rel_dir == "." {
            canonical_root.clone()
        } else {
            self.resolve_inside(rel_dir)?
        };
        if !dir_path.is_dir() {
            return Err(QwenPawError::NotFound(format!(
                "directory '{rel_dir}' not found"
            )));
        }

        let page_size = limit.unwrap_or(DEFAULT_PAGE_SIZE).clamp(1, MAX_PAGE_SIZE);
        let offset: usize = cursor.and_then(|c| c.parse().ok()).unwrap_or(0);

        let mut entries = Vec::new();
        for item in fs::read_dir(&dir_path)? {
            let item = item?;
            let fname = item.file_name();
            let name = fname.to_string_lossy().to_string();
            if SKIPPED_NAMES.contains(&name.as_str()) {
                continue;
            }
            let ft = item.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            let full = item.path();
            let meta = item.metadata()?;
            let rel = full
                .strip_prefix(&canonical_root)
                .or_else(|_| full.strip_prefix(&self.workspace_dir))
                .unwrap_or(&full)
                .to_string_lossy()
                .replace('\\', "/");
            entries.push(FileTreeEntry {
                name,
                path: rel,
                kind: if ft.is_dir() { "directory" } else { "file" }.to_string(),
                size: if ft.is_dir() { 0 } else { meta.len() },
                modified_time: meta
                    .modified()
                    .map(format_sys_time)
                    .unwrap_or_else(|_| Utc::now().to_rfc3339()),
                is_text: !ft.is_dir() && is_text_path(&full),
                is_image: !ft.is_dir() && is_image_path(&full),
            });
        }

        // Directories first, then normalized name key ascending.
        let rules = self.name_rules;
        entries.sort_by(|a, b| {
            let a_dir = a.kind == "directory";
            let b_dir = b.kind == "directory";
            b_dir
                .cmp(&a_dir)
                .then_with(|| rules.key(&a.name).cmp(&rules.key(&b.name)))
        });

        let total = entries.len();
        let sliced: Vec<FileTreeEntry> = entries.into_iter().skip(offset).take(page_size).collect();
        let next_offset = offset + sliced.len();
        let has_more = next_offset < total;
        let next_cursor = has_more.then(|| next_offset.to_string());

        Ok(FileTreePage {
            path: rel_dir.to_string(),
            entries: sliced,
            next_cursor,
            has_more,
        })
    }

    /// Inspect a list of configured project directory entries.
    pub fn validate_project_dirs(&self, dirs: &[(String, Option<String>)]) -> Vec<ProjectDirView> {
        let home = current_home_dir();
        let canonical_ws = canonicalize_best_effort(&self.workspace_dir);
        let ws_key = self
            .name_rules
            .key(&canonical_ws.to_string_lossy().replace('\\', "/"));
        dirs.iter()
            .map(|(raw_path, label)| {
                let trimmed = raw_path.trim();
                let canonical_p = if trimmed.is_empty() {
                    None
                } else {
                    let expanded = normalize_resolved_path(expand_tilde(trimmed, home.as_deref()));
                    Some(canonicalize_best_effort(&expanded))
                };
                let exists = canonical_p.as_ref().is_some_and(|p| p.is_dir());
                let is_workspace = canonical_p.as_ref().is_some_and(|p| {
                    self.name_rules.key(&p.to_string_lossy().replace('\\', "/")) == ws_key
                });
                ProjectDirView {
                    path: raw_path.clone(),
                    label: label.clone(),
                    exists,
                    is_workspace,
                }
            })
            .collect()
    }
}

fn list_md_in_dir(dir: &Path, root: &Path) -> Result<Vec<MdFileInfo>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !fname.ends_with(".md") {
            continue;
        }
        let meta = entry.metadata()?;
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let modified_time = meta
            .modified()
            .map(format_sys_time)
            .unwrap_or_else(|_| Utc::now().to_rfc3339());
        let created_time = meta
            .created()
            .map(format_sys_time)
            .unwrap_or_else(|_| modified_time.clone());
        out.push(MdFileInfo {
            filename: fname.to_string(),
            path: rel,
            size: meta.len(),
            created_time,
            modified_time,
        });
    }
    out.sort_by(|a, b| a.filename.cmp(&b.filename));
    Ok(out)
}

fn format_sys_time(t: std::time::SystemTime) -> String {
    let dt: DateTime<Utc> = t.into();
    dt.to_rfc3339()
}

fn is_text_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| TEXT_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
}

fn is_image_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| IMAGE_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    let stripped = normalize_resolved_path(path.to_path_buf());
    let abs = if stripped.is_absolute() {
        stripped
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(stripped)
    } else {
        stripped
    };
    let normalized = normalize_lexical(&abs);
    let mut existing = normalized.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                match existing.parent() {
                    Some(parent) => existing = parent,
                    None => break,
                }
            }
            None => break,
        }
    }
    let resolved = match fs::canonicalize(existing) {
        Ok(mut canon) => {
            for part in tail.into_iter().rev() {
                canon.push(part);
            }
            canon
        }
        Err(_) => normalized,
    };
    normalize_resolved_path(resolved)
}
