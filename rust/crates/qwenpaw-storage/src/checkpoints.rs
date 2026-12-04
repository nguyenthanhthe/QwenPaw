//! Pure `libgit2` (`git2`) workspace checkpoint repository — zero subprocess spawns
//! (100% EscapeScan-compliant), matching `src/qwenpaw/checkpoints/{models,repository,service}.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use git2::{Delta, FileMode, ObjectType, Oid, Repository, Signature, TreeWalkMode, TreeWalkResult};
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};

use crate::io::{ensure_safe_relative_path, write_bytes_atomic};

const REF_PREFIX: &str = "refs/qwenpaw/checkpoints/";
const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".checkpoints",
    "node_modules",
    "__pycache__",
    "target",
];

/// Metadata for one stored checkpoint reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointEntry {
    pub r#ref: String,
    pub kind: String,
    pub session_key: String,
    pub name: String,
    pub commit: String,
    pub timestamp_ms: i64,
    pub subject: String,
    #[serde(default)]
    pub query: Option<String>,
    pub channel: String,
    #[serde(default)]
    pub restore_index: Option<usize>,
    #[serde(default)]
    pub parent_commit: Option<String>,
    #[serde(default)]
    pub is_head: bool,
}

/// Result returned after writing a new checkpoint snapshot commit + ref.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotResult {
    pub r#ref: String,
    pub commit: String,
    pub tree: String,
    #[serde(default)]
    pub parent_commit: Option<String>,
    pub timestamp_ms: i64,
}

/// Single file change entry between two checkpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    pub path: String,
    pub status: String,
}

/// Planned workspace mutations for restoring a target checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePlan {
    pub target: String,
    pub commit: String,
    pub conversation_path: String,
    pub restore_paths: Vec<String>,
    pub delete_paths: Vec<String>,
    pub file_paths: Vec<String>,
    pub include_memory: bool,
    pub include_files: bool,
}

/// Result returned by [`CheckpointRepo::restore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreResult {
    pub target: String,
    pub commit: String,
    pub restored_paths: Vec<String>,
    #[serde(default)]
    pub pre_restore_ref: Option<String>,
    pub dry_run: bool,
    pub include_memory: bool,
    pub include_files: bool,
    pub deleted_paths: Vec<String>,
    pub file_paths: Vec<String>,
}

/// Result returned by [`CheckpointRepo::gc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcResult {
    pub deleted_refs: Vec<String>,
    pub kept_refs: Vec<String>,
    pub dry_run: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct CommitMetadata {
    kind: String,
    session_key: String,
    name: String,
    timestamp_ms: i64,
    subject: String,
    query: Option<String>,
    channel: String,
}

fn git_err(err: git2::Error) -> QwenPawError {
    QwenPawError::Storage(format!("git2 checkpoint error: {err}"))
}

fn sanitize_ref_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Bare `git2` checkpoint store snapshotting a workspace directory without touching `.git`
/// or spawning any external `git` process.
#[derive(Debug, Clone)]
pub struct CheckpointRepo {
    repo_dir: PathBuf,
    workspace_dir: PathBuf,
}

impl CheckpointRepo {
    /// Open or initialize a bare libgit2 repository at `repo_dir` snapshotting `workspace_dir`.
    pub fn init_or_open(
        repo_dir: impl Into<PathBuf>,
        workspace_dir: impl Into<PathBuf>,
    ) -> Result<Self> {
        let repo_dir = repo_dir.into();
        let workspace_dir = workspace_dir.into();
        fs::create_dir_all(&repo_dir)?;
        fs::create_dir_all(&workspace_dir)?;
        if Repository::open_bare(&repo_dir).is_err() {
            Repository::init_bare(&repo_dir).map_err(git_err)?;
        }
        Ok(Self {
            repo_dir,
            workspace_dir,
        })
    }

    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    pub fn workspace_dir(&self) -> &Path {
        &self.workspace_dir
    }

    fn open_repo(&self) -> Result<Repository> {
        Repository::open_bare(&self.repo_dir).map_err(git_err)
    }

    /// Snapshot all regular files under `workspace_dir` into a git2 tree + commit + named ref.
    pub fn create_snapshot(
        &self,
        session_key: &str,
        kind: &str,
        name: &str,
        subject: &str,
        query: Option<&str>,
        channel: &str,
    ) -> Result<SnapshotResult> {
        let repo = self.open_repo()?;
        let files = collect_workspace_files(&self.workspace_dir)?;
        let tree_oid = build_tree_from_files(&repo, &self.workspace_dir, &files)?;
        let tree = repo.find_tree(tree_oid).map_err(git_err)?;

        let ts_ms = Utc::now().timestamp_millis();
        let kind_seg = sanitize_ref_segment(kind);
        let sess_seg = sanitize_ref_segment(session_key);
        let name_seg = sanitize_ref_segment(name);
        let full_ref = format!("{REF_PREFIX}{kind_seg}/{sess_seg}/{name_seg}");

        // Chain off the latest commit for this session if present.
        let parent_oid = self.latest_session_commit(&repo, &sess_seg)?;
        let parent_commit = parent_oid
            .map(|oid| repo.find_commit(oid).map_err(git_err))
            .transpose()?;
        let parents: Vec<&git2::Commit<'_>> = parent_commit.iter().collect();

        let meta = CommitMetadata {
            kind: kind.to_string(),
            session_key: session_key.to_string(),
            name: name.to_string(),
            timestamp_ms: ts_ms,
            subject: subject.to_string(),
            query: query.map(ToOwned::to_owned),
            channel: channel.to_string(),
        };
        let message = format!("{subject}\n\n{}", serde_json::to_string(&meta)?);
        let sig =
            Signature::now("QwenPaw Checkpoint", "checkpoint@qwenpaw.local").map_err(git_err)?;
        let commit_oid = repo
            .commit(None, &sig, &sig, &message, &tree, &parents)
            .map_err(git_err)?;
        repo.reference(&full_ref, commit_oid, true, "qwenpaw checkpoint snapshot")
            .map_err(git_err)?;

        Ok(SnapshotResult {
            r#ref: full_ref,
            commit: commit_oid.to_string(),
            tree: tree_oid.to_string(),
            parent_commit: parent_oid.map(|o| o.to_string()),
            timestamp_ms: ts_ms,
        })
    }

    /// List checkpoints sorted newest-first, optionally filtered by `session_key` and `limit`.
    pub fn list_checkpoints(
        &self,
        session_key_filter: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<CheckpointEntry>> {
        let repo = self.open_repo()?;
        let refs = repo
            .references_glob(&format!("{REF_PREFIX}*"))
            .map_err(git_err)?;
        let mut entries = Vec::new();

        for reference in refs {
            let reference = reference.map_err(git_err)?;
            let Some(ref_name) = reference.name() else {
                continue;
            };
            let Some(oid) = reference.target() else {
                continue;
            };
            let commit = repo.find_commit(oid).map_err(git_err)?;
            let entry = parse_checkpoint_entry(ref_name, &commit);
            if let Some(filter) = session_key_filter {
                if entry.session_key != filter {
                    continue;
                }
            }
            entries.push(entry);
        }

        entries.sort_by(|a, b| {
            b.timestamp_ms
                .cmp(&a.timestamp_ms)
                .then_with(|| a.r#ref.cmp(&b.r#ref))
        });

        if let Some(first) = entries.first_mut() {
            first.is_head = true;
        }
        for (idx, item) in entries.iter_mut().enumerate() {
            item.restore_index = Some(idx);
        }
        if let Some(lim) = limit {
            entries.truncate(lim);
        }
        Ok(entries)
    }

    /// Compute file-level diff entries between two checkpoint refs or commit hex OIDs.
    pub fn diff_checkpoints(&self, from_target: &str, to_target: &str) -> Result<Vec<DiffEntry>> {
        let repo = self.open_repo()?;
        let from_oid = resolve_target_oid(&repo, from_target)?;
        let to_oid = resolve_target_oid(&repo, to_target)?;
        let from_tree = repo
            .find_commit(from_oid)
            .map_err(git_err)?
            .tree()
            .map_err(git_err)?;
        let to_tree = repo
            .find_commit(to_oid)
            .map_err(git_err)?
            .tree()
            .map_err(git_err)?;
        let diff = repo
            .diff_tree_to_tree(Some(&from_tree), Some(&to_tree), None)
            .map_err(git_err)?;

        let mut changes = Vec::new();
        for delta in diff.deltas() {
            let path = delta
                .new_file()
                .path()
                .or_else(|| delta.old_file().path())
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let status = match delta.status() {
                Delta::Added => "added",
                Delta::Deleted => "deleted",
                Delta::Modified => "modified",
                Delta::Renamed => "renamed",
                Delta::Copied => "copied",
                _ => "changed",
            };
            changes.push(DiffEntry {
                path,
                status: status.to_string(),
            });
        }
        changes.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(changes)
    }

    /// Plan which workspace paths will be restored or deleted when restoring `target`.
    pub fn plan_restore(
        &self,
        target: &str,
        include_memory: bool,
        include_files: bool,
    ) -> Result<RestorePlan> {
        let repo = self.open_repo()?;
        let commit_oid = resolve_target_oid(&repo, target)?;
        let commit = repo.find_commit(commit_oid).map_err(git_err)?;
        let tree = commit.tree().map_err(git_err)?;

        let snapshot_paths = list_tree_paths(&tree)?;
        let current_paths = collect_workspace_files(&self.workspace_dir)?;

        let mut restore_paths = Vec::new();
        let mut file_paths = Vec::new();
        let mut conversation_path = String::new();

        for rel in &snapshot_paths {
            if !include_path_for_restore(rel, include_memory, include_files) {
                continue;
            }
            if rel.ends_with(".db") || rel.ends_with(".sqlite") || rel.ends_with(".sqlite3") {
                if conversation_path.is_empty() {
                    conversation_path = rel.clone();
                }
            } else {
                file_paths.push(rel.clone());
            }
            restore_paths.push(rel.clone());
        }

        let snapshot_set: BTreeSet<&str> = snapshot_paths.iter().map(String::as_str).collect();
        let mut delete_paths = Vec::new();
        for cur in &current_paths {
            let rel_str = cur.to_string_lossy().replace('\\', "/");
            if !include_path_for_restore(&rel_str, include_memory, include_files) {
                continue;
            }
            if !snapshot_set.contains(rel_str.as_str()) {
                delete_paths.push(rel_str);
            }
        }

        restore_paths.sort();
        delete_paths.sort();
        file_paths.sort();

        Ok(RestorePlan {
            target: target.to_string(),
            commit: commit_oid.to_string(),
            conversation_path,
            restore_paths,
            delete_paths,
            file_paths,
            include_memory,
            include_files,
        })
    }

    /// Restore the workspace to `target` (ref or commit SHA), optionally writing a pre-restore safety snapshot.
    pub fn restore(
        &self,
        target: &str,
        include_memory: bool,
        include_files: bool,
        dry_run: bool,
        create_pre_restore_snapshot: bool,
    ) -> Result<RestoreResult> {
        let plan = self.plan_restore(target, include_memory, include_files)?;
        if dry_run {
            return Ok(RestoreResult {
                target: plan.target,
                commit: plan.commit,
                restored_paths: plan.restore_paths,
                pre_restore_ref: None,
                dry_run: true,
                include_memory,
                include_files,
                deleted_paths: plan.delete_paths,
                file_paths: plan.file_paths,
            });
        }

        let pre_restore_ref = if create_pre_restore_snapshot {
            let snap_name = format!("pre-restore-{}", Utc::now().timestamp_millis());
            let snap = self.create_snapshot(
                "system",
                "pre_restore",
                &snap_name,
                &format!("Pre-restore snapshot before {target}"),
                None,
                "system",
            )?;
            Some(snap.r#ref)
        } else {
            None
        };

        let repo = self.open_repo()?;
        let commit_oid = Oid::from_str(&plan.commit).map_err(git_err)?;
        let tree = repo
            .find_commit(commit_oid)
            .map_err(git_err)?
            .tree()
            .map_err(git_err)?;

        for rel_str in &plan.restore_paths {
            let safe_rel = ensure_safe_relative_path(Path::new(rel_str))?;
            let entry = tree.get_path(&safe_rel).map_err(git_err)?;
            let blob = repo.find_blob(entry.id()).map_err(git_err)?;
            let dest = self.workspace_dir.join(&safe_rel);
            write_bytes_atomic(&dest, blob.content())?;
        }

        for rel_str in &plan.delete_paths {
            let safe_rel = ensure_safe_relative_path(Path::new(rel_str))?;
            let target_path = self.workspace_dir.join(&safe_rel);
            if target_path.is_file() {
                let _ = fs::remove_file(&target_path);
            }
        }

        Ok(RestoreResult {
            target: plan.target,
            commit: plan.commit,
            restored_paths: plan.restore_paths,
            pre_restore_ref,
            dry_run: false,
            include_memory,
            include_files,
            deleted_paths: plan.delete_paths,
            file_paths: plan.file_paths,
        })
    }

    /// Garbage-collect old checkpoint refs, retaining at most `keep_latest` newest entries.
    pub fn gc(&self, keep_latest: usize, dry_run: bool) -> Result<GcResult> {
        let entries = self.list_checkpoints(None, None)?;
        let mut kept_refs = Vec::new();
        let mut deleted_refs = Vec::new();
        let repo = self.open_repo()?;

        for (idx, entry) in entries.into_iter().enumerate() {
            if idx < keep_latest {
                kept_refs.push(entry.r#ref);
            } else {
                if !dry_run {
                    if let Ok(mut r) = repo.find_reference(&entry.r#ref) {
                        r.delete().map_err(git_err)?;
                    }
                }
                deleted_refs.push(entry.r#ref);
            }
        }
        Ok(GcResult {
            deleted_refs,
            kept_refs,
            dry_run,
        })
    }

    fn latest_session_commit(&self, repo: &Repository, sess_seg: &str) -> Result<Option<Oid>> {
        let refs = repo
            .references_glob(&format!("{REF_PREFIX}*"))
            .map_err(git_err)?;
        let mut best: Option<(i64, Oid)> = None;
        for reference in refs {
            let reference = reference.map_err(git_err)?;
            let Some(name) = reference.name() else {
                continue;
            };
            let rest = name.strip_prefix(REF_PREFIX).unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.get(1).copied() != Some(sess_seg) {
                continue;
            }
            let Some(oid) = reference.target() else {
                continue;
            };
            if let Ok(commit) = repo.find_commit(oid) {
                let entry = parse_checkpoint_entry(name, &commit);
                if best.is_none_or(|(best_ts, _)| entry.timestamp_ms > best_ts) {
                    best = Some((entry.timestamp_ms, oid));
                }
            }
        }
        Ok(best.map(|(_, oid)| oid))
    }
}

fn include_path_for_restore(rel: &str, include_memory: bool, include_files: bool) -> bool {
    let is_memory = rel.starts_with("memory/") || rel == "MEMORY.md";
    if is_memory {
        include_memory
    } else {
        include_files
    }
}

fn resolve_target_oid(repo: &Repository, target: &str) -> Result<Oid> {
    if let Ok(reference) = repo.find_reference(target) {
        if let Some(oid) = reference.target() {
            return Ok(oid);
        }
    }
    if let Ok(oid) = Oid::from_str(target) {
        if repo.find_commit(oid).is_ok() {
            return Ok(oid);
        }
    }
    Err(QwenPawError::NotFound(format!(
        "checkpoint target '{target}' not found"
    )))
}

fn parse_checkpoint_entry(ref_name: &str, commit: &git2::Commit<'_>) -> CheckpointEntry {
    let msg = commit.message().unwrap_or("");
    let parent_commit = commit.parent_id(0).ok().map(|o| o.to_string());
    if let Some((_, json_part)) = msg.split_once("\n\n") {
        if let Ok(meta) = serde_json::from_str::<CommitMetadata>(json_part.trim()) {
            return CheckpointEntry {
                r#ref: ref_name.to_string(),
                kind: meta.kind,
                session_key: meta.session_key,
                name: meta.name,
                commit: commit.id().to_string(),
                timestamp_ms: meta.timestamp_ms,
                subject: meta.subject,
                query: meta.query,
                channel: meta.channel,
                restore_index: None,
                parent_commit,
                is_head: false,
            };
        }
    }

    let rest = ref_name.strip_prefix(REF_PREFIX).unwrap_or(ref_name);
    let mut parts = rest.splitn(3, '/');
    let kind = parts.next().unwrap_or("manual").to_string();
    let session_key = parts.next().unwrap_or("default").to_string();
    let name = parts.next().unwrap_or(ref_name).to_string();
    CheckpointEntry {
        r#ref: ref_name.to_string(),
        kind,
        session_key,
        name,
        commit: commit.id().to_string(),
        timestamp_ms: commit.time().seconds().saturating_mul(1000),
        subject: commit.summary().unwrap_or("").to_string(),
        query: None,
        channel: "console".to_string(),
        restore_index: None,
        parent_commit,
        is_head: false,
    }
}

fn collect_workspace_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    collect_recursive(root, root, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_recursive(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if IGNORED_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            collect_recursive(root, &path, out)?;
        } else if file_type.is_file() {
            if name_str.ends_with(".tmp") || name_str.ends_with(".lock") {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_path_buf());
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct TreeNode {
    files: BTreeMap<String, Oid>,
    dirs: BTreeMap<String, TreeNode>,
}

fn build_tree_from_files(
    repo: &Repository,
    workspace_dir: &Path,
    rel_files: &[PathBuf],
) -> Result<Oid> {
    let mut root = TreeNode::default();
    for rel in rel_files {
        let full = workspace_dir.join(rel);
        let bytes = fs::read(&full)?;
        let blob_oid = repo.blob(&bytes).map_err(git_err)?;
        let comps: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect();
        insert_tree_node(&mut root, &comps, blob_oid);
    }
    write_tree_node(repo, &root)
}

fn insert_tree_node(node: &mut TreeNode, comps: &[String], blob_oid: Oid) {
    if comps.len() == 1 {
        node.files.insert(comps[0].clone(), blob_oid);
    } else if comps.len() > 1 {
        let child = node.dirs.entry(comps[0].clone()).or_default();
        insert_tree_node(child, &comps[1..], blob_oid);
    }
}

fn write_tree_node(repo: &Repository, node: &TreeNode) -> Result<Oid> {
    let mut builder = repo.treebuilder(None).map_err(git_err)?;
    for (name, blob_oid) in &node.files {
        builder
            .insert(name, *blob_oid, FileMode::Blob.into())
            .map_err(git_err)?;
    }
    for (dir_name, child) in &node.dirs {
        let child_oid = write_tree_node(repo, child)?;
        builder
            .insert(dir_name, child_oid, FileMode::Tree.into())
            .map_err(git_err)?;
    }
    builder.write().map_err(git_err)
}

fn list_tree_paths(tree: &git2::Tree<'_>) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    tree.walk(TreeWalkMode::PreOrder, |root, entry| {
        if entry.kind() == Some(ObjectType::Blob) {
            if let Some(name) = entry.name() {
                paths.push(format!("{root}{name}"));
            }
        }
        TreeWalkResult::Ok
    })
    .map_err(git_err)?;
    paths.sort();
    Ok(paths)
}
