//! Internal pure-Rust shell normalization, POSIX shlex tokenization, and path
//! expansion helpers shared across `tool_guard` and `governance`.
//!
//! Kept internal to `qwenpaw-security` so this crate has zero dependency on
//! `qwenpaw-utils` and can compile in parallel.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Remove POSIX `\` + newline continuations outside single quotes.
///
/// Matches `src/qwenpaw/utils/shell_normalization.py::normalize_posix_line_continuations`.
pub fn normalize_posix_line_continuations(command: &str) -> String {
    if !command.contains("\\\n") && !command.contains("\\\r\n") {
        return command.to_string();
    }

    let chars: Vec<char> = command.chars().collect();
    let len = chars.len();
    let mut result = String::with_capacity(command.len());
    let mut quote: Option<char> = None;
    let mut index = 0;

    while index < len {
        let ch = chars[index];

        if quote == Some('\'') {
            result.push(ch);
            if ch == '\'' {
                quote = None;
            }
            index += 1;
            continue;
        }

        if ch == '\\' {
            if index + 1 < len && chars[index + 1] == '\n' {
                index += 2;
                continue;
            }
            if index + 2 < len && chars[index + 1] == '\r' && chars[index + 2] == '\n' {
                index += 3;
                continue;
            }

            result.push(ch);
            if index + 1 < len {
                result.push(chars[index + 1]);
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }

        result.push(ch);
        if ch == '"' {
            quote = if quote == Some('"') { None } else { Some('"') };
        } else if ch == '\'' && quote.is_none() {
            quote = Some('\'');
        }
        index += 1;
    }

    result
}

/// POSIX `shlex.split` equivalent (pure Rust).
pub fn shlex_split_posix(input: &str) -> Result<Vec<String>, ()> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut chars = input.chars().peekable();
    let mut quote: Option<char> = None;

    while let Some(ch) = chars.next() {
        match quote {
            None => {
                if matches!(ch, ' ' | '\t' | '\r' | '\n') {
                    if has_token {
                        tokens.push(std::mem::take(&mut current));
                        has_token = false;
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    has_token = true;
                } else if ch == '\\' {
                    if let Some(next_ch) = chars.next() {
                        current.push(next_ch);
                        has_token = true;
                    } else {
                        return Err(());
                    }
                } else {
                    current.push(ch);
                    has_token = true;
                }
            }
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    match chars.peek().copied() {
                        Some('"' | '\\' | '$' | '`') => {
                            if let Some(escaped) = chars.next() {
                                current.push(escaped);
                            }
                        }
                        Some(_) => {
                            current.push('\\');
                        }
                        None => return Err(()),
                    }
                } else {
                    current.push(ch);
                }
            }
            Some(_) => {}
        }
    }

    if quote.is_some() {
        return Err(());
    }
    if has_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Look up a user's home directory from `/etc/passwd` when available.
pub fn lookup_passwd_home(username: Option<&str>) -> Option<String> {
    let content = fs::read_to_string("/etc/passwd").ok()?;
    let target_name = username.map(str::to_string).or_else(|| {
        env::var("USER")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| env::var("LOGNAME").ok().filter(|s| !s.is_empty()))
    })?;
    for line in content.lines() {
        let mut cols = line.split(':');
        if cols.next() == Some(target_name.as_str()) {
            return cols.nth(4).map(str::to_string);
        }
    }
    None
}

/// Expand leading `~` or `~user` matching Python `os.path.expanduser`.
pub fn expand_user(path: &str) -> String {
    if !path.starts_with('~') {
        return path.to_string();
    }
    let sep_idx = path.find(['/', '\\']).unwrap_or(path.len());
    let home = if sep_idx == 1 {
        env::var("HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| env::var("USERPROFILE").ok().filter(|s| !s.is_empty()))
            .or_else(|| lookup_passwd_home(None))
    } else {
        lookup_passwd_home(Some(&path[1..sep_idx]))
    };
    let Some(userhome) = home else {
        return path.to_string();
    };
    let trimmed = userhome.trim_end_matches(['/', '\\']);
    let combined = format!("{trimmed}{}", &path[sep_idx..]);
    if combined.is_empty() {
        "/".to_string()
    } else {
        combined
    }
}

/// Expand `$VAR`, `${VAR}`, and `%VAR%` environment variables matching Python `os.path.expandvars`.
pub fn expand_vars(path: &str) -> String {
    if !path.contains('$') && !path.contains('%') {
        return path.to_string();
    }
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(rel_end) = path[i + 2..].find('}') {
                    let name = &path[i + 2..i + 2 + rel_end];
                    if let Ok(val) = env::var(name) {
                        out.push_str(&val);
                    } else {
                        out.push_str(&path[i..=i + 2 + rel_end]);
                    }
                    i += 3 + rel_end;
                    continue;
                }
            } else {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > start {
                    let name = &path[start..end];
                    if let Ok(val) = env::var(name) {
                        out.push_str(&val);
                    } else {
                        out.push_str(&path[i..end]);
                    }
                    i = end;
                    continue;
                }
            }
        } else if bytes[i] == b'%' {
            if let Some(rel_end) = path[i + 1..].find('%') {
                let name = &path[i + 1..i + 1 + rel_end];
                if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    if let Ok(val) = env::var(name) {
                        out.push_str(&val);
                        i += 2 + rel_end;
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = path[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// POSIX `posixpath.normpath` equivalent.
pub fn posix_normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let initial_slashes = if path.starts_with('/') {
        if path.starts_with("//") && !path.starts_with("///") {
            2
        } else {
            1
        }
    } else {
        0
    };
    let mut new_comps: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".."
            || (initial_slashes == 0 && new_comps.is_empty())
            || new_comps.last().copied() == Some("..")
        {
            new_comps.push(comp);
        } else if !new_comps.is_empty() {
            new_comps.pop();
        }
    }
    let mut out = String::new();
    for _ in 0..initial_slashes {
        out.push('/');
    }
    out.push_str(&new_comps.join("/"));
    if out.is_empty() {
        ".".to_string()
    } else {
        out
    }
}

/// Resolve a POSIX path like Python `Path.resolve(strict=False)`, following
/// symlinks up to a loop cap while preserving non-existent trailing segments.
pub fn resolve_posix_realpath(path: &Path) -> io::Result<PathBuf> {
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "embedded null byte",
        ));
    }
    let abs_str = if raw.starts_with('/') {
        raw.into_owned()
    } else {
        let cwd = env::current_dir()?;
        if raw.is_empty() || raw == "." {
            cwd.to_string_lossy().into_owned()
        } else {
            format!("{}/{}", cwd.to_string_lossy().trim_end_matches('/'), raw)
        }
    };

    let mut stack: Vec<String> = abs_str
        .split('/')
        .rev()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let mut resolved = PathBuf::from("/");
    let mut active_links: HashSet<PathBuf> = HashSet::new();
    let mut link_depth = 0usize;

    while let Some(comp) = stack.pop() {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            resolved.pop();
            continue;
        }
        resolved.push(&comp);
        if let Ok(meta) = fs::symlink_metadata(&resolved) {
            if meta.file_type().is_symlink() {
                if !active_links.insert(resolved.clone()) || link_depth > 40 {
                    return Err(io::Error::other("Symlink loop"));
                }
                link_depth += 1;
                let target = fs::read_link(&resolved)?;
                let target_str = target.to_string_lossy().into_owned();
                if target_str.starts_with('/') {
                    resolved = PathBuf::from("/");
                } else {
                    resolved.pop();
                }
                for part in target_str.split('/').rev().filter(|s| !s.is_empty()) {
                    stack.push(part.to_string());
                }
            }
        }
    }
    Ok(resolved)
}

/// Return current user's home directory if determinable.
pub fn current_home_dir() -> PathBuf {
    env::var("HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("USERPROFILE").ok().filter(|s| !s.is_empty()))
        .or_else(|| lookup_passwd_home(None))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}
