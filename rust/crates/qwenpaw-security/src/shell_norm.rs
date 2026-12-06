//! Internal pure-Rust shell normalization, POSIX shlex tokenization, and path
//! expansion helpers shared across `tool_guard` and `governance`.
//!
//! Kept internal to `qwenpaw-security` so this crate has zero dependency on
//! `qwenpaw-utils` and can compile in parallel.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io;
#[cfg(windows)]
use std::path::Component;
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

/// Non-POSIX `shlex.split(..., posix=False)` equivalent for Windows commands,
/// preserving literal backslashes such as `C:\Users\me\file`.
#[cfg(any(windows, test))]
pub fn shlex_split_non_posix(input: &str) -> Result<Vec<String>, ()> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            None => {
                if matches!(ch, ' ' | '\t' | '\r' | '\n') {
                    if has_token {
                        tokens.push(std::mem::take(&mut current));
                        has_token = false;
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    current.push(ch);
                    has_token = true;
                } else {
                    current.push(ch);
                    has_token = true;
                }
            }
            Some(q) => {
                current.push(ch);
                if ch == q {
                    quote = None;
                }
            }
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

/// Platform-appropriate `shlex.split` (`posix=True` on Unix, `posix=False` on Windows).
pub fn shlex_split_platform(input: &str) -> Result<Vec<String>, ()> {
    #[cfg(windows)]
    {
        shlex_split_non_posix(input)
    }
    #[cfg(not(windows))]
    {
        shlex_split_posix(input)
    }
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

/// Pure variant of [`expand_user`] accepting an explicit env lookup and platform toggle.
pub fn expand_user_with<F>(path: &str, lookup: F, windows: bool) -> String
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    if !path.starts_with('~') {
        return path.to_string();
    }
    let sep_idx = path.find(['/', '\\']).unwrap_or(path.len());
    let home = if sep_idx == 1 {
        current_home_dir_with(lookup, windows).map(|p| p.to_string_lossy().into_owned())
    } else if !windows {
        lookup_passwd_home(Some(&path[1..sep_idx]))
    } else {
        None
    };
    let Some(userhome) = home else {
        return path.to_string();
    };
    let is_posix_home = userhome.starts_with('/')
        && !userhome.starts_with("//")
        && !is_windows_style_path(&userhome);
    let trimmed = userhome.trim_end_matches(['/', '\\']);
    let tail = &path[sep_idx..];
    let combined = if is_posix_home {
        format!("{trimmed}{}", tail.replace('\\', "/"))
    } else {
        format!("{trimmed}{tail}")
    };
    if combined.is_empty() {
        "/".to_string()
    } else {
        combined
    }
}

/// Expand leading `~` or `~user` matching Python `os.path.expanduser`.
pub fn expand_user(path: &str) -> String {
    expand_user_with(path, |k| env::var_os(k), cfg!(windows))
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

pub(crate) fn has_windows_verbatim_prefix(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() >= 4
        && matches!(b[0], b'\\' | b'/')
        && matches!(b[1], b'\\' | b'/')
        && b[2] == b'?'
        && matches!(b[3], b'\\' | b'/')
}

pub(crate) fn has_double_slash_unc_shape(s: &str) -> bool {
    if !s.starts_with("//") || s.starts_with("///") || has_windows_verbatim_prefix(s) {
        return false;
    }
    let rest = &s[2..];
    let mut parts = rest.split(['\\', '/']).filter(|p| !p.is_empty());
    parts.next().is_some() && parts.next().is_some()
}

/// Strip Windows verbatim prefixes (`\\?\`, `\\?\UNC\`, `//?/`, `//?/UNC/`)
/// across all host platforms so Windows rules/paths compare uniformly.
pub fn strip_windows_verbatim(raw: &str) -> Cow<'_, str> {
    let b = raw.as_bytes();
    if b.len() >= 8
        && matches!(b[0], b'\\' | b'/')
        && matches!(b[1], b'\\' | b'/')
        && b[2] == b'?'
        && matches!(b[3], b'\\' | b'/')
        && b[4..7].eq_ignore_ascii_case(b"unc")
        && matches!(b[7], b'\\' | b'/')
    {
        if b[0] == b'/' && b[1] == b'/' && b[3] == b'/' && b[7] == b'/' {
            return Cow::Owned(format!("//{}", &raw[8..]));
        }
        return Cow::Owned(format!(r"\\{}", &raw[8..]));
    }
    if has_windows_verbatim_prefix(raw) {
        let rest = &raw[4..];
        let bytes = rest.as_bytes();
        if bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return Cow::Borrowed(rest);
        }
    }
    Cow::Borrowed(raw)
}

/// Return `true` for `C:`, `C:\...`, or `C:/...` drive prefixes.
pub fn is_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Return `true` for UNC prefixes (`\\server\share` or on Windows `//server/share`).
pub fn is_windows_unc_prefix(s: &str) -> bool {
    if s.starts_with(r"\\") && !s.starts_with(r"\\\") {
        let rest = &s[2..];
        let mut parts = rest.split(['\\', '/']).filter(|p| !p.is_empty());
        return parts.next().is_some() && parts.next().is_some();
    }
    if cfg!(windows) && s.starts_with("//") && !s.starts_with("///") {
        let rest = &s[2..];
        let mut parts = rest.split(['\\', '/']).filter(|p| !p.is_empty());
        return parts.next().is_some() && parts.next().is_some();
    }
    false
}

/// Return `true` when `raw` looks like a Windows-style path (drive letter,
/// verbatim prefix, UNC, `.\`, `..\`, `\`, or contains `\`).
pub fn is_windows_style_path(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    if has_windows_verbatim_prefix(raw) {
        return true;
    }
    let s = strip_windows_verbatim(raw);
    if !cfg!(windows) && s.starts_with('/') && !s.starts_with("//") {
        return false;
    }
    is_windows_drive_prefix(&s)
        || is_windows_unc_prefix(&s)
        || s.starts_with(r".\")
        || s.starts_with(r"..\")
        || s.starts_with('\\')
        || s.contains('\\')
}

/// Return `true` when `raw` is a POSIX-rooted path (`/etc/shadow`, `/tmp/ws`),
/// excluding Windows verbatim (`//?/...`) and UNC (`\\...`, or `//server/share` on Windows).
pub fn is_posix_absolute_path(raw: &str) -> bool {
    if raw.is_empty() || has_windows_verbatim_prefix(raw) || is_windows_style_path(raw) {
        return false;
    }
    raw.starts_with('/')
}

/// Return `true` when `raw` is non-relative (Windows drive/UNC/verbatim/rooted or POSIX `/...`).
pub fn is_anchored_path(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    if has_windows_verbatim_prefix(raw) {
        return true;
    }
    let s = strip_windows_verbatim(raw);
    is_windows_drive_prefix(&s)
        || is_windows_unc_prefix(&s)
        || s.starts_with('\\')
        || s.starts_with('/')
}

/// Normalize a Windows-style path lexically without ever popping drive or UNC roots.
pub fn windows_normpath_with_sep(raw: &str, sep: char) -> String {
    if raw.is_empty() {
        return ".".to_string();
    }
    let stripped = strip_windows_verbatim(raw);
    let unified = stripped.replace('\\', "/");
    let sep_str = if sep == '\\' { "\\" } else { "/" };

    if is_windows_drive_prefix(&unified) {
        let drive = &unified[..2];
        let has_root = unified.len() > 2;
        let rest = if has_root { &unified[3..] } else { "" };
        let mut segs: Vec<&str> = Vec::new();
        for comp in rest.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                segs.pop();
            } else {
                segs.push(comp);
            }
        }
        if segs.is_empty() {
            return if has_root {
                format!("{drive}{sep_str}")
            } else {
                drive.to_string()
            };
        }
        return format!("{drive}{sep_str}{}", segs.join(sep_str));
    }

    if unified.starts_with("//") && !unified.starts_with("///") {
        let after = &unified[2..];
        let mut parts = after.split('/').filter(|s| !s.is_empty());
        if let (Some(server), Some(share)) = (parts.next(), parts.next()) {
            let root = format!("{sep_str}{sep_str}{server}{sep_str}{share}");
            let mut segs: Vec<&str> = Vec::new();
            for comp in parts {
                if comp == "." {
                    continue;
                }
                if comp == ".." {
                    segs.pop();
                } else {
                    segs.push(comp);
                }
            }
            return if segs.is_empty() {
                root
            } else {
                format!("{root}{sep_str}{}", segs.join(sep_str))
            };
        }
    }

    let normed = posix_normpath(&unified);
    if sep == '\\' {
        normed.replace('/', "\\")
    } else {
        normed
    }
}

/// Normalize a Windows-style path to forward-slash canonical form without popping drive/UNC roots.
pub fn windows_normpath_forward(raw: &str) -> String {
    windows_normpath_with_sep(raw, '/')
}

/// Normalize a Windows-style path to backslash form without popping drive/UNC roots.
pub fn windows_normpath_native(raw: &str) -> String {
    windows_normpath_with_sep(raw, '\\')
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
#[cfg(unix)]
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

    let mut root = if abs_str.starts_with("//") && !abs_str.starts_with("///") {
        "//"
    } else {
        "/"
    };
    let mut stack: Vec<String> = abs_str
        .split('/')
        .rev()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let mut segments: Vec<String> = Vec::new();
    let mut resolved = PathBuf::from(root);
    let mut active_links: HashSet<PathBuf> = HashSet::new();
    let mut link_depth = 0usize;

    while let Some(comp) = stack.pop() {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if segments.pop().is_some() {
                resolved = PathBuf::from(root);
                for seg in &segments {
                    resolved.push(seg);
                }
            }
            continue;
        }
        segments.push(comp.clone());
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
                    root = if target_str.starts_with("//") && !target_str.starts_with("///") {
                        "//"
                    } else {
                        "/"
                    };
                    segments.clear();
                    resolved = PathBuf::from(root);
                } else {
                    segments.pop();
                    resolved = PathBuf::from(root);
                    for seg in &segments {
                        resolved.push(seg);
                    }
                }
                for part in target_str.split('/').rev().filter(|s| !s.is_empty()) {
                    stack.push(part.to_string());
                }
            }
        }
    }
    Ok(resolved)
}

#[cfg(windows)]
fn strip_verbatim_pathbuf(p: PathBuf) -> PathBuf {
    let raw = p.to_string_lossy().into_owned();
    PathBuf::from(strip_windows_verbatim(&raw).into_owned())
}

#[cfg(windows)]
fn resolve_windows_realpath(path: &Path) -> io::Result<PathBuf> {
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "embedded null byte",
        ));
    }
    let stripped = PathBuf::from(strip_windows_verbatim(&raw).into_owned());
    let abs = if stripped.is_absolute() {
        stripped
    } else {
        env::current_dir()?.join(stripped)
    };

    let mut resolved = PathBuf::new();
    let mut root_depth = 0usize;
    let mut tail_components: Vec<Component<'_>> = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir if tail_components.is_empty() => {
                resolved.push(comp.as_os_str());
                root_depth += 1;
            }
            other => tail_components.push(other),
        }
    }

    let mut stack: Vec<std::ffi::OsString> = tail_components
        .into_iter()
        .rev()
        .filter_map(|c| match c {
            Component::CurDir => None,
            Component::ParentDir => Some(std::ffi::OsString::from("..")),
            Component::Normal(s) => Some(s.to_os_string()),
            Component::Prefix(p) => Some(p.as_os_str().to_os_string()),
            Component::RootDir => None,
        })
        .collect();

    let mut active_links: HashSet<PathBuf> = HashSet::new();
    let mut link_depth = 0usize;

    while let Some(comp) = stack.pop() {
        if comp == "." {
            continue;
        }
        if comp == ".." {
            if resolved.components().count() > root_depth {
                resolved.pop();
            }
            continue;
        }
        resolved.push(&comp);
        if let Ok(meta) = fs::symlink_metadata(&resolved) {
            if meta.file_type().is_symlink() {
                if !active_links.insert(resolved.clone()) || link_depth > 40 {
                    return Err(io::Error::other("Symlink loop"));
                }
                link_depth += 1;
                let target = strip_verbatim_pathbuf(fs::read_link(&resolved)?);
                if target.is_absolute() {
                    resolved.clear();
                    root_depth = 0;
                    let mut remaining = Vec::new();
                    for c in target.components() {
                        match c {
                            Component::Prefix(_) | Component::RootDir if remaining.is_empty() => {
                                resolved.push(c.as_os_str());
                                root_depth += 1;
                            }
                            Component::CurDir => {}
                            Component::ParentDir => remaining.push(std::ffi::OsString::from("..")),
                            Component::Normal(s) => remaining.push(s.to_os_string()),
                            _ => {}
                        }
                    }
                    for part in remaining.into_iter().rev() {
                        stack.push(part);
                    }
                } else {
                    resolved.pop();
                    let parts: Vec<std::ffi::OsString> = target
                        .components()
                        .filter_map(|c| match c {
                            Component::CurDir | Component::RootDir | Component::Prefix(_) => None,
                            Component::ParentDir => Some(std::ffi::OsString::from("..")),
                            Component::Normal(s) => Some(s.to_os_string()),
                        })
                        .collect();
                    for part in parts.into_iter().rev() {
                        stack.push(part);
                    }
                }
            }
        }
    }

    // Canonicalize the deepest existing ancestor so Windows junctions / 8.3 short names /
    // canonical casing resolve consistently, while stripping `\\?\` / `\\?\UNC\`.
    let mut existing: &Path = resolved.as_path();
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(name) => {
                missing_tail.push(name.to_os_string());
                match existing.parent() {
                    Some(parent) => existing = parent,
                    None => break,
                }
            }
            None => break,
        }
    }
    if let Ok(mut canon) = fs::canonicalize(existing) {
        for part in missing_tail.into_iter().rev() {
            canon.push(part);
        }
        return Ok(strip_verbatim_pathbuf(canon));
    }
    Ok(strip_verbatim_pathbuf(resolved))
}

/// Resolve either a native platform path OR a virtual POSIX/Windows path cleanly
/// without mangling Windows drive letters or breaking POSIX rule/test paths.
pub fn resolve_cross_platform_realpath(path: &Path) -> io::Result<PathBuf> {
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "embedded null byte",
        ));
    }
    let is_verbatim = has_windows_verbatim_prefix(&raw);
    let stripped = strip_windows_verbatim(&raw);
    if !is_verbatim && !has_double_slash_unc_shape(&stripped) && is_posix_absolute_path(&stripped) {
        #[cfg(unix)]
        {
            return resolve_posix_realpath(Path::new(stripped.as_ref()));
        }
        #[cfg(not(unix))]
        {
            return Ok(PathBuf::from(posix_normpath(&stripped)));
        }
    }
    if is_verbatim || is_windows_style_path(&stripped) || has_double_slash_unc_shape(&stripped) {
        #[cfg(windows)]
        {
            return resolve_windows_realpath(Path::new(stripped.as_ref()));
        }
        #[cfg(not(windows))]
        {
            return Ok(PathBuf::from(windows_normpath_forward(&stripped)));
        }
    }

    #[cfg(unix)]
    {
        resolve_posix_realpath(path)
    }
    #[cfg(windows)]
    {
        resolve_windows_realpath(path)
    }
}

/// Join `candidate` onto `base` respecting `base`'s path syntax (POSIX `/` vs Windows `\`)
/// when `candidate` is relative, and leaving anchored paths independent of `base`.
pub fn join_with_base(base: &Path, candidate: &str) -> PathBuf {
    let cand_is_verbatim = has_windows_verbatim_prefix(candidate);
    let cand_stripped = strip_windows_verbatim(candidate);
    if is_anchored_path(&cand_stripped) {
        if cand_stripped.starts_with('\\') && !cand_stripped.starts_with(r"\\") {
            let base_raw = base.to_string_lossy();
            let base_stripped = strip_windows_verbatim(&base_raw);
            if is_windows_drive_prefix(&base_stripped) {
                return PathBuf::from(format!("{}{}", &base_stripped[..2], cand_stripped));
            }
        }
        if cand_is_verbatim {
            return PathBuf::from(candidate);
        }
        return PathBuf::from(cand_stripped.into_owned());
    }

    let base_raw = base.to_string_lossy();
    let base_stripped = strip_windows_verbatim(&base_raw);
    let base_is_unc = has_double_slash_unc_shape(&base_stripped);
    if !base_is_unc && is_posix_absolute_path(&base_stripped) {
        let rel = if cfg!(windows) {
            Cow::Owned(cand_stripped.replace('\\', "/"))
        } else {
            cand_stripped
        };
        if base_stripped == "/" {
            return PathBuf::from(format!("/{rel}"));
        }
        return PathBuf::from(format!("{}/{rel}", base_stripped.trim_end_matches('/')));
    }
    if base_is_unc || is_windows_style_path(&base_stripped) {
        let sep = if cfg!(windows) { '\\' } else { '/' };
        return PathBuf::from(format!(
            "{}{}{}",
            base_stripped.trim_end_matches(['/', '\\']),
            sep,
            cand_stripped
        ));
    }
    base.join(cand_stripped.as_ref())
}

/// Normalize a sensitive-path / FileGuardian path string so both native Windows
/// paths (`C:\...`, `\\?\...`) and POSIX rule paths (`/etc/shadow`, `/tmp/ws`)
/// normalize cleanly against `base_root` without mangling drive letters.
pub fn normalize_guard_like_path(raw_path: &str, base_root: &Path) -> String {
    let raw = raw_path.trim();
    if raw.is_empty() {
        return String::new();
    }
    let expanded = expand_user(&expand_vars(raw));
    let is_verbatim = has_windows_verbatim_prefix(&expanded);
    let stripped = strip_windows_verbatim(&expanded);

    if is_verbatim || is_windows_style_path(&stripped) || has_double_slash_unc_shape(&stripped) {
        let joined = join_with_base(base_root, &expanded);
        #[cfg(windows)]
        let resolved = resolve_windows_realpath(&joined).unwrap_or(joined);
        #[cfg(not(windows))]
        let resolved = PathBuf::from(windows_normpath_forward(&joined.to_string_lossy()));
        return windows_normpath_forward(&resolved.to_string_lossy()).to_ascii_lowercase();
    }

    if is_posix_absolute_path(&stripped) {
        #[cfg(unix)]
        {
            return resolve_posix_realpath(Path::new(stripped.as_ref()))
                .unwrap_or_else(|_| PathBuf::from(posix_normpath(&stripped)))
                .to_string_lossy()
                .into_owned();
        }
        #[cfg(not(unix))]
        {
            return posix_normpath(&stripped);
        }
    }

    // Relative path without backslashes: follow `base_root` style.
    let base_raw = base_root.to_string_lossy();
    let base_stripped = strip_windows_verbatim(&base_raw);
    let joined = join_with_base(base_root, &stripped);
    if is_windows_style_path(&base_stripped)
        || has_double_slash_unc_shape(&base_stripped)
        || (cfg!(windows) && !is_posix_absolute_path(&base_stripped))
    {
        let resolved = resolve_cross_platform_realpath(&joined).unwrap_or(joined);
        windows_normpath_forward(&resolved.to_string_lossy()).to_ascii_lowercase()
    } else {
        #[cfg(unix)]
        {
            resolve_posix_realpath(&joined)
                .unwrap_or_else(|_| PathBuf::from(posix_normpath(&joined.to_string_lossy())))
                .to_string_lossy()
                .into_owned()
        }
        #[cfg(not(unix))]
        {
            posix_normpath(&joined.to_string_lossy())
        }
    }
}

/// Compute a platform-aware directory deduplication key for `raw`.
pub fn dir_dedupe_key_str(raw: &str) -> String {
    if raw.trim().is_empty() {
        return String::new();
    }
    let expanded = expand_user(raw);
    let is_win = is_windows_style_path(&expanded) || has_double_slash_unc_shape(&expanded);
    let stripped = strip_windows_verbatim(&expanded);
    let resolved = resolve_cross_platform_realpath(Path::new(&expanded))
        .unwrap_or_else(|_| PathBuf::from(stripped.as_ref()));
    let res_raw = resolved.to_string_lossy();
    let res_stripped = strip_windows_verbatim(&res_raw);

    if is_win || is_windows_style_path(&res_stripped) || has_double_slash_unc_shape(&res_stripped) {
        return windows_normpath_forward(&res_stripped).to_ascii_lowercase();
    }
    if is_posix_absolute_path(&res_stripped) {
        let norm = posix_normpath(&res_stripped);
        return if cfg!(windows) || cfg!(target_os = "macos") {
            norm.to_ascii_lowercase()
        } else {
            norm
        };
    }
    let out = res_stripped.into_owned();
    if cfg!(windows) || cfg!(target_os = "macos") {
        out.to_ascii_lowercase()
    } else {
        out
    }
}

/// Pure variant of [`current_home_dir`] accepting an explicit env lookup and platform toggle.
pub fn current_home_dir_with<F>(lookup: F, windows: bool) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    qwenpaw_types::resolve_home_dir_with(lookup, windows).or_else(|| {
        if windows {
            None
        } else {
            lookup_passwd_home(None).map(PathBuf::from)
        }
    })
}

/// Return current user's home directory if determinable.
pub fn current_home_dir() -> PathBuf {
    current_home_dir_with(|k| env::var_os(k), cfg!(windows)).unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_and_posix_path_helpers_preserve_roots_and_parity() {
        assert_eq!(windows_normpath_forward(r"C:\foo\..\.."), "C:/");
        assert_eq!(windows_normpath_native(r"C:\foo\..\.."), r"C:\");
        assert_eq!(
            windows_normpath_forward(r"\\?\C:\Users\me\sub\..\ws"),
            "C:/Users/me/ws"
        );
        assert_eq!(
            windows_normpath_forward(r"\\?\UNC\fileserver\share\a\..\b"),
            "//fileserver/share/b"
        );
        assert_eq!(
            windows_normpath_forward(r"\\fileserver\share\..\.."),
            "//fileserver/share"
        );

        // Dedupe keys treat Windows spellings identically without mangling drive letters
        let k1 = dir_dedupe_key_str(r"C:\Users\me\ws\");
        let k2 = dir_dedupe_key_str(r"\\?\C:\Users\me\sub\..\ws");
        let k3 = dir_dedupe_key_str("c:/users/me/ws");
        assert_eq!(k1, "c:/users/me/ws");
        assert_eq!(k1, k2);
        assert_eq!(k2, k3);

        // Guard path keeps POSIX rule paths independent of Windows workspace root
        let win_ws = Path::new(r"C:\Users\me\ws");
        assert_eq!(
            normalize_guard_like_path("/etc/shadow", win_ws),
            "/etc/shadow"
        );
        assert_eq!(
            normalize_guard_like_path(r"\\?\C:\Secrets\token.txt", win_ws),
            "c:/secrets/token.txt"
        );
        assert_eq!(
            normalize_guard_like_path(r"sub\..\secret.txt", win_ws),
            "c:/users/me/ws/secret.txt"
        );

        // Non-POSIX shell split keeps Windows backslashes intact
        let toks = shlex_split_non_posix(r#"cat <"C:\Users\a b\master.key""#).unwrap();
        assert_eq!(toks, vec!["cat", r#"<"C:\Users\a b\master.key""#]);
    }

    #[test]
    fn strip_windows_verbatim_handles_non_ascii_utf8_byte_8_boundaries() {
        assert_eq!(
            strip_windows_verbatim(r"\\?\C:\中文\secret.key"),
            r"C:\中文\secret.key"
        );
        assert_eq!(strip_windows_verbatim(r"\\?\C:\é"), r"C:\é");
        assert_eq!(strip_windows_verbatim(r"\\?\ab中"), r"\\?\ab中");
        assert_eq!(
            strip_windows_verbatim(r"\\?\UNC\服务器\共享\file.txt"),
            r"\\服务器\共享\file.txt"
        );
        assert_eq!(
            strip_windows_verbatim("//?/unc/服务器/共享/file.txt"),
            "//服务器/共享/file.txt"
        );
        assert_eq!(
            normalize_guard_like_path(r"\\?\C:\中文\secret.key", Path::new(r"C:\ws")),
            "c:/中文/secret.key"
        );
        assert_eq!(
            normalize_guard_like_path(r"\\?\UNC\服务器\共享\file.txt", Path::new(r"C:\ws")),
            "//服务器/共享/file.txt"
        );
    }

    #[test]
    fn expand_user_and_home_dir_windows_precedence_over_msys_home() {
        use std::collections::HashMap;
        use std::ffi::OsString;

        let make_lookup = |pairs: &[(&str, &str)]| {
            let map: HashMap<String, OsString> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), OsString::from(*v)))
                .collect();
            move |key: &str| map.get(key).cloned()
        };

        // On Windows, USERPROFILE beats MSYS HOME; whitespace-only USERPROFILE falls through to HOMEDRIVE+HOMEPATH.
        let msys_env = make_lookup(&[
            ("HOME", "/tmp/msys_home"),
            ("USERPROFILE", r"C:\Users\win_alice"),
            ("HOMEDRIVE", "D:"),
            ("HOMEPATH", r"\Users\other"),
        ]);
        assert_eq!(
            current_home_dir_with(&msys_env, true),
            Some(PathBuf::from(r"C:\Users\win_alice"))
        );
        assert_eq!(
            expand_user_with(r"~\.qwenpaw\secret.key", &msys_env, true),
            r"C:\Users\win_alice\.qwenpaw\secret.key"
        );

        // On Unix, HOME beats USERPROFILE.
        assert_eq!(
            current_home_dir_with(&msys_env, false),
            Some(PathBuf::from("/tmp/msys_home"))
        );
        assert_eq!(
            expand_user_with("~/.qwenpaw/secret.key", &msys_env, false),
            "/tmp/msys_home/.qwenpaw/secret.key"
        );

        // Whitespace-only USERPROFILE falls back to HOMEDRIVE + HOMEPATH on Windows.
        let blank_profile = make_lookup(&[
            ("USERPROFILE", "   "),
            ("HOMEDRIVE", "C:"),
            ("HOMEPATH", r"\Users\bob"),
            ("HOME", "/home/msys_bob"),
        ]);
        assert_eq!(
            expand_user_with("~/notes.md", &blank_profile, true),
            r"C:\Users\bob/notes.md"
        );

        // Uppercase POSIX HOME normalizes `~\` tail separators to `/` without losing case.
        let upper_posix_env = make_lookup(&[("HOME", "/tmp/UpperHome")]);
        assert_eq!(
            expand_user_with(r"~\.qwenpaw.secret\master.key", &upper_posix_env, false),
            "/tmp/UpperHome/.qwenpaw.secret/master.key"
        );
        assert_eq!(
            expand_user_with("~/.qwenpaw.secret/master.key", &upper_posix_env, false),
            "/tmp/UpperHome/.qwenpaw.secret/master.key"
        );
        assert!(!is_windows_style_path(
            "/tmp/UpperHome/.qwenpaw.secret/master.key"
        ));
        #[cfg(not(windows))]
        assert!(!is_windows_style_path(
            r"/tmp/UpperHome\.qwenpaw.secret\master.key"
        ));

        // Preserves leading `//` on UNC paths in resolve_cross_platform_realpath & join_with_base.
        let unc_base = Path::new(r"\\?\UNC\服务器\共享");
        let joined_unc = join_with_base(unc_base, "//?/unc/服务器/共享/sub/f.txt");
        assert_eq!(
            resolve_cross_platform_realpath(&joined_unc).unwrap(),
            PathBuf::from(if cfg!(windows) {
                r"\\服务器\共享\sub\f.txt"
            } else {
                "//服务器/共享/sub/f.txt"
            })
        );
        #[cfg(unix)]
        assert_eq!(
            resolve_posix_realpath(Path::new("//服务器/共享/sub/../f.txt")).unwrap(),
            PathBuf::from("//服务器/共享/f.txt")
        );
    }
}
