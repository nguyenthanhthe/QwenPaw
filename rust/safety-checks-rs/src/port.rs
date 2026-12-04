//! The Rust port of `src/qwenpaw/security/tool_guard/safety_checks.py`.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use fancy_regex::Regex as FancyRegex;
use regex::Regex;
use serde_json::Value;

const PATH_END: &str = r#"(?=[\s|;|&)"'`]|\\["']|$)"#;
const ONE_SEGMENT: &str = r#"[^/\s|;|&)"']+"#;
const VOLUME_SEGMENT: &str = r#"[^/"';|&)]+"#;
const HOME_STAR_GLOB: &str = r"(?:/\*|/\./\*)";
const RM_RECURSIVE_LOOKAHEAD: &str = r"(?=[^\n]*(?:-[a-z]*r[a-z]*|--recursive|-Recurse))";
const RM_OPTION_TOKEN: &str = r#"(?:-[a-zA-Z][\w]*|--[a-zA-Z][\w-]*|--(?=[\s"';|&)]|$))"#;
const WIN_SEP: &str = r"[\\/]";
const WIN_ONE_SEGMENT: &str = r#"[^\\/"\s|;|&)]+"#;
const WIN_ENV_TAIL: &str = r#"(?:[\\/][^\\/"'\s|;|&)%]*)*[\\/]?"#;

const CATASTROPHIC_TOP_LEVEL: &[&str] = &[
    "boot",
    "dev",
    "applications",
    "etc",
    "usr",
    "bin",
    "sbin",
    "lib",
    "opt",
    "system",
    "windows",
    "library",
    "proc",
    "sys",
    "private",
    "var",
];
const HOME_TOP_LEVEL: &[&str] = &["home", "users"];
const MOUNT_RUNTIME_TOP_LEVEL: &[&str] = &["mnt", "media", "run", "srv"];

struct CompiledPatterns {
    catastrophic: Vec<FancyRegex>,
    system_power: Vec<Regex>,
    recursive_rm: FancyRegex,
    win_recursive_cmd: FancyRegex,
    win_path_token: FancyRegex,
    win_env_path_token: Regex,
    ps_home_token: FancyRegex,
    indirect_unwrap: Vec<Regex>,
    rm_long_opt: Regex,
    rm_short_opt: Regex,
    home_content_glob: Regex,
    unexpanded_home_prefix: FancyRegex,
    unexpanded_win_sys_prefix: FancyRegex,
}

fn compile_patterns() -> Result<CompiledPatterns, String> {
    let emulated_drive_suffix = format!(
        "(?:/?{PATH_END}|/\\*|/[Ww]indows(?:/|{PATH_END})|/[Uu]sers(?:/{ONE_SEGMENT})?{HOME_STAR_GLOB}?/?{PATH_END})"
    );
    let rm_catastrophic_target = format!(
        r#"(?:['"]?(?:--(?=[/\.~*$%]))?(?:/(?:{PATH_END}|\*)|/(?:home|users)(?:/{ONE_SEGMENT})?{HOME_STAR_GLOB}?/?{PATH_END}|/(?:boot|dev|applications|etc|usr|bin|sbin|lib|opt|windows|library|proc|sys)(?:/|{PATH_END})|/root(?:{HOME_STAR_GLOB}?/?{PATH_END})|/system(?!/volumes/data(?:/|\b))(?:/|{PATH_END})|/mnt/[A-Za-z]{emulated_drive_suffix}|/cygdrive/[A-Za-z]{emulated_drive_suffix}|/[A-Za-z]{emulated_drive_suffix}|/(?:mnt|media|run|srv){HOME_STAR_GLOB}?/?{PATH_END}|/volumes(?:/(?>{VOLUME_SEGMENT})(?:{HOME_STAR_GLOB})?/?|{HOME_STAR_GLOB})?{PATH_END}|/var(?!/(?:tmp|folders)\b)(?:/|{PATH_END})|/private(?!/(?:tmp|var/(?:tmp|folders))\b)(?:/|{PATH_END})|~{HOME_STAR_GLOB}?/?{PATH_END}|~{ONE_SEGMENT}{HOME_STAR_GLOB}?/?{PATH_END}|\$(?:\{{HOME\}}|HOME){HOME_STAR_GLOB}?/?{PATH_END}|%USERPROFILE%(?:[\\/](?:\./)?\*)?{PATH_END}|\*)['"]?)"#
    );
    let win_catastrophic_target = format!(
        r#"(?:['"]?[A-Za-z]:{WIN_SEP}?(?:\*|['"]|{PATH_END})|['"]?[A-Za-z]:{WIN_SEP}Users(?:{WIN_SEP}{WIN_ONE_SEGMENT})?(?:{WIN_SEP}\*)?{WIN_SEP}?['"]?{PATH_END}|['"]?[A-Za-z]:{WIN_SEP}Windows(?:{WIN_SEP}[^"\s|;|&)]*)?['"]?{PATH_END})"#
    );

    let catastrophic_strs = [
        format!(
            r"\brm\b{RM_RECURSIVE_LOOKAHEAD}(?:\s+{RM_OPTION_TOKEN})+\s+{rm_catastrophic_target}"
        ),
        format!(r"\b(?:Remove-Item|ri)\b(?=[^\n]*-(?:Recurse|r)\b)[^\n]*{win_catastrophic_target}"),
        format!(r"\brm\b(?=[^\n]*-Recurse\b)[^\n]*{win_catastrophic_target}"),
        format!(r"\bdel\b(?=[^\n]*/[sS]\b)\s+(?:/[a-zA-Z]+\s+)*{win_catastrophic_target}"),
        format!(r"\b(?:rd|rmdir)\b(?=[^\n]*/[sS]\b)\s+(?:/[a-zA-Z]+\s+)*{win_catastrophic_target}"),
        r"\bformat\s+[A-Za-z]:".to_string(),
        r"(?:^|[\n;|&]\s*)(?:sudo\s+)?mkfs(?:\.[a-z0-9_]+)?\b".to_string(),
        r"(?:^|[\n;|&]\s*)(?:sudo\s+)?mke2fs\b".to_string(),
        r"(?:^|[\n;|&]\s*)(?:sudo\s+)?dd\s+.*\b(?:if|of)=/dev/".to_string(),
        r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:".to_string(),
    ];

    let mut catastrophic = Vec::with_capacity(catastrophic_strs.len());
    for pat in &catastrophic_strs {
        let re =
            FancyRegex::new(&format!("(?im){pat}")).map_err(|e| format!("RuntimeError: {e}"))?;
        catastrophic.push(re);
    }

    let system_power = vec![
        Regex::new(r"(?im)(?:^|[\n;|&]\s*)(?:sudo\s+)?(?:shutdown|reboot|halt|poweroff)\b")
            .map_err(|e| format!("RuntimeError: {e}"))?,
    ];

    let recursive_rm =
        FancyRegex::new(r"(?i)\brm\b(?=[^\n]*(?:-[a-z]*r[a-z]*|--recursive|-Recurse))")
            .map_err(|e| format!("RuntimeError: {e}"))?;

    let win_recursive_cmd = FancyRegex::new(
        r"(?i)(?:\b(?:Remove-Item|ri)\b(?=[^\n]*-(?:Recurse|r)\b)|\bdel\b(?=[^\n]*/[sS]\b)|\b(?:rd|rmdir)\b(?=[^\n]*/[sS]\b)|\brm\b(?=[^\n]*-Recurse\b))",
    )
    .map_err(|e| format!("RuntimeError: {e}"))?;

    let win_path_token = FancyRegex::new(
        r#"(?i)(?<![A-Za-z0-9_$])([A-Za-z]:(?:[\\/][^\\/"'\s|;|&)]*)+|[A-Za-z]:(?=[\s|;|&)"']|\n?\z))"#,
    )
    .map_err(|e| format!("RuntimeError: {e}"))?;

    let win_env_path_token = Regex::new(&format!(
        r"(?i)(?:%(?:USERPROFILE|PUBLIC|SystemRoot|WINDIR|SystemDrive)%{WIN_ENV_TAIL}|%HOMEDRIVE%(?:[\\/]?%HOMEPATH%){WIN_ENV_TAIL})"
    ))
    .map_err(|e| format!("RuntimeError: {e}"))?;

    let ps_home_token = FancyRegex::new(
        r#"(?i)(?<![A-Za-z0-9_])(~(?=[\\/]|[\s|;|&)"']|\n?\z)(?:[\\/][^\\/"'\s|;|&)]*)*|\$HOME(?:[\\/][^\\/"'\s|;|&)]*)*|\$\{HOME\}(?:[\\/][^\\/"'\s|;|&)]*)*|\$env:(?:USERPROFILE|PUBLIC|SystemRoot|WinDir|SystemDrive)(?:[\\/][^\\/"'\s|;|&)]*)*|\$env:HOMEDRIVE(?:[\\/]?\$env:HOMEPATH)(?:[\\/][^\\/"'\s|;|&)]*)*)"#,
    )
    .map_err(|e| format!("RuntimeError: {e}"))?;

    let indirect_unwrap = [
        r"(?i)\$\([^)]*\brm\b[^)]*\)",
        r"(?i)`[^`]*\brm\b[^`]*`",
        r"(?i)\$\{[^}]*:-rm\}",
        r"(?i)\$\{[^}]*\brm\b[^}]*\}",
    ]
    .iter()
    .map(|p| Regex::new(p).map_err(|e| format!("RuntimeError: {e}")))
    .collect::<Result<Vec<_>, _>>()?;

    let rm_long_opt =
        Regex::new(r"\A--[a-zA-Z][\w-]*\z").map_err(|e| format!("RuntimeError: {e}"))?;
    let rm_short_opt =
        Regex::new(r"\A-[a-zA-Z][\w]*\z").map_err(|e| format!("RuntimeError: {e}"))?;
    let home_content_glob = Regex::new(
        r"(?i)\A(?:/(?:home|users)(?:/[^/]+)?/\*|~[^/]*/\*|\$(?:\{HOME\}|HOME)/\*|\$env:(?:USERPROFILE|PUBLIC)[\\/]\*|%(?:USERPROFILE|PUBLIC)[\\/]\*|%HOMEDRIVE%(?:[\\/]?%HOMEPATH%)[\\/]\*|\$env:HOMEDRIVE(?:[\\/]?\$env:HOMEPATH)[\\/]\*)\z",
    )
    .map_err(|e| format!("RuntimeError: {e}"))?;

    let unexpanded_home_prefix = FancyRegex::new(
        r"(?i)\A(?:~[^/]*|\$(?:\{HOME\}|HOME)|\$env:(?:USERPROFILE|PUBLIC)|%(?:USERPROFILE|PUBLIC)%|%HOMEDRIVE%(?:[\\/]?%HOMEPATH%)|\$env:HOMEDRIVE(?:[\\/]?\$env:HOMEPATH))(?=/|\n?\z)",
    )
    .map_err(|e| format!("RuntimeError: {e}"))?;

    let unexpanded_win_sys_prefix = FancyRegex::new(
        r"(?i)\A(?:%(?:SystemRoot|WINDIR|SystemDrive)%|\$env:(?:SystemRoot|WinDir|SystemDrive))(?=/|\n?\z)",
    )
    .map_err(|e| format!("RuntimeError: {e}"))?;

    Ok(CompiledPatterns {
        catastrophic,
        system_power,
        recursive_rm,
        win_recursive_cmd,
        win_path_token,
        win_env_path_token,
        ps_home_token,
        indirect_unwrap,
        rm_long_opt,
        rm_short_opt,
        home_content_glob,
        unexpanded_home_prefix,
        unexpanded_win_sys_prefix,
    })
}

fn patterns() -> Result<&'static CompiledPatterns, String> {
    static PATS: OnceLock<Result<CompiledPatterns, String>> = OnceLock::new();
    PATS.get_or_init(compile_patterns)
        .as_ref()
        .map_err(Clone::clone)
}

fn extract_path_str(val: &Value) -> Result<String, String> {
    match val {
        Value::String(s) => Ok(s.clone()),
        Value::Object(map) if map.len() == 1 => {
            if let Some(p) = map.get("$path") {
                if let Some(s) = p.as_str() {
                    return Ok(s.to_string());
                }
                if let Some(bytes) = p.get("$bytes").and_then(Value::as_array) {
                    let raw: Vec<u8> = bytes
                        .iter()
                        .filter_map(Value::as_u64)
                        .map(|b| b as u8)
                        .collect();
                    return Ok(String::from_utf8_lossy(&raw).into_owned());
                }
            }
            Err("TypeError: argument should be a str or an os.PathLike object".into())
        }
        _ => Err("TypeError: argument should be a str or an os.PathLike object".into()),
    }
}

fn lookup_passwd_home(username: Option<&str>) -> Option<String> {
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

fn expand_user(path: &str) -> String {
    if !path.starts_with('~') {
        return path.to_string();
    }
    let slash_idx = path.find('/').unwrap_or(path.len());
    let home = if slash_idx == 1 {
        env::var("HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| lookup_passwd_home(None))
    } else {
        lookup_passwd_home(Some(&path[1..slash_idx]))
    };
    let Some(userhome) = home else {
        return path.to_string();
    };
    let trimmed = userhome.trim_end_matches('/');
    let combined = format!("{trimmed}{}", &path[slash_idx..]);
    if combined.is_empty() {
        "/".to_string()
    } else {
        combined
    }
}

fn expand_vars(path: &str) -> String {
    if !path.contains('$') {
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

fn posix_normpath(path: &str) -> String {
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
    if out.is_empty() { ".".to_string() } else { out }
}

fn pure_posix_parts(path: &str) -> Vec<String> {
    if path.is_empty() {
        return Vec::new();
    }
    let mut parts = Vec::new();
    let rest = if path.starts_with('/') {
        let root = if path.starts_with("//") && !path.starts_with("///") {
            "//"
        } else {
            "/"
        };
        parts.push(root.to_string());
        path.trim_start_matches('/')
    } else {
        path
    };
    for seg in rest.split('/') {
        if !seg.is_empty() && seg != "." {
            parts.push(seg.to_string());
        }
    }
    parts
}

fn resolve_posix_realpath(path: &Path) -> Result<PathBuf, String> {
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return Err("ValueError: embedded null byte".into());
    }
    let abs_str = if raw.starts_with('/') {
        raw.into_owned()
    } else {
        let cwd = env::current_dir().map_err(|e| format!("OSError: {e}"))?;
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
        if let Ok(meta) = fs::symlink_metadata(&resolved)
            && meta.file_type().is_symlink()
        {
            if !active_links.insert(resolved.clone()) || link_depth > 40 {
                return Err("RuntimeError: Symlink loop".into());
            }
            link_depth += 1;
            let target = fs::read_link(&resolved).map_err(|e| format!("OSError: {e}"))?;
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
    Ok(resolved)
}

fn path_to_parts(path: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push("/".to_string()),
            Component::CurDir => {}
            Component::ParentDir => out.push("..".to_string()),
            Component::Normal(os) => out.push(os.to_string_lossy().into_owned()),
            Component::Prefix(p) => out.push(p.as_os_str().to_string_lossy().into_owned()),
        }
    }
    out
}

fn coerce_posix_root_parts(parts: &[String]) -> Vec<String> {
    if let Some(first) = parts.first()
        && (first == "/" || first == "\\")
    {
        let mut out = Vec::with_capacity(parts.len());
        out.push("/".to_string());
        out.extend_from_slice(&parts[1..]);
        return out;
    }
    parts.to_vec()
}

fn logical_posix_parts_from(parts: &[String]) -> Vec<String> {
    let coerced = coerce_posix_root_parts(parts);
    if coerced.len() >= 5
        && coerced[0] == "/"
        && coerced[1] == "System"
        && coerced[2] == "Volumes"
        && coerced[3] == "Data"
    {
        let mut out = Vec::with_capacity(coerced.len() - 3);
        out.push("/".to_string());
        out.extend_from_slice(&coerced[4..]);
        return out;
    }
    coerced
}

fn is_safe_temp_tree(parts: &[String]) -> bool {
    if parts.len() >= 2 && parts[1] == "tmp" {
        return true;
    }
    if parts.len() >= 3 && parts[1] == "var" && matches!(parts[2].as_str(), "tmp" | "folders") {
        return true;
    }
    if parts.len() >= 3 && parts[1] == "private" && parts[2] == "tmp" {
        return true;
    }
    if parts.len() >= 4
        && parts[1] == "private"
        && parts[2] == "var"
        && matches!(parts[3].as_str(), "tmp" | "folders")
    {
        return true;
    }
    false
}

fn windows_drive_parts_are_catastrophic(parts: &[String]) -> bool {
    let Some(drive) = parts.first() else {
        return false;
    };
    let bytes = drive.as_bytes();
    if !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':') {
        return false;
    }
    if parts.len() == 1 {
        return true;
    }
    let top = parts[1].to_ascii_lowercase();
    if top == "windows" {
        return true;
    }
    if top == "users" {
        return parts.len() <= 3;
    }
    false
}

fn emulated_drive_suffix_is_catastrophic(suffix: &[String]) -> bool {
    let Some(first) = suffix.first() else {
        return true;
    };
    let top = first.to_ascii_lowercase();
    if top == "windows" {
        return true;
    }
    if top == "users" {
        return suffix.len() <= 2;
    }
    false
}

fn is_emulated_windows_path_catastrophic(parts: &[String]) -> bool {
    if parts.first().map(String::as_str) != Some("/") {
        return false;
    }
    if parts.len() >= 3
        && parts[1].eq_ignore_ascii_case("mnt")
        && parts[2].len() == 1
        && parts[2].as_bytes()[0].is_ascii_alphabetic()
    {
        return emulated_drive_suffix_is_catastrophic(&parts[3..]);
    }
    if parts.len() >= 3
        && parts[1].eq_ignore_ascii_case("cygdrive")
        && parts[2].len() == 1
        && parts[2].as_bytes()[0].is_ascii_alphabetic()
    {
        return emulated_drive_suffix_is_catastrophic(&parts[3..]);
    }
    if parts.len() >= 2 && parts[1].len() == 1 && parts[1].as_bytes()[0].is_ascii_alphabetic() {
        return emulated_drive_suffix_is_catastrophic(&parts[2..]);
    }
    false
}

fn is_resolved_parts_catastrophic(parts_in: &[String], has_anchor: bool) -> bool {
    let raw_parts = coerce_posix_root_parts(parts_in);
    if raw_parts.is_empty() {
        return false;
    }
    if (has_anchor && raw_parts.len() == 1) || (raw_parts.len() == 1 && raw_parts[0] == "/") {
        return true;
    }
    let parts = logical_posix_parts_from(parts_in);
    if is_safe_temp_tree(&parts) {
        return false;
    }
    if windows_drive_parts_are_catastrophic(parts_in) {
        return true;
    }
    if parts.first().map(String::as_str) != Some("/") || parts.len() < 2 {
        return false;
    }
    let top = parts[1].to_ascii_lowercase();
    if HOME_TOP_LEVEL.contains(&top.as_str()) {
        return parts.len() <= 3;
    }
    if top == "root" {
        return parts.len() <= 2;
    }
    if top == "volumes" {
        return parts.len() <= 3;
    }
    if is_emulated_windows_path_catastrophic(&parts) {
        return true;
    }
    if MOUNT_RUNTIME_TOP_LEVEL.contains(&top.as_str()) {
        return parts.len() == 2;
    }
    CATASTROPHIC_TOP_LEVEL.contains(&top.as_str())
}

fn is_posix_abs_token_catastrophic(token: &str) -> bool {
    let parts = pure_posix_parts(token);
    let has_anchor = token.starts_with('/');
    is_resolved_parts_catastrophic(&parts, has_anchor)
}

fn parse_windows_path_parts(token: &str) -> Option<Vec<String>> {
    let unified = token.replace('\\', "/");
    let unified = unified.trim_end_matches('/');
    let bytes = unified.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let rest = &unified[2..];
    if !rest.is_empty() && !rest.starts_with('/') {
        return None;
    }
    let rest_check = rest.strip_suffix('\n').unwrap_or(rest);
    if rest_check.contains('\n') {
        return None;
    }
    let mut out = vec![unified[..2].to_ascii_uppercase()];
    for seg in rest.split('/') {
        if !seg.is_empty() && seg != "." {
            out.push(seg.to_string());
        }
    }
    Some(out)
}

fn windows_token_is_catastrophic(token: &str) -> bool {
    parse_windows_path_parts(token).is_some_and(|p| windows_drive_parts_are_catastrophic(&p))
}

fn system_drive_env_is_catastrophic(upper: &str, prefix: &str) -> bool {
    if upper == prefix || upper == format!("{prefix}/*") {
        return true;
    }
    let Some(tail) = upper.strip_prefix(&format!("{prefix}/")) else {
        return false;
    };
    let rest: Vec<&str> = tail.split('/').filter(|s| !s.is_empty()).collect();
    if rest.is_empty() || rest == ["*"] {
        return true;
    }
    if rest[0] == "WINDOWS" {
        return true;
    }
    if rest[0] == "USERS" {
        return rest.len() <= 2 || (rest.len() == 3 && rest[2] == "*");
    }
    false
}

fn unexpanded_home_targets_home_or_above(token: &str, pats: &CompiledPatterns) -> bool {
    let unified = token.replace('\\', "/");
    let unified = unified.trim_end_matches('/');
    let Ok(Some(m)) = pats.unexpanded_home_prefix.find(unified) else {
        return false;
    };
    let rest = &unified[m.end()..];
    if rest.is_empty() {
        return false;
    }
    let mut depth = 0i32;
    let mut saw_dotdot = false;
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            saw_dotdot = true;
            depth -= 1;
            if depth < 0 {
                return true;
            }
        } else if seg == "*" || seg == ".*" {
            return depth <= 0;
        } else {
            depth += 1;
        }
    }
    saw_dotdot && depth <= 0
}

fn windows_env_token_is_catastrophic(token: &str, pats: &CompiledPatterns) -> bool {
    let unified = token.replace('\\', "/");
    let unified = unified.trim_end_matches('/');
    let upper = unified.to_ascii_uppercase();
    for prefix in ["%SYSTEMROOT%", "%WINDIR%", "$ENV:SYSTEMROOT", "$ENV:WINDIR"] {
        if upper == prefix || upper.starts_with(&format!("{prefix}/")) {
            return true;
        }
    }
    for prefix in ["%SYSTEMDRIVE%", "$ENV:SYSTEMDRIVE"] {
        if system_drive_env_is_catastrophic(&upper, prefix) {
            return true;
        }
    }
    if let Ok(Some(m)) = pats.unexpanded_home_prefix.find(unified)
        && m.end() == unified.len()
    {
        return true;
    }
    unexpanded_home_targets_home_or_above(unified, pats)
}

fn strip_glued_endopts_prefix(token: &str) -> &str {
    if let Some(rest) = token.strip_prefix("--")
        && let Some(first) = rest.bytes().next()
        && matches!(first, b'/' | b'\\' | b'.' | b'~' | b'*' | b'$' | b'%')
    {
        return rest;
    }
    token
}

fn is_rm_option_token(token: &str, end_of_opts: bool, pats: &CompiledPatterns) -> bool {
    if end_of_opts {
        return false;
    }
    token == "--" || pats.rm_short_opt.is_match(token) || pats.rm_long_opt.is_match(token)
}

fn is_named_user_home(token: &str) -> bool {
    let s = token.strip_suffix('/').unwrap_or(token);
    let Some(rest) = s.strip_prefix('~') else {
        return false;
    };
    !rest.is_empty() && !rest.contains('/')
}

fn collapse_slashes_and_dot(token: &str) -> String {
    let mut unified = token.replace('\\', "/");
    while unified.contains("//") {
        unified = unified.replace("//", "/");
    }
    while unified.contains("/./") {
        unified = unified.replace("/./", "/");
    }
    if let Some(stripped) = unified.strip_suffix("/.") {
        unified = if stripped.is_empty() {
            "/".to_string()
        } else {
            stripped.to_string()
        };
    }
    unified
}

fn expand_rm_path_token(token: &str) -> String {
    expand_user(&expand_vars(token))
}

fn normalize_rm_path_token(token: &str, pats: &CompiledPatterns) -> String {
    let token = strip_glued_endopts_prefix(token);
    if token.is_empty() || token == "*" {
        return token.to_string();
    }
    let bytes = token.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let unified = collapse_slashes_and_dot(token);
        return posix_normpath(&unified);
    }
    let collapsed = collapse_slashes_and_dot(token);
    if pats
        .unexpanded_home_prefix
        .is_match(&collapsed)
        .unwrap_or(false)
        || pats
            .unexpanded_win_sys_prefix
            .is_match(&collapsed)
            .unwrap_or(false)
    {
        return collapsed;
    }
    let expanded = expand_rm_path_token(token);
    let unified = collapse_slashes_and_dot(&expanded);
    if pats
        .unexpanded_home_prefix
        .is_match(&unified)
        .unwrap_or(false)
        || pats
            .unexpanded_win_sys_prefix
            .is_match(&unified)
            .unwrap_or(false)
    {
        return unified;
    }
    posix_normpath(&unified)
}

fn split_trailing_glob(normalized: &str) -> (&str, bool) {
    if let Some(parent) = normalized.strip_suffix("/*") {
        return (if parent.is_empty() { "/" } else { parent }, true);
    }
    if let Some(parent) = normalized.strip_suffix("/.*") {
        return (if parent.is_empty() { "/" } else { parent }, true);
    }
    (normalized, false)
}

fn is_literal_home_or_env_wipe(token: &str, pats: &CompiledPatterns) -> bool {
    if matches!(token, "*" | "~" | "$HOME" | "${HOME}") {
        return true;
    }
    if pats.home_content_glob.is_match(token) {
        return true;
    }
    if is_named_user_home(token) {
        return true;
    }
    if unexpanded_home_targets_home_or_above(token, pats) {
        return true;
    }
    windows_env_token_is_catastrophic(token, pats)
}

fn resolve_path_token(token: &str, base: &Path) -> Option<PathBuf> {
    let expanded = expand_rm_path_token(token);
    let candidate = PathBuf::from(&expanded);
    let joined = if candidate.is_absolute() {
        candidate
    } else {
        base.join(candidate)
    };
    resolve_posix_realpath(&joined).ok()
}

fn is_glob_parent_catastrophic(parent: &str, base: &Path, pats: &CompiledPatterns) -> bool {
    if matches!(parent, "~" | "$HOME" | "${HOME}") {
        return true;
    }
    if is_named_user_home(parent) {
        return true;
    }
    if unexpanded_home_targets_home_or_above(parent, pats) {
        return true;
    }
    if windows_token_is_catastrophic(parent) {
        return true;
    }
    if windows_env_token_is_catastrophic(parent, pats) {
        return true;
    }
    if let Some(resolved_parent) = resolve_path_token(parent, base) {
        let parts = path_to_parts(&resolved_parent);
        if is_resolved_parts_catastrophic(&parts, resolved_parent.has_root()) {
            return true;
        }
    }
    if parent.starts_with('/') {
        return is_posix_abs_token_catastrophic(parent);
    }
    false
}

fn token_is_catastrophic_after_normalize(
    normalized: &str,
    base: &Path,
    pats: &CompiledPatterns,
) -> bool {
    if normalized.is_empty() || normalized == "." {
        return false;
    }
    if is_literal_home_or_env_wipe(normalized, pats) {
        return true;
    }
    let (parent, is_glob) = split_trailing_glob(normalized);
    if is_glob {
        return is_glob_parent_catastrophic(parent, base, pats);
    }
    if windows_token_is_catastrophic(normalized) {
        return true;
    }
    if windows_env_token_is_catastrophic(normalized, pats) {
        return true;
    }
    if let Some(resolved) = resolve_path_token(normalized, base) {
        let parts = path_to_parts(&resolved);
        if is_resolved_parts_catastrophic(&parts, resolved.has_root()) {
            return true;
        }
    }
    if normalized.starts_with('/') {
        return is_posix_abs_token_catastrophic(normalized);
    }
    false
}

fn default_working_dir() -> PathBuf {
    if let Ok(val) = env::var("QWENPAW_WORKING_DIR")
        && !val.trim().is_empty()
    {
        return PathBuf::from(expand_user(val.trim()));
    }
    let home = env::var("HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| lookup_passwd_home(None))
        .unwrap_or_else(|| ".".to_string());
    let home_path = PathBuf::from(home);
    let legacy = home_path.join(".copaw");
    if legacy.exists() {
        return legacy;
    }
    home_path.join(".qwenpaw")
}

fn resolve_base_dir(cwd: Option<&Value>) -> Result<PathBuf, String> {
    if let Some(val) = cwd
        && !val.is_null()
    {
        let raw = extract_path_str(val)?;
        let expanded = PathBuf::from(expand_user(&raw));
        return match resolve_posix_realpath(&expanded) {
            Ok(p) => Ok(p),
            Err(_) => {
                if expanded.is_absolute() {
                    Ok(expanded)
                } else {
                    Ok(env::current_dir().unwrap_or_default().join(expanded))
                }
            }
        };
    }
    let wd = default_working_dir();
    Ok(resolve_posix_realpath(&wd).unwrap_or_else(|_| env::current_dir().unwrap_or(wd)))
}

fn shlex_split_posix(input: &str) -> Result<Vec<String>, ()> {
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
                        Some('"' | '\\') => {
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

fn extract_win_path_tokens(text: &str, pats: &CompiledPatterns) -> Vec<String> {
    let mut out = Vec::new();
    for caps in pats.win_path_token.captures_iter(text).flatten() {
        if let Some(m) = caps.get(1) {
            let raw = m.as_str();
            let trimmed = raw.trim_end_matches(['\\', '/']);
            out.push(if trimmed.is_empty() { raw } else { trimmed }.to_string());
        }
    }
    out
}

fn extract_win_env_and_home_tokens(text: &str, pats: &CompiledPatterns) -> Vec<String> {
    let mut out = Vec::new();
    for m in pats.win_env_path_token.find_iter(text) {
        let raw = m.as_str();
        let trimmed = raw.trim_end_matches(['\\', '/']);
        out.push(if trimmed.is_empty() { raw } else { trimmed }.to_string());
    }
    for caps in pats.ps_home_token.captures_iter(text).flatten() {
        if let Some(m) = caps.get(1) {
            let raw = m.as_str();
            let trimmed = raw.trim_end_matches(['\\', '/']);
            out.push(if trimmed.is_empty() { raw } else { trimmed }.to_string());
        }
    }
    out
}

fn extract_recursive_rm_targets(command: &str, pats: &CompiledPatterns) -> Vec<String> {
    let mut targets = Vec::new();
    for segment in command.split(['|', '&', ';']) {
        if !pats.recursive_rm.is_match(segment).unwrap_or(false) {
            continue;
        }
        targets.extend(extract_win_path_tokens(segment, pats));
        targets.extend(extract_win_env_and_home_tokens(segment, pats));
        let tokens: Vec<String> = match shlex_split_posix(segment) {
            Ok(t) => t,
            Err(()) => segment.split_whitespace().map(str::to_string).collect(),
        };
        let Some(rm_idx) = tokens
            .iter()
            .position(|tok| tok == "rm" || tok.ends_with("/rm"))
        else {
            continue;
        };
        let mut end_of_opts = false;
        for tok in &tokens[rm_idx + 1..] {
            if tok == "--" && !end_of_opts {
                end_of_opts = true;
                continue;
            }
            if is_rm_option_token(tok, end_of_opts, pats) {
                continue;
            }
            targets.push(strip_glued_endopts_prefix(tok).to_string());
        }
    }
    targets
}

fn extract_windows_destructive_targets(command: &str, pats: &CompiledPatterns) -> Vec<String> {
    let mut targets = Vec::new();
    for segment in command.split(['|', '&', ';']) {
        if !pats.win_recursive_cmd.is_match(segment).unwrap_or(false) {
            continue;
        }
        targets.extend(extract_win_path_tokens(segment, pats));
        targets.extend(extract_win_env_and_home_tokens(segment, pats));
    }
    targets
}

fn rm_resolved_target_is_catastrophic(
    command: &str,
    cwd: Option<&Value>,
    pats: &CompiledPatterns,
) -> Result<bool, String> {
    if !pats.recursive_rm.is_match(command).unwrap_or(false) {
        return Ok(false);
    }
    let base = resolve_base_dir(cwd)?;
    for token in extract_recursive_rm_targets(command, pats) {
        let normalized = normalize_rm_path_token(&token, pats);
        if token_is_catastrophic_after_normalize(&normalized, &base, pats) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn windows_resolved_target_is_catastrophic(
    command: &str,
    cwd: Option<&Value>,
    pats: &CompiledPatterns,
) -> Result<bool, String> {
    if !pats.win_recursive_cmd.is_match(command).unwrap_or(false) {
        return Ok(false);
    }
    let base = resolve_base_dir(cwd)?;
    for token in extract_windows_destructive_targets(command, pats) {
        let normalized = normalize_rm_path_token(&token, pats);
        if token_is_catastrophic_after_normalize(&normalized, &base, pats) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn unwrap_indirect_rm(command: &str, pats: &CompiledPatterns) -> String {
    let mut out = command.to_string();
    for re in &pats.indirect_unwrap {
        out = re.replace_all(&out, "rm").into_owned();
    }
    out
}

fn classify_command_text(
    command: &str,
    cwd: Option<&Value>,
    pats: &CompiledPatterns,
) -> Result<Option<&'static str>, String> {
    if pats
        .catastrophic
        .iter()
        .any(|p| p.is_match(command).unwrap_or(false))
    {
        return Ok(Some("catastrophic"));
    }
    if rm_resolved_target_is_catastrophic(command, cwd, pats)? {
        return Ok(Some("catastrophic"));
    }
    if windows_resolved_target_is_catastrophic(command, cwd, pats)? {
        return Ok(Some("catastrophic"));
    }
    if pats.system_power.iter().any(|p| p.is_match(command)) {
        return Ok(Some("system_power"));
    }
    Ok(None)
}

fn classify_internal(command: &str, cwd: Option<&Value>) -> Result<Option<&'static str>, String> {
    if command.trim().is_empty() {
        return Ok(None);
    }
    let pats = patterns()?;
    let mut kind = classify_command_text(command, cwd, pats)?;
    if kind == Some("catastrophic") {
        return Ok(kind);
    }
    let unwrapped = unwrap_indirect_rm(command, pats);
    if unwrapped != command {
        let unwrapped_kind = classify_command_text(&unwrapped, cwd, pats)?;
        if unwrapped_kind == Some("catastrophic") {
            return Ok(Some("catastrophic"));
        }
        if kind.is_none() {
            kind = unwrapped_kind;
        }
    }
    Ok(kind)
}

/// Port of `classify_destructive_command` (`src/qwenpaw/security/tool_guard/safety_checks.py:999`).
///
/// `cwd` defaults to `None` in the source.
pub fn classify_destructive_command(
    command: String,
    cwd: Option<Value>,
) -> Result<Option<Value>, String> {
    Ok(classify_internal(&command, cwd.as_ref())?.map(|k| Value::String(k.to_string())))
}

/// Port of `is_command_catastrophic` (`src/qwenpaw/security/tool_guard/safety_checks.py:1043`).
///
/// `cwd` defaults to `None` in the source.
pub fn is_command_catastrophic(command: String, cwd: Option<Value>) -> Result<bool, String> {
    Ok(classify_internal(&command, cwd.as_ref())? == Some("catastrophic"))
}

/// Port of `is_command_destructive` (`src/qwenpaw/security/tool_guard/safety_checks.py:1052`).
///
/// `cwd` defaults to `None` in the source.
pub fn is_command_destructive(command: String, cwd: Option<Value>) -> Result<bool, String> {
    Ok(classify_internal(&command, cwd.as_ref())?.is_some())
}

/// Port of `is_path_outside_boundary` (`src/qwenpaw/security/tool_guard/safety_checks.py:1065`).
///
/// `cwd_is_resolved` defaults to `False` in the source.
///
/// `path_is_resolved` defaults to `False` in the source.
pub fn is_path_outside_boundary(
    path: Value,
    cwd: Value,
    cwd_is_resolved: bool,
    path_is_resolved: bool,
) -> Result<bool, String> {
    let path_str = extract_path_str(&path)?;
    let cwd_str = extract_path_str(&cwd)?;

    let cwd_resolved = if cwd_is_resolved {
        PathBuf::from(&cwd_str)
    } else {
        resolve_posix_realpath(Path::new(&cwd_str))?
    };

    let resolved = if path_is_resolved {
        PathBuf::from(&path_str)
    } else {
        let expanded = expand_user(&path_str);
        let candidate = PathBuf::from(&expanded);
        let joined = if candidate.is_absolute() {
            candidate
        } else {
            cwd_resolved.join(candidate)
        };
        match resolve_posix_realpath(&joined) {
            Ok(p) => p,
            Err(e) if e.starts_with("OSError:") => return Ok(true),
            Err(e) => return Err(e),
        }
    };

    let cwd_parts = pure_posix_parts(&cwd_resolved.to_string_lossy());
    let res_parts = pure_posix_parts(&resolved.to_string_lossy());
    fn root_of(parts: &[String]) -> Option<&str> {
        parts
            .first()
            .map(String::as_str)
            .filter(|s| matches!(*s, "/" | "//"))
    }
    let inside = root_of(&cwd_parts) == root_of(&res_parts)
        && res_parts.len() >= cwd_parts.len()
        && res_parts[..cwd_parts.len()] == cwd_parts;
    Ok(!inside)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_basic_safety_checks() {
        assert_eq!(
            classify_destructive_command("rm -rf /".into(), Some(json!("/tmp"))).ok(),
            Some(Some(json!("catastrophic")))
        );
        assert_eq!(
            classify_destructive_command("reboot".into(), Some(json!("/tmp"))).ok(),
            Some(Some(json!("system_power")))
        );
        assert_eq!(
            classify_destructive_command("npm run reboot".into(), Some(json!("/tmp"))).ok(),
            Some(None)
        );
        assert_eq!(
            is_path_outside_boundary(json!("../secret"), json!("/tmp/ws/inner"), false, false).ok(),
            Some(true)
        );
        assert_eq!(
            is_path_outside_boundary(json!("sub/a.txt"), json!("/tmp/ws"), false, false).ok(),
            Some(false)
        );
    }
}
