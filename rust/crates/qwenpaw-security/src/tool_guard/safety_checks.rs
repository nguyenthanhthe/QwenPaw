//! Reusable destructive-command and path-boundary safety check primitives.
//!
//! Pure-Rust port of `src/qwenpaw/security/tool_guard/safety_checks.py`.

#![forbid(unsafe_code)]

use std::env;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use fancy_regex::Regex as FancyRegex;
use qwenpaw_types::constants::resolve_working_dir;
use regex::Regex;

use crate::shell_norm::{
    expand_user, expand_vars, has_double_slash_unc_shape, has_windows_verbatim_prefix,
    is_posix_absolute_path, is_windows_drive_prefix, is_windows_style_path, join_with_base,
    posix_normpath, resolve_cross_platform_realpath, shlex_split_posix, strip_windows_verbatim,
    windows_normpath_forward,
};
use crate::tool_guard::models::DestructiveKind;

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
    catastrophic_strs: Vec<String>,
    system_power_strs: Vec<String>,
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

fn build_compiled_patterns() -> CompiledPatterns {
    let emulated_drive_suffix = format!(
        "(?:/?{PATH_END}|/\\*|/[Ww]indows(?:/|{PATH_END})|/[Uu]sers(?:/{ONE_SEGMENT})?{HOME_STAR_GLOB}?/?{PATH_END})"
    );
    let rm_catastrophic_target = format!(
        r#"(?:['"]?(?:--(?=[/\.~*$%]))?(?:/(?:{PATH_END}|\*)|/(?:home|users)(?:/{ONE_SEGMENT})?{HOME_STAR_GLOB}?/?{PATH_END}|/(?:boot|dev|applications|etc|usr|bin|sbin|lib|opt|windows|library|proc|sys)(?:/|{PATH_END})|/root(?:{HOME_STAR_GLOB}?/?{PATH_END})|/system(?!/volumes/data(?:/|\b))(?:/|{PATH_END})|/mnt/[A-Za-z]{emulated_drive_suffix}|/cygdrive/[A-Za-z]{emulated_drive_suffix}|/[A-Za-z]{emulated_drive_suffix}|/(?:mnt|media|run|srv){HOME_STAR_GLOB}?/?{PATH_END}|/volumes(?:/(?>{VOLUME_SEGMENT})(?:{HOME_STAR_GLOB})?/?|{HOME_STAR_GLOB})?{PATH_END}|/var(?!/(?:tmp|folders)\b)(?:/|{PATH_END})|/private(?!/(?:tmp|var/(?:tmp|folders))\b)(?:/|{PATH_END})|~{HOME_STAR_GLOB}?/?{PATH_END}|~{ONE_SEGMENT}{HOME_STAR_GLOB}?/?{PATH_END}|\$(?:\{{HOME\}}|HOME){HOME_STAR_GLOB}?/?{PATH_END}|%USERPROFILE%(?:[\\/](?:\./)?\*)?{PATH_END}|\*)['"]?)"#
    );
    let win_catastrophic_target = format!(
        r#"(?:['"]?[A-Za-z]:{WIN_SEP}?(?:\*|['"]|{PATH_END})|['"]?[A-Za-z]:{WIN_SEP}Users(?:{WIN_SEP}{WIN_ONE_SEGMENT})?(?:{WIN_SEP}\*)?{WIN_SEP}?['"]?{PATH_END}|['"]?[A-Za-z]:{WIN_SEP}Windows(?:{WIN_SEP}[^"\s|;|&)]*)?['"]?{PATH_END})"#
    );

    let catastrophic_strs = vec![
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

    let system_power_strs =
        vec![r"(?:^|[\n;|&]\s*)(?:sudo\s+)?(?:shutdown|reboot|halt|poweroff)\b".to_string()];

    let catastrophic = catastrophic_strs
        .iter()
        .map(|pat| FancyRegex::new(&format!("(?im){pat}")).expect("valid catastrophic regex"))
        .collect();

    let system_power = system_power_strs
        .iter()
        .map(|pat| Regex::new(&format!("(?im){pat}")).expect("valid system power regex"))
        .collect();

    let recursive_rm =
        FancyRegex::new(r"(?i)\brm\b(?=[^\n]*(?:-[a-z]*r[a-z]*|--recursive|-Recurse))")
            .expect("valid regex");

    let win_recursive_cmd = FancyRegex::new(
        r"(?i)(?:\b(?:Remove-Item|ri)\b(?=[^\n]*-(?:Recurse|r)\b)|\bdel\b(?=[^\n]*/[sS]\b)|\b(?:rd|rmdir)\b(?=[^\n]*/[sS]\b)|\brm\b(?=[^\n]*-Recurse\b))",
    )
    .expect("valid regex");

    let win_path_token = FancyRegex::new(
        r#"(?i)(?<![A-Za-z0-9_$])([A-Za-z]:(?:[\\/][^\\/"'\s|;|&)]*)+|[A-Za-z]:(?=[\s|;|&)"']|\n?\z))"#,
    )
    .expect("valid regex");

    let win_env_path_token = Regex::new(&format!(
        r"(?i)(?:%(?:USERPROFILE|PUBLIC|SystemRoot|WINDIR|SystemDrive)%{WIN_ENV_TAIL}|%HOMEDRIVE%(?:[\\/]?%HOMEPATH%){WIN_ENV_TAIL})"
    ))
    .expect("valid regex");

    let ps_home_token = FancyRegex::new(
        r#"(?i)(?<![A-Za-z0-9_])(~(?=[\\/]|[\s|;|&)"']|\n?\z)(?:[\\/][^\\/"'\s|;|&)]*)*|\$HOME(?:[\\/][^\\/"'\s|;|&)]*)*|\$\{HOME\}(?:[\\/][^\\/"'\s|;|&)]*)*|\$env:(?:USERPROFILE|PUBLIC|SystemRoot|WinDir|SystemDrive)(?:[\\/][^\\/"'\s|;|&)]*)*|\$env:HOMEDRIVE(?:[\\/]?\$env:HOMEPATH)(?:[\\/][^\\/"'\s|;|&)]*)*)"#,
    )
    .expect("valid regex");

    let indirect_unwrap = [
        r"(?i)\$\([^)]*\brm\b[^)]*\)",
        r"(?i)`[^`]*\brm\b[^`]*`",
        r"(?i)\$\{[^}]*:-rm\}",
        r"(?i)\$\{[^}]*\brm\b[^}]*\}",
    ]
    .iter()
    .map(|p| Regex::new(p).expect("valid regex"))
    .collect();

    let rm_long_opt = Regex::new(r"\A--[a-zA-Z][\w-]*\z").expect("valid regex");
    let rm_short_opt = Regex::new(r"\A-[a-zA-Z][\w]*\z").expect("valid regex");
    let home_content_glob = Regex::new(
        r"(?i)\A(?:/(?:home|users)(?:/[^/]+)?/\*|~[^/]*/\*|\$(?:\{HOME\}|HOME)/\*|\$env:(?:USERPROFILE|PUBLIC)[\\/]\*|%(?:USERPROFILE|PUBLIC)[\\/]\*|%HOMEDRIVE%(?:[\\/]?%HOMEPATH%)[\\/]\*|\$env:HOMEDRIVE(?:[\\/]?\$env:HOMEPATH)[\\/]\*)\z",
    )
    .expect("valid regex");

    let unexpanded_home_prefix = FancyRegex::new(
        r"(?i)\A(?:~[^/]*|\$(?:\{HOME\}|HOME)|\$env:(?:USERPROFILE|PUBLIC)|%(?:USERPROFILE|PUBLIC)%|%HOMEDRIVE%(?:[\\/]?%HOMEPATH%)|\$env:HOMEDRIVE(?:[\\/]?\$env:HOMEPATH))(?=/|\n?\z)",
    )
    .expect("valid regex");

    let unexpanded_win_sys_prefix = FancyRegex::new(
        r"(?i)\A(?:%(?:SystemRoot|WINDIR|SystemDrive)%|\$env:(?:SystemRoot|WinDir|SystemDrive))(?=/|\n?\z)",
    )
    .expect("valid regex");

    CompiledPatterns {
        catastrophic_strs,
        system_power_strs,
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
    }
}

fn patterns() -> &'static CompiledPatterns {
    static PATS: OnceLock<CompiledPatterns> = OnceLock::new();
    PATS.get_or_init(build_compiled_patterns)
}

/// Return all blocked command regex pattern strings (catastrophic + system power).
pub fn blocked_command_patterns() -> Vec<&'static str> {
    let p = patterns();
    p.catastrophic_strs
        .iter()
        .chain(p.system_power_strs.iter())
        .map(String::as_str)
        .collect()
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

fn path_to_parts(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {
                if !out
                    .last()
                    .is_some_and(|p| is_windows_drive_prefix(p) || p.starts_with(r"\\"))
                {
                    out.push("/".to_string());
                }
            }
            Component::CurDir => {}
            Component::ParentDir => out.push("..".to_string()),
            Component::Normal(os) => out.push(os.to_string_lossy().into_owned()),
            Component::Prefix(p) => out.push(p.as_os_str().to_string_lossy().into_owned()),
        }
    }
    out
}

fn coerce_posix_root_parts(parts: &[String]) -> Vec<String> {
    if let Some(first) = parts.first() {
        if first == "/" || first == "\\" {
            let mut out = Vec::with_capacity(parts.len());
            out.push("/".to_string());
            out.extend_from_slice(&parts[1..]);
            return out;
        }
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
    if let Ok(Some(m)) = pats.unexpanded_home_prefix.find(unified) {
        if m.end() == unified.len() {
            return true;
        }
    }
    unexpanded_home_targets_home_or_above(unified, pats)
}

fn strip_glued_endopts_prefix(token: &str) -> &str {
    if let Some(rest) = token.strip_prefix("--") {
        if let Some(first) = rest.bytes().next() {
            if matches!(first, b'/' | b'\\' | b'.' | b'~' | b'*' | b'$' | b'%') {
                return rest;
            }
        }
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
    let joined = join_with_base(base, &expanded);
    resolve_cross_platform_realpath(&joined).ok()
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

fn resolve_base_dir(cwd: Option<&Path>) -> PathBuf {
    if let Some(dir) = cwd {
        let expanded_str = expand_user(&dir.to_string_lossy());
        let expanded = PathBuf::from(&expanded_str);
        return match resolve_cross_platform_realpath(&expanded) {
            Ok(p) => p,
            Err(_) => {
                if expanded.is_absolute() || is_posix_absolute_path(&expanded_str) {
                    expanded
                } else {
                    env::current_dir().unwrap_or_default().join(expanded)
                }
            }
        };
    }
    let wd = resolve_working_dir();
    resolve_cross_platform_realpath(&wd).unwrap_or_else(|_| env::current_dir().unwrap_or(wd))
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
    cwd: Option<&Path>,
    pats: &CompiledPatterns,
) -> bool {
    if !pats.recursive_rm.is_match(command).unwrap_or(false) {
        return false;
    }
    let base = resolve_base_dir(cwd);
    for token in extract_recursive_rm_targets(command, pats) {
        let normalized = normalize_rm_path_token(&token, pats);
        if token_is_catastrophic_after_normalize(&normalized, &base, pats) {
            return true;
        }
    }
    false
}

fn windows_resolved_target_is_catastrophic(
    command: &str,
    cwd: Option<&Path>,
    pats: &CompiledPatterns,
) -> bool {
    if !pats.win_recursive_cmd.is_match(command).unwrap_or(false) {
        return false;
    }
    let base = resolve_base_dir(cwd);
    for token in extract_windows_destructive_targets(command, pats) {
        let normalized = normalize_rm_path_token(&token, pats);
        if token_is_catastrophic_after_normalize(&normalized, &base, pats) {
            return true;
        }
    }
    false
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
    cwd: Option<&Path>,
    pats: &CompiledPatterns,
) -> Option<DestructiveKind> {
    if pats
        .catastrophic
        .iter()
        .any(|p| p.is_match(command).unwrap_or(false))
    {
        return Some(DestructiveKind::Catastrophic);
    }
    if rm_resolved_target_is_catastrophic(command, cwd, pats) {
        return Some(DestructiveKind::Catastrophic);
    }
    if windows_resolved_target_is_catastrophic(command, cwd, pats) {
        return Some(DestructiveKind::Catastrophic);
    }
    if pats.system_power.iter().any(|p| p.is_match(command)) {
        return Some(DestructiveKind::SystemPower);
    }
    None
}

/// Classify a shell command's destructive risk (`catastrophic`, `system_power`, or `None`).
pub fn classify_destructive_command(command: &str, cwd: Option<&Path>) -> Option<DestructiveKind> {
    if command.trim().is_empty() {
        return None;
    }
    let pats = patterns();
    let mut kind = classify_command_text(command, cwd, pats);
    if kind == Some(DestructiveKind::Catastrophic) {
        return kind;
    }
    let unwrapped = unwrap_indirect_rm(command, pats);
    if unwrapped != command {
        let unwrapped_kind = classify_command_text(&unwrapped, cwd, pats);
        if unwrapped_kind == Some(DestructiveKind::Catastrophic) {
            return Some(DestructiveKind::Catastrophic);
        }
        if kind.is_none() {
            kind = unwrapped_kind;
        }
    }
    kind
}

/// Return `true` for wipe/mkfs/dd/fork-bomb commands (auto-deny worthy).
pub fn is_command_catastrophic(command: &str, cwd: Option<&Path>) -> bool {
    classify_destructive_command(command, cwd) == Some(DestructiveKind::Catastrophic)
}

/// Return `true` for any destructive command (catastrophic OR command-position system power).
pub fn is_command_destructive(command: &str, cwd: Option<&Path>) -> bool {
    classify_destructive_command(command, cwd).is_some()
}

#[derive(Debug, PartialEq, Eq)]
enum NormalizedBoundaryPath {
    Windows { root: String, segments: Vec<String> },
    Posix { root: String, segments: Vec<String> },
    Relative { segments: Vec<String> },
}

fn to_boundary_path(path: &Path) -> NormalizedBoundaryPath {
    let raw = path.to_string_lossy();
    let is_verbatim = has_windows_verbatim_prefix(&raw);
    let stripped = strip_windows_verbatim(&raw);
    if is_verbatim || is_windows_style_path(&stripped) || has_double_slash_unc_shape(&stripped) {
        let norm = windows_normpath_forward(&stripped).to_ascii_lowercase();
        if is_windows_drive_prefix(&norm) {
            let root = norm[..2].to_string();
            let segments = norm[2..]
                .split('/')
                .filter(|s| !s.is_empty() && *s != ".")
                .map(str::to_string)
                .collect();
            return NormalizedBoundaryPath::Windows { root, segments };
        }
        if norm.starts_with("//") && !norm.starts_with("///") {
            let mut parts = norm[2..].split('/').filter(|s| !s.is_empty());
            if let (Some(server), Some(share)) = (parts.next(), parts.next()) {
                let root = format!("//{server}/{share}");
                let segments = parts.filter(|s| *s != ".").map(str::to_string).collect();
                return NormalizedBoundaryPath::Windows { root, segments };
            }
        }
        let segments = norm
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .map(str::to_string)
            .collect();
        return NormalizedBoundaryPath::Windows {
            root: "/".to_string(),
            segments,
        };
    }

    if is_posix_absolute_path(&stripped) {
        let norm = posix_normpath(&stripped);
        let parts = pure_posix_parts(&norm);
        let root = parts.first().cloned().unwrap_or_else(|| "/".to_string());
        let segments = parts.into_iter().skip(1).collect();
        return NormalizedBoundaryPath::Posix { root, segments };
    }

    let norm = posix_normpath(&stripped);
    let segments = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect();
    NormalizedBoundaryPath::Relative { segments }
}

/// Return `true` if `path` resolves outside `cwd`.
///
/// Uses component-wise comparison (mirroring `PurePath.relative_to`) to avoid
/// sibling-prefix bypasses such as `/foo/bar_evil` matching `/foo/bar`.
pub fn is_path_outside_boundary(
    path: impl AsRef<Path>,
    cwd: impl AsRef<Path>,
    cwd_is_resolved: bool,
    path_is_resolved: bool,
) -> bool {
    let path_str = path.as_ref().to_string_lossy();
    let cwd_str = cwd.as_ref().to_string_lossy();

    let cwd_resolved = if cwd_is_resolved {
        PathBuf::from(cwd_str.as_ref())
    } else {
        match resolve_cross_platform_realpath(Path::new(cwd_str.as_ref())) {
            Ok(p) => p,
            Err(_) => return true,
        }
    };

    let resolved = if path_is_resolved {
        PathBuf::from(path_str.as_ref())
    } else {
        let expanded = expand_user(path_str.as_ref());
        let joined = join_with_base(&cwd_resolved, &expanded);
        match resolve_cross_platform_realpath(&joined) {
            Ok(p) => p,
            Err(_) => return true,
        }
    };

    let inside = match (to_boundary_path(&cwd_resolved), to_boundary_path(&resolved)) {
        (
            NormalizedBoundaryPath::Windows {
                root: cr,
                segments: cs,
            },
            NormalizedBoundaryPath::Windows {
                root: rr,
                segments: rs,
            },
        ) => cr == rr && rs.len() >= cs.len() && rs[..cs.len()] == cs[..],
        (
            NormalizedBoundaryPath::Posix {
                root: cr,
                segments: cs,
            },
            NormalizedBoundaryPath::Posix {
                root: rr,
                segments: rs,
            },
        ) => cr == rr && rs.len() >= cs.len() && rs[..cs.len()] == cs[..],
        (
            NormalizedBoundaryPath::Relative { segments: cs },
            NormalizedBoundaryPath::Relative { segments: rs },
        ) => rs.len() >= cs.len() && rs[..cs.len()] == cs[..],
        _ => false,
    };
    !inside
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_catastrophic_and_system_power_commands() {
        let tmp = Path::new("/tmp/project");
        assert_eq!(
            classify_destructive_command("rm -rf /", Some(tmp)),
            Some(DestructiveKind::Catastrophic)
        );
        assert_eq!(
            classify_destructive_command("rm -rf /etc", Some(tmp)),
            Some(DestructiveKind::Catastrophic)
        );
        assert_eq!(
            classify_destructive_command("rm -rf ~/*", Some(tmp)),
            Some(DestructiveKind::Catastrophic)
        );
        assert_eq!(
            classify_destructive_command("$(which rm) -rf /", Some(tmp)),
            Some(DestructiveKind::Catastrophic)
        );
        assert_eq!(
            classify_destructive_command("mkfs.ext4 /dev/sda1", Some(tmp)),
            Some(DestructiveKind::Catastrophic)
        );
        assert_eq!(
            classify_destructive_command("dd if=/dev/zero of=/dev/sda", Some(tmp)),
            Some(DestructiveKind::Catastrophic)
        );
        assert_eq!(
            classify_destructive_command(":(){ :|:& };:", Some(tmp)),
            Some(DestructiveKind::Catastrophic)
        );
        assert_eq!(
            classify_destructive_command("Remove-Item -Recurse C:\\Windows", Some(tmp)),
            Some(DestructiveKind::Catastrophic)
        );
        assert_eq!(
            classify_destructive_command("sudo reboot", Some(tmp)),
            Some(DestructiveKind::SystemPower)
        );
        assert!(is_command_destructive("shutdown -h now", Some(tmp)));
        assert!(!is_command_catastrophic("shutdown -h now", Some(tmp)));

        // Non-catastrophic commands stay safe
        assert_eq!(
            classify_destructive_command("npm run reboot", Some(tmp)),
            None
        );
        assert_eq!(
            classify_destructive_command("rm -rf /tmp/build", Some(tmp)),
            None
        );
        assert_eq!(
            classify_destructive_command("rm -rf /Users/alice/project/dist", Some(tmp)),
            None
        );
    }

    #[test]
    fn path_boundary_prevents_traversal_and_sibling_bypass() {
        assert!(!is_path_outside_boundary(
            "/tmp/ws/sub/file.txt",
            "/tmp/ws",
            true,
            true
        ));
        assert!(is_path_outside_boundary(
            "/tmp/ws_evil/file.txt",
            "/tmp/ws",
            true,
            true
        ));
        assert!(is_path_outside_boundary(
            "../secret.txt",
            "/tmp/ws/inner",
            false,
            false
        ));
        assert!(!is_path_outside_boundary(
            "sub/../inner/file.txt",
            "/tmp/ws",
            false,
            false
        ));

        // Cross-platform Windows drive / verbatim / UNC / mixed-style boundaries
        assert!(!is_path_outside_boundary(
            r"c:\ws\sub\file.txt",
            r"C:\ws",
            true,
            true
        ));
        assert!(!is_path_outside_boundary(
            r"\\?\C:\ws\sub\file.txt",
            r"C:\ws",
            true,
            true
        ));
        assert!(!is_path_outside_boundary(
            r"sub\..\inner\file.txt",
            r"C:\ws",
            false,
            false
        ));
        assert!(is_path_outside_boundary(
            r"D:\ws\file.txt",
            r"C:\ws",
            true,
            true
        ));
        assert!(is_path_outside_boundary(
            r"C:\ws_evil\file.txt",
            r"C:\ws",
            true,
            true
        ));
        assert!(is_path_outside_boundary(
            "/etc/shadow",
            r"C:\ws",
            false,
            false
        ));
        assert!(!is_path_outside_boundary(
            r"\\?\UNC\fileserver\share\ws\file.txt",
            r"\\fileserver\share\ws",
            true,
            true
        ));
        assert!(is_path_outside_boundary(
            r"\\fileserver\other\ws\file.txt",
            r"\\fileserver\share\ws",
            true,
            true
        ));
        for (cwd_res, path_res) in [(false, false), (true, true), (true, false), (false, true)] {
            assert!(!is_path_outside_boundary(
                "//?/unc/服务器/共享/sub/f.txt",
                r"\\?\UNC\服务器\共享",
                cwd_res,
                path_res
            ));
            assert!(!is_path_outside_boundary(
                r"\\?\UNC\服务器\共享\sub\f.txt",
                "//?/unc/服务器/共享",
                cwd_res,
                path_res
            ));
            assert!(is_path_outside_boundary(
                "//?/unc/服务器/共享_evil/f.txt",
                r"\\?\UNC\服务器\共享",
                cwd_res,
                path_res
            ));
        }
    }
}
