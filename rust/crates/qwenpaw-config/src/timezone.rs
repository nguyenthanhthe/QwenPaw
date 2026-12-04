//! Pure-Rust IANA timezone validation and system timezone detection matching
//! `src/qwenpaw/config/timezone.py` with zero external process spawns.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::str::FromStr;

use chrono_tz::Tz;

const NON_STANDARD_ALIASES: &[(&str, &str)] = &[
    ("America/Buenos_Aires", "America/Argentina/Buenos_Aires"),
    ("America/Godthab", "America/Nuuk"),
    ("America/Indianapolis", "America/Indiana/Indianapolis"),
    ("Asia/Beijing", "Asia/Shanghai"),
    ("Asia/Calcutta", "Asia/Kolkata"),
    ("Asia/Saigon", "Asia/Ho_Chi_Minh"),
    ("Asia/Katmandu", "Asia/Kathmandu"),
    ("Asia/Rangoon", "Asia/Yangon"),
    ("Asia/Thimbu", "Asia/Thimphu"),
    ("Asia/Ujung_Pandang", "Asia/Makassar"),
    ("Asia/Ulan_Bator", "Asia/Ulaanbaatar"),
    ("Pacific/Samoa", "Pacific/Pago_Pago"),
    ("Pacific/Ponape", "Pacific/Pohnpei"),
    ("Pacific/Truk", "Pacific/Chuuk"),
    ("Atlantic/Faeroe", "Atlantic/Faroe"),
    ("Europe/Kiev", "Europe/Kyiv"),
    ("PRC", "Asia/Shanghai"),
];

/// Validate and normalize a timezone name against the IANA tz database (`chrono-tz`)
/// and QwenPaw's legacy alias map. Returns `None` if unrecognized.
pub fn normalize_tz(name: &str) -> Option<String> {
    let trimmed = name.trim().trim_start_matches(':');
    if trimmed.is_empty() {
        return None;
    }
    if let Some((_, canonical)) = NON_STANDARD_ALIASES
        .iter()
        .find(|(alias, _)| *alias == trimmed)
    {
        if Tz::from_str(canonical).is_ok() {
            return Some((*canonical).to_string());
        }
    }
    if Tz::from_str(trimmed).is_ok() {
        return Some(trimmed.to_string());
    }
    None
}

/// Return `true` when `name` resolves to a valid IANA timezone.
pub fn is_valid_timezone(name: &str) -> bool {
    normalize_tz(name).is_some()
}

/// Detect the process's IANA timezone without spawning any subprocesses.
///
/// Resolution order:
/// 1. `$TZ` environment variable (accepts slashless names such as `"UTC"`)
/// 2. `/etc/timezone` (Debian/Ubuntu, Unix only)
/// 3. `/etc/localtime` symlink into `zoneinfo/` (Unix only)
/// 4. `iana_time_zone::get_timezone()`
/// 5. Fallback `"UTC"`
pub fn detect_system_timezone() -> String {
    if let Ok(tz_env) = std::env::var("TZ") {
        if let Some(norm) = normalize_tz(&tz_env) {
            return norm;
        }
    }
    #[cfg(unix)]
    if let Some(etc_tz) = probe_etc_timezone() {
        return etc_tz;
    }
    #[cfg(unix)]
    if let Some(link_tz) = probe_localtime_symlink() {
        return link_tz;
    }
    if let Ok(os_tz) = iana_time_zone::get_timezone() {
        if let Some(norm) = normalize_tz(&os_tz) {
            return norm;
        }
    }
    "UTC".to_string()
}

#[cfg(unix)]
fn probe_etc_timezone() -> Option<String> {
    let raw = fs::read_to_string("/etc/timezone").ok()?;
    let first_line = raw.lines().next()?.trim();
    normalize_tz(first_line)
}

#[cfg(unix)]
fn probe_localtime_symlink() -> Option<String> {
    let target = fs::read_link(Path::new("/etc/localtime")).ok()?;
    let target_str = target.to_string_lossy();
    let (_, after) = target_str.rsplit_once("zoneinfo/")?;
    normalize_tz(after)
}
