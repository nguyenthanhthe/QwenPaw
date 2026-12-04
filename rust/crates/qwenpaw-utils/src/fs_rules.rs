//! Filesystem filename comparison rules (case sensitivity & Unicode normalization).
//!
//! Mirrors `src/qwenpaw/services/fs_name_rules.py`.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::path::Path;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

/// Whether a directory distinguishes letter case and Unicode NFC/NFD normalization.
///
/// Both fields default to `true` (the conservative default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NameRules {
    pub case_sensitive: bool,
    pub normalization_sensitive: bool,
}

impl Default for NameRules {
    fn default() -> Self {
        Self {
            case_sensitive: true,
            normalization_sensitive: true,
        }
    }
}

/// Case-folding matching common Unicode full case folding (`ß` -> `"ss"` + `to_lowercase`).
fn casefold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            'ß' | 'ẞ' => out.push_str("ss"),
            'İ' => out.push_str("i\u{0307}"),
            other => {
                for lower in other.to_lowercase() {
                    out.push(lower);
                }
            }
        }
    }
    out
}

impl NameRules {
    /// Compute the comparison key for `name` under these filesystem rules.
    ///
    /// Applies NFC normalization before case folding, matching Python
    /// `NameRules.key`.
    pub fn key(&self, name: &str) -> String {
        let comparable = if self.normalization_sensitive {
            name.to_string()
        } else {
            name.nfc().collect()
        };
        if self.case_sensitive {
            comparable
        } else {
            casefold(&comparable)
        }
    }
}

/// Per-platform fallback guess used when a directory cannot be probed.
pub fn platform_name_rules() -> NameRules {
    let case_sensitive = !(cfg!(windows) || cfg!(target_os = "macos"));
    let normalization_sensitive = !cfg!(target_os = "macos");
    NameRules {
        case_sensitive,
        normalization_sensitive,
    }
}

fn aliases_by_write(directory: &Path, first: &str, second: &str) -> std::io::Result<bool> {
    let first_path = directory.join(first);
    let second_path = directory.join(second);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&first_path)?;
    drop(file);
    let aliases = second_path.exists();
    let _ = fs::remove_file(&first_path);
    Ok(aliases)
}

/// Probe `directory`'s filesystem by creating and removing two throwaway dotfiles.
///
/// Falls back to [`platform_name_rules`] on any I/O error.
pub fn probe_name_rules(directory: &Path) -> NameRules {
    let token = &Uuid::new_v4().simple().to_string()[..16];
    let case_aliases = aliases_by_write(
        directory,
        &format!(".qwenpaw-case-{token}-a"),
        &format!(".QWENPAW-CASE-{token}-A"),
    );
    let norm_aliases = aliases_by_write(
        directory,
        &format!(".qwenpaw-unicode-{token}-\u{00e9}"),
        &format!(".qwenpaw-unicode-{token}-e\u{0301}"),
    );
    match (case_aliases, norm_aliases) {
        (Ok(ca), Ok(na)) => NameRules {
            case_sensitive: !ca,
            normalization_sensitive: !na,
        },
        _ => platform_name_rules(),
    }
}
