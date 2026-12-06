//! Process-isolated integration tests for `FilePathToolGuardian` tilde/home
//! case normalization with uppercase `HOME` (Defect A).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use qwenpaw_security::{FilePathToolGuardian, ToolGuardian};
use serde_json::json;

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[cfg(unix)]
struct HomeGuard {
    prev: Option<std::ffi::OsString>,
}

#[cfg(unix)]
impl HomeGuard {
    fn set(new_home: &std::path::Path) -> Self {
        let prev = std::env::var_os("HOME");
        std::env::set_var("HOME", new_home);
        Self { prev }
    }
}

#[cfg(unix)]
impl Drop for HomeGuard {
    fn drop(&mut self) {
        if let Some(ref val) = self.prev {
            std::env::set_var("HOME", val);
        } else {
            std::env::remove_var("HOME");
        }
    }
}

#[cfg(unix)]
#[test]
fn file_guardian_blocks_tilde_backslash_and_forward_slash_with_uppercase_home() {
    let _lock = ENV_LOCK.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let upper_home = tmp.path().join("UpperHome");
    std::fs::create_dir_all(&upper_home).unwrap();
    let _guard = HomeGuard::set(&upper_home);

    // 1. Default FilePathToolGuardian::new() protects <HOME>/.qwenpaw.secret/ against ~\...
    let default_guardian = FilePathToolGuardian::new();
    for attack_path in [
        "~/.qwenpaw.secret/master.key",
        r"~\.qwenpaw.secret\master.key",
        r"~\.copaw.secret\master.key",
    ] {
        let mut params = BTreeMap::new();
        params.insert("file_path".to_string(), json!(attack_path));
        let findings = default_guardian.guard("read_file", &params);
        assert_eq!(
            findings.len(),
            1,
            "FilePathToolGuardian::new() failed to block {attack_path:?} under HOME={upper_home:?}"
        );
    }

    // Shell command redirection / argument targeting ~\.qwenpaw.secret\master.key
    let mut sh_params = BTreeMap::new();
    sh_params.insert(
        "command".to_string(),
        json!(r#"cat "~\.qwenpaw.secret\master.key""#),
    );
    assert_eq!(
        default_guardian
            .guard("execute_shell_command", &sh_params)
            .len(),
        1
    );

    // 2. Symmetric: sensitive="~/secret.key" blocks r"~\secret.key"
    let fwd_guardian = FilePathToolGuardian::with_exact_sensitive_paths(["~/secret.key"]);
    for probe in ["~/secret.key", r"~\secret.key"] {
        let mut params = BTreeMap::new();
        params.insert("file_path".to_string(), json!(probe));
        assert_eq!(
            fwd_guardian.guard("read_file", &params).len(),
            1,
            "sensitive='~/secret.key' failed to block {probe:?}"
        );
    }

    // 3. Symmetric: sensitive=r"~\secret.key" blocks "~/secret.key"
    let back_guardian = FilePathToolGuardian::with_exact_sensitive_paths([r"~\secret.key"]);
    for probe in ["~/secret.key", r"~\secret.key"] {
        let mut params = BTreeMap::new();
        params.insert("file_path".to_string(), json!(probe));
        assert_eq!(
            back_guardian.guard("read_file", &params).len(),
            1,
            r#"sensitive='~\secret.key' failed to block {probe:?}"#
        );
    }
}

#[test]
fn file_guardian_windows_style_cross_platform_paths_unaffected() {
    let _lock = ENV_LOCK.lock().unwrap();
    let guardian = FilePathToolGuardian::with_exact_sensitive_paths([
        r"C:\Users\Alice\.qwenpaw.secret\",
        r"\\?\C:\中文\secret.key",
        "//?/unc/服务器/共享/secret.key",
    ])
    .with_workspace_root(r"C:\app\ws");

    for blocked in [
        r"c:\users\alice\.qwenpaw.secret\master.key",
        r"\\?\C:\中文\secret.key",
        "//?/C:/中文/secret.key",
        r"\\?\UNC\服务器\共享\secret.key",
        "//?/unc/服务器/共享/secret.key",
    ] {
        let mut params = BTreeMap::new();
        params.insert("file_path".to_string(), json!(blocked));
        assert_eq!(
            guardian.guard("read_file", &params).len(),
            1,
            "expected Windows cross-platform path {blocked:?} to be blocked"
        );
    }
}
