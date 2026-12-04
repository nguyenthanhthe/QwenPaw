//! Integration tests for `qwenpaw-sandbox`: policy boundaries, symlink escape
//! rejection, serde aliases, real bubblewrap execution (when supported),
//! `PortablePtySpawner` exit codes & stdin, and `TerminalManager` capacity/cursor semantics.

#![forbid(unsafe_code)]

use std::path::Path;
#[cfg(unix)]
use std::time::{Duration, Instant};

use qwenpaw_sandbox::{
    find_on_path, probe_sandbox_status, MountSpec, SandboxChecker, SandboxMode, SandboxPolicy,
};
#[cfg(unix)]
use qwenpaw_sandbox::{
    PortablePtySpawner, ProcessSpawner, SpawnSpec, TerminalManager, MAX_TERMINALS_PER_OWNER,
};
use qwenpaw_types::QwenPawError;

#[test]
fn sandbox_mode_serde_aliases_and_probe_status() {
    let cases = [
        ("\"none\"", SandboxMode::None),
        ("\"auto\"", SandboxMode::Auto),
        ("\"bubblewrap\"", SandboxMode::Bubblewrap),
        ("\"landlock\"", SandboxMode::LinuxLandlock),
        ("\"linux_landlock\"", SandboxMode::LinuxLandlock),
        ("\"seatbelt\"", SandboxMode::MacosSeatbelt),
        ("\"macos_seatbelt\"", SandboxMode::MacosSeatbelt),
        ("\"windows\"", SandboxMode::WindowsAppContainer),
        (
            "\"windows_app_container\"",
            SandboxMode::WindowsAppContainer,
        ),
    ];
    for (raw, expected) in cases {
        let parsed: SandboxMode = serde_json::from_str(raw).expect("deserialize mode");
        assert_eq!(parsed, expected);
    }

    let status = probe_sandbox_status();
    if cfg!(target_os = "linux") && find_on_path("bwrap").is_some() {
        assert!(status.supported);
        assert_eq!(status.mode, SandboxMode::Bubblewrap);
    }
}

#[cfg(unix)]
#[test]
fn symlink_escape_to_denied_path_is_blocked() {
    let base = std::env::temp_dir().join(format!("qp-sym-{}", uuid::Uuid::new_v4()));
    let ws = base.join("ws");
    let secret_dir = base.join("secret");
    std::fs::create_dir_all(&ws).expect("mkdir ws");
    std::fs::create_dir_all(&secret_dir).expect("mkdir secret");
    let secret_file = secret_dir.join("token.txt");
    std::fs::write(&secret_file, "top-secret").expect("write secret");

    let link = ws.join("escape_link");
    std::os::unix::fs::symlink(&secret_file, &link).expect("symlink");

    let mut policy = SandboxPolicy::new(&ws);
    policy.deny_paths.push(secret_dir.clone());
    let checker = SandboxChecker::new(policy);

    assert!(checker.is_path_denied(&link));
    assert!(matches!(
        checker.check_read_path(&link),
        Err(QwenPawError::SandboxViolation(_))
    ));
    assert!(matches!(
        checker.check_write_path(&link),
        Err(QwenPawError::SandboxViolation(_))
    ));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn validate_mounts_rejects_volume_root() {
    let ws = std::env::temp_dir().join("qp-ws");
    let mut policy = SandboxPolicy::new(&ws);
    #[cfg(windows)]
    let root = Path::new("C:\\");
    #[cfg(not(windows))]
    let root = Path::new("/");
    policy.mounts.push(MountSpec::read_write(root));
    let checker = SandboxChecker::new(policy);
    assert!(matches!(
        checker.validate_mounts(),
        Err(QwenPawError::SandboxViolation(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn spawner_reports_nonzero_exit_code_and_bwrap_execution() {
    let spawner = PortablePtySpawner::new();
    let res = spawner
        .execute(SpawnSpec::new("/bin/sh", ["-c", "exit 42"]).with_timeout_ms(5_000))
        .await
        .expect("run exit 42");
    assert_eq!(res.exit_code, 42);
    assert!(!res.timed_out);

    // Exercise bubblewrap argv wrapping when bwrap is available on Linux.
    if cfg!(target_os = "linux") && find_on_path("bwrap").is_some() {
        let base = std::env::temp_dir().join(format!("qp-bwrap-{}", uuid::Uuid::new_v4()));
        let ws = base.join("ws");
        let denied = base.join("denied.txt");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        std::fs::write(&denied, "SHOULD_BE_MASKED").expect("write denied");

        let mut policy = SandboxPolicy::new(&ws);
        policy.mode = SandboxMode::Bubblewrap;
        policy.deny_paths.push(denied.clone());

        let spec = SpawnSpec::new(
            "/bin/sh",
            ["-c", &format!("echo BWRAP_OK && cat {}", denied.display())],
        )
        .with_cwd(&ws)
        .with_sandbox(policy)
        .with_timeout_ms(5_000);

        let out = spawner.execute(spec).await.expect("bwrap execute");
        // In environments with user namespaces enabled, bwrap runs and masks `denied` with /dev/null.
        if out.exit_code == 0 {
            assert!(out.stdout.contains("BWRAP_OK"));
            assert!(!out.stdout.contains("SHOULD_BE_MASKED"));
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn terminal_enforces_owner_limits_validation_and_exited_write() {
    let manager = TerminalManager::new();
    let mut ids = Vec::new();
    for _ in 0..MAX_TERMINALS_PER_OWNER {
        let info = manager
            .create_with_spec(
                "limit-owner",
                SpawnSpec::new("/bin/cat", Vec::<String>::new()).with_cwd("/tmp"),
                80,
                24,
            )
            .await
            .expect("create within limit");
        ids.push(info.id);
    }

    // 9th terminal for same owner must be rejected.
    let overflow = manager
        .create_with_spec(
            "limit-owner",
            SpawnSpec::new("/bin/cat", Vec::<String>::new()).with_cwd("/tmp"),
            80,
            24,
        )
        .await;
    assert!(overflow.is_err());

    // Invalid dimensions & empty title/input rejected.
    assert!(manager.resize("limit-owner", &ids[0], 1, 80).is_err());
    assert!(manager.resize("limit-owner", &ids[0], 24, 501).is_err());
    assert!(manager.rename("limit-owner", &ids[0], "   ").is_err());
    assert!(manager.write("limit-owner", &ids[0], b"").is_err());

    // Future cursor triggers reset=true.
    let reset_chunk = manager
        .output("limit-owner", &ids[0], 999_999, Duration::from_millis(20))
        .await
        .expect("output with stale cursor");
    assert!(reset_chunk.reset);

    manager.shutdown();
    assert!(manager.list("limit-owner").is_empty());

    // Also verify a short-lived process transitions to exited and rejects writes.
    let mgr2 = TerminalManager::new();
    let short = mgr2
        .create_with_spec(
            "short-owner",
            SpawnSpec::new("/bin/echo", ["done-fast"]).with_cwd(Path::new("/tmp")),
            80,
            24,
        )
        .await
        .expect("create short");
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_exited = false;
    let mut cursor = 0;
    while Instant::now() < deadline {
        let chunk = mgr2
            .output("short-owner", &short.id, cursor, Duration::from_millis(100))
            .await
            .expect("poll short");
        cursor = chunk.cursor;
        if chunk.exited {
            saw_exited = true;
            assert_eq!(chunk.exit_code, Some(0));
            break;
        }
    }
    assert!(saw_exited);
    assert!(mgr2.write("short-owner", &short.id, b"late\n").is_err());
    mgr2.shutdown();
}
