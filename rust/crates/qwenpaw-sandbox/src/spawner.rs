//! EscapeScan-safe process spawning via `portable-pty`.
//!
//! Provides both one-shot command execution (`ProcessSpawner::execute`) with
//! timeout and output capture, and interactive PTY sessions
//! (`ProcessSpawner::spawn_interactive`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};

use crate::policy::{
    build_bwrap_args, detect_sandbox_violation, find_on_path, scrub_runtime_env, CommandPolicyHook,
    SandboxChecker, SandboxMode, SandboxPolicy,
};

/// Specification for launching a one-shot or interactive process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnSpec {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub stdin_data: Option<Vec<u8>>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub sandbox: Option<SandboxPolicy>,
}

fn default_timeout_ms() -> u64 {
    30_000
}

impl SpawnSpec {
    /// Construct a new `SpawnSpec` for `program` and `args`.
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            cwd: None,
            env: BTreeMap::new(),
            stdin_data: None,
            timeout_ms: default_timeout_ms(),
            sandbox: None,
        }
    }

    pub fn with_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn with_sandbox(mut self, policy: SandboxPolicy) -> Self {
        self.sandbox = Some(policy);
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn with_stdin(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin_data = Some(data.into());
        self
    }
}

/// Result of a one-shot command execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub sandbox_violation: Option<String>,
}

/// Trait abstracting an interactive PTY-attached child process.
pub trait InteractiveProcess: Send + Sync {
    /// Write bytes into the child's PTY stdin.
    fn write(&mut self, data: &[u8]) -> Result<()>;

    /// Block until the next output chunk arrives, or return `Ok(None)` on EOF.
    fn read_chunk(&mut self) -> Result<Option<Vec<u8>>>;

    /// Wait up to `timeout` for the next chunk; returns `Ok(Some(vec![]))` on timeout
    /// and `Ok(None)` on EOF.
    fn read_chunk_timeout(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>> {
        let _ = timeout;
        self.read_chunk()
    }

    /// Resize the PTY window.
    fn resize(&mut self, rows: u16, cols: u16) -> Result<()>;

    /// Non-blocking exit status poll (`Ok(Some(code))` when exited).
    fn try_wait(&mut self) -> Result<Option<i32>>;

    /// Terminate the process immediately.
    fn kill(&mut self) -> Result<()>;
}

/// Async process spawner interface supporting both one-shot and interactive PTY runs.
#[async_trait]
pub trait ProcessSpawner: Send + Sync {
    async fn execute(&self, spec: SpawnSpec) -> Result<ExecutionResult>;

    async fn spawn_interactive(
        &self,
        spec: SpawnSpec,
        cols: u16,
        rows: u16,
    ) -> Result<Box<dyn InteractiveProcess>>;
}

/// Interactive process backed by `portable-pty`.
pub struct PortablePtyProcess {
    master: Mutex<Box<dyn MasterPty + Send>>,
    writer: Mutex<Option<Box<dyn Write + Send>>>,
    child: Mutex<Box<dyn Child + Send + Sync>>,
    rx: Mutex<Receiver<Vec<u8>>>,
    reader_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl PortablePtyProcess {
    fn spawn_from_builder(cmd: CommandBuilder, cols: u16, rows: u16) -> Result<Self> {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: rows.max(1),
                cols: cols.max(1),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| QwenPawError::ProcessLaunch(format!("failed to open PTY: {e}")))?;

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| QwenPawError::ProcessLaunch(format!("failed to spawn command: {e}")))?;
        // Close the parent's copy of the slave handle so master reads see EOF on child exit.
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| QwenPawError::ProcessLaunch(format!("failed to clone PTY reader: {e}")))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| QwenPawError::ProcessLaunch(format!("failed to take PTY writer: {e}")))?;

        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let reader_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        // On Linux, closing the slave PTY produces EIO (errno 5) on master read.
                        break;
                    }
                }
            }
        });

        Ok(Self {
            master: Mutex::new(pair.master),
            writer: Mutex::new(Some(writer)),
            child: Mutex::new(child),
            rx: Mutex::new(rx),
            reader_handle: Mutex::new(Some(reader_handle)),
        })
    }
}

impl InteractiveProcess for PortablePtyProcess {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| QwenPawError::CommandExecution("PTY writer lock poisoned".into()))?;
        let Some(writer) = guard.as_mut() else {
            return Err(QwenPawError::CommandExecution("PTY writer closed".into()));
        };
        writer
            .write_all(data)
            .and_then(|()| writer.flush())
            .map_err(QwenPawError::Io)
    }

    fn read_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let rx = self
            .rx
            .lock()
            .map_err(|_| QwenPawError::CommandExecution("PTY reader lock poisoned".into()))?;
        match rx.recv() {
            Ok(bytes) => Ok(Some(bytes)),
            Err(_) => Ok(None),
        }
    }

    fn read_chunk_timeout(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>> {
        let rx = self
            .rx
            .lock()
            .map_err(|_| QwenPawError::CommandExecution("PTY reader lock poisoned".into()))?;
        match rx.recv_timeout(timeout) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(RecvTimeoutError::Timeout) => Ok(Some(Vec::new())),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    fn resize(&mut self, rows: u16, cols: u16) -> Result<()> {
        let master = self
            .master
            .lock()
            .map_err(|_| QwenPawError::CommandExecution("PTY master lock poisoned".into()))?;
        master
            .resize(PtySize {
                rows: rows.max(1),
                cols: cols.max(1),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| QwenPawError::CommandExecution(format!("failed to resize PTY: {e}")))
    }

    fn try_wait(&mut self) -> Result<Option<i32>> {
        let mut child = self
            .child
            .lock()
            .map_err(|_| QwenPawError::CommandExecution("PTY child lock poisoned".into()))?;
        match child.try_wait() {
            Ok(Some(status)) => Ok(Some(status.exit_code() as i32)),
            Ok(None) => Ok(None),
            Err(e) => Err(QwenPawError::Io(e)),
        }
    }

    fn kill(&mut self) -> Result<()> {
        if let Ok(mut writer) = self.writer.lock() {
            writer.take();
        }
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Ok(mut handle) = self.reader_handle.lock() {
            if let Some(join) = handle.take() {
                let _ = join.join();
            }
        }
        Ok(())
    }
}

impl Drop for PortablePtyProcess {
    fn drop(&mut self) {
        if let Ok(mut writer) = self.writer.lock() {
            writer.take();
        }
        if let Ok(mut child) = self.child.lock() {
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
            }
        }
    }
}

/// Default `ProcessSpawner` backed exclusively by `portable-pty`.
#[derive(Clone, Default)]
pub struct PortablePtySpawner {
    command_hook: Option<Arc<dyn CommandPolicyHook>>,
}

impl std::fmt::Debug for PortablePtySpawner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortablePtySpawner")
            .field("has_command_hook", &self.command_hook.is_some())
            .finish()
    }
}

impl PortablePtySpawner {
    pub fn new() -> Self {
        Self { command_hook: None }
    }

    pub fn with_command_hook(mut self, hook: Arc<dyn CommandPolicyHook>) -> Self {
        self.command_hook = Some(hook);
        self
    }

    fn prepare_command(&self, spec: &SpawnSpec) -> Result<(CommandBuilder, bool)> {
        if spec.program.trim().is_empty() {
            return Err(QwenPawError::ProcessLaunch(
                "program must not be empty".into(),
            ));
        }

        let host_env: BTreeMap<String, String> = std::env::vars().collect();
        let (effective_program, effective_args, effective_cwd, effective_env, used_bwrap) =
            if let Some(ref policy) = spec.sandbox {
                let mut checker = SandboxChecker::new(policy.clone());
                if let Some(ref hook) = self.command_hook {
                    checker = checker.with_command_hook(Arc::clone(hook));
                }
                let cwd = spec.cwd.as_deref().or(Some(policy.workspace_dir.as_path()));
                checker.check_command(&spec.program, &spec.args, cwd)?;

                let env = checker.build_environment(&host_env, &spec.env);
                let wants_bwrap =
                    policy.mode == SandboxMode::Bubblewrap && policy.volume_root_paths().is_empty();
                if wants_bwrap {
                    if let Some(bwrap_bin) = find_on_path("bwrap") {
                        let bwrap_args = build_bwrap_args(policy, &spec.program, &spec.args, cwd);
                        (
                            bwrap_bin.to_string_lossy().into_owned(),
                            bwrap_args,
                            cwd.map(PathBuf::from),
                            env,
                            true,
                        )
                    } else {
                        return Err(QwenPawError::SandboxViolation(
                            "bubblewrap (bwrap) not found on PATH".into(),
                        ));
                    }
                } else {
                    (
                        spec.program.clone(),
                        spec.args.clone(),
                        cwd.map(PathBuf::from),
                        env,
                        false,
                    )
                }
            } else {
                if let Some(ref hook) = self.command_hook {
                    hook.check_command(&spec.program, &spec.args, spec.cwd.as_deref())?;
                }
                let mut env = host_env;
                for (k, v) in &spec.env {
                    env.insert(k.clone(), v.clone());
                }
                scrub_runtime_env(&mut env);
                (
                    spec.program.clone(),
                    spec.args.clone(),
                    spec.cwd.clone(),
                    env,
                    false,
                )
            };

        let mut cmd = CommandBuilder::new(&effective_program);
        cmd.args(&effective_args);
        if let Some(ref dir) = effective_cwd {
            if dir.is_dir() {
                cmd.cwd(dir);
            }
        }
        cmd.env_clear();
        for (k, v) in effective_env {
            cmd.env(k, v);
        }
        Ok((cmd, used_bwrap))
    }
}

fn execute_blocking(
    cmd: CommandBuilder,
    stdin_data: Option<Vec<u8>>,
    timeout: Duration,
    check_violation: bool,
) -> Result<ExecutionResult> {
    let started = Instant::now();
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: 24,
            cols: 120,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| QwenPawError::ProcessLaunch(format!("failed to open PTY: {e}")))?;

    let mut child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| QwenPawError::ProcessLaunch(format!("failed to spawn command: {e}")))?;
    drop(pair.slave);

    let mut reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| QwenPawError::ProcessLaunch(format!("failed to clone PTY reader: {e}")))?;
    let mut writer = pair
        .master
        .take_writer()
        .map_err(|e| QwenPawError::ProcessLaunch(format!("failed to take PTY writer: {e}")))?;

    if let Some(input) = stdin_data {
        let _ = writer.write_all(&input);
        let _ = writer.flush();
    }
    drop(writer);

    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let reader_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });

    let deadline = started + timeout;
    let mut captured = Vec::new();
    let mut exit_code: Option<i32> = None;
    let mut timed_out = false;

    loop {
        while let Ok(chunk) = rx.try_recv() {
            captured.extend_from_slice(&chunk);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = Some(status.exit_code() as i32);
                break;
            }
            Ok(None) => {}
            Err(_) => {
                exit_code = Some(-1);
                break;
            }
        }
        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        let sleep_for = (deadline - now).min(Duration::from_millis(10));
        match rx.recv_timeout(sleep_for) {
            Ok(chunk) => captured.extend_from_slice(&chunk),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {}
        }
    }

    drop(pair.master);
    if !timed_out {
        let drain_deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < drain_deadline {
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(chunk) => captured.extend_from_slice(&chunk),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    if reader_thread.is_finished() {
                        break;
                    }
                }
            }
        }
        if reader_thread.is_finished() {
            let _ = reader_thread.join();
        }
    }

    while let Ok(chunk) = rx.try_recv() {
        captured.extend_from_slice(&chunk);
    }

    let duration_ms = started.elapsed().as_millis() as u64;
    let stdout = String::from_utf8_lossy(&captured).replace("\r\n", "\n");
    if timed_out {
        return Ok(ExecutionResult {
            exit_code: -1,
            stdout,
            stderr: "Command timed out".to_string(),
            timed_out: true,
            duration_ms,
            sandbox_violation: None,
        });
    }

    let code = exit_code.unwrap_or(0);
    let sandbox_violation = if check_violation {
        detect_sandbox_violation(code, &stdout)
    } else {
        None
    };

    Ok(ExecutionResult {
        exit_code: code,
        stdout,
        stderr: String::new(),
        timed_out: false,
        duration_ms,
        sandbox_violation,
    })
}

#[async_trait]
impl ProcessSpawner for PortablePtySpawner {
    async fn execute(&self, spec: SpawnSpec) -> Result<ExecutionResult> {
        let (cmd, used_bwrap) = self.prepare_command(&spec)?;
        let timeout_ms = if spec.timeout_ms > 0 {
            spec.timeout_ms
        } else {
            spec.sandbox
                .as_ref()
                .map_or(30_000, |p| p.timeout_seconds.saturating_mul(1000))
        };
        let timeout = Duration::from_millis(timeout_ms.max(1));
        let stdin_data = spec.stdin_data.clone();
        let check_violation = used_bwrap || spec.sandbox.is_some();

        tokio::task::spawn_blocking(move || {
            execute_blocking(cmd, stdin_data, timeout, check_violation)
        })
        .await
        .map_err(|e| QwenPawError::CommandExecution(format!("spawner task join error: {e}")))?
    }

    async fn spawn_interactive(
        &self,
        spec: SpawnSpec,
        cols: u16,
        rows: u16,
    ) -> Result<Box<dyn InteractiveProcess>> {
        let (cmd, _) = self.prepare_command(&spec)?;
        let proc = tokio::task::spawn_blocking(move || {
            PortablePtyProcess::spawn_from_builder(cmd, cols, rows)
        })
        .await
        .map_err(|e| QwenPawError::ProcessLaunch(format!("interactive spawn join error: {e}")))??;
        Ok(Box::new(proc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    struct DenyRmHook;

    impl CommandPolicyHook for DenyRmHook {
        fn check_command(
            &self,
            program: &str,
            _args: &[String],
            _cwd: Option<&Path>,
        ) -> Result<()> {
            if program == "rm" {
                return Err(QwenPawError::SandboxViolation("rm blocked by hook".into()));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn enforces_command_policy_hook_before_spawn() {
        let spawner = PortablePtySpawner::new().with_command_hook(Arc::new(DenyRmHook));
        let blocked = spawner
            .execute(SpawnSpec::new("rm", ["-rf", "target"]))
            .await;
        assert!(matches!(blocked, Err(QwenPawError::SandboxViolation(_))));

        let empty = spawner
            .execute(SpawnSpec::new("   ", Vec::<String>::new()))
            .await;
        assert!(matches!(empty, Err(QwenPawError::ProcessLaunch(_))));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn executes_one_shot_command_and_captures_output() {
        let spawner = PortablePtySpawner::new();
        let spec = SpawnSpec::new("/bin/echo", ["hello-qwenpaw"])
            .with_cwd("/tmp")
            .with_timeout_ms(5_000);
        let res = spawner.execute(spec).await.expect("execute echo");
        assert_eq!(res.exit_code, 0);
        assert!(!res.timed_out);
        assert!(res.stdout.contains("hello-qwenpaw"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn enforces_timeout_on_hanging_command() {
        let spawner = PortablePtySpawner::new();
        let spec = SpawnSpec::new("/bin/sleep", ["5"]).with_timeout_ms(150);
        let res = spawner.execute(spec).await.expect("execute sleep");
        assert!(res.timed_out);
        assert_eq!(res.exit_code, -1);
        assert!(res.stderr.contains("timed out"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn enforces_command_policy_hook_and_scrubs_runtime_env() {
        let spawner = PortablePtySpawner::new().with_command_hook(Arc::new(DenyRmHook));
        let blocked = spawner
            .execute(SpawnSpec::new("rm", ["-rf", "/tmp/x"]))
            .await;
        assert!(matches!(blocked, Err(QwenPawError::SandboxViolation(_))));

        let res = spawner
            .execute(
                SpawnSpec::new(
                    "/bin/sh",
                    [
                        "-c",
                        "echo TOK=$QWENPAW_RUNTIME_INTERNAL_TOKEN OK=$SAFE_VAR",
                    ],
                )
                .with_env("QWENPAW_RUNTIME_INTERNAL_TOKEN", "should-be-scrubbed")
                .with_env("SAFE_VAR", "visible"),
            )
            .await
            .expect("execute env check");
        assert_eq!(res.exit_code, 0);
        assert!(res.stdout.contains("TOK= OK=visible"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawns_interactive_pty_read_write_resize_kill() {
        let spawner = PortablePtySpawner::new();
        let mut proc = spawner
            .spawn_interactive(SpawnSpec::new("/bin/cat", Vec::<String>::new()), 80, 24)
            .await
            .expect("spawn cat");
        proc.resize(30, 100).expect("resize");
        proc.write(b"ping-pty\n").expect("write");

        let mut collected = String::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !collected.contains("ping-pty") {
            if let Some(chunk) = proc
                .read_chunk_timeout(Duration::from_millis(100))
                .expect("read_chunk")
            {
                collected.push_str(&String::from_utf8_lossy(&chunk));
            }
        }
        assert!(collected.contains("ping-pty"));
        proc.kill().expect("kill");
    }
}
