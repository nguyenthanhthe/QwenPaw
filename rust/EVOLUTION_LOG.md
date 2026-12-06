# QwenPaw Pure-Rust Rebuild — Evolution Log

## Phase 0 — Environment Bootstrap, Windows Cross-Compilation (`x86_64-pc-windows-gnu`), & Baseline Parity

**Date**: 2026-12-04  
**Branch**: `rust-rewrite`  
**Toolchain**: `rustc 1.100.0` / `cargo 1.100.0`, `rust-anything v5.1.1`, Python 3.12.3 (`.venv`, `fastapi==0.135.1` pinned in `.venv` for `opentelemetry-api==1.46.0` compatibility), `mingw-w64` (`11.0.1-3build1`, `x86_64-w64-mingw32-gcc` 13-win32), `bubblewrap` (`0.9.0-1ubuntu0.3`).

### Deliverables & Infrastructure Changes

1. **Cross-Compilation & Build Config**:
   - Added `x86_64-pc-windows-gnu` Rust target (`rustup target add x86_64-pc-windows-gnu`) and `upstream` remote (`https://github.com/agentscope-ai/QwenPaw.git`).
   - Created `rust/.cargo/config.toml` configuring `x86_64-w64-mingw32-gcc-win32`, `x86_64-w64-mingw32-ar`, `CC/CXX/AR_x86_64_pc_windows_gnu`, and `-C link-arg=-static-libgcc` for self-contained Windows PE32+ binaries.
   - Updated `rust/.gitignore` to exclude `**/*.exe`, `**/*.dll`, and `**/*.pdb`.
2. **Cross-Platform Crate Fixes across all 14 Existing Crates (`rust/crates/*`)**:
   - **Layer 0 (`qwenpaw-types`, `qwenpaw-utils`, `qwenpaw-config`, `qwenpaw-security`)**: `#![forbid(unsafe_code)]` across tests; `#[cfg(unix)]`/`#[cfg(windows)]` path guards for working/secret/backup resolution, `sqlite_uri`, `/etc/timezone`/`/etc/localtime` probes; Windows drive/UNC/verbatim (`\\?\`) path normalization and boundary checks in `qwenpaw-security` (`shell_norm.rs`, `safety_checks.rs`, `guardians.rs`, `governance/*`); fixed Windows unused import warning in `tests/security_parity.rs`.
   - **Layer 1 (`qwenpaw-sandbox`, `qwenpaw-browser`, `qwenpaw-skills-mcp`, `qwenpaw-tools`, `qwenpaw-storage`, `qwenpaw-memory`, `qwenpaw-providers`)**:
     - `qwenpaw-sandbox`: preserved Windows allowlist env vars (`SYSTEMROOT`, `COMSPEC`, `USERPROFILE`, `TEMP`, `TMP`, `PATHEXT`, `WINDIR`, `APPDATA`, `LOCALAPPDATA`, `HOMEDRIVE`, `HOMEPATH`); fixed `find_on_path` extension appending without stripping stem dots; `#[cfg(unix)]`-guarded `/bin/*` & `/tmp` tests.
     - `qwenpaw-browser` & `qwenpaw-hub`: enabled `tokio-tungstenite` `rustls-tls-webpki-roots` (`webpki-roots 0.26.11`) for native TLS `wss://` on Linux & Windows without OpenSSL; fixed `USERPROFILE`/`~\` expansion in `screenshot.rs`; gated Unix-only imports in `provisioner.rs`.
     - `qwenpaw-skills-mcp`: rejected `Component::Prefix(_)` in `plugins::check_entry_path`; removed hardcoded `/home/antigravity/QwenPaw/...` paths in `tests/skills_mcp_suite.rs` via upward CWD search.
     - `qwenpaw-tools`: added `#[cfg(windows)]` `COMSPEC`/`cmd.exe /C` shell execution fallback, `USERPROFILE`/`~\` expansion in `ToolContext::resolve_path`, cross-platform `path_to_file_url` (`file:///C:/...` / `file://server/share/...`), and Windows shell test variant.
     - `qwenpaw-memory`: Windows case-insensitive / `\\?\` UNC-aware `relative_posix_path`.
     - Added `#![forbid(unsafe_code)]` to all remaining integration test suites (`browser_suite`, `config_suite`, `hub_suite`, `providers_suite`, `storage_suite`, `tools_suite`, `utils_suite`, `wire_fidelity`, `skills_mcp_suite`).
3. **HTTP Golden Corpus Portability (`rust/app-cases/`)**:
   - Updated `rust/app-cases/http/04-doctor-runtime.body` to generalize the checkout path (`{"python_executable":"[..]/.venv/bin/python","python_environment":"venv (sys.prefix=[..]/.venv)"}`), preserving venv validation across arbitrary checkout locations.
   - Note: `29-models-list` can show a startup race if `/api/models` is queried before local `ollama` (`127.0.0.1:11434`) startup sync settles `models_last_sync_error` from `null` to `"Connection error."`.

### Verification Gate Summary

- **Crate Test Suite**: **159/159 tests passed** across all 14 crates (`0` failures):
  - `qwenpaw-browser`: 9 (2 unit + 7 integration)
  - `qwenpaw-channels`: 10 (5 unit + 5 integration)
  - `qwenpaw-config`: 7 (7 integration)
  - `qwenpaw-hub`: 5 (5 integration)
  - `qwenpaw-memory`: 9 (2 unit + 7 integration)
  - `qwenpaw-providers`: 10 (10 integration)
  - `qwenpaw-sandbox`: 17 (12 unit + 5 integration)
  - `qwenpaw-scheduler`: 4 (4 integration)
  - `qwenpaw-security`: 40 (31 unit + 9 integration)
  - `qwenpaw-skills-mcp`: 4 (4 integration)
  - `qwenpaw-storage`: 7 (7 integration)
  - `qwenpaw-tools`: 8 (2 unit + 6 integration)
  - `qwenpaw-types`: 16 (16 integration)
  - `qwenpaw-utils`: 13 (13 integration)
- **Formatting & Lints**: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo check --all-targets --target x86_64-pc-windows-gnu` **0 errors, 0 warnings** across all 14 crates.
- **Security & Crate Rules**: 0 EscapeScan violations (`std::process::Command`, `tokio::process`, `pyo3`, `CARGO_MANIFEST_DIR` + `..`), `#![forbid(unsafe_code)]`, `edition = "2021"`, and zero `[workspace]` inheritance across all 14 crates.
- **Windows Binary Verification (`qwenpawmail-mcp.exe`)**:
  - `file`: `PE32+ executable (console) x86-64 (stripped to external PDB), for MS Windows, 10 sections`
  - `objdump -p` DLL imports: `kernel32.dll`, `bcryptprimitives.dll`, `advapi32.dll`, `api-ms-win-core-synch-l1-2-0.dll`, `ntdll.dll`, `ws2_32.dll`, `bcrypt.dll`, `msvcrt.dll`, `USERENV.dll` (**zero** `libgcc_s_seh-1.dll`, `libwinpthread-1.dll`, OpenSSL, or Python DLL dependencies).
- **`rust-anything` Unit Gates**: **18/18 unit gates** maintained (`10,499/10,499` recorded cases per `rust/PORT_MAP.md`).
- **Baseline HTTP Replay (`rust-anything app replay`)**: **76/76 cases passed** (`rust/app-cases/replay-report.md`).

---

## Phase A — `qwenpaw-agent` Core Runtime Crate (`15/17` Crates Complete)

**Date**: 2026-12-04  
**Branch**: `rust-rewrite`  
**Crate**: `rust/crates/qwenpaw-agent/` (pure Rust, `edition = "2021"`, zero `[workspace]` inheritance, `#![forbid(unsafe_code)]` on all 14 `.rs` files).

### Deliverables

Implemented the complete agent orchestration, workspace runtime, context compaction, loop modes, portability, and ACP crate across 12 modules + embedded `src/md_files/{en,id,ru,zh}/*.md` templates + `tests/agent_suite.rs`:

- **`types.rs` & `bridges.rs`**: HTTP DTOs (`AgentSummary`, `AgentListResponse`, `BackendCatalogEntry`, `AgentRuntimeStatus`, `ThinkingView`, `LoopModeInfo`, `LoopModeStatus`, `GateCatalogEntry`, `CodingModeState`, `AdvisorModeState`, `AvailableCommandInfo`), `AgentEvent`, and 6 cross-crate trait bridges (`SecurityValueCipher`, `SecuritySecretResolver`, `GuardCommandPolicyHook`, `ScannerSkillHook`, `ProviderMemoryEmbedder`/`ProviderMemoryReranker`, `AgentMemoryBackendCatalog`, `McpToolAdapter`).
- **`prompt.rs` & `commands.rs`**: `PromptManager` + built-in prompt contributors, workspace `.md` bootstrap (`ensure_workspace_md_file`, `copy_workspace_md_files`, `default_heartbeat_md`), and `SlashCommandRegistry` registering all 37 default commands + `/plan` pass-through + `/<skill>` fallback injection.
- **`context.rs` & `loops.rs`**: `ScrollHistoryStore` (SQLite + FTS5 external-content table), `EvictionIndex`, `ContinuationSummary`, `ToolResultPruner`, `ToolOutputOffloader`, `DecisionCompactor`, 3-stage overflow recovery, `NativeContextManager`, `ScrollContextManager`; all 7 `StopGate`s (`IterationGate`, `DoomLoopGate`, `TokenBudgetGate`, `TimeoutGate`, `ToolCallBudgetGate`, `QualitativeRubricGate`, `CompletionRubricGate`), `GateCatalog`, and all loop modes (`DefaultMode`, `CodingMode`, `GoalMode`, `MissionMode`, `AdvisorMode`, `CustomLoopMode`).
- **`chat_service.rs` & `react.rs`**: `ChatService` (UUIDv4 `create_chat`, groups CRUD, CAS title patching, `fork_chat`, `resolve_chat`, `thinking_view`, steer queue, `AutoTitleGenerator`), `ModelFactory` (RateLimit/Retry/Fallback + `LlmRoutingConfig`), and streaming `AgentRuntime` / `ReActLoop` with native + tag-based tool calling, `ToolGuardEngine`, `StopHandler`, cancellation, and transcript/usage/stats persistence.
- **`portability.rs` & `acp.rs`**: `CodexProvider` & `QoderProvider` inventory scanners, `TransactionJournal`, selective additive `ProviderImportService`, `ImportJobManager`, `AcpServer` JSON-RPC 2.0 stdio server, and `AcpService` spawning ACP children strictly via `qwenpaw_sandbox::ProcessSpawner`.
- **`workspace.rs` & `multi_agent.rs`**: `TaskTracker` (SSE broadcast/replay + background tasks), `Workspace` (implementing `qwenpaw_channels::ProcessHandler`, `qwenpaw_scheduler::JobDispatcher`, and `AcpTurnExecutor`), and `MultiAgentManager` (implementing `qwenpaw_tools::AgentToolBridge`).

### Verification Gate Summary (`@verifier` Gate `#37`)

- **Progress**: **15/17 crates complete** (`14` foundation/engine/services + `qwenpaw-agent`; remaining: `qwenpaw-http`, `qwenpaw-cli`).
- **`qwenpaw-agent` Tests**: **68/68 passed** (**62** unit tests + **6** integration tests in `tests/agent_suite.rs`; cumulative workspace total **227/227** tests passing).
- **Formatting, Lints & Cross-Compile**: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo check --all-targets --target x86_64-pc-windows-gnu` **0 errors, 0 warnings**.
- **Security**: 0 EscapeScan violations, 0 `todo!()`/`unimplemented!()`, `#![forbid(unsafe_code)]` across all 14 `.rs` files.

---

## Phase B — `qwenpaw-http` Axum Server, Middleware, & 76/76 Golden Parity (`16/17` Crates Complete)

**Date**: 2026-12-04  
**Branch**: `rust-rewrite`  
**Crate**: `rust/crates/qwenpaw-http/` (pure Rust, `edition = "2021"`, zero `[workspace]` inheritance, `#![forbid(unsafe_code)]` across all `.rs` files).

### Deliverables

Implemented the complete Axum 0.8 + Tower 0.5 HTTP/SSE/WebSocket server matching all 54 FastAPI routers, 6 middleware layers, error envelopes, and SPA console fallback, plus `qwenpaw-agent` default-workspace `.md` parity fix:

- **Core Foundation (`state.rs`, `json.rs`, `error.rs`, `extract.rs`, `middleware.rs`, `static_spa.rs`, `router.rs`)**:
  - `AppState` (`from_working_dir`, `from_dirs`, `start_background_agents`, `resolve_agent_workspace`) uniting `MultiAgentManager`, `AuthService`, `ConfigStore`, `ProviderManager`, `EnvStore`, `SecretStore`, `BackupManager`, `HubControlService`, `BrowserKernelManager`, `ChromeBridgeHub`, `PluginRegistry`, `SkillManager`, `MarketService`, `ChannelAccessControl`, `MailAccessControl`, `TerminalManager`, `ToolCallTracker`, `ApprovalService`, `TokenUsageManager`, `AgentStatsStore`, `ImportJobManager`, and `PlatformRuntimeConnection`.
  - Exact 6-layer Tower/Axum middleware stack (`Cors` -> `RuntimeBoundary` -> `TrustedProxyScheme` -> `Auth` -> `AgentContext` -> innermost `ResponseCompression >= 1000B` setting `vary: Accept-Encoding` + gzip level 6 only on eligible `200` responses).
  - Compact UTF-8 JSON (`CompactJson`), Pydantic v2 HTTP `422` validation envelopes (`JsonBody` / `ValidatedJson` without `"url"`), and exact `404`/`503` `ApiError` responses.
- **5 Disjoint Route Groups (`src/routes/{core,agents,tools_ws,ops,control}/`)**:
  - `core`: `/`, `/api/version`, `/api/doctor/runtime`, `/api/healthz`, `/api/runtime/*`, `/api/console/frontend*`, `/api/auth/*`, `/api/settings/*`, `/api/envs*`, `/api/config/*` (19 channels + schemas, heartbeat, ACP, LLM routing, timezone, security).
  - `agents`: `/api/agents*`, `/api/agents/{agentId}/*` (agent-scoped mounts via `PathParamMap`), `/api/agent-stats*`, `/api/token-usage*`, `/api/chats*` (UUIDv4 minting, groups, thinking, steer, fork), `/api/console/*` (SSE `/chat`, upload, inbox, tasks), `/api/loops*` (7-gate ordered schemas), `/api/coding-mode`, `/api/advisor-mode*`, `/api/fork/agent`, `/api/messages/send`.
  - `tools_ws`: `/api/models*` (36 providers, 212 templates, starter sync), `/api/providers/*`, `/api/skills*` + `/api/market/*`, `/api/tools*` (31 tools, 11-key DTOs) + `/api/tool-calls*` SSE, `/api/mcp*`, `/api/workspace/*` (files, git, project-dir, checkpoints, watch SSE), `/api/files/preview/*`.
  - `ops`: `/api/cron/*`, `/api/plugins*` + `/api/frontend_plugin*` + `/api/pawapps*`, `/api/backups*` (SSE + tar.gz/zip import), `/api/portability/imports*`, `/api/profile/avatars*`, `/api/community*`.
  - `control`: `/api/approval/*`, `/api/access-control*`, `/api/mail-access-control*`, `/api/terminals*` (HTTP + WS), `/api/remote-access/*` + `/callback/{nonce}`, `WS /api/ws/chrome` + `/api/browser/chrome/*`, root `/voice/*` (TwiML + Twilio WS) + `/channel-callbacks/*`.
- **`qwenpaw-agent` Parity Fix (`multi_agent.rs`, `workspace.rs`, `tests/agent_suite.rs`)**: skipped `.md` skeleton seeding on `"default"` workspace initialization/start (matching upstream `_do_ensure_default_agent` for `32-agents-list` & `51-workspace-files`) while retaining `.md` seeding for `QwenPaw_QA_Agent_0.2` and custom agents.

### Verification Gate Summary (`@verifier` Gate `#64`)

- **Progress**: **16/17 crates complete** (remaining: `qwenpaw-cli`).
- **`qwenpaw-http` Tests**: **46/46 passed** (**43** unit tests + **3** `tests/golden_parity.rs` integration tests covering **76/76** sequential HTTP golden parity cases and real TCP SSE, WebSocket `/api/ws/chrome` + `/voice/ws`, `AuthMiddleware`, and `ResponseCompressionLayer` `1000B` boundaries).
- **`qwenpaw-agent` Tests**: **69/69 passed** (**62** unit tests + **7** integration tests in `tests/agent_suite.rs`; cumulative workspace total **274/274** tests passing).
- **Formatting, Lints & Cross-Compile**: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo check --all-targets --target x86_64-pc-windows-gnu` **0 errors, 0 warnings** across both crates.
- **Security**: 0 EscapeScan violations, 0 `todo!()`/`unimplemented!()`, `#![forbid(unsafe_code)]` everywhere.

---

## Phase C1 — Progressive `rust-anything app wire` (`76/76` PASS @ `0.0%` Fallback)

**Date**: 2026-12-04  
**Branch**: `rust-rewrite`  
**Target**: `rust/app/` (`rust/app/src/units/qwenpaw_http.rs`, `rust/app/src/units/mod.rs`, `rust/app/rust-anything.json`, `rust/app/Cargo.toml`) + `qwenpaw-http` parity fixes (`static_spa.rs`, `routes/core/config.rs`).

### Progressive Wiring Batches (`rust-anything app wire` + `rust-anything app replay --build`)

1. **Batch 1 (Core — 55 route specs)**: `/`, `/api/version`, `/api/doctor/runtime`, `/api/healthz`, `/api/runtime/*`, `/api/console/frontend*`, `/api/auth/*`, `/api/settings/*`, `/api/envs*`, `/api/config/*`.
   - Result: `71/76 PASS`, `Fallback rate: 63.2% (48/76)`.
   - Diagnosed: `static_spa.rs` accidentally matched unbuilt `<repo>/console/` Vite source; `QWENPAW_WORKING_DIR=./rust/app-seed` env needed on `--build` replay; `04-doctor-runtime.body` generalized to `[..]` for both Python `.venv` and pure-Rust `rust-native`.
2. **Batch 2 (Models, Agents, Agent-Scoped, Chats — 123 route specs)**: `/api/models*`, `/api/agents*`, `/api/agents/{agentId}/*`, `/api/chats*`.
   - Result: `71/76 PASS`, `Fallback rate: 39.5% (30/76)` (`04`, `12`, `23` fixed).
   - Diagnosed: stripped outer front-door Axum `UrlParams`/`MatchedPath` extensions in `units/qwenpaw_http.rs` (preserving `OnUpgrade`) to eliminate `Path<T>` double-extraction (`74-agent-not-found` 500 -> 404); fixed `static_spa.rs` to ignore unbuilt `console/`.
3. **Batch 3 (Cron, Skills, Tools, MCP, Workspace, Stats, Plugins, Backups — 163 route specs)**:
   - Result: `74/76 PASS`, `Fallback rate: 17.1% (13/76)` (`01`, `06`, `74`, and all 17 Batch 3 golden routes PASS).
   - Fixed `routes/core/config.rs:519` (`slack.allow_from: null` when persisted `allow_from` is empty) and post-healthz `start_background_agents` completion before `/api/agents` in `units/qwenpaw_http.rs`.
4. **Batch 4 (Loops, Modes, Approvals, ACLs, Terminals, Console, + `*` fallback — 184 route specs: 183 explicit + `*`)**:
   - Result: **76/76 PASS (100%)**, **Fallback rate: 0.0% (0/76)** (`REPLAY_EXIT=0`, `rust/app-cases/replay-report.md`).

### Verification Gate Summary

- **`rust-anything app replay --build rust/target/debug/qwenpaw` (`QWENPAW_WORKING_DIR=./rust/app-seed`)**: **76/76 cases passed**, **Fallback rate: 0.0% (0/76)**.
- **`rust/app` Checks**: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo check --config rust/.cargo/config.toml --all-targets --target x86_64-pc-windows-gnu` **0 errors, 0 warnings**; `#![forbid(unsafe_code)]` and 0 EscapeScan hits in `rust/app/src/units/`.
- **`qwenpaw-http` Tests**: **47/47 passed** (44 unit tests including `static_spa` + `config` regressions + 3 `tests/golden_parity.rs` integration tests; cumulative crate total **275/275**).

---

## Milestone M1 — Phase 0 Bootstrap, `.gitignore`/`AGENTS.md` Fix & Cross-Crate Windows Readiness (`16/17` Crates + `rust/app`, Iteration 3)

**Date**: 2026-12-06  
**Base Commit**: `57a4dbd`  
**Branch**: `rust-rewrite`  
**Status**: Iteration 3 Pre-Gate Complete  
**Toolchain**: `rustc 1.100.0`, `cargo 1.100.0`, `rust-anything v5.1.1`, `Python 3.12.3` (`.venv`, `fastapi==0.135.1`, `maturin==1.16.0`), `mingw-w64 11.0.1-3build1` (`x86_64-w64-mingw32-gcc-win32`), `bubblewrap 0.9.0`.

### Deliverables

1. **Fresh-VM Toolchain & Fresh-Checkout Build Blocker Fix**:
   - Bootstrapped `x86_64-pc-windows-gnu`, `mingw-w64`, `bubblewrap`, `upstream` remote, `.venv`, and `rust-anything v5.1.1` (`rust-anything doctor` exit `0`); cleaned stray `rust/crates/qwenpaw-http/target` so all builds share `rust/target`.
   - Anchored `.gitignore:113` (`AGENTS.md` -> `/AGENTS.md`) and restored all 7 missing `AGENTS.md` prompt templates (`en`, `id`, `ru`, `zh`, `qa/en`, `qa/ru`, `qa/zh`) verbatim from `src/qwenpaw/agents/md_files/` into `rust/crates/qwenpaw-agent/src/md_files/`.
2. **Cross-Crate Windows Portability & Iteration 2 Hardening Fixes**:
   - **`qwenpaw-types`** (`src/constants.rs`, `src/lib.rs`, `tests/wire_fidelity.rs`): exported `resolve_home_dir_with` (whitespace-trimmed `USERPROFILE` -> `HOMEDRIVE`+`HOMEPATH` -> `HOME` precedence on Windows so MSYS `HOME` cannot shadow `USERPROFILE`), `current_home_dir`, `normalize_resolved_path`, and `normalize_resolved_path_with` using byte-safe `raw.as_bytes().get(..8)` checks for UTF-8 verbatim UNC paths (`\\?\C:\中文\...`, `\\?\UNC\服务器\共享\...`).
   - **`qwenpaw-security`** (`src/lib.rs`, `src/shell_norm.rs`, `src/tool_guard/{mod,guardians,safety_checks}.rs`, `tests/security_parity.rs`): fixed UTF-8 byte-8 slicing panic in `strip_windows_verbatim` via `raw.as_bytes().get(..8)` while preserving `\\?\`/`//?/` verbatim classification in boundary normalization; added `current_home_dir_with`, `expand_user_with`, and `ensure_file_guard_paths_with` delegating to `qwenpaw_types::resolve_home_dir_with` Windows precedence.
   - **`qwenpaw-storage`** (`src/io.rs`, `src/backup.rs`, `tests/storage_suite.rs`): added bounded Windows retry backoff `rename_with_retry`, `run_backup_with_timeout` (2s lock-contention deadline in `snapshot_sqlite_db` and `restore_sqlite_bytes_online` avoiding unbounded `Busy`/`Locked` loops under SQLite write locks), `PRAGMA wal_checkpoint(TRUNCATE)`, `remove_sqlite_sidecars` orphan `-wal`/`-shm` cleanup in `restore_sqlite_bytes_online` and `read_source_bytes`, and `restore_entry_bytes` `BackupConflict` mapping.
   - **Cross-Crate UTF-8 / Index Slice Safety Fixes**:
     - **`qwenpaw-utils`** (`src/sqlite_uri.rs`, `tests/utils_suite.rs`): byte-safe `as_bytes().get(..8)` UTF-8 verbatim UNC prefix check in `strip_windows_extended_prefix`.
     - **`qwenpaw-browser`** (`src/chrome_bridge.rs`, `tests/browser_suite.rs`): byte-safe `as_bytes().get(..7)` `"bearer "` header check in `ChromeBridgeHub::extract_request_token`.
     - **`qwenpaw-skills-mcp`** (`src/skills.rs`, `tests/skills_mcp_suite.rs`): replaced raw `&normalized[4..]` indexing with `normalized.strip_prefix("---\n")` in `parse_skill_md` so bare `"---"` inputs never panic.
   - **`qwenpaw-tools`** (`src/workspace_files.rs`, `src/registry.rs`, `tests/tools_suite.rs`): normalized `canonicalize()` outputs against `\\?\` verbatim prefixes in `resolve_inside`, `tree`, and `validate_project_dirs` (handling non-existent & verbatim paths); reused `qwenpaw_types::constants` in `ToolContext::resolve_path`.
   - **`qwenpaw-agent`** (`src/acp.rs`, `src/chat_service.rs`, `src/portability.rs`): applied `normalize_resolved_path` around `fs::canonicalize` calls across ACP permissions, chat project dir bindings, and Codex/Qoder portability discovery.
   - **`qwenpaw-http`** (`tests/golden_parity.rs`, `src/routes/tools_ws/workspace.rs`, `src/routes/core/{config,mod}.rs`, `src/routes/control/terminal.rs`, `src/routes/agents/{chats,console,modes}.rs`, `src/routes/ops/backups.rs`): added Windows path/backslash normalization and Case 23/25 parity checks; fixed `preview_file` percent-decoding, `X:` drive normalization, `FileGuardian` sensitive-path blocking, `browse_dirs` drive roots (`/`), Windows `get_diff` fallback, `current_home_path`, `normcase` profile-probe hash test, and online SQLite restore in `copy_dir_recursive`.
3. **HTTP Replay Rolling-Date Normalization (`rust/app-cases/rust-anything.json`)**:
   - Added `"agent_stats_dates": "\"(?:date|start_date|end_date)\":\"\\d{4}-\\d{2}-\\d{2}\""` under `"normalizers"` in `rust/app-cases/rust-anything.json` to mask the rolling 31-day `YYYY-MM-DD` window returned by `GET /api/agent-stats` (`58-agent-stats`) across calendar days (`0` matches in the other 75 `.body` files), while keeping `rust/app-cases/http/58-agent-stats.body` untouched as valid JSON for `qwenpaw-http`'s `tests/golden_parity.rs`.
4. **Iteration 3 Hardening & Cross-Platform Parity Fixes**:
   - **`qwenpaw-utils/src/sqlite_uri.rs`** (`tests/utils_suite.rs`): normalized `/` to `\` in `sqlite_uri_from_str` when `windows_semantics == true` before `strip_windows_extended_prefix` and `is_windows_absolute`, matching Python `PureWindowsPath` parity for forward/mixed-slash Windows verbatim drive and UNC paths (`//?/C:/...`, `//?/unc/...`, `\\?\UNC/...`, `//?/UNC\...`).
   - **`qwenpaw-security`** (`shell_norm.rs`, `tool_guard/safety_checks.rs`, `lib.rs`, `tests/security_parity.rs`, `tests/file_guard_home_case.rs`): normalized `~\` backslashes under POSIX uppercase `HOME` without misclassifying single-slash POSIX paths as Windows-style; preserved `//` roots and mixed-slash `//?/unc/` vs `\\?\UNC\` UNC classification across `resolve_posix_realpath`, `join_with_base`, `to_boundary_path`, and `is_path_outside_boundary`; re-exported `current_home_dir_with` and `expand_user_with` from `qwenpaw-security/src/lib.rs`.
   - **`qwenpaw-storage/src/backup.rs`** (`tests/storage_suite.rs`): lowered internal SQLite backup `busy_timeout` to `50ms` and anchored `busy_since` at `attempt_started` so persistent online lock contention times out accurately at `~2.0s` (eliminating `~4.0s` double-waits); reordered `restore_entry_bytes` via `restore_entry_bytes_with` so atomic replacement runs **before** `remove_sqlite_sidecars` (preserving live `-wal`/`-shm` sidecars if atomic replacement fails).
   - **`qwenpaw-skills-mcp/src/skills.rs`** (`tests/skills_mcp_suite.rs`): aligned `parse_skill_md` opening/closing frontmatter delimiter matching with `python-frontmatter` (`^-{3,}[ \t]*$`) and empty-YAML handling while leaving `src/mail_mcp.rs` untouched.
   - **UTF-8 Truncation & Porcelain Slice Hardening**: replaced byte-8 `&s[..s.len().min(8)]` slicing with `.chars().take(8).collect::<String>()` in `qwenpaw-agent/src/acp.rs` (`1316`, `1401`) and `qwenpaw-channels/src/base.rs` (`496`); hardened `qwenpaw-http` (`src/routes/tools_ws/workspace.rs`) `parse_git_porcelain_changes` with `.get(3..)` and ASCII status guards.
   - **Windows Home Precedence Alignment**: updated `qwenpaw-sandbox/src/policy.rs` and `qwenpaw-browser/src/screenshot.rs` to delegate tilde/home resolution to `qwenpaw_types::{current_home_dir, resolve_home_dir_with}` (`USERPROFILE > HOMEDRIVE+HOMEPATH > HOME` on Windows, `HOME` on Unix).

### Verification Gate Summary

- **Rust Test Suite Across All 16 Crates**: **302/302 passed** (`0` failed, `0` ignored):
  - Layer 0/1/3 (14 baseline crates): **181/181** (`qwenpaw-types` 18, `qwenpaw-utils` 14, `qwenpaw-security` 47 [33 unit + 14 integration], `qwenpaw-config` 7, `qwenpaw-storage` 13 [2 unit + 11 integration], `qwenpaw-sandbox` 18 [13 unit + 5 integration], `qwenpaw-browser` 10 [2 unit + 8 integration], `qwenpaw-providers` 10, `qwenpaw-memory` 9 [2 unit + 7 integration], `qwenpaw-skills-mcp` 6, `qwenpaw-tools` 9 [2 unit + 7 integration], `qwenpaw-hub` 5, `qwenpaw-scheduler` 4, `qwenpaw-channels` 11 [6 unit + 5 integration]).
  - `qwenpaw-agent`: **70/70** (`63` unit + `7` integration in `tests/agent_suite.rs`).
  - `qwenpaw-http`: **51/51** (`47` unit + `4` integration in `tests/golden_parity.rs` covering all `76/76` golden cases + real TCP SSE/WS/auth/compression).
  - `rust/app`: `cargo test --locked` PASS (`0` unit tests).
- **Formatting, Lints & Windows Cross-Compile**: `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo check --config rust/.cargo/config.toml --locked --all-targets --target x86_64-pc-windows-gnu` **0 errors, 0 warnings** across all **16 crates + `rust/app`**.
- **Windows Release Binary (`qwenpawmail-mcp.exe`)**:
  - `file`: `PE32+ executable (console) x86-64 (stripped to external PDB), for MS Windows, 10 sections`.
  - `x86_64-w64-mingw32-objdump -p`: standard Windows system DLLs only (`kernel32.dll`, `bcryptprimitives.dll`, `advapi32.dll`, `api-ms-win-core-synch-l1-2-0.dll`, `ntdll.dll`, `ws2_32.dll`, `bcrypt.dll`, `msvcrt.dll`, `USERENV.dll`); zero MinGW, OpenSSL, or Python DLLs.
- **Security & `Cargo.lock` Audit**: **0 non-comment `EscapeScan` hits** across all 16 crates (`src/`, `tests/`, `Cargo.toml`) + `rust/app/src/units/`; **0 hits** for `openssl`, `openssl-sys`, `native-tls`, `libssh2-sys`, `schannel` in `Cargo.lock`.
- **Whole-App HTTP Replay (`QWENPAW_WORKING_DIR=./rust/app-seed rust-anything app replay . --build rust/target/debug/qwenpaw`)**:
  - **76/76 cases passed**, **Fallback rate: 0.0% (0/76)** (`REPLAY_EXIT=0`, `rust/app-cases/replay-report.md`).
  - `rust/app-cases/http/58-agent-stats.body` preserved untouched as valid JSON for `qwenpaw-http`'s `tests/golden_parity.rs`.
- **`rust-anything` Port Map & Obligations**: **18 of 280 units** ported (`rust/PORT_MAP.md`, `0` outdated originals via `rust-anything map --check`, `18/18` baseline unit gates from Phase 0); `rust-anything obligations`, corpus expansion, and `app lift` remain pending **M3**.

