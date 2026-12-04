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
