//! Wave B3: End-to-end 76-case Golden HTTP Parity Replay + Real TCP SSE, WebSocket,
//! AuthMiddleware, and ResponseCompression integration tests for `qwenpaw-http`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Method, Request};
use flate2::read::GzDecoder;
use http_body_util::BodyExt;
use qwenpaw_http::{build_app, AppState};
use qwenpaw_security::AuthService;
use serde_json::Value;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

// ---------------------------------------------------------------------------
// Repo asset discovery via env or current_dir walk-up
// ---------------------------------------------------------------------------

fn find_repo_subdir(rel: &str) -> PathBuf {
    if let Ok(explicit) = std::env::var("QWENPAW_APP_CASES_DIR") {
        let p = PathBuf::from(&explicit);
        if rel == "rust/app-cases/http" && p.is_dir() {
            return p;
        }
        if let Some(parent) = p.parent().and_then(|x| x.parent()).and_then(|x| x.parent()) {
            let cand = parent.join(rel);
            if cand.exists() {
                return cand;
            }
        }
    }
    let mut cur = std::env::current_dir().expect("current_dir available");
    loop {
        let cand = cur.join(rel);
        if cand.exists() {
            return cand;
        }
        if !cur.pop() {
            break;
        }
    }
    panic!("Unable to locate repository path '{rel}' from current_dir");
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path)?;
        } else {
            fs::copy(entry.path(), &dst_path)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency TOML parser for `rust/app-cases/http/*.toml`
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct GoldenCase {
    name: String,
    req_method: String,
    req_path: String,
    req_body: Option<String>,
    req_headers: BTreeMap<String, String>,
    resp_status: u16,
    optional_headers: Vec<String>,
    resp_headers: BTreeMap<String, String>,
    expected_body: String,
}

fn parse_toml_string(raw: &str) -> String {
    let s = raw.trim();
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return s[1..s.len() - 1].to_string();
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    s.to_string()
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let s = raw.trim();
    if !s.starts_with('[') || !s.ends_with(']') {
        return Vec::new();
    }
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Vec::new();
    }
    inner
        .split(',')
        .map(parse_toml_string)
        .filter(|item| !item.is_empty())
        .collect()
}

fn parse_golden_case(toml_path: &Path) -> GoldenCase {
    let name = toml_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let toml_text = fs::read_to_string(toml_path).expect("read golden toml");
    let body_path = toml_path.with_extension("body");
    let expected_body = fs::read_to_string(&body_path).expect("read golden body");

    let mut case = GoldenCase {
        name,
        expected_body,
        ..GoldenCase::default()
    };

    let mut section = String::new();
    for raw_line in toml_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        match section.as_str() {
            "request" => match key {
                "method" => case.req_method = parse_toml_string(val),
                "path" => case.req_path = parse_toml_string(val),
                "body" => case.req_body = Some(parse_toml_string(val)),
                _ => {}
            },
            "request.headers" => {
                case.req_headers
                    .insert(key.to_ascii_lowercase(), parse_toml_string(val));
            }
            "response" => match key {
                "status" => {
                    case.resp_status = val.parse::<u16>().expect("valid response.status");
                }
                "optional_headers" => {
                    case.optional_headers = parse_toml_string_array(val)
                        .into_iter()
                        .map(|h| h.to_ascii_lowercase())
                        .collect();
                }
                _ => {}
            },
            "response.headers" => {
                case.resp_headers
                    .insert(key.to_ascii_lowercase(), parse_toml_string(val));
            }
            _ => {}
        }
    }

    case
}

// ---------------------------------------------------------------------------
// `[..]` wildcard & runtime path/date normalization
// ---------------------------------------------------------------------------

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split("[..]").collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let Some(mut rest) = text.strip_prefix(parts[0]) else {
        return false;
    };
    let last_idx = parts.len() - 1;
    let Some(stripped_end) = rest.strip_suffix(parts[last_idx]) else {
        return false;
    };
    rest = stripped_end;

    for &mid in &parts[1..last_idx] {
        if mid.is_empty() {
            continue;
        }
        let Some(pos) = rest.find(mid) else {
            return false;
        };
        rest = &rest[pos + mid.len()..];
    }
    true
}

fn normalize_path_variants(p: &Path) -> Vec<String> {
    let raw = p.to_string_lossy().into_owned();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string();
    let mut bases = Vec::new();
    if !raw.is_empty() {
        bases.push(raw);
    }
    if !stripped.is_empty() {
        if stripped.len() >= 2
            && stripped.as_bytes()[0].is_ascii_alphabetic()
            && stripped.as_bytes()[1] == b':'
        {
            let verbatim = format!(r"\\?\{stripped}");
            if !bases.contains(&verbatim) {
                bases.insert(0, verbatim);
            }
        }
        if !bases.contains(&stripped) {
            bases.push(stripped);
        }
    }
    let mut out = Vec::new();
    for base in bases {
        let json_escaped = base.replace('\\', r"\\");
        let slashed = base.replace('\\', "/");
        for cand in [json_escaped, base, slashed] {
            if !cand.is_empty() && !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

fn normalize_actual_body(raw: &str, work_dir: &Path, secret_dir: &Path) -> String {
    let mut s = raw.to_string();
    for sd in normalize_path_variants(secret_dir) {
        let trailing_win = format!(r"{sd}\\");
        s = s.replace(&trailing_win, "/tmp/cwd/rust/app-seed.secret/");
        s = s.replace(&sd, "/tmp/cwd/rust/app-seed.secret");
    }
    for wd in normalize_path_variants(work_dir) {
        let ws_win = format!(r"{wd}\\workspaces\\");
        s = s.replace(&ws_win, "/tmp/cwd/rust/app-seed/workspaces/");
        let trailing_win = format!(r"{wd}\\");
        s = s.replace(&trailing_win, "/tmp/cwd/rust/app-seed/");
        s = s.replace(&wd, "/tmp/cwd/rust/app-seed");
    }
    s
}

fn verify_case_body(
    case: &GoldenCase,
    actual_raw: &str,
    work_dir: &Path,
    secret_dir: &Path,
) -> Result<(), String> {
    // 04-doctor-runtime returns Python sys.executable in Python golden vs pure-Rust runtime summary.
    if case.name == "04-doctor-runtime" {
        let v: Value = serde_json::from_str(actual_raw)
            .map_err(|e| format!("invalid JSON in 04-doctor-runtime: {e}"))?;
        let obj = v
            .as_object()
            .ok_or_else(|| "04-doctor-runtime must be JSON object".to_string())?;
        let keys: Vec<&String> = obj.keys().collect();
        if keys.len() != 2
            || !obj.contains_key("python_executable")
            || !obj.contains_key("python_environment")
        {
            return Err(format!("04-doctor-runtime unexpected keys: {keys:?}"));
        }
        return Ok(());
    }

    // 18-config-user-timezone: allow Etc/UTC or valid IANA host timezone.
    if case.name == "18-config-user-timezone" {
        let v: Value = serde_json::from_str(actual_raw)
            .map_err(|e| format!("invalid JSON in 18-config-user-timezone: {e}"))?;
        if v.get("timezone")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(());
        }
        return Err(format!("18-config-user-timezone invalid: {actual_raw}"));
    }

    // 12-envs-catalog: QWENPAW_WORKING_DIR reflects env var when set ("system") vs default ("~/.qwenpaw")
    if case.name == "12-envs-catalog" {
        let needle = r#""key":"QWENPAW_WORKING_DIR","default":"~/.qwenpaw","effective_value":"~/.qwenpaw","source":"default""#;
        let replacement = r#""key":"QWENPAW_WORKING_DIR","default":"~/.qwenpaw","effective_value":"./rust/app-seed","source":"system""#;
        let patched = if std::env::var("QWENPAW_WORKING_DIR").is_err() {
            actual_raw.replacen(needle, replacement, 1)
        } else {
            actual_raw.to_string()
        };
        if patched == case.expected_body {
            return Ok(());
        }
        return Err(format!(
            "12-envs-catalog mismatch (actual {}B vs expected {}B)",
            patched.len(),
            case.expected_body.len()
        ));
    }

    // 58-agent-stats: 31-day window uses current calendar date when executed on another day.
    if case.name == "58-agent-stats" {
        let actual_v: Value = serde_json::from_str(actual_raw)
            .map_err(|e| format!("invalid JSON in 58-agent-stats: {e}"))?;
        let expected_v: Value = serde_json::from_str(&case.expected_body)
            .map_err(|e| format!("invalid expected JSON in 58-agent-stats: {e}"))?;
        let a_obj = actual_v.as_object().ok_or("expected object")?;
        let e_obj = expected_v.as_object().ok_or("expected object")?;
        let a_keys: Vec<&String> = a_obj.keys().collect();
        let e_keys: Vec<&String> = e_obj.keys().collect();
        if a_keys != e_keys {
            return Err(format!(
                "58-agent-stats top keys differ:\n  actual:   {a_keys:?}\n  expected: {e_keys:?}"
            ));
        }
        let a_days = a_obj
            .get("by_date")
            .and_then(Value::as_array)
            .ok_or("missing by_date")?;
        let e_days = e_obj
            .get("by_date")
            .and_then(Value::as_array)
            .ok_or("missing expected by_date")?;
        if a_days.len() != e_days.len() {
            return Err(format!(
                "58-agent-stats by_date len {} != {}",
                a_days.len(),
                e_days.len()
            ));
        }
        return Ok(());
    }

    // 23-config-security-file-guard: paths[1..=2] depend on host HOME / USERPROFILE & OS sep.
    if case.name == "23-config-security-file-guard" {
        let obj: indexmap::IndexMap<String, Value> = serde_json::from_str(actual_raw)
            .map_err(|e| format!("invalid JSON in 23-config-security-file-guard: {e}"))?;
        let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        if keys != ["enabled", "paths", "allow_preview_outside_workspace"] {
            return Err(format!(
                "23-config-security-file-guard unexpected keys: {keys:?}"
            ));
        }
        if obj.get("enabled") != Some(&Value::Bool(true))
            || obj.get("allow_preview_outside_workspace") != Some(&Value::Bool(true))
        {
            return Err(format!(
                "23-config-security-file-guard unexpected flags: {actual_raw}"
            ));
        }
        let paths = obj
            .get("paths")
            .and_then(Value::as_array)
            .ok_or("23-config-security-file-guard missing paths array")?;
        if paths.len() != 3 {
            return Err(format!(
                "23-config-security-file-guard expected 3 paths, got {}: {paths:?}",
                paths.len()
            ));
        }
        let sd_raw = secret_dir.to_string_lossy();
        let sd_norm = format!(
            "{}/",
            sd_raw
                .strip_prefix(r"\\?\")
                .unwrap_or(&sd_raw)
                .replace('\\', "/")
                .trim_end_matches('/')
        );
        let p0 = paths[0]
            .as_str()
            .map(|p| p.replace('\\', "/"))
            .unwrap_or_default();
        let p1 = paths[1]
            .as_str()
            .map(|p| p.replace('\\', "/"))
            .unwrap_or_default();
        let p2 = paths[2]
            .as_str()
            .map(|p| p.replace('\\', "/"))
            .unwrap_or_default();
        if p0 != sd_norm || !p1.ends_with("/.copaw.secret/") || !p2.ends_with("/.qwenpaw.secret/") {
            return Err(format!(
                "23-config-security-file-guard unexpected paths (expected secret={sd_norm}): {paths:?}"
            ));
        }
        return Ok(());
    }

    // 25-config-security-sandbox-deny: platform_supported is true on Windows vs false on Linux.
    #[cfg(windows)]
    if case.name == "25-config-security-sandbox-deny" {
        let expected_win = r#"{"active":false,"protected_paths":[],"failed_paths":[],"platform_supported":true,"message":null}"#;
        if actual_raw == expected_win {
            return Ok(());
        }
        return Err(format!(
            "25-config-security-sandbox-deny Windows mismatch:\n  actual:   {actual_raw}\n  expected: {expected_win}"
        ));
    }

    let normalized = normalize_actual_body(actual_raw, work_dir, secret_dir);
    if wildcard_match(&case.expected_body, &normalized) {
        Ok(())
    } else {
        let a_head: String = normalized.chars().take(320).collect();
        let e_head: String = case.expected_body.chars().take(320).collect();
        Err(format!(
            "body mismatch (actual {}B vs expected {}B)\n  actual:   {a_head}\n  expected: {e_head}",
            normalized.len(),
            case.expected_body.len()
        ))
    }
}

fn verify_case_headers(
    case: &GoldenCase,
    actual: &axum::http::HeaderMap,
    actual_body_len: usize,
) -> Result<(), String> {
    let optional: HashSet<&str> = case.optional_headers.iter().map(String::as_str).collect();

    // Every expected header must match exact value.
    for (k, expected_val) in &case.resp_headers {
        let actual_val = actual
            .get(k.as_str())
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| format!("missing expected response header '{k}'"))?;
        if actual_val != expected_val {
            return Err(format!(
                "header '{k}' mismatch: actual={actual_val:?} vs expected={expected_val:?}"
            ));
        }
    }

    // Zero unexpected extra headers outside expected + optional (+ Axum framing `content-length`).
    for (k, v) in actual.iter() {
        let k_low = k.as_str().to_ascii_lowercase();
        if k_low == "content-length" {
            let val = v.to_str().unwrap_or("");
            if val != actual_body_len.to_string() {
                return Err(format!(
                    "content-length mismatch: header={val:?} vs actual_len={actual_body_len}"
                ));
            }
            continue;
        }
        if !case.resp_headers.contains_key(&k_low) && !optional.contains(k_low.as_str()) {
            return Err(format!(
                "unexpected extra header '{k_low}': {:?}",
                v.to_str().unwrap_or("<non-utf8>")
            ));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Test 1: Full 76-case Golden Parity Replay (`01..74`, `example-001`, `example-002`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn golden_76_cases_sequential_parity() {
    let cases_dir = find_repo_subdir("rust/app-cases/http");
    let seed_dir = find_repo_subdir("rust/app-seed");

    let mut toml_files: Vec<PathBuf> = fs::read_dir(&cases_dir)
        .expect("read app-cases/http")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    toml_files.sort();
    assert_eq!(
        toml_files.len(),
        76,
        "expected exactly 76 golden .toml cases in {}",
        cases_dir.display()
    );

    let tmp = tempdir().unwrap();
    let work_dir = tmp.path().join("work");
    let secret_dir = tmp.path().join("secret");
    let backup_dir = tmp.path().join("backup");
    let missing_console = tmp.path().join("missing_console_dist");
    copy_dir_recursive(&seed_dir, &work_dir).expect("copy app-seed");

    let state = AppState::from_dirs(
        work_dir.clone(),
        secret_dir.clone(),
        backup_dir,
        Some(missing_console),
    )
    .await
    .expect("initialize AppState from seed");
    let app = build_app(Arc::clone(&state));

    let mut failures = Vec::new();
    for toml_path in &toml_files {
        let case = parse_golden_case(toml_path);
        let method = Method::from_bytes(case.req_method.as_bytes()).expect("valid HTTP method");
        let mut builder = Request::builder().method(method).uri(&case.req_path);
        for (hk, hv) in &case.req_headers {
            let name = HeaderName::from_bytes(hk.as_bytes()).expect("valid header name");
            let value = HeaderValue::from_str(hv).expect("valid header value");
            builder = builder.header(name, value);
        }
        let body = case
            .req_body
            .as_deref()
            .map(|b| Body::from(b.to_string()))
            .unwrap_or_else(Body::empty);
        let req = builder.body(body).expect("build request");

        let resp = app
            .clone()
            .oneshot(req)
            .await
            .expect("router oneshot succeeds");
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        let actual_body = String::from_utf8_lossy(&bytes).into_owned();

        let mut case_errs = Vec::new();
        if status != case.resp_status {
            case_errs.push(format!(
                "status {status} != expected {} (body={})",
                case.resp_status,
                actual_body.chars().take(200).collect::<String>()
            ));
        }
        if let Err(e) = verify_case_headers(&case, &headers, bytes.len()) {
            case_errs.push(e);
        }
        if let Err(e) = verify_case_body(&case, &actual_body, &work_dir, &secret_dir) {
            case_errs.push(e);
        }

        if !case_errs.is_empty() {
            failures.push(format!("[{}]\n  - {}", case.name, case_errs.join("\n  - ")));
        }

        if case.name == "03-healthz" {
            state.start_background_agents().await;
        }
    }

    assert!(
        failures.is_empty(),
        "Golden parity failures ({} of 76):\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

// ---------------------------------------------------------------------------
// Test 2: Real TCP SSE streams, WebSocket upgrades, AuthMiddleware, & Compression
// ---------------------------------------------------------------------------

async fn spawn_tcp_server(state: Arc<AppState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_app(state);
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    addr
}

async fn read_ws_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await.unwrap();
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7F) as u64;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.unwrap();
        len = u16::from_be_bytes(ext) as u64;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.unwrap();
        len = u64::from_be_bytes(ext);
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        stream.read_exact(&mut m).await.unwrap();
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload).await.unwrap();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }
    (opcode, payload)
}

async fn write_ws_masked_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0F));
    let mask = [0x11, 0x22, 0x33, 0x44];
    if payload.len() <= 125 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).await.unwrap();
}

async fn ws_connect_raw(
    addr: SocketAddr,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, TcpStream) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "GET {path_and_query} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n"
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut reader = BufReader::new(&mut stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    drop(reader);
    (status, stream)
}

#[tokio::test]
async fn real_tcp_sse_websocket_auth_and_compression_integration() {
    let tmp = tempdir().unwrap();
    let state = AppState::from_dirs(
        tmp.path().join("work"),
        tmp.path().join("secret"),
        tmp.path().join("backup"),
        Some(tmp.path().join("missing_dist")),
    )
    .await
    .unwrap();
    let addr = spawn_tcp_server(Arc::clone(&state)).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Real TCP SSE stream: /api/console/chat
    let chat_resp = client
        .post(format!("http://{addr}/api/console/chat"))
        .json(&serde_json::json!({
            "input": [{"role": "user", "content": [{"type": "text", "text": "hello"}]}],
            "session_id": "console:tcp-sse-test",
            "user_id": "tcp-user",
            "stream": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(chat_resp.status(), reqwest::StatusCode::OK);
    let chat_ct = chat_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(chat_ct.starts_with("text/event-stream"), "got {chat_ct}");
    let chat_body = tokio::time::timeout(std::time::Duration::from_secs(5), chat_resp.text())
        .await
        .expect("SSE chat stream completes")
        .unwrap();
    assert!(
        chat_body.contains("data:"),
        "expected SSE data lines in /api/console/chat, got: {chat_body}"
    );

    // 2. Real TCP SSE stream: /api/workspace/watch (receives event on file touch)
    let mut watch_resp = client
        .get(format!("http://{addr}/api/workspace/watch"))
        .send()
        .await
        .unwrap();
    assert_eq!(watch_resp.status(), reqwest::StatusCode::OK);
    let watch_ct = watch_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(watch_ct.starts_with("text/event-stream"), "got {watch_ct}");
    let ws_file = state
        .working_dir
        .join("workspaces")
        .join("default")
        .join("watch_probe.txt");
    fs::write(&ws_file, "changed").unwrap();
    let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), watch_resp.chunk())
        .await
        .expect("watch chunk arrives")
        .unwrap()
        .expect("non-empty chunk");
    assert!(!chunk.is_empty());
    drop(watch_resp);

    // 3. Real TCP SSE stream: POST /api/backups/stream
    let mut backup_resp = client
        .post(format!("http://{addr}/api/backups/stream"))
        .json(&serde_json::json!({"name": "tcp-sse-test", "includes": ["config"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(backup_resp.status(), reqwest::StatusCode::OK);
    let b_ct = backup_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(b_ct.starts_with("text/event-stream"), "got {b_ct}");
    let b_chunk = tokio::time::timeout(std::time::Duration::from_secs(5), backup_resp.chunk())
        .await
        .expect("backup stream chunk arrives")
        .unwrap()
        .expect("non-empty backup SSE chunk");
    assert!(!b_chunk.is_empty());
    drop(backup_resp);

    // 4. Real TCP WebSocket upgrade: /api/ws/chrome (401 without token, 101 + hello_ack with token)
    let (bad_ws_st, _) = ws_connect_raw(addr, "/api/ws/chrome", &[]).await;
    assert_eq!(bad_ws_st, 401);

    let token = state.chrome_bridge.prime_bridge_token().await.unwrap();
    let (ok_ws_st, mut chrome_ws) =
        ws_connect_raw(addr, &format!("/api/ws/chrome?token={token}"), &[]).await;
    assert_eq!(ok_ws_st, 101);
    write_ws_masked_frame(
        &mut chrome_ws,
        0x1,
        br#"{"type":"hello","id":"c1","extension_version":"1.0.0"}"#,
    )
    .await;
    let (op, reply_bytes) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        read_ws_frame(&mut chrome_ws),
    )
    .await
    .expect("chrome ws reply");
    assert_eq!(op, 0x1);
    let reply_json: Value = serde_json::from_slice(&reply_bytes).unwrap();
    assert_eq!(reply_json["type"], "hello_ack");
    write_ws_masked_frame(&mut chrome_ws, 0x8, &[]).await;

    // 5. Real TCP WebSocket upgrade: /voice/ws (root-level Twilio ConversationRelay/Media WS)
    let (voice_ws_st, mut voice_ws) = ws_connect_raw(addr, "/voice/ws", &[]).await;
    assert_eq!(voice_ws_st, 101);
    write_ws_masked_frame(
        &mut voice_ws,
        0x1,
        br#"{"event":"connected","protocol":"Call","version":"1.0.0"}"#,
    )
    .await;
    write_ws_masked_frame(&mut voice_ws, 0x8, &[]).await;

    // 6. Real TCP ResponseCompression boundary (<1000B uncompressed vs >=1000B gzipped)
    let small_resp = client
        .get(format!("http://{addr}/api/version"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(small_resp.status(), reqwest::StatusCode::OK);
    assert!(small_resp.headers().get("content-encoding").is_none());
    assert!(small_resp.headers().get("vary").is_none());

    // Raw socket check for gzipped >=1000B response (avoids reqwest auto-decompression ambiguity)
    let mut raw_stream = TcpStream::connect(addr).await.unwrap();
    let req_bytes = format!(
        "GET /api/envs/catalog HTTP/1.1\r\nHost: {addr}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
    );
    raw_stream.write_all(req_bytes.as_bytes()).await.unwrap();
    let mut raw_resp = Vec::new();
    raw_stream.read_to_end(&mut raw_resp).await.unwrap();
    let split = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let hdr_str = std::str::from_utf8(&raw_resp[..split])
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        hdr_str.contains("content-encoding: gzip"),
        "hdrs: {hdr_str}"
    );
    assert!(hdr_str.contains("vary: accept-encoding"), "hdrs: {hdr_str}");
    let mut gz = GzDecoder::new(&raw_resp[split + 4..]);
    let mut plain = String::new();
    gz.read_to_string(&mut plain).unwrap();
    let catalog: Value = serde_json::from_str(&plain).unwrap();
    assert_eq!(catalog.as_array().unwrap().len(), 18);
}

#[tokio::test]
async fn real_tcp_auth_middleware_login_and_token_enforcement() {
    let tmp = tempdir().unwrap();
    let mut st = Arc::try_unwrap(
        AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(tmp.path().join("missing_dist")),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    st.auth_service = Arc::new(
        AuthService::with_secret_store(st.secret_dir.clone(), Arc::clone(&st.secret_store))
            .with_enabled_override(Some(true)),
    );
    // Require auth even from loopback by clearing allow_no_auth_hosts
    st.config_store
        .mutate_config(|cfg| {
            cfg.security.allow_no_auth_hosts = Vec::new();
            Ok(())
        })
        .unwrap();
    let state = Arc::new(st);
    let addr = spawn_tcp_server(Arc::clone(&state)).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Public routes remain accessible before registration
    let r_pub = client
        .get(format!("http://{addr}/api/auth/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_pub.status(), reqwest::StatusCode::OK);

    // Register -> once registered, unauthenticated protected routes return 401
    let r_reg = client
        .post(format!("http://{addr}/api/auth/register"))
        .json(&serde_json::json!({"username": "admin", "password": "secret-pw"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_reg.status(), reqwest::StatusCode::OK);
    let reg_json: Value = r_reg.json().await.unwrap();
    let token = reg_json["token"].as_str().unwrap();

    let r_unauth = client
        .get(format!("http://{addr}/api/envs"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let r_bearer = client
        .get(format!("http://{addr}/api/envs"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(r_bearer.status(), reqwest::StatusCode::OK);

    let r_query = client
        .get(format!("http://{addr}/api/envs?token={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_query.status(), reqwest::StatusCode::OK);

    // Public GET /api/config/theme bypasses auth even after registration
    let r_theme = client
        .get(format!("http://{addr}/api/config/theme"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_theme.status(), reqwest::StatusCode::OK);
}

#[test]
fn windows_path_normalization_and_case23_structural_check() {
    let win_work = Path::new(r"C:\Users\runner\work");
    let win_secret = Path::new(r"\\?\C:\Users\runner\secret");

    let raw32 = r#"{"agents":[{"id":"default","workspace_dir":"C:\\Users\\runner\\work\\workspaces\\default"}]}"#;
    let norm32 = normalize_actual_body(raw32, win_work, win_secret);
    assert_eq!(
        norm32,
        r#"{"agents":[{"id":"default","workspace_dir":"/tmp/cwd/rust/app-seed/workspaces/default"}]}"#
    );

    let raw56 = serde_json::json!({
        "auto_enabled": false,
        "has_checkpoints": false,
        "workspace_dir": r"\\?\C:\Users\runner\work\workspaces\default",
    })
    .to_string();
    let norm56 = normalize_actual_body(&raw56, win_work, win_secret);
    assert_eq!(
        norm56,
        r#"{"auto_enabled":false,"has_checkpoints":false,"workspace_dir":"/tmp/cwd/rust/app-seed/workspaces/default"}"#
    );

    let case23 = GoldenCase {
        name: "23-config-security-file-guard".to_string(),
        ..GoldenCase::default()
    };
    let actual23 = r#"{"enabled":true,"paths":["C:\\Users\\runner\\secret\\","C:\\Users\\runner\\.copaw.secret\\","C:\\Users\\runner\\.qwenpaw.secret\\"],"allow_preview_outside_workspace":true}"#;
    assert!(verify_case_body(&case23, actual23, win_work, win_secret).is_ok());

    let bad_order = r#"{"paths":["C:\\Users\\runner\\secret\\","C:\\Users\\runner\\.copaw.secret\\","C:\\Users\\runner\\.qwenpaw.secret\\"],"enabled":true,"allow_preview_outside_workspace":true}"#;
    assert!(verify_case_body(&case23, bad_order, win_work, win_secret).is_err());
}
