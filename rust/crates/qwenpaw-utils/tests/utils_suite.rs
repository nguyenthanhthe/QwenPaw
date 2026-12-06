//! Comprehensive tests for all 10 modules of `qwenpaw-utils`.

#![forbid(unsafe_code)]

use qwenpaw_types::Result;
use qwenpaw_utils::envs::{
    env_key_identity, is_bootstrap_protected_env_key, is_internal_env_key,
    is_managed_control_key_in_runtime, user_environment_key_allowed, validate_env_key,
    validate_env_value, validate_unique_env_keys, EnvStore, ValueCipher, ENV_VAR_SPECS,
};
use qwenpaw_utils::fs_rules::{platform_name_rules, probe_name_rules, NameRules};
use qwenpaw_utils::html_md::html_to_markdown;
use qwenpaw_utils::http::{
    is_loopback_host, is_loopback_url, probe_host_for_bind_host, trust_env_for_url,
};
use qwenpaw_utils::json::{repair_json, safe_json_loads, write_json_atomic};
use qwenpaw_utils::markdown_cjk::normalize_cjk_emphasis;
use qwenpaw_utils::media_paths::{file_url_to_path, local_media_path, media_basename};
use qwenpaw_utils::shell::{normalize_posix_line_continuations, parse_shell_memory_limit};
use qwenpaw_utils::sqlite_uri::{sqlite_uri, sqlite_uri_from_str, SqliteOpenMode};
use qwenpaw_utils::tokens::{
    estimate_data_url_tokens, estimate_inline_media_tokens, estimate_tokens,
    estimate_tokens_with_divisor, fmt_tokens, iter_data_url_spans, DataUrlSpan,
    EstimatedTokenCounter, QwenTokenizer, AUDIO_FALLBACK_TOKENS, EMPTY_MEDIA_TOKENS,
    FILE_FALLBACK_TOKENS, VIDEO_FALLBACK_TOKENS,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

fn make_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// ---------------------------------------------------------------------------
// 1. JSON recovery, repair, and atomic write
// ---------------------------------------------------------------------------

#[test]
fn safe_json_loads_and_repair_json() {
    let valid = safe_json_loads(r#"{"a": 1, "b": "ok"}"#, "test.json");
    assert_eq!(valid.get("a"), Some(&json!(1)));

    let recovered = safe_json_loads(r#"  {"a": 1} trailing garbage {"b": 2}"#, "test.json");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered.get("a"), Some(&json!(1)));

    assert!(safe_json_loads(r#"[1, 2, 3]"#, "arr.json").is_empty());
    assert!(safe_json_loads("not json at all", "bad.json").is_empty());

    // repair_json: markdown code fence, trailing commas, truncated structure
    let fenced = "```json\n{\"x\": [1, 2,],}\n```";
    assert_eq!(repair_json(fenced).unwrap(), json!({"x": [1, 2]}));

    let truncated = r#"{"key": "val", "items": [1, 2"#;
    assert_eq!(
        repair_json(truncated).unwrap(),
        json!({"key": "val", "items": [1, 2]})
    );

    let trunc_str = r#"{"msg": "hello"#;
    assert_eq!(repair_json(trunc_str).unwrap(), json!({"msg": "hello"}));
}

#[test]
fn write_json_atomic_creates_file_with_0600_mode() {
    let dir = make_temp_dir("qwenpaw-utils-json");
    let target = dir.join("state.json");
    write_json_atomic(&target, &json!({"ok": true}), Some(0o600)).unwrap();
    let content = fs::read_to_string(&target).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&content).unwrap(),
        json!({"ok": true})
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 2. Markdown CJK emphasis normalization
// ---------------------------------------------------------------------------

#[test]
fn markdown_cjk_normalization_and_code_protection() {
    let repaired = normalize_cjk_emphasis("**没有改动任何设置。**所有内容保持不变。");
    assert_eq!(repaired, "**没有改动任何设置**。所有内容保持不变。");
    // Idempotent
    assert_eq!(normalize_cjk_emphasis(&repaired), repaired);

    assert_eq!(
        normalize_cjk_emphasis("**内容！？…”）**后"),
        "**内容**！？…”）后"
    );
    // Fenced code, inline code, and escaped delimiters are preserved verbatim
    assert_eq!(
        normalize_cjk_emphasis("```\n**代码。**后\n```"),
        "```\n**代码。**后\n```"
    );
    assert_eq!(normalize_cjk_emphasis("`**行内。**后`"), "`**行内。**后`");
    assert_eq!(normalize_cjk_emphasis(r"\**转义。**后"), r"\**转义。**后");
}

// ---------------------------------------------------------------------------
// 3. Shell normalization & memory limit parsing
// ---------------------------------------------------------------------------

#[test]
fn shell_continuations_and_memory_limits() {
    assert_eq!(
        normalize_posix_line_continuations("r\\\nm -rf /"),
        "rm -rf /"
    );
    assert_eq!(
        normalize_posix_line_continuations("echo 'keep\\\nme' \"drop\\\r\nme\""),
        "echo 'keep\\\nme' \"dropme\""
    );
    assert_eq!(
        normalize_posix_line_continuations("echo \\\\\nnext"),
        "echo \\\\\nnext"
    );

    assert_eq!(parse_shell_memory_limit("auto").unwrap(), None);
    assert_eq!(parse_shell_memory_limit("0").unwrap(), Some(0));
    assert_eq!(parse_shell_memory_limit("2048").unwrap(), Some(2048));
    assert!(parse_shell_memory_limit("-1").is_err());
    assert!(parse_shell_memory_limit("512mb").is_err());
}

// ---------------------------------------------------------------------------
// 4. HTTP host/URL helpers
// ---------------------------------------------------------------------------

#[test]
fn http_probe_and_loopback_helpers() {
    assert_eq!(probe_host_for_bind_host(""), "127.0.0.1");
    assert_eq!(probe_host_for_bind_host("0.0.0.0"), "127.0.0.1");
    assert_eq!(probe_host_for_bind_host("::"), "::1");
    assert_eq!(probe_host_for_bind_host("[::]"), "::1");
    assert_eq!(probe_host_for_bind_host(" 192.168.1.5 "), "192.168.1.5");

    assert!(is_loopback_host("localhost"));
    assert!(is_loopback_host("LOCALHOST."));
    assert!(is_loopback_host("127.0.0.42"));
    assert!(is_loopback_host("[::1]"));
    assert!(is_loopback_host("::ffff:127.0.0.1"));
    assert!(!is_loopback_host("8.8.8.8"));
    assert!(!is_loopback_host("example.com"));

    assert!(is_loopback_url("http://[::1]:8088/api").unwrap());
    assert!(is_loopback_url("http://127.0.0.1:8088").unwrap());
    assert!(!is_loopback_url("https://api.openai.com/v1").unwrap());
    assert!(!trust_env_for_url("http://localhost:8088").unwrap());
    assert!(trust_env_for_url("https://example.com").unwrap());
    assert!(is_loopback_url("http://[invalid").is_err());
}

// ---------------------------------------------------------------------------
// 5. Media path helpers
// ---------------------------------------------------------------------------

#[test]
fn media_paths_url_parsing_and_basenames() {
    assert_eq!(
        file_url_to_path("file:///C:/files/a%20b.png"),
        "C:/files/a b.png"
    );
    assert_eq!(file_url_to_path("file://localhost/tmp/a.png"), "/tmp/a.png");
    assert_eq!(
        file_url_to_path("file://server/share/a.png"),
        "//server/share/a.png"
    );

    assert_eq!(local_media_path("https://example.com/a.png").unwrap(), None);
    assert_eq!(local_media_path("s3://bucket/a.png").unwrap(), None);
    assert_eq!(
        local_media_path("data:image/png;base64,AA==").unwrap(),
        None
    );
    assert_eq!(
        local_media_path("file:///tmp/a%20b.png").unwrap(),
        Some("/tmp/a b.png".to_string())
    );
    assert_eq!(
        local_media_path("C:/tmp/a.png").unwrap(),
        Some("C:/tmp/a.png".to_string())
    );

    assert_eq!(
        media_basename("/tmp/invoice\\real.png").unwrap(),
        "invoice\\real.png"
    );
    assert_eq!(
        media_basename(r"\\server\share\real.png").unwrap(),
        "real.png"
    );
    assert_eq!(media_basename(r"\\server\share").unwrap(), "");
    assert_eq!(
        media_basename("file:///tmp/photo%201.jpg").unwrap(),
        "photo 1.jpg"
    );
}

// ---------------------------------------------------------------------------
// 6. SQLite URI formatting
// ---------------------------------------------------------------------------

#[test]
fn sqlite_uri_posix_and_windows_paths() {
    #[cfg(unix)]
    {
        assert_eq!(
            sqlite_uri(Path::new("/tmp/my db#1?.sqlite"), SqliteOpenMode::Ro).unwrap(),
            "file:///tmp/my%20db%231%3F.sqlite?mode=ro"
        );
        assert_eq!(
            sqlite_uri(
                Path::new("/var/lib/qwenpaw/history.db"),
                SqliteOpenMode::Rwc
            )
            .unwrap(),
            "file:///var/lib/qwenpaw/history.db?mode=rwc"
        );
    }
    #[cfg(windows)]
    {
        assert_eq!(
            sqlite_uri(
                Path::new(r"C:\Users\me\my db#1?.sqlite"),
                SqliteOpenMode::Ro
            )
            .unwrap(),
            "file:///C:/Users/me/my%20db%231%3F.sqlite?mode=ro"
        );
        assert_eq!(
            sqlite_uri(
                Path::new(r"\\fileserver\share\qwenpaw.db"),
                SqliteOpenMode::Rwc
            )
            .unwrap(),
            "file:////fileserver/share/qwenpaw.db?mode=rwc"
        );
        assert_eq!(
            sqlite_uri(Path::new(r"\\?\C:\Users\me\chat #1.db"), SqliteOpenMode::Rw).unwrap(),
            "file:///C:/Users/me/chat%20%231.db?mode=rw"
        );
        assert_eq!(
            sqlite_uri(
                Path::new(r"\\?\UNC\fileserver\share\qwenpaw.db"),
                SqliteOpenMode::Ro
            )
            .unwrap(),
            "file:////fileserver/share/qwenpaw.db?mode=ro"
        );
        assert!(sqlite_uri(Path::new("/tmp/posix_only.db"), SqliteOpenMode::Ro).is_err());
    }
    assert!(sqlite_uri(Path::new("relative/history.db"), SqliteOpenMode::Rw).is_err());

    // Windows extended and UNC paths (host-independent string API)
    assert_eq!(
        sqlite_uri_from_str(r"\\?\C:\Users\me\chat #1.db", true, SqliteOpenMode::Rw).unwrap(),
        "file:///C:/Users/me/chat%20%231.db?mode=rw"
    );
    assert_eq!(
        sqlite_uri_from_str(
            r"\\?\UNC\fileserver\share\qwenpaw.db",
            true,
            SqliteOpenMode::Ro
        )
        .unwrap(),
        "file:////fileserver/share/qwenpaw.db?mode=ro"
    );
    assert!(sqlite_uri_from_str(r"relative\db.sqlite", true, SqliteOpenMode::Ro).is_err());
}

#[test]
fn sqlite_uri_handles_non_ascii_utf8_verbatim_and_unc_paths() {
    assert_eq!(
        sqlite_uri_from_str(r"\\?\C:\中文\db.sqlite", true, SqliteOpenMode::Rw).unwrap(),
        "file:///C:/%E4%B8%AD%E6%96%87/db.sqlite?mode=rw"
    );
    assert_eq!(
        sqlite_uri_from_str(r"\\?\C:\é", true, SqliteOpenMode::Ro).unwrap(),
        "file:///C:/%C3%A9?mode=ro"
    );
    assert_eq!(
        sqlite_uri_from_str(r"\\?\UNC\服务器\共享\db.sqlite", true, SqliteOpenMode::Ro).unwrap(),
        "file:////%E6%9C%8D%E5%8A%A1%E5%99%A8/%E5%85%B1%E4%BA%AB/db.sqlite?mode=ro"
    );
    assert_eq!(
        sqlite_uri_from_str(r"\\?\unc\服务器\共享\db.sqlite", true, SqliteOpenMode::Rwc).unwrap(),
        "file:////%E6%9C%8D%E5%8A%A1%E5%99%A8/%E5%85%B1%E4%BA%AB/db.sqlite?mode=rwc"
    );
    assert!(sqlite_uri_from_str(r"\\?\ab中", true, SqliteOpenMode::Ro).is_err());

    // Forward-slash and mixed-slash Windows verbatim drive & UNC paths (PureWindowsPath parity)
    assert_eq!(
        sqlite_uri_from_str("//?/C:/中文/db.sqlite", true, SqliteOpenMode::Ro).unwrap(),
        "file:///C:/%E4%B8%AD%E6%96%87/db.sqlite?mode=ro"
    );
    assert_eq!(
        sqlite_uri_from_str("//?/unc/服务器/共享/db.sqlite", true, SqliteOpenMode::Ro).unwrap(),
        "file:////%E6%9C%8D%E5%8A%A1%E5%99%A8/%E5%85%B1%E4%BA%AB/db.sqlite?mode=ro"
    );
    assert_eq!(
        sqlite_uri_from_str(r"\\?\UNC/服务器/共享/db.sqlite", true, SqliteOpenMode::Ro).unwrap(),
        "file:////%E6%9C%8D%E5%8A%A1%E5%99%A8/%E5%85%B1%E4%BA%AB/db.sqlite?mode=ro"
    );
    assert_eq!(
        sqlite_uri_from_str(r"//?/UNC\服务器\共享\db.sqlite", true, SqliteOpenMode::Ro).unwrap(),
        "file:////%E6%9C%8D%E5%8A%A1%E5%99%A8/%E5%85%B1%E4%BA%AB/db.sqlite?mode=ro"
    );
    assert!(sqlite_uri_from_str("//?/ab中", true, SqliteOpenMode::Ro).is_err());
    assert!(sqlite_uri_from_str("//?/pipe/foo", true, SqliteOpenMode::Ro).is_err());
    assert!(sqlite_uri_from_str("//?/C:", true, SqliteOpenMode::Ro).is_err());
    assert!(sqlite_uri_from_str("//?/UNC/服务器", true, SqliteOpenMode::Ro).is_err());

    #[cfg(windows)]
    {
        assert_eq!(
            sqlite_uri(Path::new("//?/C:/中文/db.sqlite"), SqliteOpenMode::Ro).unwrap(),
            "file:///C:/%E4%B8%AD%E6%96%87/db.sqlite?mode=ro"
        );
        assert_eq!(
            sqlite_uri(
                Path::new("//?/unc/服务器/共享/db.sqlite"),
                SqliteOpenMode::Ro
            )
            .unwrap(),
            "file:////%E6%9C%8D%E5%8A%A1%E5%99%A8/%E5%85%B1%E4%BA%AB/db.sqlite?mode=ro"
        );
        assert_eq!(
            sqlite_uri(
                Path::new(r"\\?\UNC/服务器/共享/db.sqlite"),
                SqliteOpenMode::Ro
            )
            .unwrap(),
            "file:////%E6%9C%8D%E5%8A%A1%E5%99%A8/%E5%85%B1%E4%BA%AB/db.sqlite?mode=ro"
        );
        assert_eq!(
            sqlite_uri(
                Path::new(r"//?/UNC\服务器\共享\db.sqlite"),
                SqliteOpenMode::Ro
            )
            .unwrap(),
            "file:////%E6%9C%8D%E5%8A%A1%E5%99%A8/%E5%85%B1%E4%BA%AB/db.sqlite?mode=ro"
        );
    }
}

// ---------------------------------------------------------------------------
// 7. HTML to Markdown
// ---------------------------------------------------------------------------

#[test]
fn html_to_markdown_conversions() {
    assert_eq!(
        html_to_markdown(
            "<script>alert(1)</script><h2>Title <em>here</em></h2><p>A <b>bold</b> <a href='https://x.com/a (1)'>link</a> &amp; more</p>"
        ),
        "## Title *here*\n\nA **bold** [link](https://x.com/a%20\\(1\\)) & more"
    );
    assert_eq!(
        html_to_markdown(
            "<table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table>"
        ),
        "| A | B |\n| 1 | 2 |"
    );
    assert_eq!(
        html_to_markdown("<ol start='3'><li>third</li><li>fourth</li></ol>"),
        "3. third\n4. fourth"
    );
    assert_eq!(
        html_to_markdown("<pre>let x = `a`;</pre>"),
        "```\nlet x = `a`;\n```"
    );
    assert_eq!(
        html_to_markdown("<a href='javascript:void(0)'>ignore</a>"),
        "ignore"
    );
}

// ---------------------------------------------------------------------------
// 8. Token estimation, inline media heuristics, and Qwen2 BPE loader
// ---------------------------------------------------------------------------

#[test]
fn token_estimation_and_media_heuristics() {
    assert_eq!(estimate_tokens(""), 0);
    assert_eq!(estimate_tokens("hello"), 1); // 5 / 4 + 0.5 = 1.75 -> 1
    assert_eq!(estimate_tokens("hello world!"), 3); // 12 / 4 + 0.5 = 3.5 -> 3
    assert_eq!(estimate_tokens_with_divisor("abcd", 2.0).unwrap(), 2);
    assert!(EstimatedTokenCounter::new(0.0).is_err());
    assert_eq!(fmt_tokens(1500), "1.5K");

    assert_eq!(
        estimate_inline_media_tokens("image/png", ""),
        EMPTY_MEDIA_TOKENS
    );
    assert_eq!(estimate_inline_media_tokens("text/plain", "aGVsbG8="), 1);
    assert_eq!(
        estimate_inline_media_tokens("text/plain", "A"),
        FILE_FALLBACK_TOKENS
    );
    assert_eq!(
        estimate_inline_media_tokens("video/mp4", "AAAA"),
        VIDEO_FALLBACK_TOKENS
    );
    assert_eq!(
        estimate_inline_media_tokens("audio/mpeg", "AAAA"),
        AUDIO_FALLBACK_TOKENS
    );

    // Real 1x1 PNG header (67 bytes base64) -> ceil(1/28)*ceil(1/28) = 1 patch -> ceil(1.10) = 2
    let png_1x1_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
    assert_eq!(estimate_inline_media_tokens("image/png", png_1x1_b64), 2);
    assert_eq!(
        estimate_data_url_tokens(&format!("data:image/png;base64,{png_1x1_b64}")),
        Some(2)
    );
    assert_eq!(estimate_data_url_tokens("https://example.com/a.png"), None);

    // Real 1-second 8kHz mono 8-bit PCM WAV header -> 1.0s * 10 tok/s = 10 tokens
    // RIFF(4) + size(4) + WAVE(4) + fmt (4) + 16(4) + PCM(2) + 1ch(2) + 8000Hz(4) + 8000B/s(4) + 1align(2) + 8bit(2) + data(4) + 8000(4)
    let wav_hdr_b64 = "UklGRlQfAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAABAAgAZGF0YUAfAAA=";
    assert_eq!(estimate_inline_media_tokens("audio/wav", wav_hdr_b64), 10);

    let spans = iter_data_url_spans("中文 DATA:image/png;BASE64,AAAA!");
    assert_eq!(
        spans,
        vec![DataUrlSpan {
            start: 3,
            end: 29,
            media_type: "image/png".to_string(),
            payload: "AAAA".to_string(),
        }]
    );
}

#[test]
fn qwen_bpe_tokenizer_loads_json_and_encodes() {
    let mini_tokenizer = r#"{
        "added_tokens": [
            {"id": 100, "content": "<|im_start|>", "special": true}
        ],
        "model": {
            "vocab": {
                "h": 1, "e": 2, "l": 3, "o": 4,
                "he": 5, "ll": 6, "hel": 7, "hello": 8,
                "Ġ": 9, "w": 10
            },
            "merges": ["h e", "l l", "he l", "he llo", ["h", "e"], "hel lo"]
        }
    }"#;
    let tok = QwenTokenizer::from_json_str(mini_tokenizer).unwrap();
    assert_eq!(tok.vocab_size(), 11);
    assert_eq!(tok.encode("<|im_start|>he"), vec![100, 5]);
    assert_eq!(tok.count_tokens("<|im_start|>he"), 2);
    assert_eq!(tok.count_tokens(""), 0);
}

// ---------------------------------------------------------------------------
// 9. Filesystem name rules
// ---------------------------------------------------------------------------

#[test]
fn fs_name_rules_keys_and_probing() {
    let sensitive = NameRules::default();
    assert_eq!(sensitive.key("README.md"), "README.md");
    assert_ne!(sensitive.key("README.md"), sensitive.key("readme.md"));

    let mac_like = NameRules {
        case_sensitive: false,
        normalization_sensitive: false,
    };
    assert_eq!(mac_like.key("Caf\u{00e9}"), mac_like.key("CAFE\u{0301}"));
    assert_eq!(mac_like.key("Straße"), mac_like.key("STRASSE"));

    let dir = make_temp_dir("qwenpaw-utils-fsrules");
    let probed = probe_name_rules(&dir);
    // On Linux ext4/tmpfs, both are typically true; in all cases probing leaves no temp dotfiles behind.
    let leftover: Vec<_> = fs::read_dir(&dir).unwrap().collect();
    assert!(leftover.is_empty());
    let _ = probed;
    let _ = fs::remove_dir_all(&dir);

    // Non-existent path falls back to platform guess
    let missing = PathBuf::from("/tmp/qwenpaw-nonexistent-dir-99999999");
    assert_eq!(probe_name_rules(&missing), platform_name_rules());
}

// ---------------------------------------------------------------------------
// 10. Env registry & EnvStore
// ---------------------------------------------------------------------------

struct PrefixCipher;

impl ValueCipher for PrefixCipher {
    fn is_encrypted(&self, value: &str) -> bool {
        value.starts_with("ENC:")
    }

    fn encrypt(&self, plaintext: &str) -> Result<String> {
        Ok(format!("ENC:{plaintext}"))
    }

    fn decrypt(&self, stored: &str) -> Result<String> {
        Ok(stored.strip_prefix("ENC:").unwrap_or(stored).to_string())
    }
}

#[test]
fn env_registry_validation_rules() {
    assert_eq!(ENV_VAR_SPECS.len(), 18);
    assert_eq!(env_key_identity("foo_Bar"), "FOO_BAR");
    assert!(is_internal_env_key("QWENPAW_RUNTIME_INTERNAL_TOKEN"));
    assert!(is_bootstrap_protected_env_key("QWENPAW_WORKING_DIR"));
    assert!(!user_environment_key_allowed("LD_PRELOAD"));
    assert!(!user_environment_key_allowed("PATH"));
    assert!(user_environment_key_allowed("OPENAI_API_KEY"));
    assert!(is_managed_control_key_in_runtime("PATH", true));
    assert!(!is_managed_control_key_in_runtime("PATH", false));
    assert!(!is_managed_control_key_in_runtime(
        "QWENPAW_SHELL_MEMORY_LIMIT_MB",
        true
    ));

    assert!(validate_env_key("MY_API_KEY").is_ok());
    assert!(validate_env_key("QWENPAW_SHELL_MEMORY_LIMIT_MB").is_ok());
    assert!(validate_env_key("1BAD").is_err());
    assert!(validate_env_key("qwenpaw_custom").is_err());
    assert!(validate_env_key("QWENPAW_RUNTIME_INTERNAL_TOKEN").is_err());
    assert!(validate_env_key("QWENPAW_WORKING_DIR").is_err());

    assert!(validate_env_value("QWENPAW_SHELL_MEMORY_LIMIT_MB", "auto").is_ok());
    assert!(validate_env_value("QWENPAW_SHELL_MEMORY_LIMIT_MB", "1024").is_ok());
    assert!(validate_env_value("QWENPAW_SHELL_MEMORY_LIMIT_MB", "bad").is_err());
    assert!(validate_env_value("QWENPAW_LLM_STREAM_IDLE_TIMEOUT", "15.5").is_ok());
    assert!(validate_env_value("QWENPAW_LLM_STREAM_IDLE_TIMEOUT", "-1").is_err());

    assert!(validate_unique_env_keys(["FOO", "BAR"]).is_ok());
    assert!(validate_unique_env_keys(["FOO", "foo"]).is_err());
}

#[test]
fn env_store_persistence_encryption_quarantine_and_process_sync() {
    let dir = make_temp_dir("qwenpaw-utils-envs");
    let envs_path = dir.join("secret").join("envs.json");
    let store = EnvStore::with_cipher(&envs_path, Arc::new(PrefixCipher));

    let unique_key = format!(
        "QWENPAW_TEST_UTIL_VAR_{}",
        Uuid::new_v4().simple().to_string()[..8].to_uppercase()
    );
    let updated = store.set(&unique_key, "s3cr3t").unwrap();
    assert_eq!(updated.get(&unique_key).map(String::as_str), Some("s3cr3t"));
    assert_eq!(std::env::var(&unique_key).ok().as_deref(), Some("s3cr3t"));

    // Verify encrypted on disk and 0o600 permissions
    let disk_raw = fs::read_to_string(&envs_path).unwrap();
    assert!(disk_raw.contains("ENC:s3cr3t"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&envs_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(envs_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    // Load decrypts back cleanly
    let loaded = store.load().unwrap();
    assert_eq!(loaded.get(&unique_key).map(String::as_str), Some("s3cr3t"));

    // Reject internal key mutation
    let mut bad = BTreeMap::new();
    bad.insert(
        "QWENPAW_RUNTIME_INTERNAL_TOKEN".to_string(),
        "spoof".to_string(),
    );
    assert!(store.save(&bad).is_err());

    // Delete restores/removes from process env
    let after_del = store.delete(&unique_key).unwrap();
    assert!(!after_del.contains_key(&unique_key));
    assert!(std::env::var(&unique_key).is_err());

    // Corrupt file gets quarantined and returns empty map
    fs::write(&envs_path, "{corrupt json").unwrap();
    let recovered = store.load().unwrap();
    assert!(recovered.is_empty());
    assert!(!envs_path.exists());
    let quarantined_count = fs::read_dir(envs_path.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
        .count();
    assert_eq!(quarantined_count, 1);

    let _ = fs::remove_dir_all(&dir);
}
