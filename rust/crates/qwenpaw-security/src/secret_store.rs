//! Encrypted secret storage layer.
//!
//! Provides wire-compatible Fernet (AES-128-CBC + PKCS7 + HMAC-SHA256 + URL-safe
//! base64) encryption matching Python's `cryptography.fernet.Fernet` and
//! `src/qwenpaw/security/secret_store.py` byte-for-byte.
//!
//! Encrypted values carry an `"ENC:"` prefix so readers can distinguish them
//! from legacy plaintext and transparently migrate on first access.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::Aes128;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use qwenpaw_types::constants::{
    resolve_secret_dir, resolve_working_dir, EnvVarLoader, KEYRING_ACCOUNT_ENV,
    RUNNING_IN_CONTAINER_ENV, SECRET_DIR_ENV, WORKING_DIR_ENV,
};
use qwenpaw_types::{QwenPawError, Result};
use rand::RngCore;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

/// Prefix attached to Fernet-encrypted values persisted on disk.
pub const ENC_PREFIX: &str = "ENC:";
/// Primary OS keyring service name.
pub const KEYRING_SERVICE: &str = "qwenpaw";
/// Legacy OS keyring service name checked for backward-compatible reads.
pub const KEYRING_SERVICE_LEGACY: &str = "copaw";
/// Default OS keyring account name for non-relocated installs.
pub const KEYRING_ACCOUNT: &str = "master_key";
/// Environment variable that disables OS keyring access.
pub const DISABLE_KEYRING_ENV: &str = "QWENPAW_DISABLE_KEYRING";
/// Fernet token format version byte (`0x80`).
pub const FERNET_VERSION: u8 = 0x80;
/// Maximum allowed future clock skew when checking a Fernet TTL (60 seconds).
pub const FERNET_MAX_CLOCK_SKEW_SECS: u64 = 60;

/// Fields encrypted when persisting provider JSON.
pub const PROVIDER_SECRET_FIELDS: &[&str] = &["api_key"];
/// Fields encrypted when persisting `auth.json`.
pub const AUTH_SECRET_FIELDS: &[&str] = &["jwt_secret"];

// ---------------------------------------------------------------------------
// Pure-Rust Fernet implementation (wire-compatible with cryptography.fernet)
// ---------------------------------------------------------------------------

/// Pure-Rust Fernet cipher implementing the Fernet v0x80 specification:
///
/// `Base64URL(0x80 || Timestamp_BE64 || IV_128 || AES-128-CBC(PKCS7(pt)) || HMAC-SHA256)`
///
/// A 32-byte Fernet key splits into:
/// - `key[0..16]`: 128-bit HMAC-SHA256 signing key
/// - `key[16..32]`: 128-bit AES-128-CBC encryption key
#[derive(Clone)]
pub struct Fernet {
    signing_key: [u8; 16],
    encryption_key: [u8; 16],
}

impl std::fmt::Debug for Fernet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fernet").finish_non_exhaustive()
    }
}

impl Fernet {
    /// Create a Fernet cipher from raw 32-byte key material.
    pub fn new(raw_key: &[u8; 32]) -> Self {
        let mut signing_key = [0u8; 16];
        let mut encryption_key = [0u8; 16];
        signing_key.copy_from_slice(&raw_key[..16]);
        encryption_key.copy_from_slice(&raw_key[16..32]);
        Self {
            signing_key,
            encryption_key,
        }
    }

    /// Create a Fernet cipher from a URL-safe base64-encoded 32-byte key string
    /// (the format accepted by Python's `cryptography.fernet.Fernet(key)`).
    pub fn from_base64_key(b64_key: &str) -> Result<Self> {
        let decoded = URL_SAFE
            .decode(b64_key.as_bytes())
            .or_else(|_| URL_SAFE_NO_PAD.decode(b64_key.as_bytes()))
            .map_err(|e| QwenPawError::Config(format!("Invalid Fernet key base64: {e}")))?;
        let raw: [u8; 32] = decoded.try_into().map_err(|_| {
            QwenPawError::Config("Fernet key must decode to exactly 32 bytes".to_string())
        })?;
        Ok(Self::new(&raw))
    }

    /// Encode this key as a standard URL-safe base64 Fernet key string.
    pub fn to_base64_key(&self) -> String {
        let mut raw = [0u8; 32];
        raw[..16].copy_from_slice(&self.signing_key);
        raw[16..32].copy_from_slice(&self.encryption_key);
        URL_SAFE.encode(raw)
    }

    /// Encrypt `plaintext` using the current Unix timestamp and OS CSPRNG IV.
    pub fn encrypt(&self, plaintext: &[u8]) -> String {
        let timestamp = current_unix_secs();
        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);
        self.encrypt_at_time_with_iv(plaintext, timestamp, iv)
    }

    /// Encrypt `plaintext` at an explicit Unix timestamp and 16-byte IV.
    ///
    /// Deterministic; ideal for wire-format parity tests against Python.
    pub fn encrypt_at_time_with_iv(
        &self,
        plaintext: &[u8],
        timestamp: u64,
        iv: [u8; 16],
    ) -> String {
        let encryptor = Aes128CbcEnc::new(&self.encryption_key.into(), &iv.into());
        let ciphertext = encryptor.encrypt_padded_vec_mut::<Pkcs7>(plaintext);

        let mut payload = Vec::with_capacity(1 + 8 + 16 + ciphertext.len() + 32);
        payload.push(FERNET_VERSION);
        payload.extend_from_slice(&timestamp.to_be_bytes());
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(&ciphertext);

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.signing_key)
            .expect("HMAC accepts keys of any size");
        mac.update(&payload);
        let tag = mac.finalize().into_bytes();
        payload.extend_from_slice(&tag);

        URL_SAFE.encode(&payload)
    }

    /// Decrypt a Fernet token without TTL expiration (matches `secret_store.py`).
    pub fn decrypt(&self, token: &str) -> Result<Vec<u8>> {
        self.decrypt_with_ttl(token, None, None)
    }

    /// Decrypt a Fernet token with an optional TTL in seconds.
    pub fn decrypt_with_ttl(
        &self,
        token: &str,
        ttl_secs: Option<u64>,
        now_secs: Option<u64>,
    ) -> Result<Vec<u8>> {
        let raw = decode_fernet_bytes(token)?;
        // Minimum token size: 1 (ver) + 8 (ts) + 16 (iv) + 16 (min 1 block) + 32 (hmac) = 73.
        if raw.len() < 73 || raw[0] != FERNET_VERSION {
            return Err(QwenPawError::Auth("Invalid Fernet token".to_string()));
        }
        let ct_len = raw.len() - (1 + 8 + 16 + 32);
        if ct_len == 0 || !ct_len.is_multiple_of(16) {
            return Err(QwenPawError::Auth(
                "Invalid Fernet ciphertext block alignment".to_string(),
            ));
        }

        let signed_part = &raw[..raw.len() - 32];
        let provided_mac = &raw[raw.len() - 32..];

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.signing_key)
            .expect("HMAC accepts keys of any size");
        mac.update(signed_part);
        let expected_mac = mac.finalize().into_bytes();

        if !bool::from(provided_mac.ct_eq(expected_mac.as_slice())) {
            return Err(QwenPawError::Auth(
                "Invalid Fernet token signature".to_string(),
            ));
        }

        if let Some(ttl) = ttl_secs {
            let ts = u64::from_be_bytes(raw[1..9].try_into().expect("8 bytes"));
            let now = now_secs.unwrap_or_else(current_unix_secs);
            if ts.saturating_add(ttl) < now {
                return Err(QwenPawError::Auth("Fernet token expired".to_string()));
            }
            if ts > now.saturating_add(FERNET_MAX_CLOCK_SKEW_SECS) {
                return Err(QwenPawError::Auth(
                    "Fernet token timestamp too far in future".to_string(),
                ));
            }
        }

        let iv: [u8; 16] = raw[9..25].try_into().expect("16 bytes");
        let ciphertext = &raw[25..raw.len() - 32];
        let decryptor = Aes128CbcDec::new(&self.encryption_key.into(), &iv.into());
        decryptor
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
            .map_err(|_| QwenPawError::Auth("Invalid Fernet ciphertext padding".to_string()))
    }

    /// Extract the embedded 64-bit Unix timestamp from a Fernet token after
    /// verifying its HMAC signature.
    pub fn extract_timestamp(&self, token: &str) -> Result<u64> {
        let raw = decode_fernet_bytes(token)?;
        if raw.len() < 73 || raw[0] != FERNET_VERSION {
            return Err(QwenPawError::Auth("Invalid Fernet token".to_string()));
        }
        let signed_part = &raw[..raw.len() - 32];
        let provided_mac = &raw[raw.len() - 32..];
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.signing_key)
            .expect("HMAC accepts keys of any size");
        mac.update(signed_part);
        let expected_mac = mac.finalize().into_bytes();
        if !bool::from(provided_mac.ct_eq(expected_mac.as_slice())) {
            return Err(QwenPawError::Auth(
                "Invalid Fernet token signature".to_string(),
            ));
        }
        Ok(u64::from_be_bytes(raw[1..9].try_into().expect("8 bytes")))
    }
}

fn decode_fernet_bytes(token: &str) -> Result<Vec<u8>> {
    if !token.is_ascii() {
        return Err(QwenPawError::Auth("Fernet token must be ASCII".to_string()));
    }
    URL_SAFE
        .decode(token.as_bytes())
        .or_else(|_| URL_SAFE_NO_PAD.decode(token.as_bytes()))
        .map_err(|_| QwenPawError::Auth("Invalid Fernet base64 encoding".to_string()))
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// OS Keyring abstraction
// ---------------------------------------------------------------------------

/// Pluggable OS keyring backend used by [`SecretStore`].
///
/// The default [`NoopKeyring`] cleanly falls back to `SECRET_DIR/.master_key`
/// (`0o600`), matching headless Linux, container, and CI behavior without native
/// D-Bus dependencies. Platform callers or tests can plug in a custom backend.
pub trait KeyringBackend: Send + Sync {
    fn get_password(&self, service: &str, account: &str) -> Option<String>;
    fn set_password(&self, service: &str, account: &str, password: &str) -> bool;
}

/// Keyring backend that is always unavailable, forcing disk fallback.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopKeyring;

impl KeyringBackend for NoopKeyring {
    fn get_password(&self, _service: &str, _account: &str) -> Option<String> {
        None
    }

    fn set_password(&self, _service: &str, _account: &str, _password: &str) -> bool {
        false
    }
}

/// Thread-safe in-memory keyring backend useful for testing keyring precedence
/// and legacy `"copaw"` fallback reads.
#[derive(Debug, Default)]
pub struct InMemoryKeyring {
    entries: RwLock<HashMap<(String, String), String>>,
}

impl InMemoryKeyring {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &self,
        service: impl Into<String>,
        account: impl Into<String>,
        val: impl Into<String>,
    ) {
        if let Ok(mut guard) = self.entries.write() {
            guard.insert((service.into(), account.into()), val.into());
        }
    }

    pub fn get(&self, service: &str, account: &str) -> Option<String> {
        self.entries
            .read()
            .ok()
            .and_then(|g| g.get(&(service.to_string(), account.to_string())).cloned())
    }
}

impl KeyringBackend for InMemoryKeyring {
    fn get_password(&self, service: &str, account: &str) -> Option<String> {
        self.get(service, account)
    }

    fn set_password(&self, service: &str, account: &str, password: &str) -> bool {
        self.insert(service, account, password);
        true
    }
}

// ---------------------------------------------------------------------------
// Keyring account and skip-keyring helpers
// ---------------------------------------------------------------------------

/// Pure version of `_keyring_account()` from `secret_store.py`.
pub fn resolve_keyring_account_with<F>(secret_dir: &Path, lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let explicit = EnvVarLoader::get_str_with(KEYRING_ACCOUNT_ENV, "", &lookup);
    if !explicit.is_empty() {
        return explicit;
    }

    let relocated = !EnvVarLoader::get_str_with(WORKING_DIR_ENV, "", &lookup).is_empty()
        || !EnvVarLoader::get_str_with(SECRET_DIR_ENV, "", &lookup).is_empty();
    if !relocated {
        return KEYRING_ACCOUNT.to_string();
    }

    let digest = Sha256::digest(secret_dir.to_string_lossy().as_bytes());
    let hex_prefix = &hex::encode(digest)[..16];
    format!("{KEYRING_ACCOUNT}:{hex_prefix}")
}

/// Pure version of `_should_skip_keyring()` from `secret_store.py`.
pub fn should_skip_keyring_with<F>(is_linux: bool, lookup: F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    if EnvVarLoader::get_bool_with(DISABLE_KEYRING_ENV, false, &lookup) {
        return true;
    }
    if EnvVarLoader::get_bool_with(RUNNING_IN_CONTAINER_ENV, false, &lookup) {
        return true;
    }
    if is_linux {
        let has_display = lookup("DISPLAY").is_some_and(|v| !v.is_empty());
        let has_wayland = lookup("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if !has_display && !has_wayland {
            return true;
        }
    }
    if let Some(ci) = lookup("CI") {
        if matches!(ci.to_lowercase().as_str(), "true" | "1") {
            return true;
        }
    }
    false
}

/// Determine whether the OS keyring should be skipped in the current process.
pub fn should_skip_keyring() -> bool {
    should_skip_keyring_with(cfg!(target_os = "linux"), |k| env::var(k).ok())
}

// ---------------------------------------------------------------------------
// SecretStore
// ---------------------------------------------------------------------------

/// Encrypted secret storage backed by OS keyring + `SECRET_DIR/.master_key`.
pub struct SecretStore {
    secret_dir: PathBuf,
    keyring: Arc<dyn KeyringBackend>,
    skip_keyring_override: Option<bool>,
    keyring_account_override: Option<String>,
    cached: RwLock<Option<Fernet>>,
    init_lock: Mutex<()>,
}

impl std::fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretStore")
            .field("secret_dir", &self.secret_dir)
            .finish_non_exhaustive()
    }
}

impl SecretStore {
    /// Create a [`SecretStore`] rooted at `secret_dir` with disk fallback.
    pub fn new(secret_dir: impl Into<PathBuf>) -> Self {
        Self {
            secret_dir: secret_dir.into(),
            keyring: Arc::new(NoopKeyring),
            skip_keyring_override: None,
            keyring_account_override: None,
            cached: RwLock::new(None),
            init_lock: Mutex::new(()),
        }
    }

    /// Create a [`SecretStore`] rooted at the environment-resolved `SECRET_DIR`.
    pub fn from_env() -> Self {
        let wd = resolve_working_dir();
        let sd = resolve_secret_dir(&wd);
        Self::new(sd)
    }

    /// Create a [`SecretStore`] with a custom [`KeyringBackend`].
    pub fn with_keyring(secret_dir: impl Into<PathBuf>, keyring: Arc<dyn KeyringBackend>) -> Self {
        Self {
            secret_dir: secret_dir.into(),
            keyring,
            skip_keyring_override: Some(false),
            keyring_account_override: None,
            cached: RwLock::new(None),
            init_lock: Mutex::new(()),
        }
    }

    /// Create an in-memory [`SecretStore`] pinned to a fixed 32-byte master key.
    pub fn with_master_key(raw_key: [u8; 32]) -> Self {
        Self {
            secret_dir: PathBuf::new(),
            keyring: Arc::new(NoopKeyring),
            skip_keyring_override: Some(true),
            keyring_account_override: None,
            cached: RwLock::new(Some(Fernet::new(&raw_key))),
            init_lock: Mutex::new(()),
        }
    }

    /// Override whether OS keyring access is skipped.
    pub fn with_skip_keyring(mut self, skip: bool) -> Self {
        self.skip_keyring_override = Some(skip);
        self
    }

    /// Override the OS keyring account name (useful for isolated tests).
    pub fn with_keyring_account(mut self, account: impl Into<String>) -> Self {
        self.keyring_account_override = Some(account.into());
        self
    }

    /// Return the configured `SECRET_DIR`.
    pub fn secret_dir(&self) -> &Path {
        &self.secret_dir
    }

    /// Return the path to `SECRET_DIR/.master_key`.
    pub fn master_key_file(&self) -> PathBuf {
        self.secret_dir.join(".master_key")
    }

    /// Resolve the OS keyring account name for this store.
    pub fn keyring_account(&self) -> String {
        if let Some(ref explicit) = self.keyring_account_override {
            return explicit.clone();
        }
        resolve_keyring_account_with(&self.secret_dir, |k| env::var(k).ok())
    }

    fn should_skip_keyring(&self) -> bool {
        self.skip_keyring_override
            .unwrap_or_else(should_skip_keyring)
    }

    fn try_keyring_get(&self) -> Option<String> {
        if self.should_skip_keyring() {
            return None;
        }
        let account = self.keyring_account();
        if let Some(val) = self.keyring.get_password(KEYRING_SERVICE, &account) {
            if !val.is_empty() {
                return Some(val);
            }
        }
        self.keyring
            .get_password(KEYRING_SERVICE_LEGACY, &account)
            .filter(|v| !v.is_empty())
    }

    fn try_keyring_set(&self, key_hex: &str) -> bool {
        if self.should_skip_keyring() {
            return false;
        }
        let account = self.keyring_account();
        self.keyring
            .set_password(KEYRING_SERVICE, &account, key_hex)
    }

    fn read_key_file(&self) -> Option<String> {
        let path = self.master_key_file();
        if !path.is_file() {
            return None;
        }
        let content = fs::read_to_string(&path).ok()?.trim().to_string();
        if content.len() != 64 {
            return None;
        }
        if hex::decode(&content).ok()?.len() != 32 {
            return None;
        }
        harden_key_file_permissions(&path);
        Some(content)
    }

    fn write_key_file(&self, key_hex: &str) -> Result<()> {
        let path = self.master_key_file();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                set_dir_mode_0700(parent);
            }
        }
        fs::write(&path, key_hex)?;
        set_file_mode_0600(&path);
        Ok(())
    }

    fn generate_master_key_hex() -> String {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        hex::encode(raw)
    }

    fn get_fernet(&self) -> Result<Fernet> {
        if let Ok(guard) = self.cached.read() {
            if let Some(ref fernet) = *guard {
                return Ok(fernet.clone());
            }
        }

        let _lock = self
            .init_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Ok(guard) = self.cached.read() {
            if let Some(ref fernet) = *guard {
                return Ok(fernet.clone());
            }
        }

        let mut key_hex = self.try_keyring_get().and_then(|v| {
            let trimmed = v.trim().to_string();
            if trimmed.len() == 64 && hex::decode(&trimmed).is_ok() {
                Some(trimmed)
            } else {
                None
            }
        });

        if key_hex.is_none() {
            if let Some(disk_hex) = self.read_key_file() {
                let _ = self.try_keyring_set(&disk_hex);
                key_hex = Some(disk_hex);
            }
        }

        let key_hex = match key_hex {
            Some(existing) => existing,
            None => {
                let fresh = Self::generate_master_key_hex();
                let _ = self.try_keyring_set(&fresh);
                self.write_key_file(&fresh)?;
                fresh
            }
        };

        let raw_vec = hex::decode(&key_hex)
            .map_err(|e| QwenPawError::Config(format!("Invalid master key hex: {e}")))?;
        let raw: [u8; 32] = raw_vec
            .try_into()
            .map_err(|_| QwenPawError::Config("Master key must be 32 bytes".to_string()))?;
        let fernet = Fernet::new(&raw);

        if let Ok(mut guard) = self.cached.write() {
            *guard = Some(fernet.clone());
        }
        Ok(fernet)
    }

    /// Encrypt `plaintext` and return `ENC:<fernet-token>`.
    ///
    /// Empty strings are returned unchanged, matching `secret_store.py`.
    pub fn encrypt(&self, plaintext: &str) -> String {
        if plaintext.is_empty() {
            return String::new();
        }
        match self.get_fernet() {
            Ok(fernet) => format!("{ENC_PREFIX}{}", fernet.encrypt(plaintext.as_bytes())),
            Err(_) => plaintext.to_string(),
        }
    }

    /// Encrypt `plaintext` returning a `Result` on master-key initialization errors.
    pub fn try_encrypt(&self, plaintext: &str) -> Result<String> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        let fernet = self.get_fernet()?;
        Ok(format!(
            "{ENC_PREFIX}{}",
            fernet.encrypt(plaintext.as_bytes())
        ))
    }

    /// Decrypt `value` if it carries the `ENC:` prefix; pass through otherwise.
    ///
    /// Returns `value` unchanged when decryption fails (master key changed or
    /// corrupted data), matching `secret_store.py`.
    pub fn decrypt(&self, value: &str) -> String {
        self.try_decrypt(value)
            .unwrap_or_else(|_| value.to_string())
    }

    /// Decrypt `value` if it carries the `ENC:` prefix, surfacing decryption errors.
    pub fn try_decrypt(&self, value: &str) -> Result<String> {
        let Some(token) = value.strip_prefix(ENC_PREFIX) else {
            return Ok(value.to_string());
        };
        let fernet = self.get_fernet()?;
        let bytes = fernet.decrypt(token)?;
        String::from_utf8(bytes)
            .map_err(|e| QwenPawError::Auth(format!("Decrypted secret is not valid UTF-8: {e}")))
    }

    /// Return `true` when `value` carries the `ENC:` prefix.
    pub fn is_encrypted(value: &str) -> bool {
        is_encrypted(value)
    }

    /// Invalidate the in-process master-key cache and re-sync the OS keyring
    /// from `SECRET_DIR/.master_key`.
    pub fn reload_master_key_from_disk(&self) {
        let _lock = self
            .init_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Ok(mut guard) = self.cached.write() {
            *guard = None;
        }
        if let Some(key_hex) = self.read_key_file() {
            let _ = self.try_keyring_set(&key_hex);
        }
    }

    /// Return a copy of a JSON object with string fields in `secret_fields` encrypted.
    pub fn encrypt_json_fields(&self, data: &Value, secret_fields: &[&str]) -> Value {
        let Some(obj) = data.as_object() else {
            return data.clone();
        };
        Value::Object(self.encrypt_map_fields(obj, secret_fields))
    }

    /// Return a copy of a JSON object with string fields in `secret_fields` decrypted.
    pub fn decrypt_json_fields(&self, data: &Value, secret_fields: &[&str]) -> Value {
        let Some(obj) = data.as_object() else {
            return data.clone();
        };
        Value::Object(self.decrypt_map_fields(obj, secret_fields))
    }

    /// Return a copy of a JSON map with non-empty, unencrypted string values in
    /// `secret_fields` encrypted.
    pub fn encrypt_map_fields(
        &self,
        data: &Map<String, Value>,
        secret_fields: &[&str],
    ) -> Map<String, Value> {
        let mut out = data.clone();
        for &field in secret_fields {
            if let Some(Value::String(val)) = out.get(field) {
                if !val.is_empty() && !is_encrypted(val) {
                    let encrypted = self.encrypt(val);
                    out.insert(field.to_string(), Value::String(encrypted));
                }
            }
        }
        out
    }

    /// Return a copy of a JSON map with non-empty string values in
    /// `secret_fields` decrypted.
    pub fn decrypt_map_fields(
        &self,
        data: &Map<String, Value>,
        secret_fields: &[&str],
    ) -> Map<String, Value> {
        let mut out = data.clone();
        for &field in secret_fields {
            if let Some(Value::String(val)) = out.get(field) {
                if !val.is_empty() {
                    let decrypted = self.decrypt(val);
                    out.insert(field.to_string(), Value::String(decrypted));
                }
            }
        }
        out
    }

    /// Encrypt string entries in a `BTreeMap<String, Value>` for `secret_fields`.
    pub fn encrypt_btree_fields(
        &self,
        data: &BTreeMap<String, Value>,
        secret_fields: &[&str],
    ) -> BTreeMap<String, Value> {
        let mut out = data.clone();
        for &field in secret_fields {
            if let Some(Value::String(val)) = out.get(field) {
                if !val.is_empty() && !is_encrypted(val) {
                    let encrypted = self.encrypt(val);
                    out.insert(field.to_string(), Value::String(encrypted));
                }
            }
        }
        out
    }

    /// Decrypt string entries in a `BTreeMap<String, Value>` for `secret_fields`.
    pub fn decrypt_btree_fields(
        &self,
        data: &BTreeMap<String, Value>,
        secret_fields: &[&str],
    ) -> BTreeMap<String, Value> {
        let mut out = data.clone();
        for &field in secret_fields {
            if let Some(Value::String(val)) = out.get(field) {
                if !val.is_empty() {
                    let decrypted = self.decrypt(val);
                    out.insert(field.to_string(), Value::String(decrypted));
                }
            }
        }
        out
    }

    /// Mask a secret value for Console display.
    pub fn mask_secret_value(value: &str) -> String {
        mask_secret_value(value)
    }

    /// Restore the existing secret when `incoming` equals its masked display.
    pub fn restore_masked_secret_value(incoming: &str, existing: &str) -> String {
        restore_masked_secret_value(incoming, existing)
    }
}

// ---------------------------------------------------------------------------
// Module-level functions matching secret_store.py
// ---------------------------------------------------------------------------

/// Return `true` when `value` starts with `"ENC:"`.
pub fn is_encrypted(value: &str) -> bool {
    !value.is_empty() && value.starts_with(ENC_PREFIX)
}

/// Mask a secret value for Console display.
///
/// Exact port of `secret_store.py::mask_secret_value`.
pub fn mask_secret_value(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = value.chars().collect();
    let length = chars.len();
    if length <= 8 {
        return "*".repeat(length);
    }
    if length <= 12 {
        let stars = "*".repeat((length - 2).max(4));
        return format!("{}{stars}{}", chars[0], chars[length - 1]);
    }
    let prefix_len = if length > 2 && chars[2] == '-' { 3 } else { 2 };
    let prefix: String = chars[..prefix_len].iter().collect();
    let suffix_len = if length >= 16 { 4 } else { 2 };
    let suffix: String = chars[length - suffix_len..].iter().collect();
    let masked_len = length.saturating_sub(prefix_len + suffix_len).max(4);
    format!("{prefix}{}{suffix}", "*".repeat(masked_len))
}

/// Return `existing` when `incoming` equals `mask_secret_value(existing)`.
pub fn restore_masked_secret_value(incoming: &str, existing: &str) -> String {
    if !existing.is_empty() && incoming == mask_secret_value(existing) {
        existing.to_string()
    } else {
        incoming.to_string()
    }
}

/// Process-wide default [`SecretStore`] backed by `SECRET_DIR`.
pub fn default_secret_store() -> &'static SecretStore {
    static STORE: OnceLock<SecretStore> = OnceLock::new();
    STORE.get_or_init(SecretStore::from_env)
}

/// Encrypt `plaintext` using the default process-wide [`SecretStore`].
pub fn encrypt(plaintext: &str) -> String {
    default_secret_store().encrypt(plaintext)
}

/// Decrypt `value` using the default process-wide [`SecretStore`].
pub fn decrypt(value: &str) -> String {
    default_secret_store().decrypt(value)
}

/// Encrypt selected JSON fields using the default process-wide [`SecretStore`].
pub fn encrypt_json_fields(data: &Value, secret_fields: &[&str]) -> Value {
    default_secret_store().encrypt_json_fields(data, secret_fields)
}

/// Decrypt selected JSON fields using the default process-wide [`SecretStore`].
pub fn decrypt_json_fields(data: &Value, secret_fields: &[&str]) -> Value {
    default_secret_store().decrypt_json_fields(data, secret_fields)
}

/// Reload the master key from disk on the default process-wide [`SecretStore`].
pub fn reload_master_key_from_disk() {
    default_secret_store().reload_master_key_from_disk();
}

// ---------------------------------------------------------------------------
// Safe file permission helpers (Unix)
// ---------------------------------------------------------------------------

#[cfg(unix)]
pub(crate) fn set_file_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub(crate) fn set_file_mode_0600(_path: &Path) {}

#[cfg(unix)]
pub(crate) fn set_dir_mode_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
pub(crate) fn set_dir_mode_0700(_path: &Path) {}

#[cfg(unix)]
fn harden_key_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            let corrected = mode & 0o600;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(corrected));
        }
    }
}

#[cfg(not(unix))]
fn harden_key_file_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fernet_matches_python_wire_vector_byte_for_byte() {
        // Generated via Python cryptography.fernet.Fernet:
        // raw_key = bytes.fromhex("0123456789abcdef" * 4)
        // iv = bytes.fromhex("00112233445566778899aabbccddeeff")
        // f._encrypt_from_parts(b"hello qwenpaw!", 1700000000, iv)
        let raw_key: [u8; 32] =
            hex::decode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .unwrap()
                .try_into()
                .unwrap();
        let iv: [u8; 16] = hex::decode("00112233445566778899aabbccddeeff")
            .unwrap()
            .try_into()
            .unwrap();
        let fernet = Fernet::new(&raw_key);
        assert_eq!(
            fernet.to_base64_key(),
            "ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="
        );

        let expected_token = "gAAAAABlU_EAABEiM0RVZneImaq7zN3u_w49odfV56A7wOWCBSJBfScYUvceq3tMaX6sWPAVcC40GoMjxuC6Hw6PipcU-veuKQ==";
        let actual_token = fernet.encrypt_at_time_with_iv(b"hello qwenpaw!", 1700000000, iv);
        assert_eq!(actual_token, expected_token);

        let decrypted = fernet.decrypt(expected_token).unwrap();
        assert_eq!(decrypted, b"hello qwenpaw!");
        assert_eq!(
            fernet.extract_timestamp(expected_token).unwrap(),
            1700000000
        );

        // Also decrypt a second real Python token with random IV.
        let py_token = "gAAAAABlU_EAEfkTm23ZhEi7UkjNOUDF2iBIvYvs0gPY_NOFshGpXXcnBvSlshwgAQP5EwisAVZmR5m4U4MmmAVcoy1O04Pfgr45QwBnCsF7av2QtD7HM8Y=";
        let py_plain = fernet.decrypt(py_token).unwrap();
        assert_eq!(py_plain, b"sk-secret-value-12345");
    }

    #[test]
    fn fernet_rejects_tampered_and_expired_tokens() {
        let raw_key = [7u8; 32];
        let fernet = Fernet::new(&raw_key);
        let tok = fernet.encrypt_at_time_with_iv(b"secret", 1000, [1u8; 16]);
        assert!(fernet.decrypt_with_ttl(&tok, Some(60), Some(1050)).is_ok());
        assert!(fernet.decrypt_with_ttl(&tok, Some(60), Some(1061)).is_err());

        // Flip last character to tamper HMAC
        let mut tampered = tok.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(fernet.decrypt(&tampered).is_err());

        // Wrong key fails
        let other = Fernet::new(&[9u8; 32]);
        assert!(other.decrypt(&tok).is_err());
    }

    #[test]
    fn secret_store_disk_fallback_permissions_and_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SecretStore::new(tmp.path()).with_skip_keyring(true);

        assert_eq!(store.encrypt(""), "");
        let enc = store.encrypt("my-api-key");
        assert!(is_encrypted(&enc));
        assert_eq!(store.decrypt(&enc), "my-api-key");
        assert_eq!(store.decrypt("plaintext-legacy"), "plaintext-legacy");

        // Key file created with 0o600 permissions
        let key_path = store.master_key_file();
        assert!(key_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            // Make overly permissive and verify reload hardens it back
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Replace key on disk and reload
        let new_key_hex = "a".repeat(64);
        fs::write(&key_path, &new_key_hex).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        store.reload_master_key_from_disk();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Old ciphertext now degrades gracefully to returning raw ciphertext
        assert_eq!(store.decrypt(&enc), enc);
        // New encryption succeeds with restored key
        let enc2 = store.encrypt("after-restore");
        assert_eq!(store.decrypt(&enc2), "after-restore");
    }

    #[test]
    fn secret_store_keyring_and_legacy_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let kr = Arc::new(InMemoryKeyring::new());
        let legacy_key = "b".repeat(64);
        kr.insert(KEYRING_SERVICE_LEGACY, "master_key", &legacy_key);

        let store =
            SecretStore::with_keyring(tmp.path(), kr.clone()).with_keyring_account("master_key");
        let enc = store.encrypt("via-legacy-keyring");
        assert!(is_encrypted(&enc));

        // Verify exact match with direct Fernet using legacy key
        let raw: [u8; 32] = hex::decode(&legacy_key).unwrap().try_into().unwrap();
        let direct = Fernet::new(&raw);
        assert_eq!(
            direct
                .decrypt(enc.strip_prefix(ENC_PREFIX).unwrap())
                .unwrap(),
            b"via-legacy-keyring"
        );
    }

    #[test]
    fn keyring_account_resolution_rules() {
        let sd = Path::new("/tmp/custom.secret");
        assert_eq!(resolve_keyring_account_with(sd, |_| None), "master_key");
        assert_eq!(
            resolve_keyring_account_with(sd, |k| {
                (k == KEYRING_ACCOUNT_ENV).then(|| "ci-profile".to_string())
            }),
            "ci-profile"
        );
        let relocated = resolve_keyring_account_with(sd, |k| {
            (k == WORKING_DIR_ENV).then(|| "/tmp/custom".to_string())
        });
        assert!(relocated.starts_with("master_key:"));
        assert_eq!(relocated.len(), "master_key:".len() + 16);
    }

    #[test]
    fn json_field_encryption_and_masking() {
        let store = SecretStore::with_master_key([3u8; 32]);
        let input = json!({
            "api_key": "sk-1234567890abcdef",
            "name": "openai",
            "empty": ""
        });
        let encrypted = store.encrypt_json_fields(&input, PROVIDER_SECRET_FIELDS);
        assert!(is_encrypted(encrypted["api_key"].as_str().unwrap()));
        assert_eq!(encrypted["name"], "openai");

        // Idempotent re-encryption does not double-encrypt
        let encrypted_twice = store.encrypt_json_fields(&encrypted, PROVIDER_SECRET_FIELDS);
        assert_eq!(encrypted_twice["api_key"], encrypted["api_key"]);

        let decrypted = store.decrypt_json_fields(&encrypted, PROVIDER_SECRET_FIELDS);
        assert_eq!(decrypted["api_key"], "sk-1234567890abcdef");

        // Masking parity
        assert_eq!(mask_secret_value(""), "");
        assert_eq!(mask_secret_value("short"), "*****");
        assert_eq!(mask_secret_value("12345678"), "********");
        assert_eq!(mask_secret_value("1234567890"), "1********0");
        assert_eq!(
            mask_secret_value("sk-1234567890abcdef"),
            "sk-************cdef"
        );
        assert_eq!(mask_secret_value("ab1234567890cdef"), "ab**********cdef");
        assert_eq!(
            restore_masked_secret_value("sk-************cdef", "sk-1234567890abcdef"),
            "sk-1234567890abcdef"
        );
        assert_eq!(
            restore_masked_secret_value("sk-newkey9999999999", "sk-1234567890abcdef"),
            "sk-newkey9999999999"
        );
    }
}
