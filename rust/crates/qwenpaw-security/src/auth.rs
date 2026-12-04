//! Authentication module: password hashing, 2-part HMAC-SHA256 tokens,
//! revocation persistence, trusted-proxy IP resolution, and runtime boundary
//! token verification.
//!
//! Wire-compatible with `src/qwenpaw/app/auth.py`:
//! - Token format: `<urlsafe_b64(json_payload)>.<hex_hmac_sha256(jwt_secret, payload_b64)>`
//!   (EXACTLY 2 dot-separated parts — NOT a 3-part RFC 7519 JWT!)
//! - Payload JSON: `{"sub": username, "exp": i64, "iat": i64, "jti": hex32}`
//! - Password hash: `hex(sha256((salt + password).as_bytes()))` with constant-time compare
//! - Persistence: `SECRET_DIR/auth.json` (`0o600`, parent `0o700`) with encrypted `jwt_secret`

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use qwenpaw_types::constants::{resolve_secret_dir, resolve_working_dir, EnvVarLoader};
use qwenpaw_types::{QwenPawError, Result};
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::secret_store::{
    is_encrypted, set_dir_mode_0700, set_file_mode_0600, SecretStore, AUTH_SECRET_FIELDS,
};

type HmacSha256 = Hmac<Sha256>;

/// Environment variable toggling authentication (`true` | `1` | `yes`).
pub const AUTH_ENABLED_ENV: &str = "QWENPAW_AUTH_ENABLED";
/// Environment variable for headless auto-registration username.
pub const AUTH_USERNAME_ENV: &str = "QWENPAW_AUTH_USERNAME";
/// Environment variable for headless auto-registration password.
pub const AUTH_PASSWORD_ENV: &str = "QWENPAW_AUTH_PASSWORD";
/// Environment variable holding the managed-runtime internal boundary token.
pub const RUNTIME_TOKEN_ENV: &str = "QWENPAW_RUNTIME_INTERNAL_TOKEN";
/// HTTP header carrying the managed-runtime internal boundary token (lowercase).
pub const RUNTIME_TOKEN_HEADER: &str = "x-qwenpaw-runtime-token";

/// Default token validity: 7 days.
pub const TOKEN_EXPIRY_SECONDS: i64 = 7 * 24 * 3600;
/// Maximum token validity: 100 years (used for permanent tokens).
pub const TOKEN_EXPIRY_MAX: i64 = 100 * 365 * 24 * 3600;

/// Exact paths exempt from Bearer authentication.
pub const PUBLIC_PATHS: &[&str] = &[
    "/api/auth/login",
    "/api/auth/status",
    "/api/auth/register",
    "/api/runtime/shutdown",
    "/api/runtime/connect",
    "/api/runtime/clients",
    "/api/version",
    "/api/settings/language",
    "/api/settings/upload-limit",
    "/api/frontend_plugin",
];

/// Path prefixes exempt from Bearer authentication.
pub const PUBLIC_PREFIXES: &[&str] = &[
    "/assets/",
    "/logo.png",
    "/qwenpaw-symbol.svg",
    "/api/frontend_plugin/",
];

const LOOPBACK_STRS: &[&str] = &["127.0.0.1", "::1"];

// ---------------------------------------------------------------------------
// Data models
// ---------------------------------------------------------------------------

/// Decoded payload claims embedded in a 2-part QwenPaw auth token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenClaims {
    pub sub: String,
    pub exp: i64,
    pub iat: i64,
    #[serde(default)]
    pub jti: String,
}

/// Persisted single-user record stored under `auth.json["user"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthUser {
    pub username: String,
    pub password_hash: String,
    pub password_salt: String,
}

/// Persisted structure of `SECRET_DIR/auth.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthFileData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<AuthUser>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jwt_secret: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_tokens: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub revoked_tokens_meta: BTreeMap<String, i64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Proxy and no-auth-host settings consulted by [`AuthService::should_skip_auth`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProxyConfig {
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub allow_no_auth_hosts: Vec<String>,
}

// ---------------------------------------------------------------------------
// Pure crypto & IP helpers
// ---------------------------------------------------------------------------

/// Generate `n_bytes` of cryptographically secure random bytes as lowercase hex.
pub fn random_token_hex(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Hash `password` with salted SHA-256 matching `auth.py::_hash_password`.
///
/// Returns `(hash_hex, salt_hex)`.
pub fn hash_password(password: &str, salt: Option<&str>) -> (String, String) {
    let salt_hex = match salt {
        Some(s) => s.to_string(),
        None => random_token_hex(16),
    };
    let mut hasher = Sha256::new();
    hasher.update(salt_hex.as_bytes());
    hasher.update(password.as_bytes());
    let hash_hex = hex::encode(hasher.finalize());
    (hash_hex, salt_hex)
}

/// Constant-time password verification matching `auth.py::verify_password`.
pub fn verify_password(password: &str, stored_hash: &str, salt: &str) -> bool {
    let (computed, _) = hash_password(password, Some(salt));
    constant_time_eq_str(&computed, stored_hash)
}

/// Constant-time string comparison via `subtle::ConstantTimeEq`.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

/// Compare runtime boundary tokens without accepting empty or non-ASCII values.
///
/// Matches `auth.py::runtime_token_matches`.
pub fn runtime_token_matches(expected: &str, supplied: &str) -> bool {
    !expected.is_empty()
        && expected.is_ascii()
        && supplied.is_ascii()
        && constant_time_eq_str(expected, supplied)
}

/// Verify a supplied `x-qwenpaw-runtime-token` header value against
/// `QWENPAW_RUNTIME_INTERNAL_TOKEN`.
///
/// Returns `true` when the env var is unset/empty (boundary inactive) or when
/// the supplied token matches in constant time.
pub fn check_runtime_internal_token(supplied: &str) -> bool {
    let expected = env::var(RUNTIME_TOKEN_ENV).unwrap_or_default();
    if expected.is_empty() {
        return true;
    }
    runtime_token_matches(&expected, supplied)
}

/// Resolve an optional expiry argument into a clamped duration in seconds.
pub fn normalize_expiry_seconds(expiry_seconds: Option<i64>) -> i64 {
    match expiry_seconds {
        None => TOKEN_EXPIRY_SECONDS,
        Some(secs) if secs <= 0 => TOKEN_EXPIRY_MAX,
        Some(secs) => secs.min(TOKEN_EXPIRY_MAX),
    }
}

/// Create a 2-part HMAC-SHA256 token using an explicit secret, timestamp, and jti.
///
/// Format: `<urlsafe_b64(json_payload)>.<hex_hmac_sha256(secret, payload_b64)>`
pub fn create_token_with_parts(
    username: &str,
    secret: &str,
    now_secs: i64,
    expiry_seconds: Option<i64>,
    jti: &str,
) -> Result<String> {
    let expiry = normalize_expiry_seconds(expiry_seconds);
    let claims = TokenClaims {
        sub: username.to_string(),
        exp: now_secs.saturating_add(expiry),
        iat: now_secs,
        jti: jti.to_string(),
    };
    let payload_json = serde_json::to_string(&claims)?;
    let payload_b64 = URL_SAFE.encode(payload_json.as_bytes());
    let sig = sign_payload_b64(secret, &payload_b64);
    Ok(format!("{payload_b64}.{sig}"))
}

/// Verify a 2-part token signature, decode claims, and check expiration.
pub fn verify_token_with_secret(token: &str, secret: &str, now_secs: i64) -> Option<TokenClaims> {
    let (payload_b64, sig) = token.split_once('.')?;
    let expected_sig = sign_payload_b64(secret, payload_b64);
    if !constant_time_eq_str(sig, &expected_sig) {
        return None;
    }
    let claims = decode_token_claims_unverified(token)?;
    if claims.exp < now_secs {
        return None;
    }
    Some(claims)
}

/// Decode the JSON payload from a 2-part token without checking its signature.
pub fn decode_token_claims_unverified(token: &str) -> Option<TokenClaims> {
    let (payload_b64, _) = token.split_once('.')?;
    let raw = URL_SAFE
        .decode(payload_b64.as_bytes())
        .or_else(|_| URL_SAFE_NO_PAD.decode(payload_b64.as_bytes()))
        .ok()?;
    serde_json::from_slice::<TokenClaims>(&raw).ok()
}

fn sign_payload_b64(secret: &str, payload_b64: &str) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts keys of any size");
    mac.update(payload_b64.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn now_unix_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Strip brackets, port, and IPv6 zone-id and validate an IP address.
///
/// Matches `auth.py::_normalize_ip`.
pub fn normalize_ip(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    static RE_BRACKETED: OnceLock<Regex> = OnceLock::new();
    static RE_V4_PORT: OnceLock<Regex> = OnceLock::new();
    let bracketed =
        RE_BRACKETED.get_or_init(|| Regex::new(r"^\[([^\]]+)\](?::\d+)?$").expect("valid regex"));
    let v4_port = RE_V4_PORT
        .get_or_init(|| Regex::new(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+$").expect("valid regex"));

    let mut s = raw.trim();
    if let Some(caps) = bracketed.captures(s).or_else(|| v4_port.captures(s)) {
        if let Some(m) = caps.get(1) {
            s = m.as_str();
        }
    }
    if let Some((ip_part, _zone)) = s.split_once('%') {
        s = ip_part;
    }
    IpAddr::from_str(s).ok().map(|ip| ip.to_string())
}

/// Parse CIDR or bare IP strings into `IpNet` objects (`strict=False` semantics).
pub fn parse_networks(entries: &[String]) -> Vec<IpNet> {
    let mut nets = Vec::new();
    for entry in entries {
        let trimmed = entry.trim();
        if let Ok(net) = IpNet::from_str(trimmed) {
            nets.push(net.trunc());
        } else if let Ok(addr) = IpAddr::from_str(trimmed) {
            nets.push(IpNet::from(addr));
        }
    }
    nets
}

/// Check if a normalized IP string falls within any parsed network.
pub fn ip_in_networks(ip_str: &str, networks: &[IpNet]) -> bool {
    let Ok(addr) = IpAddr::from_str(ip_str) else {
        return false;
    };
    networks.iter().any(|net| match (addr, net) {
        (IpAddr::V4(v4), IpNet::V4(n4)) => n4.contains(&v4),
        (IpAddr::V6(v6), IpNet::V6(n6)) => n6.contains(&v6),
        _ => false,
    })
}

/// Return whether an address is `localhost` or a loopback IP (`127.0.0.1` / `::1`).
pub fn is_loopback_ip(value: &str) -> bool {
    if value == "localhost" {
        return true;
    }
    normalize_ip(value)
        .as_deref()
        .is_some_and(|ip| LOOPBACK_STRS.contains(&ip))
}

/// Return whether `direct_peer` belongs to `trusted_proxies`.
pub fn is_trusted_proxy(direct_peer: &str, trusted_proxies: &[String]) -> bool {
    let networks = parse_networks(trusted_proxies);
    if networks.is_empty() {
        return false;
    }
    let norm = normalize_ip(direct_peer).unwrap_or_else(|| direct_peer.to_string());
    ip_in_networks(&norm, &networks)
}

/// Resolve the real client IP honoring `X-Forwarded-For` (right-to-left) and
/// `X-Real-IP` only when `direct_peer` is inside `trusted_proxies`.
pub fn resolve_client_ip(
    direct_peer: &str,
    x_forwarded_for: Option<&str>,
    x_real_ip: Option<&str>,
    trusted_proxies: &[String],
) -> String {
    let direct_ip = normalize_ip(direct_peer).unwrap_or_else(|| direct_peer.to_string());
    let networks = parse_networks(trusted_proxies);
    if networks.is_empty() || !ip_in_networks(&direct_ip, &networks) {
        return direct_ip;
    }

    if let Some(xff) = x_forwarded_for {
        if !xff.is_empty() {
            for token in xff.split(',').rev() {
                let Some(norm) = normalize_ip(token) else {
                    break;
                };
                if !ip_in_networks(&norm, &networks) {
                    return norm;
                }
            }
        }
    }

    if let Some(real_ip) = x_real_ip.and_then(normalize_ip) {
        return real_ip;
    }
    direct_ip
}

/// Extract a Bearer token from the `Authorization` header or `?token=` query parameter.
pub fn extract_token(
    authorization_header: Option<&str>,
    query_token: Option<&str>,
) -> Option<String> {
    if let Some(auth) = authorization_header {
        if let Some(bearer) = auth.strip_prefix("Bearer ") {
            return Some(bearer.to_string());
        }
    }
    query_token.filter(|t| !t.is_empty()).map(str::to_string)
}

// ---------------------------------------------------------------------------
// AuthService
// ---------------------------------------------------------------------------

enum AuthLoadState {
    Loaded(AuthFileData),
    LoadError,
}

/// Stateful authentication service backed by `SECRET_DIR/auth.json` and [`SecretStore`].
pub struct AuthService {
    secret_dir: PathBuf,
    secret_store: Arc<SecretStore>,
    enabled_override: Option<bool>,
    proxy_config: AuthProxyConfig,
}

impl std::fmt::Debug for AuthService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthService")
            .field("secret_dir", &self.secret_dir)
            .field("enabled_override", &self.enabled_override)
            .finish_non_exhaustive()
    }
}

impl AuthService {
    /// Create an [`AuthService`] storing `auth.json` inside `secret_dir`.
    pub fn new(secret_dir: impl Into<PathBuf>) -> Self {
        let dir = secret_dir.into();
        let store = Arc::new(SecretStore::new(dir.clone()));
        Self {
            secret_dir: dir,
            secret_store: store,
            enabled_override: None,
            proxy_config: AuthProxyConfig::default(),
        }
    }

    /// Create an [`AuthService`] backed by an explicit [`SecretStore`].
    pub fn with_secret_store(
        secret_dir: impl Into<PathBuf>,
        secret_store: Arc<SecretStore>,
    ) -> Self {
        Self {
            secret_dir: secret_dir.into(),
            secret_store,
            enabled_override: None,
            proxy_config: AuthProxyConfig::default(),
        }
    }

    /// Create an [`AuthService`] rooted at the environment-resolved `SECRET_DIR`.
    pub fn from_env() -> Self {
        let wd = resolve_working_dir();
        let sd = resolve_secret_dir(&wd);
        Self::new(sd)
    }

    /// Override `QWENPAW_AUTH_ENABLED` (handy in tests or explicit runtime configs).
    pub fn with_enabled_override(mut self, enabled: Option<bool>) -> Self {
        self.enabled_override = enabled;
        self
    }

    /// Configure trusted reverse proxies and `allow_no_auth_hosts`.
    pub fn with_proxy_config(mut self, config: AuthProxyConfig) -> Self {
        self.proxy_config = config;
        self
    }

    /// Return the path to `SECRET_DIR/auth.json`.
    pub fn auth_file(&self) -> PathBuf {
        self.secret_dir.join("auth.json")
    }

    /// Return whether authentication is enabled via `QWENPAW_AUTH_ENABLED`
    /// (`"true"` | `"1"` | `"yes"`, case-insensitive) or explicit override.
    pub fn is_enabled(&self) -> bool {
        if let Some(flag) = self.enabled_override {
            return flag;
        }
        let raw = EnvVarLoader::get_str(AUTH_ENABLED_ENV, "");
        matches!(raw.trim().to_lowercase().as_str(), "true" | "1" | "yes")
    }

    /// Return `true` if a user account has been registered in `auth.json`.
    pub fn has_registered_users(&self) -> bool {
        match self.load_auth_data() {
            AuthLoadState::Loaded(data) => data.user.is_some(),
            // Fail closed: treat corrupt auth file as having a registered user
            // so middleware does not silently skip authentication.
            AuthLoadState::LoadError => true,
        }
    }

    /// Verify `password` against `stored_hash` and `salt` in constant time.
    pub fn verify_password(password: &str, stored_hash: &str, salt: &str) -> bool {
        verify_password(password, stored_hash, salt)
    }

    /// Register the single user account.
    ///
    /// Returns `Ok(Some(token))` on success, or `Ok(None)` if a user is already
    /// registered.
    pub fn register(
        &self,
        username: &str,
        password: &str,
        expiry_seconds: Option<i64>,
    ) -> Result<Option<String>> {
        let mut data = match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d,
            AuthLoadState::LoadError => {
                return Err(QwenPawError::Auth(
                    "Failed to read auth data. Check auth.json for corruption.".to_string(),
                ));
            }
        };

        if data.user.is_some() {
            return Ok(None);
        }

        let (pw_hash, salt) = hash_password(password, None);
        data.user = Some(AuthUser {
            username: username.to_string(),
            password_hash: pw_hash,
            password_salt: salt,
        });
        if data.jwt_secret.is_empty() {
            data.jwt_secret = random_token_hex(32);
        }

        self.save_auth_data(&data)?;
        let token = self.create_token(username, expiry_seconds)?;
        Ok(Some(token))
    }

    /// Auto-register the single user from `QWENPAW_AUTH_USERNAME` and
    /// `QWENPAW_AUTH_PASSWORD` when auth is enabled and no user exists yet.
    pub fn auto_register_from_env(&self) -> Result<bool> {
        if !self.is_enabled() || self.has_registered_users() {
            return Ok(false);
        }
        let username = EnvVarLoader::get_str(AUTH_USERNAME_ENV, "");
        let password = EnvVarLoader::get_str(AUTH_PASSWORD_ENV, "");
        let username = username.trim();
        let password = password.trim();
        if username.is_empty() || password.is_empty() {
            return Ok(false);
        }
        Ok(self.register(username, password, None)?.is_some())
    }

    /// Authenticate `username` / `password` and issue a new 2-part token on success.
    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
        expiry_seconds: Option<i64>,
    ) -> Result<Option<String>> {
        let data = match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d,
            AuthLoadState::LoadError => return Ok(None),
        };
        let Some(user) = data.user else {
            return Ok(None);
        };
        if user.username != username {
            return Ok(None);
        }
        if !user.password_hash.is_empty()
            && !user.password_salt.is_empty()
            && verify_password(password, &user.password_hash, &user.password_salt)
        {
            return Ok(Some(self.create_token(username, expiry_seconds)?));
        }
        Ok(None)
    }

    /// Create a new 2-part HMAC-SHA256 token for `username`.
    pub fn create_token(&self, username: &str, expiry_seconds: Option<i64>) -> Result<String> {
        let secret = self.get_or_create_jwt_secret()?;
        let jti = random_token_hex(16);
        create_token_with_parts(username, &secret, now_unix_i64(), expiry_seconds, &jti)
    }

    /// Verify a 2-part token, checking signature, expiration, and revocation list.
    ///
    /// Returns the authenticated username (`sub`) if valid, or `None`.
    pub fn verify_token(&self, token: &str) -> Option<String> {
        self.verify_token_claims(token).map(|c| c.sub)
    }

    /// Verify a 2-part token and return its full decoded [`TokenClaims`].
    pub fn verify_token_claims(&self, token: &str) -> Option<TokenClaims> {
        let data = match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d,
            AuthLoadState::LoadError => return None,
        };
        if data.jwt_secret.is_empty() {
            return None;
        }
        let claims = verify_token_with_secret(token, &data.jwt_secret, now_unix_i64())?;
        if !claims.jti.is_empty()
            && (data.revoked_tokens_meta.contains_key(&claims.jti)
                || data.revoked_tokens.iter().any(|j| j == &claims.jti))
        {
            return None;
        }
        Some(claims)
    }

    /// Revoke a single token by recording its `jti` and pruning expired entries.
    pub fn revoke_token(&self, token: &str) -> Result<bool> {
        let Some(claims) = decode_token_claims_unverified(token) else {
            return Ok(false);
        };
        if claims.jti.is_empty() {
            return Ok(false);
        }
        let mut data = match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d,
            AuthLoadState::LoadError => return Ok(false),
        };
        if !data.revoked_tokens_meta.contains_key(&claims.jti) {
            data.revoked_tokens_meta
                .insert(claims.jti.clone(), claims.exp);
            data.revoked_tokens.push(claims.jti);
        }
        // Clean expired revocations
        let now = now_unix_i64();
        let mut cleaned_list = Vec::with_capacity(data.revoked_tokens.len());
        let mut cleaned_meta = BTreeMap::new();
        for jti in &data.revoked_tokens {
            let exp = data.revoked_tokens_meta.get(jti).copied().unwrap_or(0);
            if exp > now {
                cleaned_list.push(jti.clone());
                cleaned_meta.insert(jti.clone(), exp);
            }
        }
        data.revoked_tokens = cleaned_list;
        data.revoked_tokens_meta = cleaned_meta;
        self.save_auth_data(&data)?;
        Ok(true)
    }

    /// Revoke all previously issued tokens by rotating `jwt_secret` and clearing
    /// the revocation blacklist.
    pub fn revoke_all_tokens(&self) -> Result<bool> {
        let mut data = match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d,
            AuthLoadState::LoadError => return Ok(false),
        };
        data.jwt_secret = random_token_hex(32);
        data.revoked_tokens.clear();
        data.revoked_tokens_meta.clear();
        self.save_auth_data(&data)?;
        Ok(true)
    }

    /// Return the currently stored revoked `jti` identifiers (`jti -> exp`).
    pub fn revoked_jtis(&self) -> BTreeMap<String, i64> {
        match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d.revoked_tokens_meta,
            AuthLoadState::LoadError => BTreeMap::new(),
        }
    }

    /// Return the registered username, or `None` if no account exists.
    pub fn registered_username(&self) -> Result<Option<String>> {
        let data = match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d,
            AuthLoadState::LoadError => {
                return Err(QwenPawError::Auth(
                    "Failed to read auth data. Check auth.json for corruption.".to_string(),
                ));
            }
        };
        Ok(data.user.map(|u| {
            if u.username.is_empty() {
                "<unknown>".to_string()
            } else {
                u.username
            }
        }))
    }

    /// Reset the local account password and rotate `jwt_secret`.
    pub fn reset_password(&self, new_password: &str) -> Result<bool> {
        if new_password.trim().is_empty() {
            return Err(QwenPawError::Validation(
                "Password cannot be empty.".to_string(),
            ));
        }
        let mut data = match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d,
            AuthLoadState::LoadError => {
                return Err(QwenPawError::Auth(
                    "Failed to read auth data. Check auth.json for corruption.".to_string(),
                ));
            }
        };
        let Some(ref mut user) = data.user else {
            return Ok(false);
        };
        let (pw_hash, salt) = hash_password(new_password, None);
        user.password_hash = pw_hash;
        user.password_salt = salt;
        data.jwt_secret = random_token_hex(32);
        self.save_auth_data(&data)?;
        Ok(true)
    }

    /// Update the registered user's username and/or password after verifying
    /// `current_password`. Rotates `jwt_secret` when password changes.
    pub fn update_credentials(
        &self,
        current_password: &str,
        new_username: Option<&str>,
        new_password: Option<&str>,
        expiry_seconds: Option<i64>,
    ) -> Result<Option<String>> {
        let mut data = match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d,
            AuthLoadState::LoadError => return Ok(None),
        };
        let Some(ref mut user) = data.user else {
            return Ok(None);
        };
        if !verify_password(current_password, &user.password_hash, &user.password_salt) {
            return Ok(None);
        }
        if let Some(u) = new_username {
            let trimmed = u.trim();
            if !trimmed.is_empty() {
                user.username = trimmed.to_string();
            }
        }
        if let Some(pw) = new_password {
            if !pw.is_empty() {
                let (pw_hash, salt) = hash_password(pw, None);
                user.password_hash = pw_hash;
                user.password_salt = salt;
                data.jwt_secret = random_token_hex(32);
            }
        }
        let username = user.username.clone();
        self.save_auth_data(&data)?;
        let token = self.create_token(&username, expiry_seconds)?;
        Ok(Some(token))
    }

    /// Whether `username` is the registered account when auth is enabled.
    pub fn owns_default_console_chat(&self, username: &str) -> bool {
        if !self.is_enabled() {
            return false;
        }
        match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d.user.as_ref().is_some_and(|u| u.username == username),
            AuthLoadState::LoadError => false,
        }
    }

    /// Build internal Relay auth headers (`X-QwenPaw-Runtime-Token` + short-lived
    /// `Authorization: Bearer ...` when auth is enabled).
    pub fn platform_runtime_headers(&self) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        let runtime_token = EnvVarLoader::get_str(RUNTIME_TOKEN_ENV, "");
        if !runtime_token.is_empty() {
            headers.insert("X-QwenPaw-Runtime-Token".to_string(), runtime_token);
        }
        if self.is_enabled() {
            if let AuthLoadState::Loaded(data) = self.load_auth_data() {
                if let Some(user) = data.user {
                    if !user.username.is_empty() {
                        if let Ok(tok) = self.create_token(&user.username, Some(60)) {
                            headers.insert("Authorization".to_string(), format!("Bearer {tok}"));
                        }
                    }
                }
            }
        }
        headers
    }

    /// Decide whether an incoming HTTP request bypasses Bearer authentication.
    ///
    /// Exact parity with `AuthMiddleware._should_skip_auth` in `auth.py`.
    pub fn should_skip_auth(
        &self,
        method: &str,
        path: &str,
        direct_peer: &str,
        x_forwarded_for: Option<&str>,
        x_real_ip: Option<&str>,
    ) -> bool {
        if !self.is_enabled() || !self.has_registered_users() {
            return true;
        }
        if path == "/api/config/theme" && method.eq_ignore_ascii_case("GET") {
            return true;
        }
        if method.eq_ignore_ascii_case("OPTIONS")
            || PUBLIC_PATHS.contains(&path)
            || PUBLIC_PREFIXES.iter().any(|p| path.starts_with(p))
            || !path.starts_with("/api/")
        {
            return true;
        }

        let client_ip = resolve_client_ip(
            direct_peer,
            x_forwarded_for,
            x_real_ip,
            &self.proxy_config.trusted_proxies,
        );
        let norm = normalize_ip(&client_ip).unwrap_or(client_ip);
        if !self
            .proxy_config
            .allow_no_auth_hosts
            .iter()
            .any(|h| h == &norm)
        {
            return false;
        }

        // Defense-in-depth: loopback whitelist requires direct TCP peer to also be loopback.
        if LOOPBACK_STRS.contains(&norm.as_str()) {
            let peer = normalize_ip(direct_peer);
            if !peer.as_deref().is_some_and(|p| LOOPBACK_STRS.contains(&p)) {
                return false;
            }
        }
        true
    }

    /// Check a supplied runtime boundary header against `QWENPAW_RUNTIME_INTERNAL_TOKEN`.
    pub fn check_runtime_token(&self, supplied: &str) -> bool {
        check_runtime_internal_token(supplied)
    }

    // ------------------------------------------------------------------
    // Disk persistence helpers
    // ------------------------------------------------------------------

    fn get_or_create_jwt_secret(&self) -> Result<String> {
        let mut data = match self.load_auth_data() {
            AuthLoadState::Loaded(d) => d,
            AuthLoadState::LoadError => {
                return Err(QwenPawError::Auth("Failed to read auth.json".to_string()));
            }
        };
        if data.jwt_secret.is_empty() {
            data.jwt_secret = random_token_hex(32);
            self.save_auth_data(&data)?;
        }
        Ok(data.jwt_secret)
    }

    fn load_auth_data(&self) -> AuthLoadState {
        let path = self.auth_file();
        if !path.is_file() {
            return AuthLoadState::Loaded(AuthFileData::default());
        }
        let raw_text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => return AuthLoadState::LoadError,
        };
        let raw_value: Value = match serde_json::from_str(&raw_text) {
            Ok(v) => v,
            Err(_) => return AuthLoadState::LoadError,
        };
        if !raw_value.is_object() {
            return AuthLoadState::LoadError;
        }

        let needs_rewrite = AUTH_SECRET_FIELDS.iter().any(|field| {
            raw_value
                .get(*field)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty() && !is_encrypted(s))
        });

        let decrypted_value = self
            .secret_store
            .decrypt_json_fields(&raw_value, AUTH_SECRET_FIELDS);
        let data: AuthFileData = match serde_json::from_value(decrypted_value) {
            Ok(d) => d,
            Err(_) => return AuthLoadState::LoadError,
        };

        if needs_rewrite {
            let _ = self.save_auth_data(&data);
        }
        AuthLoadState::Loaded(data)
    }

    fn save_auth_data(&self, data: &AuthFileData) -> Result<()> {
        let path = self.auth_file();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                set_dir_mode_0700(parent);
            }
        }
        let raw_val = serde_json::to_value(data)?;
        let encrypted_val = self
            .secret_store
            .encrypt_json_fields(&raw_val, AUTH_SECRET_FIELDS);
        let serialized = serde_json::to_string_pretty(&encrypted_val)?;
        fs::write(&path, serialized)?;
        set_file_mode_0600(&path);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_wire_compatibility_for_token_and_password_hash() {
        // Vectors generated directly from src/qwenpaw/app/auth.py
        let secret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let py_token = "eyJzdWIiOiAiYWRtaW4iLCAiZXhwIjogNDEwMjQ0NDgwMCwgImlhdCI6IDE3MDAwMDAwMDAsICJqdGkiOiAiYWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODkifQ==.d0e85d0552b13718dd0004a5a63e054e6630fddd23f2cd2f1f5b8f5c1b95f3b7";
        let claims = verify_token_with_secret(py_token, secret, 1700000001).unwrap();
        assert_eq!(claims.sub, "admin");
        assert_eq!(claims.exp, 4102444800);
        assert_eq!(claims.iat, 1700000000);
        assert_eq!(claims.jti, "abcdef0123456789abcdef0123456789");

        // Expired check
        assert!(verify_token_with_secret(py_token, secret, 4102444801).is_none());

        // Password hash vector from Python
        let salt = "0123456789abcdef0123456789abcdef";
        let expected_hash = "7bb6dbec620c32e1e150d851a154898e064e173890124b4e46f33427bb1c5d29";
        let (computed, _) = hash_password("s3cr3t!", Some(salt));
        assert_eq!(computed, expected_hash);
        assert!(verify_password("s3cr3t!", expected_hash, salt));
        assert!(!verify_password("wrong", expected_hash, salt));
    }

    #[test]
    fn auth_service_register_login_revoke_and_rotate() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(SecretStore::new(tmp.path()).with_skip_keyring(true));
        let svc =
            AuthService::with_secret_store(tmp.path(), store).with_enabled_override(Some(true));

        assert!(!svc.has_registered_users());
        let token1 = svc.register("alice", "pass1234", None).unwrap().unwrap();
        // Exact 2-part format
        assert_eq!(token1.split('.').count(), 2);
        assert!(svc.has_registered_users());
        // Single-user registration rejects second user
        assert!(svc.register("bob", "pass5678", None).unwrap().is_none());

        // auth.json has encrypted jwt_secret and 0o600 permissions
        let raw_json: Value =
            serde_json::from_str(&fs::read_to_string(svc.auth_file()).unwrap()).unwrap();
        assert!(is_encrypted(raw_json["jwt_secret"].as_str().unwrap()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(svc.auth_file()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Verify token and authentication
        assert_eq!(svc.verify_token(&token1).as_deref(), Some("alice"));
        let token2 = svc
            .authenticate("alice", "pass1234", Some(3600))
            .unwrap()
            .unwrap();
        assert_eq!(svc.verify_token(&token2).as_deref(), Some("alice"));
        assert!(svc.authenticate("alice", "wrong", None).unwrap().is_none());

        // Single-token revocation
        assert!(svc.revoke_token(&token1).unwrap());
        assert!(svc.verify_token(&token1).is_none());
        assert_eq!(svc.verify_token(&token2).as_deref(), Some("alice"));
        assert_eq!(svc.revoked_jtis().len(), 1);

        // Revoke all rotates jwt_secret and clears blacklist
        assert!(svc.revoke_all_tokens().unwrap());
        assert!(svc.verify_token(&token2).is_none());
        assert!(svc.revoked_jtis().is_empty());

        // Fresh token works after rotation
        let token3 = svc.create_token("alice", Some(-1)).unwrap();
        let claims3 = svc.verify_token_claims(&token3).unwrap();
        assert!(claims3.exp - claims3.iat == TOKEN_EXPIRY_MAX);
    }

    #[test]
    fn should_skip_auth_and_trusted_proxy_ip_resolution() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(SecretStore::new(tmp.path()).with_skip_keyring(true));
        let svc = AuthService::with_secret_store(tmp.path(), store)
            .with_enabled_override(Some(true))
            .with_proxy_config(AuthProxyConfig {
                trusted_proxies: vec!["10.0.0.0/8".to_string()],
                allow_no_auth_hosts: vec!["127.0.0.1".to_string(), "192.168.1.50".to_string()],
            });
        svc.register("admin", "pw", None).unwrap();

        // Public endpoints & non-API routes skip auth
        assert!(svc.should_skip_auth("POST", "/api/auth/login", "203.0.113.1", None, None));
        assert!(svc.should_skip_auth("GET", "/api/config/theme", "203.0.113.1", None, None));
        assert!(!svc.should_skip_auth("PUT", "/api/config/theme", "203.0.113.1", None, None));
        assert!(svc.should_skip_auth("GET", "/assets/app.js", "203.0.113.1", None, None));
        assert!(svc.should_skip_auth("GET", "/", "203.0.113.1", None, None));

        // Direct loopback allowed
        assert!(svc.should_skip_auth("GET", "/api/chats", "127.0.0.1", None, None));
        // Spoofed XFF loopback from trusted proxy is BLOCKED by defense-in-depth
        assert!(!svc.should_skip_auth("GET", "/api/chats", "10.1.2.3", Some("127.0.0.1"), None));
        // Non-loopback allowlisted host via trusted proxy is ALLOWED
        assert!(svc.should_skip_auth(
            "GET",
            "/api/chats",
            "10.1.2.3",
            Some("192.168.1.50, 10.9.9.9"),
            None
        ));
        // Untrusted peer spoofing XFF is ignored
        assert!(!svc.should_skip_auth(
            "GET",
            "/api/chats",
            "203.0.113.9",
            Some("192.168.1.50"),
            None
        ));

        // Runtime token matches
        assert!(runtime_token_matches("abc12345", "abc12345"));
        assert!(!runtime_token_matches("", ""));
        assert!(!runtime_token_matches("abc12345", "abc12346"));
        assert!(!runtime_token_matches("abc12345", "abc12345\u{00e9}"));
    }

    #[test]
    fn corrupt_auth_json_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("auth.json"), "{not valid json").unwrap();
        let store = Arc::new(SecretStore::new(tmp.path()).with_skip_keyring(true));
        let svc =
            AuthService::with_secret_store(tmp.path(), store).with_enabled_override(Some(true));
        assert!(svc.has_registered_users());
        assert!(!svc.should_skip_auth("GET", "/api/chats", "203.0.113.1", None, None));
        assert!(svc.verify_token("abc.def").is_none());
    }
}
