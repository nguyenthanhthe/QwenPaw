//! Hub control-plane service backed by SQLite (`control.db`).
//!
//! Manages users, tenants, runtimes, credentials, settings, container images,
//! PawApps, overview metrics, and audit logs, mirroring `src/qwenpaw/hub/`.

#![forbid(unsafe_code)]

use chrono::Utc;
use qwenpaw_types::{QwenPawError, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

pub const HUB_SCHEMA_GENERATION: &str = "hub-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeState {
    #[default]
    Created,
    Starting,
    Running,
    Stopped,
    Failed,
}

impl RuntimeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "starting" => Self::Starting,
            "running" => Self::Running,
            "stopped" => Self::Stopped,
            "failed" => Self::Failed,
            _ => Self::Created,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeStartPolicy {
    #[default]
    OwnerAllowed,
    AdminOnly,
}

impl RuntimeStartPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OwnerAllowed => "owner_allowed",
            Self::AdminOnly => "admin_only",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "admin_only" => Self::AdminOnly,
            _ => Self::OwnerAllowed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubUser {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub tenant_id: String,
    pub disabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HubRuntime {
    pub runtime_id: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    pub provisioner: String,
    pub host: String,
    pub port: u16,
    pub state: RuntimeState,
    pub desired_state: RuntimeState,
    pub start_policy: RuntimeStartPolicy,
    pub runtime_type: String,
    pub working_dir: String,
    pub secret_dir: String,
    pub backup_dir: String,
    pub log_file: String,
    pub pid: Option<u32>,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
    pub observed_at: String,
    pub last_error: Option<String>,
    pub metadata: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HubSettings {
    pub registration_mode: String,
    pub registration_default_role: String,
    pub timezone: String,
    pub member_token_limit: Option<u64>,
    pub default_provisioner: String,
    #[serde(default)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for HubSettings {
    fn default() -> Self {
        Self {
            registration_mode: "closed".to_string(),
            registration_default_role: "user".to_string(),
            timezone: "UTC".to_string(),
            member_token_limit: None,
            default_provisioner: "local".to_string(),
            extra: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubImageRecord {
    pub id: String,
    pub tag: String,
    pub description: String,
    pub default_image: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HubPawAppRecord {
    pub app_id: String,
    pub name: String,
    pub tenant_id: String,
    pub runtime_id: Option<String>,
    pub public: bool,
    pub enabled: bool,
    pub metadata: BTreeMap<String, Value>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialRecord {
    pub credential_id: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    pub kind: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub revoked: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HubAuditEntry {
    pub id: i64,
    pub actor_user_id: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub details: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubOverview {
    pub total_users: usize,
    pub active_users: usize,
    pub total_runtimes: usize,
    pub running_runtimes: usize,
    pub total_credentials: usize,
    pub total_pawapps: usize,
    pub total_audit_entries: usize,
}

const HUB_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS hub_schema (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_tenants (
    tenant_id TEXT PRIMARY KEY,
    tenant_type TEXT NOT NULL DEFAULT 'external',
    display_name TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    tenant_id TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    deleted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runtimes (
    runtime_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    provisioner TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    state TEXT NOT NULL,
    desired_state TEXT NOT NULL,
    start_policy TEXT NOT NULL,
    runtime_type TEXT NOT NULL DEFAULT 'qwenpaw',
    working_dir TEXT NOT NULL,
    secret_dir TEXT NOT NULL,
    backup_dir TEXT NOT NULL,
    log_file TEXT NOT NULL,
    pid INTEGER,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    last_error TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS tenant_credentials (
    credential_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL DEFAULT '[]',
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS hub_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_images (
    id TEXT PRIMARY KEY,
    tag TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    default_image INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_pawapps (
    app_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    runtime_id TEXT,
    public INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
"#;

fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn map_sql_err(err: rusqlite::Error) -> QwenPawError {
    QwenPawError::Storage(format!("Hub SQLite error: {err}"))
}

/// SQLite-backed Hub control plane service.
pub struct HubControlService {
    db_path: Option<PathBuf>,
    conn: Mutex<Connection>,
}

impl HubControlService {
    /// Open or initialize a persistent Hub control database at `db_path`.
    pub fn open(db_path: impl Into<PathBuf>) -> Result<Self> {
        let path = db_path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&path).map_err(map_sql_err)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(map_sql_err)?;
        Self::init_conn(&conn)?;
        Ok(Self {
            db_path: Some(path),
            conn: Mutex::new(conn),
        })
    }

    /// Open an in-memory Hub control database (ideal for testing).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(map_sql_err)?;
        Self::init_conn(&conn)?;
        Ok(Self {
            db_path: None,
            conn: Mutex::new(conn),
        })
    }

    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    fn init_conn(conn: &Connection) -> Result<()> {
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(map_sql_err)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(map_sql_err)?;
        conn.execute_batch(HUB_SCHEMA_SQL).map_err(map_sql_err)?;
        let now = now_iso();
        conn.execute(
            "INSERT OR IGNORE INTO hub_schema(key, value) VALUES (?1, ?2)",
            params!["schema_generation", HUB_SCHEMA_GENERATION],
        )
        .map_err(map_sql_err)?;
        for (k, v) in [
            ("registration_mode", "\"closed\""),
            ("registration_default_role", "\"user\""),
            ("timezone", "\"UTC\""),
            ("default_provisioner", "\"local\""),
        ] {
            conn.execute(
                "INSERT OR IGNORE INTO hub_settings(key, value_json, revision, updated_at) VALUES (?1, ?2, 1, ?3)",
                params![k, v, now],
            )
            .map_err(map_sql_err)?;
        }
        Ok(())
    }

    fn ensure_tenant_conn(conn: &Connection, tenant_id: &str) -> Result<()> {
        let now = now_iso();
        conn.execute(
            "INSERT OR IGNORE INTO hub_tenants(tenant_id, tenant_type, display_name, status, created_at, updated_at)
             VALUES (?1, 'external', ?1, 'active', ?2, ?2)",
            params![tenant_id, now],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Users
    // -----------------------------------------------------------------------

    pub fn create_user(
        &self,
        username: &str,
        display_name: &str,
        role: &str,
        tenant_id: Option<&str>,
    ) -> Result<HubUser> {
        let username = username.trim();
        if username.is_empty() {
            return Err(QwenPawError::Validation(
                "username must not be empty".to_string(),
            ));
        }
        if role != "admin" && role != "user" {
            return Err(QwenPawError::Validation(format!(
                "Invalid hub user role: {role}"
            )));
        }
        let user_id = format!("usr_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let tenant = tenant_id
            .filter(|t| !t.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("ten_{}", &Uuid::new_v4().simple().to_string()[..12]));
        let now = now_iso();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        Self::ensure_tenant_conn(&conn, &tenant)?;
        conn.execute(
            "INSERT INTO hub_users(user_id, username, display_name, role, tenant_id, disabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?6)",
            params![user_id, username, display_name, role, tenant, now],
        )
        .map_err(map_sql_err)?;

        Ok(HubUser {
            user_id,
            username: username.to_string(),
            display_name: display_name.to_string(),
            role: role.to_string(),
            tenant_id: tenant,
            disabled: false,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn get_user(&self, user_id: &str) -> Result<Option<HubUser>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT user_id, username, display_name, role, tenant_id, disabled, created_at, updated_at
             FROM hub_users WHERE user_id = ?1 AND deleted_at IS NULL",
            params![user_id],
            |row| {
                Ok(HubUser {
                    user_id: row.get(0)?,
                    username: row.get(1)?,
                    display_name: row.get(2)?,
                    role: row.get(3)?,
                    tenant_id: row.get(4)?,
                    disabled: row.get::<_, i64>(5)? != 0,
                    created_at: row.get(6)?,
                    updated_at: row.get(7)?,
                })
            },
        )
        .optional()
        .map_err(map_sql_err)
    }

    pub fn list_users(&self) -> Result<Vec<HubUser>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare(
                "SELECT user_id, username, display_name, role, tenant_id, disabled, created_at, updated_at
                 FROM hub_users WHERE deleted_at IS NULL ORDER BY created_at ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(HubUser {
                    user_id: row.get(0)?,
                    username: row.get(1)?,
                    display_name: row.get(2)?,
                    role: row.get(3)?,
                    tenant_id: row.get(4)?,
                    disabled: row.get::<_, i64>(5)? != 0,
                    created_at: row.get(6)?,
                    updated_at: row.get(7)?,
                })
            })
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(map_sql_err)?);
        }
        Ok(out)
    }

    pub fn set_user_disabled(&self, user_id: &str, disabled: bool) -> Result<HubUser> {
        let now = now_iso();
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let changed = conn
                .execute(
                    "UPDATE hub_users SET disabled = ?1, updated_at = ?2 WHERE user_id = ?3 AND deleted_at IS NULL",
                    params![i64::from(disabled), now, user_id],
                )
                .map_err(map_sql_err)?;
            if changed == 0 {
                return Err(QwenPawError::NotFound(format!(
                    "User '{user_id}' not found"
                )));
            }
        }
        self.get_user(user_id)?
            .ok_or_else(|| QwenPawError::NotFound(format!("User '{user_id}' not found")))
    }

    pub fn delete_user(&self, user_id: &str) -> Result<()> {
        let now = now_iso();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn
            .execute(
                "UPDATE hub_users SET deleted_at = ?1, updated_at = ?1 WHERE user_id = ?2 AND deleted_at IS NULL",
                params![now, user_id],
            )
            .map_err(map_sql_err)?;
        if changed == 0 {
            return Err(QwenPawError::NotFound(format!(
                "User '{user_id}' not found"
            )));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Runtimes
    // -----------------------------------------------------------------------

    pub fn register_runtime(&self, runtime: &HubRuntime) -> Result<HubRuntime> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        Self::ensure_tenant_conn(&conn, &runtime.tenant_id)?;
        let meta_json = serde_json::to_string(&runtime.metadata)?;
        conn.execute(
            "INSERT INTO runtimes(
                runtime_id, tenant_id, owner_user_id, provisioner, host, port, state,
                desired_state, start_policy, runtime_type, working_dir, secret_dir,
                backup_dir, log_file, pid, revision, created_at, updated_at, observed_at,
                last_error, metadata_json
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, ?12,
                ?13, ?14, ?15, ?16, ?17, ?18, ?19,
                ?20, ?21
             )
             ON CONFLICT(runtime_id) DO UPDATE SET
                host = excluded.host,
                port = excluded.port,
                state = excluded.state,
                desired_state = excluded.desired_state,
                pid = excluded.pid,
                revision = runtimes.revision + 1,
                updated_at = excluded.updated_at,
                observed_at = excluded.observed_at,
                last_error = excluded.last_error,
                metadata_json = excluded.metadata_json,
                deleted_at = NULL",
            params![
                runtime.runtime_id,
                runtime.tenant_id,
                runtime.owner_user_id,
                runtime.provisioner,
                runtime.host,
                i64::from(runtime.port),
                runtime.state.as_str(),
                runtime.desired_state.as_str(),
                runtime.start_policy.as_str(),
                runtime.runtime_type,
                runtime.working_dir,
                runtime.secret_dir,
                runtime.backup_dir,
                runtime.log_file,
                runtime.pid.map(i64::from),
                runtime.revision,
                runtime.created_at,
                runtime.updated_at,
                runtime.observed_at,
                runtime.last_error,
                meta_json,
            ],
        )
        .map_err(map_sql_err)?;
        drop(conn);
        self.get_runtime(&runtime.runtime_id)?
            .ok_or_else(|| QwenPawError::Storage("Failed to read registered runtime".to_string()))
    }

    fn row_to_runtime(row: &rusqlite::Row<'_>) -> rusqlite::Result<HubRuntime> {
        let meta_str: String = row.get(20)?;
        let metadata: BTreeMap<String, Value> = serde_json::from_str(&meta_str).unwrap_or_default();
        Ok(HubRuntime {
            runtime_id: row.get(0)?,
            tenant_id: row.get(1)?,
            owner_user_id: row.get(2)?,
            provisioner: row.get(3)?,
            host: row.get(4)?,
            port: row.get::<_, i64>(5)? as u16,
            state: RuntimeState::from_db(&row.get::<_, String>(6)?),
            desired_state: RuntimeState::from_db(&row.get::<_, String>(7)?),
            start_policy: RuntimeStartPolicy::from_db(&row.get::<_, String>(8)?),
            runtime_type: row.get(9)?,
            working_dir: row.get(10)?,
            secret_dir: row.get(11)?,
            backup_dir: row.get(12)?,
            log_file: row.get(13)?,
            pid: row.get::<_, Option<i64>>(14)?.map(|p| p as u32),
            revision: row.get(15)?,
            created_at: row.get(16)?,
            updated_at: row.get(17)?,
            observed_at: row.get(18)?,
            last_error: row.get(19)?,
            metadata,
        })
    }

    pub fn get_runtime(&self, runtime_id: &str) -> Result<Option<HubRuntime>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT runtime_id, tenant_id, owner_user_id, provisioner, host, port, state,
                    desired_state, start_policy, runtime_type, working_dir, secret_dir,
                    backup_dir, log_file, pid, revision, created_at, updated_at, observed_at,
                    last_error, metadata_json
             FROM runtimes WHERE runtime_id = ?1 AND deleted_at IS NULL",
            params![runtime_id],
            Self::row_to_runtime,
        )
        .optional()
        .map_err(map_sql_err)
    }

    pub fn list_runtimes(&self, owner_user_id: Option<&str>) -> Result<Vec<HubRuntime>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        if let Some(owner) = owner_user_id {
            let mut stmt = conn
                .prepare(
                    "SELECT runtime_id, tenant_id, owner_user_id, provisioner, host, port, state,
                            desired_state, start_policy, runtime_type, working_dir, secret_dir,
                            backup_dir, log_file, pid, revision, created_at, updated_at, observed_at,
                            last_error, metadata_json
                     FROM runtimes WHERE owner_user_id = ?1 AND deleted_at IS NULL ORDER BY created_at ASC",
                )
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map(params![owner], Self::row_to_runtime)
                .map_err(map_sql_err)?;
            for r in rows {
                out.push(r.map_err(map_sql_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT runtime_id, tenant_id, owner_user_id, provisioner, host, port, state,
                            desired_state, start_policy, runtime_type, working_dir, secret_dir,
                            backup_dir, log_file, pid, revision, created_at, updated_at, observed_at,
                            last_error, metadata_json
                     FROM runtimes WHERE deleted_at IS NULL ORDER BY created_at ASC",
                )
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map([], Self::row_to_runtime)
                .map_err(map_sql_err)?;
            for r in rows {
                out.push(r.map_err(map_sql_err)?);
            }
        }
        Ok(out)
    }

    pub fn update_runtime_state(
        &self,
        runtime_id: &str,
        state: RuntimeState,
        desired_state: Option<RuntimeState>,
        last_error: Option<&str>,
    ) -> Result<HubRuntime> {
        let now = now_iso();
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let changed = if let Some(desired) = desired_state {
                conn.execute(
                    "UPDATE runtimes SET state = ?1, desired_state = ?2, last_error = ?3,
                     updated_at = ?4, observed_at = ?4, revision = revision + 1
                     WHERE runtime_id = ?5 AND deleted_at IS NULL",
                    params![
                        state.as_str(),
                        desired.as_str(),
                        last_error,
                        now,
                        runtime_id
                    ],
                )
                .map_err(map_sql_err)?
            } else {
                conn.execute(
                    "UPDATE runtimes SET state = ?1, last_error = ?2,
                     updated_at = ?3, observed_at = ?3, revision = revision + 1
                     WHERE runtime_id = ?4 AND deleted_at IS NULL",
                    params![state.as_str(), last_error, now, runtime_id],
                )
                .map_err(map_sql_err)?
            };
            if changed == 0 {
                return Err(QwenPawError::NotFound(format!(
                    "Runtime '{runtime_id}' not found"
                )));
            }
        }
        self.get_runtime(runtime_id)?
            .ok_or_else(|| QwenPawError::NotFound(format!("Runtime '{runtime_id}' not found")))
    }

    pub fn delete_runtime(&self, runtime_id: &str) -> Result<()> {
        let now = now_iso();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn
            .execute(
                "UPDATE runtimes SET deleted_at = ?1, updated_at = ?1 WHERE runtime_id = ?2 AND deleted_at IS NULL",
                params![now, runtime_id],
            )
            .map_err(map_sql_err)?;
        if changed == 0 {
            return Err(QwenPawError::NotFound(format!(
                "Runtime '{runtime_id}' not found"
            )));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Credentials
    // -----------------------------------------------------------------------

    pub fn issue_credential(
        &self,
        tenant_id: &str,
        owner_user_id: &str,
        kind: &str,
        name: &str,
        scopes: Vec<String>,
    ) -> Result<(CredentialRecord, String)> {
        let credential_id = format!("cred_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let raw_token = format!("qph_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let token_hash = sha256_hex(&raw_token);
        let scopes_json = serde_json::to_string(&scopes)?;
        let now = now_iso();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        Self::ensure_tenant_conn(&conn, tenant_id)?;
        conn.execute(
            "INSERT INTO tenant_credentials(credential_id, tenant_id, owner_user_id, kind, name, token_hash, scopes_json, revoked, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
            params![
                credential_id,
                tenant_id,
                owner_user_id,
                kind,
                name,
                token_hash,
                scopes_json,
                now
            ],
        )
        .map_err(map_sql_err)?;

        Ok((
            CredentialRecord {
                credential_id,
                tenant_id: tenant_id.to_string(),
                owner_user_id: owner_user_id.to_string(),
                kind: kind.to_string(),
                name: name.to_string(),
                scopes,
                revoked: false,
                created_at: now,
                last_used_at: None,
            },
            raw_token,
        ))
    }

    pub fn verify_credential(&self, raw_token: &str) -> Result<Option<CredentialRecord>> {
        let hash = sha256_hex(raw_token);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let record = conn
            .query_row(
                "SELECT credential_id, tenant_id, owner_user_id, kind, name, scopes_json, revoked, created_at, last_used_at
                 FROM tenant_credentials WHERE token_hash = ?1 AND revoked = 0",
                params![hash],
                |row| {
                    let scopes_str: String = row.get(5)?;
                    let scopes: Vec<String> = serde_json::from_str(&scopes_str).unwrap_or_default();
                    Ok(CredentialRecord {
                        credential_id: row.get(0)?,
                        tenant_id: row.get(1)?,
                        owner_user_id: row.get(2)?,
                        kind: row.get(3)?,
                        name: row.get(4)?,
                        scopes,
                        revoked: row.get::<_, i64>(6)? != 0,
                        created_at: row.get(7)?,
                        last_used_at: row.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(map_sql_err)?;

        if let Some(ref rec) = record {
            let _ = conn.execute(
                "UPDATE tenant_credentials SET last_used_at = ?1 WHERE credential_id = ?2",
                params![now_iso(), rec.credential_id],
            );
        }
        Ok(record)
    }

    pub fn list_credentials(&self, tenant_id: Option<&str>) -> Result<Vec<CredentialRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let sql = if tenant_id.is_some() {
            "SELECT credential_id, tenant_id, owner_user_id, kind, name, scopes_json, revoked, created_at, last_used_at
             FROM tenant_credentials WHERE tenant_id = ?1 ORDER BY created_at DESC"
        } else {
            "SELECT credential_id, tenant_id, owner_user_id, kind, name, scopes_json, revoked, created_at, last_used_at
             FROM tenant_credentials ORDER BY created_at DESC"
        };
        let mut stmt = conn.prepare(sql).map_err(map_sql_err)?;
        let map_row = |row: &rusqlite::Row<'_>| {
            let scopes_str: String = row.get(5)?;
            let scopes: Vec<String> = serde_json::from_str(&scopes_str).unwrap_or_default();
            Ok(CredentialRecord {
                credential_id: row.get(0)?,
                tenant_id: row.get(1)?,
                owner_user_id: row.get(2)?,
                kind: row.get(3)?,
                name: row.get(4)?,
                scopes,
                revoked: row.get::<_, i64>(6)? != 0,
                created_at: row.get(7)?,
                last_used_at: row.get(8)?,
            })
        };
        let mut out = Vec::new();
        if let Some(t) = tenant_id {
            for r in stmt.query_map(params![t], map_row).map_err(map_sql_err)? {
                out.push(r.map_err(map_sql_err)?);
            }
        } else {
            for r in stmt.query_map([], map_row).map_err(map_sql_err)? {
                out.push(r.map_err(map_sql_err)?);
            }
        }
        Ok(out)
    }

    pub fn revoke_credential(&self, credential_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn
            .execute(
                "UPDATE tenant_credentials SET revoked = 1 WHERE credential_id = ?1",
                params![credential_id],
            )
            .map_err(map_sql_err)?;
        if changed == 0 {
            return Err(QwenPawError::NotFound(format!(
                "Credential '{credential_id}' not found"
            )));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Settings, Images, PawApps, Audit, Overview
    // -----------------------------------------------------------------------

    pub fn get_settings(&self) -> Result<HubSettings> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare("SELECT key, value_json FROM hub_settings")
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(map_sql_err)?;
        let mut settings = HubSettings::default();
        for item in rows {
            let (key, val_json) = item.map_err(map_sql_err)?;
            let parsed: Value = serde_json::from_str(&val_json).unwrap_or(Value::Null);
            match key.as_str() {
                "registration_mode" => {
                    if let Some(s) = parsed.as_str() {
                        settings.registration_mode = s.to_string();
                    }
                }
                "registration_default_role" => {
                    if let Some(s) = parsed.as_str() {
                        settings.registration_default_role = s.to_string();
                    }
                }
                "timezone" => {
                    if let Some(s) = parsed.as_str() {
                        settings.timezone = s.to_string();
                    }
                }
                "member_token_limit" => {
                    settings.member_token_limit = parsed.as_u64();
                }
                "default_provisioner" => {
                    if let Some(s) = parsed.as_str() {
                        settings.default_provisioner = s.to_string();
                    }
                }
                other => {
                    settings.extra.insert(other.to_string(), parsed);
                }
            }
        }
        Ok(settings)
    }

    pub fn update_settings(&self, settings: &HubSettings) -> Result<HubSettings> {
        let now = now_iso();
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let mut pairs: Vec<(String, Value)> = vec![
                (
                    "registration_mode".to_string(),
                    Value::String(settings.registration_mode.clone()),
                ),
                (
                    "registration_default_role".to_string(),
                    Value::String(settings.registration_default_role.clone()),
                ),
                (
                    "timezone".to_string(),
                    Value::String(settings.timezone.clone()),
                ),
                (
                    "member_token_limit".to_string(),
                    settings
                        .member_token_limit
                        .map_or(Value::Null, |n| Value::Number(n.into())),
                ),
                (
                    "default_provisioner".to_string(),
                    Value::String(settings.default_provisioner.clone()),
                ),
            ];
            for (k, v) in &settings.extra {
                pairs.push((k.clone(), v.clone()));
            }
            for (k, v) in pairs {
                let raw = serde_json::to_string(&v)?;
                conn.execute(
                    "INSERT INTO hub_settings(key, value_json, revision, updated_at)
                     VALUES (?1, ?2, 1, ?3)
                     ON CONFLICT(key) DO UPDATE SET
                        value_json = excluded.value_json,
                        revision = hub_settings.revision + 1,
                        updated_at = excluded.updated_at",
                    params![k, raw, now],
                )
                .map_err(map_sql_err)?;
            }
        }
        self.get_settings()
    }

    pub fn upsert_image(
        &self,
        tag: &str,
        description: &str,
        default_image: bool,
    ) -> Result<HubImageRecord> {
        let id = format!("img_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let now = now_iso();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if default_image {
            conn.execute("UPDATE hub_images SET default_image = 0", [])
                .map_err(map_sql_err)?;
        }
        conn.execute(
            "INSERT INTO hub_images(id, tag, description, default_image, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(tag) DO UPDATE SET
                description = excluded.description,
                default_image = excluded.default_image",
            params![id, tag, description, i64::from(default_image), now],
        )
        .map_err(map_sql_err)?;
        conn.query_row(
            "SELECT id, tag, description, default_image, created_at FROM hub_images WHERE tag = ?1",
            params![tag],
            |row| {
                Ok(HubImageRecord {
                    id: row.get(0)?,
                    tag: row.get(1)?,
                    description: row.get(2)?,
                    default_image: row.get::<_, i64>(3)? != 0,
                    created_at: row.get(4)?,
                })
            },
        )
        .map_err(map_sql_err)
    }

    pub fn list_images(&self) -> Result<Vec<HubImageRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare("SELECT id, tag, description, default_image, created_at FROM hub_images ORDER BY default_image DESC, created_at DESC")
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(HubImageRecord {
                    id: row.get(0)?,
                    tag: row.get(1)?,
                    description: row.get(2)?,
                    default_image: row.get::<_, i64>(3)? != 0,
                    created_at: row.get(4)?,
                })
            })
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(map_sql_err)?);
        }
        Ok(out)
    }

    pub fn upsert_pawapp(&self, app: &HubPawAppRecord) -> Result<HubPawAppRecord> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let meta = serde_json::to_string(&app.metadata)?;
        conn.execute(
            "INSERT INTO hub_pawapps(app_id, name, tenant_id, runtime_id, public, enabled, metadata_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(app_id) DO UPDATE SET
                name = excluded.name,
                runtime_id = excluded.runtime_id,
                public = excluded.public,
                enabled = excluded.enabled,
                metadata_json = excluded.metadata_json,
                updated_at = excluded.updated_at",
            params![
                app.app_id,
                app.name,
                app.tenant_id,
                app.runtime_id,
                i64::from(app.public),
                i64::from(app.enabled),
                meta,
                app.created_at,
                app.updated_at
            ],
        )
        .map_err(map_sql_err)?;
        Ok(app.clone())
    }

    pub fn list_pawapps(&self, tenant_id: Option<&str>) -> Result<Vec<HubPawAppRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let sql = if tenant_id.is_some() {
            "SELECT app_id, name, tenant_id, runtime_id, public, enabled, metadata_json, created_at, updated_at
             FROM hub_pawapps WHERE tenant_id = ?1 ORDER BY created_at DESC"
        } else {
            "SELECT app_id, name, tenant_id, runtime_id, public, enabled, metadata_json, created_at, updated_at
             FROM hub_pawapps ORDER BY created_at DESC"
        };
        let mut stmt = conn.prepare(sql).map_err(map_sql_err)?;
        let map_row = |row: &rusqlite::Row<'_>| {
            let meta_str: String = row.get(6)?;
            Ok(HubPawAppRecord {
                app_id: row.get(0)?,
                name: row.get(1)?,
                tenant_id: row.get(2)?,
                runtime_id: row.get(3)?,
                public: row.get::<_, i64>(4)? != 0,
                enabled: row.get::<_, i64>(5)? != 0,
                metadata: serde_json::from_str(&meta_str).unwrap_or_default(),
                created_at: row.get(7)?,
                updated_at: row.get(8)?,
            })
        };
        let mut out = Vec::new();
        if let Some(t) = tenant_id {
            for r in stmt.query_map(params![t], map_row).map_err(map_sql_err)? {
                out.push(r.map_err(map_sql_err)?);
            }
        } else {
            for r in stmt.query_map([], map_row).map_err(map_sql_err)? {
                out.push(r.map_err(map_sql_err)?);
            }
        }
        Ok(out)
    }

    pub fn record_audit(
        &self,
        actor_user_id: &str,
        action: &str,
        target_type: &str,
        target_id: &str,
        details: Value,
    ) -> Result<HubAuditEntry> {
        let now = now_iso();
        let details_json = serde_json::to_string(&details)?;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO hub_audit_log(actor_user_id, action, target_type, target_id, details_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![actor_user_id, action, target_type, target_id, details_json, now],
        )
        .map_err(map_sql_err)?;
        let id = conn.last_insert_rowid();
        Ok(HubAuditEntry {
            id,
            actor_user_id: actor_user_id.to_string(),
            action: action.to_string(),
            target_type: target_type.to_string(),
            target_id: target_id.to_string(),
            details,
            created_at: now,
        })
    }

    pub fn list_audit_entries(&self, limit: usize) -> Result<Vec<HubAuditEntry>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare(
                "SELECT id, actor_user_id, action, target_type, target_id, details_json, created_at
                 FROM hub_audit_log ORDER BY id DESC LIMIT ?1",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                let raw: String = row.get(5)?;
                Ok(HubAuditEntry {
                    id: row.get(0)?,
                    actor_user_id: row.get(1)?,
                    action: row.get(2)?,
                    target_type: row.get(3)?,
                    target_id: row.get(4)?,
                    details: serde_json::from_str(&raw).unwrap_or(Value::Null),
                    created_at: row.get(6)?,
                })
            })
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(map_sql_err)?);
        }
        Ok(out)
    }

    pub fn overview(&self) -> Result<HubOverview> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let count = |sql: &str| -> Result<usize> {
            conn.query_row(sql, [], |r| r.get::<_, i64>(0))
                .map(|n| n.max(0) as usize)
                .map_err(map_sql_err)
        };
        Ok(HubOverview {
            total_users: count("SELECT COUNT(*) FROM hub_users WHERE deleted_at IS NULL")?,
            active_users: count(
                "SELECT COUNT(*) FROM hub_users WHERE deleted_at IS NULL AND disabled = 0",
            )?,
            total_runtimes: count("SELECT COUNT(*) FROM runtimes WHERE deleted_at IS NULL")?,
            running_runtimes: count(
                "SELECT COUNT(*) FROM runtimes WHERE deleted_at IS NULL AND state = 'running'",
            )?,
            total_credentials: count("SELECT COUNT(*) FROM tenant_credentials WHERE revoked = 0")?,
            total_pawapps: count("SELECT COUNT(*) FROM hub_pawapps WHERE enabled = 1")?,
            total_audit_entries: count("SELECT COUNT(*) FROM hub_audit_log")?,
        })
    }
}
