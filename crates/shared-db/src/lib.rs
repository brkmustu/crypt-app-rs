use std::collections::HashMap;
use std::env;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};
use sqlx::Row;
use thiserror::Error;
use tracing::info;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("Database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("Record not found")]
    NotFound,
    #[error("Conflict: {0}")]
    Conflict(String),
    #[error("Invalid database state: {0}")]
    InvalidState(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    Trusted,
    Pending,
    Revoked,
}

impl DeviceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Pending => "pending",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DbError> {
        match raw {
            "trusted" => Ok(Self::Trusted),
            "pending" => Ok(Self::Pending),
            "revoked" => Ok(Self::Revoked),
            other => Err(DbError::InvalidState(format!(
                "Unknown device status '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: String,
    pub user_id: String,
    pub device_name: String,
    pub platform: String,
    pub status: DeviceStatus,
    pub public_identity_json: String,
    pub trust_cert_json: Option<String>,
    pub sas_code: String,
    pub created_at: i64,
    pub approved_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthChallengeRecord {
    pub challenge_id: String,
    pub user_id: String,
    pub device_id: String,
    pub nonce_b64: String,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedVaultRecord {
    pub vault_id: String,
    pub user_id: String,
    pub parent_vault_id: Option<String>,
    pub revision: i64,
    pub vault_blob_json: String,
    pub updated_by_device_id: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedChunkRecord {
    pub user_id: String,
    pub blob_id: String,
    pub vault_id: String,
    pub file_id: String,
    pub chunk_index: i32,
    pub chunk_json: String,
    pub size_bytes: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferMailboxRecord {
    pub transfer_id: String,
    pub user_id: String,
    pub sender_device_id: String,
    pub recipient_device_id: String,
    pub mode: String,
    pub envelope_sha256: String,
    pub envelope_json: String,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Persistent ScramDB (PostgreSQL wire protocol v3) data access layer.
#[derive(Clone)]
pub struct DbStore {
    pool: PgPool,
}

impl fmt::Debug for DbStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbStore")
            .field("pool_size", &self.pool.size())
            .finish()
    }
}

impl DbStore {
    pub async fn connect(database_url: &str) -> Result<Self, DbError> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(5))
            .connect(database_url)
            .await?;
        Ok(Self { pool })
    }

    /// Connect to `DATABASE_URL` and initialize schema when present; returns `None` when unset/empty.
    pub async fn from_env_optional() -> Result<Option<Self>, DbError> {
        let Some(url) = env::var("DATABASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
        else {
            return Ok(None);
        };
        let store = Self::connect(url.trim()).await?;
        store.init_schema().await?;
        info!("Connected to ScramDB and verified Faz 2 schema");
        Ok(Some(store))
    }

    pub async fn ping(&self) -> Result<(), DbError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Execute each DDL statement individually with safe handling for concurrent boot races
    /// (`pg_type_typname_nsp_index` duplicate catalog error when multiple services start together).
    pub async fn init_schema(&self) -> Result<(), DbError> {
        let tables: [(&str, &str); 9] = [
            (
                "users",
                "CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    created_at BIGINT NOT NULL,
                    updated_at BIGINT NOT NULL
                )",
            ),
            (
                "tofu_bootstrap",
                "CREATE TABLE IF NOT EXISTS tofu_bootstrap (
                    user_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    bootstrapped_at BIGINT NOT NULL
                )",
            ),
            (
                "devices",
                "CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    status TEXT NOT NULL,
                    public_identity_json TEXT NOT NULL,
                    trust_cert_json TEXT,
                    sas_code TEXT NOT NULL,
                    created_at BIGINT NOT NULL,
                    approved_at BIGINT,
                    revoked_at BIGINT
                )",
            ),
            (
                "jwt_revocations",
                "CREATE TABLE IF NOT EXISTS jwt_revocations (
                    jti TEXT PRIMARY KEY,
                    expires_at BIGINT NOT NULL
                )",
            ),
            (
                "auth_challenges",
                "CREATE TABLE IF NOT EXISTS auth_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    nonce_b64 TEXT NOT NULL,
                    created_at BIGINT NOT NULL,
                    expires_at BIGINT NOT NULL,
                    used_at BIGINT
                )",
            ),
            (
                "encrypted_vaults",
                "CREATE TABLE IF NOT EXISTS encrypted_vaults (
                    vault_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    parent_vault_id TEXT,
                    revision BIGINT NOT NULL,
                    vault_blob_json TEXT NOT NULL,
                    updated_by_device_id TEXT NOT NULL,
                    created_at BIGINT NOT NULL,
                    updated_at BIGINT NOT NULL,
                    deleted_at BIGINT,
                    PRIMARY KEY (user_id, vault_id)
                )",
            ),
            (
                "encrypted_chunks",
                "CREATE TABLE IF NOT EXISTS encrypted_chunks (
                    user_id TEXT NOT NULL,
                    blob_id TEXT NOT NULL,
                    vault_id TEXT NOT NULL,
                    file_id TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    chunk_json TEXT NOT NULL,
                    size_bytes BIGINT NOT NULL,
                    created_at BIGINT NOT NULL,
                    PRIMARY KEY (user_id, blob_id)
                )",
            ),
            (
                "transfer_mailbox",
                "CREATE TABLE IF NOT EXISTS transfer_mailbox (
                    transfer_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    sender_device_id TEXT NOT NULL,
                    recipient_device_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    envelope_sha256 TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    created_at BIGINT NOT NULL,
                    expires_at BIGINT NOT NULL,
                    PRIMARY KEY (user_id, transfer_id)
                )",
            ),
            (
                "seen_transfers",
                "CREATE TABLE IF NOT EXISTS seen_transfers (
                    user_id TEXT NOT NULL,
                    transfer_id TEXT NOT NULL,
                    expires_at BIGINT NOT NULL,
                    PRIMARY KEY (user_id, transfer_id)
                )",
            ),
        ];

        for (name, ddl) in tables {
            self.ensure_table(name, ddl).await?;
        }

        Ok(())
    }

    async fn ensure_table(&self, name: &str, ddl: &str) -> Result<(), DbError> {
        let probe = format!("SELECT 1 FROM {name} LIMIT 1");
        if sqlx::query(&probe).fetch_optional(&self.pool).await.is_ok() {
            return Ok(());
        }

        for attempt in 0..5 {
            match sqlx::query(ddl).execute(&self.pool).await {
                Ok(_) => return Ok(()),
                Err(err) => {
                    let msg = err.to_string();
                    let is_concurrent_ddl = msg.contains("pg_type_typname_nsp_index")
                        || msg.contains("23505");
                    if is_concurrent_ddl && attempt < 4 {
                        tokio::time::sleep(Duration::from_millis(80 * (attempt + 1) as u64)).await;
                        if sqlx::query(&probe).fetch_optional(&self.pool).await.is_ok() {
                            return Ok(());
                        }
                        continue;
                    }
                    return Err(DbError::Sqlx(err));
                }
            }
        }

        Ok(())
    }

    pub async fn seed_users_if_missing(
        &self,
        users: &HashMap<String, String>,
        now_ts: i64,
    ) -> Result<(), DbError> {
        for (username, password_hash) in users {
            let existing = sqlx::query("SELECT username FROM users WHERE username = $1")
                .bind(username)
                .fetch_optional(&self.pool)
                .await?;
            if existing.is_none() {
                if let Err(err) = sqlx::query(
                    "INSERT INTO users (username, password_hash, created_at, updated_at) VALUES ($1, $2, $3, $4)",
                )
                .bind(username)
                .bind(password_hash)
                .bind(now_ts)
                .bind(now_ts)
                .execute(&self.pool)
                .await
                {
                    if !is_unique_violation(&err) {
                        return Err(DbError::Sqlx(err));
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn get_user_password_hash(&self, username: &str) -> Result<Option<String>, DbError> {
        let row = sqlx::query("SELECT password_hash FROM users WHERE username = $1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(r.try_get("password_hash")?)),
            None => Ok(None),
        }
    }

    pub async fn count_trusted_devices(&self, user_id: &str) -> Result<i64, DbError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS cnt FROM devices WHERE user_id = $1 AND status = 'trusted'",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get("cnt")?)
    }

    pub async fn count_all_devices(&self, user_id: &str) -> Result<i64, DbError> {
        let row = sqlx::query("SELECT COUNT(*) AS cnt FROM devices WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get("cnt")?)
    }

    /// Atomically claim the one-time TOFU first-device slot for `user_id`.
    /// Prevents concurrent TOFU self-approval races and re-TOFU after revoking all devices.
    pub async fn claim_tofu_bootstrap(
        &self,
        user_id: &str,
        device_id: &str,
        now_ts: i64,
    ) -> Result<bool, DbError> {
        match sqlx::query(
            "INSERT INTO tofu_bootstrap (user_id, device_id, bootstrapped_at) VALUES ($1, $2, $3)",
        )
        .bind(user_id)
        .bind(device_id)
        .bind(now_ts)
        .execute(&self.pool)
        .await
        {
            Ok(_) => Ok(true),
            Err(err) if is_unique_violation(&err) => Ok(false),
            Err(err) => Err(DbError::Sqlx(err)),
        }
    }

    pub async fn get_device(&self, device_id: &str) -> Result<Option<DeviceRecord>, DbError> {
        let row = sqlx::query(
            "SELECT device_id, user_id, device_name, platform, status, public_identity_json,
                    trust_cert_json, sas_code, created_at, approved_at, revoked_at
             FROM devices WHERE device_id = $1",
        )
        .bind(device_id)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => Ok(Some(decode_device_row(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn list_devices_for_user(&self, user_id: &str) -> Result<Vec<DeviceRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT device_id, user_id, device_name, platform, status, public_identity_json,
                    trust_cert_json, sas_code, created_at, approved_at, revoked_at
             FROM devices WHERE user_id = $1 ORDER BY created_at ASC LIMIT 100",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        let mut devices = Vec::with_capacity(rows.len());
        for row in &rows {
            devices.push(decode_device_row(row)?);
        }
        Ok(devices)
    }

    pub async fn insert_device(&self, rec: &DeviceRecord) -> Result<(), DbError> {
        if self.get_device(&rec.device_id).await?.is_some() {
            return Err(DbError::Conflict(format!(
                "Device '{}' is already registered",
                rec.device_id
            )));
        }

        if let Err(err) = sqlx::query(
            "INSERT INTO devices (
                device_id, user_id, device_name, platform, status,
                public_identity_json, trust_cert_json, sas_code,
                created_at, approved_at, revoked_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&rec.device_id)
        .bind(&rec.user_id)
        .bind(&rec.device_name)
        .bind(&rec.platform)
        .bind(rec.status.as_str())
        .bind(&rec.public_identity_json)
        .bind(&rec.trust_cert_json)
        .bind(&rec.sas_code)
        .bind(rec.created_at)
        .bind(rec.approved_at)
        .bind(rec.revoked_at)
        .execute(&self.pool)
        .await
        {
            if is_unique_violation(&err) {
                return Err(DbError::Conflict(format!(
                    "Device '{}' is already registered",
                    rec.device_id
                )));
            }
            return Err(DbError::Sqlx(err));
        }

        Ok(())
    }

    pub async fn approve_device(
        &self,
        user_id: &str,
        device_id: &str,
        trust_cert_json: &str,
        approved_at: i64,
    ) -> Result<bool, DbError> {
        let res = sqlx::query(
            "UPDATE devices
             SET status = 'trusted', trust_cert_json = $1, approved_at = $2
             WHERE device_id = $3 AND user_id = $4 AND status = 'pending'",
        )
        .bind(trust_cert_json)
        .bind(approved_at)
        .bind(device_id)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn revoke_device(
        &self,
        user_id: &str,
        device_id: &str,
        revoked_at: i64,
    ) -> Result<bool, DbError> {
        let res = sqlx::query(
            "UPDATE devices
             SET status = 'revoked', revoked_at = $1
             WHERE device_id = $2 AND user_id = $3 AND status != 'revoked'",
        )
        .bind(revoked_at)
        .bind(device_id)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn is_device_trusted(&self, user_id: &str, device_id: &str) -> Result<bool, DbError> {
        let row = sqlx::query(
            "SELECT device_id FROM devices WHERE device_id = $1 AND user_id = $2 AND status = 'trusted'",
        )
        .bind(device_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    pub async fn revoke_jti(&self, jti: &str, expires_at: i64) -> Result<(), DbError> {
        let now = chrono::Utc::now().timestamp();
        sqlx::query("DELETE FROM jwt_revocations WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await?;

        let existing = sqlx::query("SELECT jti FROM jwt_revocations WHERE jti = $1")
            .bind(jti)
            .fetch_optional(&self.pool)
            .await?;
        if existing.is_none() {
            if let Err(err) =
                sqlx::query("INSERT INTO jwt_revocations (jti, expires_at) VALUES ($1, $2)")
                    .bind(jti)
                    .bind(expires_at.saturating_add(5))
                    .execute(&self.pool)
                    .await
            {
                if !is_unique_violation(&err) {
                    return Err(DbError::Sqlx(err));
                }
            }
        }
        Ok(())
    }

    pub async fn is_jti_revoked(&self, jti: &str, now_ts: i64) -> Result<bool, DbError> {
        let row =
            sqlx::query("SELECT expires_at FROM jwt_revocations WHERE jti = $1 AND expires_at >= $2")
                .bind(jti)
                .bind(now_ts)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.is_some())
    }

    pub async fn create_challenge(&self, rec: &AuthChallengeRecord) -> Result<(), DbError> {
        sqlx::query(
            "DELETE FROM auth_challenges
             WHERE expires_at < $1 OR (user_id = $2 AND device_id = $3 AND used_at IS NULL)",
        )
        .bind(rec.created_at)
        .bind(&rec.user_id)
        .bind(&rec.device_id)
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "INSERT INTO auth_challenges (
                challenge_id, user_id, device_id, nonce_b64, created_at, expires_at, used_at
             ) VALUES ($1, $2, $3, $4, $5, $6, NULL)",
        )
        .bind(&rec.challenge_id)
        .bind(&rec.user_id)
        .bind(&rec.device_id)
        .bind(&rec.nonce_b64)
        .bind(rec.created_at)
        .bind(rec.expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Atomically consume a single-use challenge (`used_at IS NULL AND expires_at >= now_ts`).
    pub async fn consume_challenge(
        &self,
        challenge_id: &str,
        user_id: &str,
        device_id: &str,
        now_ts: i64,
    ) -> Result<Option<AuthChallengeRecord>, DbError> {
        let res = sqlx::query(
            "UPDATE auth_challenges
             SET used_at = $1
             WHERE challenge_id = $2 AND user_id = $3 AND device_id = $4
               AND used_at IS NULL AND expires_at >= $1",
        )
        .bind(now_ts)
        .bind(challenge_id)
        .bind(user_id)
        .bind(device_id)
        .execute(&self.pool)
        .await?;

        if res.rows_affected() != 1 {
            return Ok(None);
        }

        let row = sqlx::query(
            "SELECT challenge_id, user_id, device_id, nonce_b64, created_at, expires_at
             FROM auth_challenges WHERE challenge_id = $1",
        )
        .bind(challenge_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => Ok(Some(AuthChallengeRecord {
                challenge_id: r.try_get("challenge_id")?,
                user_id: r.try_get("user_id")?,
                device_id: r.try_get("device_id")?,
                nonce_b64: r.try_get("nonce_b64")?,
                created_at: r.try_get("created_at")?,
                expires_at: r.try_get("expires_at")?,
            })),
            None => Ok(None),
        }
    }

    pub async fn upsert_encrypted_vault(
        &self,
        rec: &EncryptedVaultRecord,
        expected_revision: Option<i64>,
    ) -> Result<EncryptedVaultRecord, DbError> {
        let existing = sqlx::query(
            "SELECT revision, created_at FROM encrypted_vaults WHERE vault_id = $1 AND user_id = $2",
        )
        .bind(&rec.vault_id)
        .bind(&rec.user_id)
        .fetch_optional(&self.pool)
        .await?;

        match existing {
            None => {
                if !matches!(expected_revision, None | Some(0)) || rec.revision != 1 {
                    return Err(DbError::Conflict(
                        "New vault must start at revision 1 with expected_revision 0/none"
                            .to_string(),
                    ));
                }

                if let Err(err) = sqlx::query(
                    "INSERT INTO encrypted_vaults (
                        vault_id, user_id, parent_vault_id, revision, vault_blob_json,
                        updated_by_device_id, created_at, updated_at, deleted_at
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL)",
                )
                .bind(&rec.vault_id)
                .bind(&rec.user_id)
                .bind(&rec.parent_vault_id)
                .bind(rec.revision)
                .bind(&rec.vault_blob_json)
                .bind(&rec.updated_by_device_id)
                .bind(rec.created_at)
                .bind(rec.updated_at)
                .execute(&self.pool)
                .await
                {
                    if is_unique_violation(&err) {
                        return Err(DbError::Conflict(
                            "Concurrent vault creation conflict".to_string(),
                        ));
                    }
                    return Err(DbError::Sqlx(err));
                }

                Ok(rec.clone())
            }
            Some(row) => {
                let current_rev: i64 = row.try_get("revision")?;
                let created_at: i64 = row.try_get("created_at")?;
                if expected_revision != Some(current_rev) || rec.revision != current_rev + 1 {
                    return Err(DbError::Conflict(format!(
                        "Vault revision conflict: expected {current_rev}, next {}",
                        current_rev + 1
                    )));
                }

                let res = sqlx::query(
                    "UPDATE encrypted_vaults
                     SET parent_vault_id = $1, revision = $2, vault_blob_json = $3,
                         updated_by_device_id = $4, updated_at = $5, deleted_at = NULL
                     WHERE vault_id = $6 AND user_id = $7 AND revision = $8",
                )
                .bind(&rec.parent_vault_id)
                .bind(rec.revision)
                .bind(&rec.vault_blob_json)
                .bind(&rec.updated_by_device_id)
                .bind(rec.updated_at)
                .bind(&rec.vault_id)
                .bind(&rec.user_id)
                .bind(current_rev)
                .execute(&self.pool)
                .await?;

                if res.rows_affected() != 1 {
                    return Err(DbError::Conflict(
                        "Concurrent vault revision conflict".to_string(),
                    ));
                }

                let mut saved = rec.clone();
                saved.created_at = created_at;
                saved.deleted_at = None;
                Ok(saved)
            }
        }
    }

    pub async fn get_encrypted_vault(
        &self,
        user_id: &str,
        vault_id: &str,
    ) -> Result<Option<EncryptedVaultRecord>, DbError> {
        let row = sqlx::query(
            "SELECT vault_id, user_id, parent_vault_id, revision, vault_blob_json,
                    updated_by_device_id, created_at, updated_at, deleted_at
             FROM encrypted_vaults WHERE vault_id = $1 AND user_id = $2",
        )
        .bind(vault_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => Ok(Some(decode_vault_row(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn count_user_vaults(&self, user_id: &str) -> Result<i64, DbError> {
        let row = sqlx::query("SELECT COUNT(*) AS cnt FROM encrypted_vaults WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get("cnt")?)
    }

    pub async fn list_encrypted_vaults(
        &self,
        user_id: &str,
        since_ts: Option<i64>,
    ) -> Result<Vec<EncryptedVaultRecord>, DbError> {
        let rows = match since_ts {
            Some(since) => {
                sqlx::query(
                    "SELECT vault_id, user_id, parent_vault_id, revision, vault_blob_json,
                            updated_by_device_id, created_at, updated_at, deleted_at
                     FROM encrypted_vaults
                     WHERE user_id = $1 AND updated_at >= $2
                     ORDER BY updated_at ASC
                     LIMIT 500",
                )
                .bind(user_id)
                .bind(since)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "SELECT vault_id, user_id, parent_vault_id, revision, vault_blob_json,
                            updated_by_device_id, created_at, updated_at, deleted_at
                     FROM encrypted_vaults
                     WHERE user_id = $1
                     ORDER BY updated_at ASC
                     LIMIT 500",
                )
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?
            }
        };

        let mut vaults = Vec::with_capacity(rows.len());
        for r in &rows {
            vaults.push(decode_vault_row(r)?);
        }
        Ok(vaults)
    }

    pub async fn soft_delete_encrypted_vault(
        &self,
        user_id: &str,
        vault_id: &str,
        device_id: &str,
        now_ts: i64,
    ) -> Result<Option<i64>, DbError> {
        let row = sqlx::query(
            "SELECT revision FROM encrypted_vaults
             WHERE vault_id = $1 AND user_id = $2 AND deleted_at IS NULL",
        )
        .bind(vault_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };
        let current_rev: i64 = r.try_get("revision")?;
        let new_rev = current_rev + 1;

        let res = sqlx::query(
            "UPDATE encrypted_vaults
             SET revision = $1, deleted_at = $2, updated_at = $2, updated_by_device_id = $3
             WHERE vault_id = $4 AND user_id = $5 AND revision = $6 AND deleted_at IS NULL",
        )
        .bind(new_rev)
        .bind(now_ts)
        .bind(device_id)
        .bind(vault_id)
        .bind(user_id)
        .bind(current_rev)
        .execute(&self.pool)
        .await?;

        if res.rows_affected() == 1 {
            Ok(Some(new_rev))
        } else {
            Ok(None)
        }
    }

    pub async fn count_user_chunks(&self, user_id: &str) -> Result<i64, DbError> {
        let row = sqlx::query("SELECT COUNT(*) AS cnt FROM encrypted_chunks WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get("cnt")?)
    }

    pub async fn put_encrypted_chunk(&self, rec: &EncryptedChunkRecord) -> Result<(), DbError> {
        let existing = sqlx::query(
            "SELECT vault_id, file_id FROM encrypted_chunks WHERE user_id = $1 AND blob_id = $2",
        )
        .bind(&rec.user_id)
        .bind(&rec.blob_id)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(row) = existing {
            let vault_id: String = row.try_get("vault_id")?;
            let file_id: String = row.try_get("file_id")?;
            if vault_id == rec.vault_id && file_id == rec.file_id {
                return Ok(());
            }
            return Err(DbError::Conflict(
                "Chunk blob_id already exists under a different vault/file".to_string(),
            ));
        }

        if let Err(err) = sqlx::query(
            "INSERT INTO encrypted_chunks (
                user_id, blob_id, vault_id, file_id, chunk_index, chunk_json, size_bytes, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&rec.user_id)
        .bind(&rec.blob_id)
        .bind(&rec.vault_id)
        .bind(&rec.file_id)
        .bind(rec.chunk_index)
        .bind(&rec.chunk_json)
        .bind(rec.size_bytes)
        .bind(rec.created_at)
        .execute(&self.pool)
        .await
        {
            if is_unique_violation(&err) {
                return Err(DbError::Conflict(
                    "Concurrent chunk conflict on blob_id".to_string(),
                ));
            }
            return Err(DbError::Sqlx(err));
        }

        Ok(())
    }

    pub async fn get_encrypted_chunk(
        &self,
        user_id: &str,
        blob_id: &str,
    ) -> Result<Option<EncryptedChunkRecord>, DbError> {
        let row = sqlx::query(
            "SELECT user_id, blob_id, vault_id, file_id, chunk_index, chunk_json, size_bytes, created_at
             FROM encrypted_chunks WHERE user_id = $1 AND blob_id = $2",
        )
        .bind(user_id)
        .bind(blob_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => Ok(Some(EncryptedChunkRecord {
                user_id: r.try_get("user_id")?,
                blob_id: r.try_get("blob_id")?,
                vault_id: r.try_get("vault_id")?,
                file_id: r.try_get("file_id")?,
                chunk_index: r.try_get("chunk_index")?,
                chunk_json: r.try_get("chunk_json")?,
                size_bytes: r.try_get("size_bytes")?,
                created_at: r.try_get("created_at")?,
            })),
            None => Ok(None),
        }
    }

    pub async fn count_pending_transfers_for_user(
        &self,
        user_id: &str,
        now_ts: i64,
    ) -> Result<i64, DbError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS cnt FROM transfer_mailbox WHERE user_id = $1 AND expires_at >= $2",
        )
        .bind(user_id)
        .bind(now_ts)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get("cnt")?)
    }

    pub async fn prune_expired_transfers(&self, now_ts: i64) -> Result<u64, DbError> {
        let m = sqlx::query("DELETE FROM transfer_mailbox WHERE expires_at < $1")
            .bind(now_ts)
            .execute(&self.pool)
            .await?;
        let _ = sqlx::query("DELETE FROM seen_transfers WHERE expires_at < $1")
            .bind(now_ts)
            .execute(&self.pool)
            .await?;
        Ok(m.rows_affected())
    }

    pub async fn enqueue_transfer(
        &self,
        rec: &TransferMailboxRecord,
        now_ts: i64,
    ) -> Result<(), DbError> {
        self.prune_expired_transfers(now_ts).await?;

        let seen = sqlx::query(
            "SELECT transfer_id FROM seen_transfers WHERE user_id = $1 AND transfer_id = $2",
        )
        .bind(&rec.user_id)
        .bind(&rec.transfer_id)
        .fetch_optional(&self.pool)
        .await?;
        if seen.is_some() {
            return Err(DbError::Conflict(
                "Duplicate transfer_id replay rejected".to_string(),
            ));
        }

        if let Err(err) = sqlx::query(
            "INSERT INTO seen_transfers (user_id, transfer_id, expires_at) VALUES ($1, $2, $3)",
        )
        .bind(&rec.user_id)
        .bind(&rec.transfer_id)
        .bind(rec.expires_at)
        .execute(&self.pool)
        .await
        {
            if is_unique_violation(&err) {
                return Err(DbError::Conflict(
                    "Duplicate transfer_id replay rejected".to_string(),
                ));
            }
            return Err(DbError::Sqlx(err));
        }

        if let Err(err) = sqlx::query(
            "INSERT INTO transfer_mailbox (
                transfer_id, user_id, sender_device_id, recipient_device_id,
                mode, envelope_sha256, envelope_json, created_at, expires_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&rec.transfer_id)
        .bind(&rec.user_id)
        .bind(&rec.sender_device_id)
        .bind(&rec.recipient_device_id)
        .bind(&rec.mode)
        .bind(&rec.envelope_sha256)
        .bind(&rec.envelope_json)
        .bind(rec.created_at)
        .bind(rec.expires_at)
        .execute(&self.pool)
        .await
        {
            if is_unique_violation(&err) {
                return Err(DbError::Conflict(
                    "Duplicate transfer_id replay rejected".to_string(),
                ));
            }
            return Err(DbError::Sqlx(err));
        }

        Ok(())
    }

    pub async fn list_pending_transfers(
        &self,
        user_id: &str,
        recipient_device_id: &str,
        now_ts: i64,
    ) -> Result<Vec<TransferMailboxRecord>, DbError> {
        let rows = sqlx::query(
            "SELECT transfer_id, user_id, sender_device_id, recipient_device_id,
                    mode, envelope_sha256, envelope_json, created_at, expires_at
             FROM transfer_mailbox
             WHERE user_id = $1 AND recipient_device_id = $2 AND expires_at >= $3
             ORDER BY created_at ASC
             LIMIT 200",
        )
        .bind(user_id)
        .bind(recipient_device_id)
        .bind(now_ts)
        .fetch_all(&self.pool)
        .await?;

        let mut list = Vec::with_capacity(rows.len());
        for r in &rows {
            list.push(decode_mailbox_row(r)?);
        }
        Ok(list)
    }

    pub async fn get_pending_transfer(
        &self,
        user_id: &str,
        recipient_device_id: &str,
        transfer_id: &str,
        now_ts: i64,
    ) -> Result<Option<TransferMailboxRecord>, DbError> {
        let row = sqlx::query(
            "SELECT transfer_id, user_id, sender_device_id, recipient_device_id,
                    mode, envelope_sha256, envelope_json, created_at, expires_at
             FROM transfer_mailbox
             WHERE transfer_id = $1 AND user_id = $2 AND recipient_device_id = $3 AND expires_at >= $4",
        )
        .bind(transfer_id)
        .bind(user_id)
        .bind(recipient_device_id)
        .bind(now_ts)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => Ok(Some(decode_mailbox_row(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn purge_transfer_on_ack(
        &self,
        user_id: &str,
        recipient_device_id: &str,
        transfer_id: &str,
    ) -> Result<bool, DbError> {
        let res = sqlx::query(
            "DELETE FROM transfer_mailbox
             WHERE transfer_id = $1 AND user_id = $2 AND recipient_device_id = $3",
        )
        .bind(transfer_id)
        .bind(user_id)
        .bind(recipient_device_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    if err
        .as_database_error()
        .and_then(|d| d.code())
        .as_deref()
        == Some("23505")
    {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("23505") || msg.contains("duplicate") || msg.contains("unique")
}

fn decode_vault_row(row: &PgRow) -> Result<EncryptedVaultRecord, DbError> {
    Ok(EncryptedVaultRecord {
        vault_id: row.try_get("vault_id")?,
        user_id: row.try_get("user_id")?,
        parent_vault_id: row.try_get("parent_vault_id")?,
        revision: row.try_get("revision")?,
        vault_blob_json: row.try_get("vault_blob_json")?,
        updated_by_device_id: row.try_get("updated_by_device_id")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        deleted_at: row.try_get("deleted_at")?,
    })
}

fn decode_mailbox_row(row: &PgRow) -> Result<TransferMailboxRecord, DbError> {
    Ok(TransferMailboxRecord {
        transfer_id: row.try_get("transfer_id")?,
        user_id: row.try_get("user_id")?,
        sender_device_id: row.try_get("sender_device_id")?,
        recipient_device_id: row.try_get("recipient_device_id")?,
        mode: row.try_get("mode")?,
        envelope_sha256: row.try_get("envelope_sha256")?,
        envelope_json: row.try_get("envelope_json")?,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
    })
}

fn decode_device_row(row: &PgRow) -> Result<DeviceRecord, DbError> {
    let status_raw: String = row.try_get("status")?;
    Ok(DeviceRecord {
        device_id: row.try_get("device_id")?,
        user_id: row.try_get("user_id")?,
        device_name: row.try_get("device_name")?,
        platform: row.try_get("platform")?,
        status: DeviceStatus::parse(&status_raw)?,
        public_identity_json: row.try_get("public_identity_json")?,
        trust_cert_json: row.try_get("trust_cert_json")?,
        sas_code: row.try_get("sas_code")?,
        created_at: row.try_get("created_at")?,
        approved_at: row.try_get("approved_at")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}
