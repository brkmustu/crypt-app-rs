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
        let tables: [(&str, &str); 4] = [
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
                sqlx::query(
                    "INSERT INTO users (username, password_hash, created_at, updated_at) VALUES ($1, $2, $3, $4)",
                )
                .bind(username)
                .bind(password_hash)
                .bind(now_ts)
                .bind(now_ts)
                .execute(&self.pool)
                .await?;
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
             FROM devices WHERE user_id = $1 ORDER BY created_at ASC",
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

        sqlx::query(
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
        .await?;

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
            sqlx::query("INSERT INTO jwt_revocations (jti, expires_at) VALUES ($1, $2)")
                .bind(jti)
                .bind(expires_at)
                .execute(&self.pool)
                .await?;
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
        sqlx::query("DELETE FROM auth_challenges WHERE expires_at < $1")
            .bind(rec.created_at)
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
