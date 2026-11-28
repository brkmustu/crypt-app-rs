use std::collections::HashMap;
use std::env;
use std::fmt;

use parsql::deadpool_postgres::traits::CrudOps as _;
use parsql::scramdb::prelude::*;
use std::result::Result;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("Database error: {0}")]
    Db(#[from] ParsqlError),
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow, Insertable, SqlParams)]
#[table("auth_challenges")]
pub struct AuthChallengeRecord {
    pub challenge_id: String,
    pub user_id: String,
    pub device_id: String,
    pub nonce_b64: String,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow, Insertable, SqlParams)]
#[table("encrypted_vaults")]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow, Insertable, SqlParams)]
#[table("encrypted_chunks")]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow, Insertable, SqlParams)]
#[table("transfer_mailbox")]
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

// --- Internal parsql Query / Command / Filter Models ---

#[derive(FromRow)]
struct PasswordHashRow {
    password_hash: String,
}

#[derive(Queryable, SqlParams)]
#[table("users")]
#[result(PasswordHashRow)]
#[select("password_hash")]
#[where_clause("username = :username")]
struct UserByNameQuery {
    username: String,
}

#[derive(Insertable, SqlParams)]
#[table("users")]
#[on_conflict("username", do_nothing)]
struct InsertUser {
    username: String,
    password_hash: String,
    created_at: i64,
    updated_at: i64,
}

#[derive(Insertable, SqlParams)]
#[table("tofu_bootstrap")]
struct InsertTofuBootstrap {
    user_id: String,
    device_id: String,
    bootstrapped_at: i64,
}

#[derive(FromRow)]
struct DeviceRow {
    device_id: String,
    user_id: String,
    device_name: String,
    platform: String,
    status: String,
    public_identity_json: String,
    trust_cert_json: Option<String>,
    sas_code: String,
    created_at: i64,
    approved_at: Option<i64>,
    revoked_at: Option<i64>,
}

impl TryFrom<DeviceRow> for DeviceRecord {
    type Error = DbError;

    fn try_from(row: DeviceRow) -> Result<Self, Self::Error> {
        Ok(Self {
            device_id: row.device_id,
            user_id: row.user_id,
            device_name: row.device_name,
            platform: row.platform,
            status: DeviceStatus::parse(&row.status)?,
            public_identity_json: row.public_identity_json,
            trust_cert_json: row.trust_cert_json,
            sas_code: row.sas_code,
            created_at: row.created_at,
            approved_at: row.approved_at,
            revoked_at: row.revoked_at,
        })
    }
}

#[derive(Queryable, SqlParams)]
#[table("devices")]
#[result(DeviceRow)]
#[where_clause("device_id = :device_id")]
struct DeviceByIdQuery {
    device_id: String,
}

#[derive(Queryable, SqlParams)]
#[table("devices")]
#[result(DeviceRow)]
#[where_clause("user_id = :user_id")]
#[order_by("created_at ASC")]
#[limit(100)]
struct UserDevicesQuery {
    user_id: String,
}

#[derive(FromRow)]
struct DeviceIdRow {
    #[allow(dead_code)]
    device_id: String,
}

#[derive(Queryable, SqlParams)]
#[table("devices")]
#[result(DeviceIdRow)]
#[select("device_id")]
#[where_clause("device_id = :device_id AND user_id = :user_id AND status = 'trusted'")]
struct TrustedDeviceQuery {
    device_id: String,
    user_id: String,
}

#[derive(Insertable, SqlParams)]
#[table("devices")]
struct InsertDevice {
    device_id: String,
    user_id: String,
    device_name: String,
    platform: String,
    status: String,
    public_identity_json: String,
    trust_cert_json: Option<String>,
    sas_code: String,
    created_at: i64,
    approved_at: Option<i64>,
    revoked_at: Option<i64>,
}

#[derive(Updateable, UpdateParams)]
#[table("devices")]
#[update("status, trust_cert_json, approved_at")]
#[where_clause("device_id = :device_id AND user_id = :user_id AND status = 'pending'")]
struct ApproveDeviceUpdate {
    status: String,
    trust_cert_json: String,
    approved_at: i64,
    device_id: String,
    user_id: String,
}

#[derive(Updateable, UpdateParams)]
#[table("devices")]
#[update("status, revoked_at")]
#[where_clause("device_id = :device_id AND user_id = :user_id AND status != 'revoked'")]
struct RevokeDeviceUpdate {
    status: String,
    revoked_at: i64,
    device_id: String,
    user_id: String,
}

#[derive(Deletable, SqlParams)]
#[table("jwt_revocations")]
#[where_clause("expires_at < :now_ts")]
struct PruneJwtRevocations {
    now_ts: i64,
}

#[derive(Insertable, SqlParams)]
#[table("jwt_revocations")]
#[on_conflict("jti", do_nothing)]
struct InsertJwtRevocation {
    jti: String,
    expires_at: i64,
}

#[derive(FromRow)]
struct ExpiresAtRow {
    #[allow(dead_code)]
    expires_at: i64,
}

#[derive(Queryable, SqlParams)]
#[table("jwt_revocations")]
#[result(ExpiresAtRow)]
#[select("expires_at")]
#[where_clause("jti = :jti AND expires_at >= :now_ts")]
struct JtiRevokedQuery {
    jti: String,
    now_ts: i64,
}

#[derive(Deletable, SqlParams)]
#[table("auth_challenges")]
#[where_clause("expires_at < :now_ts OR (user_id = :user_id AND device_id = :device_id AND used_at IS NULL)")]
struct PruneChallenges {
    now_ts: i64,
    user_id: String,
    device_id: String,
}

#[derive(Updateable, UpdateParams)]
#[table("auth_challenges")]
#[update("used_at")]
#[where_clause("challenge_id = :challenge_id AND user_id = :user_id AND device_id = :device_id AND used_at IS NULL AND expires_at >= :used_at")]
struct ConsumeChallengeUpdate {
    used_at: i64,
    challenge_id: String,
    user_id: String,
    device_id: String,
}

#[derive(Queryable, SqlParams)]
#[table("auth_challenges")]
#[result(AuthChallengeRecord)]
#[where_clause("challenge_id = :challenge_id")]
struct ChallengeByIdQuery {
    challenge_id: String,
}

#[derive(FromRow)]
struct VaultStateRow {
    revision: i64,
    created_at: i64,
}

#[derive(Queryable, SqlParams)]
#[table("encrypted_vaults")]
#[result(VaultStateRow)]
#[select("revision, created_at")]
#[where_clause("vault_id = :vault_id AND user_id = :user_id")]
struct VaultStateQuery {
    vault_id: String,
    user_id: String,
}

#[derive(FromRow)]
struct VaultRevisionRow {
    revision: i64,
}

#[derive(Queryable, SqlParams)]
#[table("encrypted_vaults")]
#[result(VaultRevisionRow)]
#[select("revision")]
#[where_clause("vault_id = :vault_id AND user_id = :user_id AND deleted_at IS NULL")]
struct ActiveVaultRevisionQuery {
    vault_id: String,
    user_id: String,
}

#[derive(Updateable, UpdateParams)]
#[table("encrypted_vaults")]
#[update("parent_vault_id, revision, vault_blob_json, updated_by_device_id, updated_at, deleted_at")]
#[where_clause("vault_id = :vault_id AND user_id = :user_id AND revision = :expected_revision")]
struct UpdateEncryptedVault {
    parent_vault_id: Option<String>,
    revision: i64,
    vault_blob_json: String,
    updated_by_device_id: String,
    updated_at: i64,
    deleted_at: Option<i64>,
    vault_id: String,
    user_id: String,
    expected_revision: i64,
}

#[derive(Updateable, UpdateParams)]
#[table("encrypted_vaults")]
#[update("revision, deleted_at, updated_at, updated_by_device_id")]
#[where_clause("vault_id = :vault_id AND user_id = :user_id AND revision = :expected_revision AND deleted_at IS NULL")]
struct SoftDeleteVaultUpdate {
    revision: i64,
    deleted_at: i64,
    updated_at: i64,
    updated_by_device_id: String,
    vault_id: String,
    user_id: String,
    expected_revision: i64,
}

#[derive(Queryable, SqlParams)]
#[table("encrypted_vaults")]
#[result(EncryptedVaultRecord)]
#[where_clause("vault_id = :vault_id AND user_id = :user_id")]
struct VaultLookupQuery {
    vault_id: String,
    user_id: String,
}

#[derive(Filterable)]
#[table("encrypted_vaults")]
#[result(EncryptedVaultRecord)]
#[default_order_by("updated_at ASC")]
struct VaultListFilter {
    #[filter(op = "eq")]
    user_id: String,
    #[filter(op = "gte", column = "updated_at")]
    since_ts: Option<i64>,
    #[paginate]
    page: Option<Pagination>,
}

#[derive(FromRow)]
struct ChunkOwnerRow {
    vault_id: String,
    file_id: String,
}

#[derive(Queryable, SqlParams)]
#[table("encrypted_chunks")]
#[result(ChunkOwnerRow)]
#[select("vault_id, file_id")]
#[where_clause("user_id = :user_id AND blob_id = :blob_id")]
struct ChunkOwnerQuery {
    user_id: String,
    blob_id: String,
}

#[derive(Queryable, SqlParams)]
#[table("encrypted_chunks")]
#[result(EncryptedChunkRecord)]
#[where_clause("user_id = :user_id AND blob_id = :blob_id")]
struct ChunkLookupQuery {
    user_id: String,
    blob_id: String,
}

#[derive(Deletable, SqlParams)]
#[table("transfer_mailbox")]
#[where_clause("expires_at < :now_ts")]
struct PruneMailboxTransfers {
    now_ts: i64,
}

#[derive(Deletable, SqlParams)]
#[table("seen_transfers")]
#[where_clause("expires_at < :now_ts")]
struct PruneSeenTransfers {
    now_ts: i64,
}

#[derive(FromRow)]
struct TransferIdRow {
    #[allow(dead_code)]
    transfer_id: String,
}

#[derive(Queryable, SqlParams)]
#[table("seen_transfers")]
#[result(TransferIdRow)]
#[select("transfer_id")]
#[where_clause("user_id = :user_id AND transfer_id = :transfer_id")]
struct SeenTransferQuery {
    user_id: String,
    transfer_id: String,
}

#[derive(Insertable, SqlParams)]
#[table("seen_transfers")]
struct InsertSeenTransfer {
    user_id: String,
    transfer_id: String,
    expires_at: i64,
}

#[derive(Queryable, SqlParams)]
#[table("transfer_mailbox")]
#[result(TransferMailboxRecord)]
#[where_clause("user_id = :user_id AND recipient_device_id = :recipient_device_id AND expires_at >= :now_ts")]
#[order_by("created_at ASC")]
#[limit(200)]
struct ListPendingTransfersQuery {
    user_id: String,
    recipient_device_id: String,
    now_ts: i64,
}

#[derive(Queryable, SqlParams)]
#[table("transfer_mailbox")]
#[result(TransferMailboxRecord)]
#[where_clause("transfer_id = :transfer_id AND user_id = :user_id AND recipient_device_id = :recipient_device_id AND expires_at >= :now_ts")]
struct GetPendingTransferQuery {
    transfer_id: String,
    user_id: String,
    recipient_device_id: String,
    now_ts: i64,
}

#[derive(Deletable, SqlParams)]
#[table("transfer_mailbox")]
#[where_clause("transfer_id = :transfer_id AND user_id = :user_id AND recipient_device_id = :recipient_device_id")]
struct PurgeMailboxAck {
    transfer_id: String,
    user_id: String,
    recipient_device_id: String,
}

/// Persistent ScramDB (PostgreSQL wire protocol v3) data access layer powered by `parsql`.
#[derive(Clone)]
pub struct DbStore {
    pool: Pool,
}

impl fmt::Debug for DbStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbStore")
            .field("pool_size", &self.pool.status().size)
            .finish()
    }
}

impl DbStore {
    pub async fn connect(database_url: &str) -> Result<Self, DbError> {
        let cfg = ScramDbConfig::from_url(database_url);
        let pool = create_pool(&cfg)?;
        let store = Self { pool };
        store.ping().await?;
        Ok(store)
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
        info!("Connected to ScramDB via parsql and verified Faz 2 schema");
        Ok(Some(store))
    }

    async fn client(&self) -> Result<PoolClient, DbError> {
        self.pool
            .get()
            .await
            .map_err(|e| DbError::Db(ParsqlError::ConnectionPool(e.to_string())))
    }

    async fn count_query(&self, sql: &str, params: &[&(dyn PgToSql + Sync)]) -> Result<i64, DbError> {
        let client = self.client().await?;
        let row = client
            .query_one(sql, params)
            .await
            .map_err(|e| DbError::Db(ParsqlError::Database(e.to_string())))?;
        row.try_get("cnt").map_err(|e| {
            DbError::Db(ParsqlError::ColumnDecode {
                column: "cnt".to_string(),
                message: e.to_string(),
            })
        })
    }

    pub async fn ping(&self) -> Result<(), DbError> {
        let client = self.client().await?;
        client
            .simple_query("SELECT 1")
            .await
            .map_err(|e| DbError::Db(ParsqlError::Database(e.to_string())))?;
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
        let client = self.client().await?;
        let probe = format!("SELECT 1 FROM {name} LIMIT 1");
        if client.query_opt(&probe, &[]).await.is_ok() {
            return Ok(());
        }

        for attempt in 0..5 {
            match client.batch_execute(ddl).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    let msg = err.to_string();
                    let is_concurrent_ddl =
                        msg.contains("pg_type_typname_nsp_index") || msg.contains("23505");
                    if is_concurrent_ddl && attempt < 4 {
                        tokio::time::sleep(std::time::Duration::from_millis(
                            80 * (attempt + 1) as u64,
                        ))
                        .await;
                        if client.query_opt(&probe, &[]).await.is_ok() {
                            return Ok(());
                        }
                        continue;
                    }
                    return Err(DbError::Db(ParsqlError::Database(msg)));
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
            self.pool
                .insert(&InsertUser {
                    username: username.clone(),
                    password_hash: password_hash.clone(),
                    created_at: now_ts,
                    updated_at: now_ts,
                })
                .await?;
        }
        Ok(())
    }

    pub async fn get_user_password_hash(&self, username: &str) -> Result<Option<String>, DbError> {
        Ok(self
            .pool
            .fetch_optional(&UserByNameQuery {
                username: username.to_string(),
            })
            .await?
            .map(|r| r.password_hash))
    }

    pub async fn count_trusted_devices(&self, user_id: &str) -> Result<i64, DbError> {
        self.count_query(
            "SELECT COUNT(*) AS cnt FROM devices WHERE user_id = $1 AND status = 'trusted'",
            &[&user_id],
        )
        .await
    }

    pub async fn count_all_devices(&self, user_id: &str) -> Result<i64, DbError> {
        self.count_query(
            "SELECT COUNT(*) AS cnt FROM devices WHERE user_id = $1",
            &[&user_id],
        )
        .await
    }

    /// Atomically claim the one-time TOFU first-device slot for `user_id`.
    /// Prevents concurrent TOFU self-approval races and re-TOFU after revoking all devices.
    pub async fn claim_tofu_bootstrap(
        &self,
        user_id: &str,
        device_id: &str,
        now_ts: i64,
    ) -> Result<bool, DbError> {
        match self
            .pool
            .insert(&InsertTofuBootstrap {
                user_id: user_id.to_string(),
                device_id: device_id.to_string(),
                bootstrapped_at: now_ts,
            })
            .await
        {
            Ok(_) => Ok(true),
            Err(err) if is_unique_violation(&err) => Ok(false),
            Err(err) => Err(DbError::Db(err)),
        }
    }

    pub async fn get_device(&self, device_id: &str) -> Result<Option<DeviceRecord>, DbError> {
        self.pool
            .fetch_optional(&DeviceByIdQuery {
                device_id: device_id.to_string(),
            })
            .await?
            .map(DeviceRecord::try_from)
            .transpose()
    }

    pub async fn list_devices_for_user(&self, user_id: &str) -> Result<Vec<DeviceRecord>, DbError> {
        self.pool
            .fetch_all(&UserDevicesQuery {
                user_id: user_id.to_string(),
            })
            .await?
            .into_iter()
            .map(DeviceRecord::try_from)
            .collect()
    }

    pub async fn insert_device(&self, rec: &DeviceRecord) -> Result<(), DbError> {
        if self.get_device(&rec.device_id).await?.is_some() {
            return Err(DbError::Conflict(format!(
                "Device '{}' is already registered",
                rec.device_id
            )));
        }

        if let Err(err) = self
            .pool
            .insert(&InsertDevice {
                device_id: rec.device_id.clone(),
                user_id: rec.user_id.clone(),
                device_name: rec.device_name.clone(),
                platform: rec.platform.clone(),
                status: rec.status.as_str().to_string(),
                public_identity_json: rec.public_identity_json.clone(),
                trust_cert_json: rec.trust_cert_json.clone(),
                sas_code: rec.sas_code.clone(),
                created_at: rec.created_at,
                approved_at: rec.approved_at,
                revoked_at: rec.revoked_at,
            })
            .await
        {
            if is_unique_violation(&err) {
                return Err(DbError::Conflict(format!(
                    "Device '{}' is already registered",
                    rec.device_id
                )));
            }
            return Err(DbError::Db(err));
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
        let affected = self
            .pool
            .update(&ApproveDeviceUpdate {
                status: "trusted".to_string(),
                trust_cert_json: trust_cert_json.to_string(),
                approved_at,
                device_id: device_id.to_string(),
                user_id: user_id.to_string(),
            })
            .await?;
        Ok(affected == 1)
    }

    pub async fn revoke_device(
        &self,
        user_id: &str,
        device_id: &str,
        revoked_at: i64,
    ) -> Result<bool, DbError> {
        let affected = self
            .pool
            .update(&RevokeDeviceUpdate {
                status: "revoked".to_string(),
                revoked_at,
                device_id: device_id.to_string(),
                user_id: user_id.to_string(),
            })
            .await?;
        Ok(affected == 1)
    }

    pub async fn is_device_trusted(&self, user_id: &str, device_id: &str) -> Result<bool, DbError> {
        Ok(self
            .pool
            .fetch_optional(&TrustedDeviceQuery {
                device_id: device_id.to_string(),
                user_id: user_id.to_string(),
            })
            .await?
            .is_some())
    }

    pub async fn revoke_jti(&self, jti: &str, expires_at: i64) -> Result<(), DbError> {
        let now_ts = chrono::Utc::now().timestamp();
        self.pool.delete(&PruneJwtRevocations { now_ts }).await?;
        self.pool
            .insert(&InsertJwtRevocation {
                jti: jti.to_string(),
                expires_at: expires_at.saturating_add(5),
            })
            .await?;
        Ok(())
    }

    pub async fn is_jti_revoked(&self, jti: &str, now_ts: i64) -> Result<bool, DbError> {
        Ok(self
            .pool
            .fetch_optional(&JtiRevokedQuery {
                jti: jti.to_string(),
                now_ts,
            })
            .await?
            .is_some())
    }

    pub async fn create_challenge(&self, rec: &AuthChallengeRecord) -> Result<(), DbError> {
        self.pool
            .delete(&PruneChallenges {
                now_ts: rec.created_at,
                user_id: rec.user_id.clone(),
                device_id: rec.device_id.clone(),
            })
            .await?;

        self.pool.insert(rec).await?;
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
        let affected = self
            .pool
            .update(&ConsumeChallengeUpdate {
                used_at: now_ts,
                challenge_id: challenge_id.to_string(),
                user_id: user_id.to_string(),
                device_id: device_id.to_string(),
            })
            .await?;

        if affected != 1 {
            return Ok(None);
        }

        Ok(self
            .pool
            .fetch_optional(&ChallengeByIdQuery {
                challenge_id: challenge_id.to_string(),
            })
            .await?)
    }

    pub async fn upsert_encrypted_vault(
        &self,
        rec: &EncryptedVaultRecord,
        expected_revision: Option<i64>,
    ) -> Result<EncryptedVaultRecord, DbError> {
        let existing = self
            .pool
            .fetch_optional(&VaultStateQuery {
                vault_id: rec.vault_id.clone(),
                user_id: rec.user_id.clone(),
            })
            .await?;

        match existing {
            None => {
                if !matches!(expected_revision, None | Some(0)) || rec.revision != 1 {
                    return Err(DbError::Conflict(
                        "New vault must start at revision 1 with expected_revision 0/none"
                            .to_string(),
                    ));
                }

                let mut to_insert = rec.clone();
                to_insert.deleted_at = None;
                if let Err(err) = self.pool.insert(&to_insert).await {
                    if is_unique_violation(&err) {
                        return Err(DbError::Conflict(
                            "Concurrent vault creation conflict".to_string(),
                        ));
                    }
                    return Err(DbError::Db(err));
                }

                Ok(to_insert)
            }
            Some(state) => {
                if expected_revision != Some(state.revision) || rec.revision != state.revision + 1 {
                    return Err(DbError::Conflict(format!(
                        "Vault revision conflict: expected {}, next {}",
                        state.revision,
                        state.revision + 1
                    )));
                }

                let affected = self
                    .pool
                    .update(&UpdateEncryptedVault {
                        parent_vault_id: rec.parent_vault_id.clone(),
                        revision: rec.revision,
                        vault_blob_json: rec.vault_blob_json.clone(),
                        updated_by_device_id: rec.updated_by_device_id.clone(),
                        updated_at: rec.updated_at,
                        deleted_at: None,
                        vault_id: rec.vault_id.clone(),
                        user_id: rec.user_id.clone(),
                        expected_revision: state.revision,
                    })
                    .await?;

                if affected != 1 {
                    return Err(DbError::Conflict(
                        "Concurrent vault revision conflict".to_string(),
                    ));
                }

                let mut saved = rec.clone();
                saved.created_at = state.created_at;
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
        Ok(self
            .pool
            .fetch_optional(&VaultLookupQuery {
                vault_id: vault_id.to_string(),
                user_id: user_id.to_string(),
            })
            .await?)
    }

    pub async fn count_user_vaults(&self, user_id: &str) -> Result<i64, DbError> {
        self.count_query(
            "SELECT COUNT(*) AS cnt FROM encrypted_vaults WHERE user_id = $1",
            &[&user_id],
        )
        .await
    }

    pub async fn list_encrypted_vaults(
        &self,
        user_id: &str,
        since_ts: Option<i64>,
    ) -> Result<Vec<EncryptedVaultRecord>, DbError> {
        Ok(self
            .pool
            .filter(&VaultListFilter {
                user_id: user_id.to_string(),
                since_ts,
                page: Some(Pagination::new(Some(500), Some(0))),
            })
            .await?)
    }

    pub async fn soft_delete_encrypted_vault(
        &self,
        user_id: &str,
        vault_id: &str,
        device_id: &str,
        now_ts: i64,
    ) -> Result<Option<i64>, DbError> {
        let Some(row) = self
            .pool
            .fetch_optional(&ActiveVaultRevisionQuery {
                vault_id: vault_id.to_string(),
                user_id: user_id.to_string(),
            })
            .await?
        else {
            return Ok(None);
        };
        let new_rev = row.revision + 1;

        let affected = self
            .pool
            .update(&SoftDeleteVaultUpdate {
                revision: new_rev,
                deleted_at: now_ts,
                updated_at: now_ts,
                updated_by_device_id: device_id.to_string(),
                vault_id: vault_id.to_string(),
                user_id: user_id.to_string(),
                expected_revision: row.revision,
            })
            .await?;

        Ok((affected == 1).then_some(new_rev))
    }

    pub async fn count_user_chunks(&self, user_id: &str) -> Result<i64, DbError> {
        self.count_query(
            "SELECT COUNT(*) AS cnt FROM encrypted_chunks WHERE user_id = $1",
            &[&user_id],
        )
        .await
    }

    pub async fn put_encrypted_chunk(&self, rec: &EncryptedChunkRecord) -> Result<(), DbError> {
        if let Some(existing) = self
            .pool
            .fetch_optional(&ChunkOwnerQuery {
                user_id: rec.user_id.clone(),
                blob_id: rec.blob_id.clone(),
            })
            .await?
        {
            if existing.vault_id == rec.vault_id && existing.file_id == rec.file_id {
                return Ok(());
            }
            return Err(DbError::Conflict(
                "Chunk blob_id already exists under a different vault/file".to_string(),
            ));
        }

        if let Err(err) = self.pool.insert(rec).await {
            if is_unique_violation(&err) {
                return Err(DbError::Conflict(
                    "Concurrent chunk conflict on blob_id".to_string(),
                ));
            }
            return Err(DbError::Db(err));
        }

        Ok(())
    }

    pub async fn get_encrypted_chunk(
        &self,
        user_id: &str,
        blob_id: &str,
    ) -> Result<Option<EncryptedChunkRecord>, DbError> {
        Ok(self
            .pool
            .fetch_optional(&ChunkLookupQuery {
                user_id: user_id.to_string(),
                blob_id: blob_id.to_string(),
            })
            .await?)
    }

    pub async fn count_pending_transfers_for_user(
        &self,
        user_id: &str,
        now_ts: i64,
    ) -> Result<i64, DbError> {
        self.count_query(
            "SELECT COUNT(*) AS cnt FROM transfer_mailbox WHERE user_id = $1 AND expires_at >= $2",
            &[&user_id, &now_ts],
        )
        .await
    }

    pub async fn prune_expired_transfers(&self, now_ts: i64) -> Result<u64, DbError> {
        let deleted = self.pool.delete(&PruneMailboxTransfers { now_ts }).await?;
        let _ = self.pool.delete(&PruneSeenTransfers { now_ts }).await?;
        Ok(deleted)
    }

    pub async fn enqueue_transfer(
        &self,
        rec: &TransferMailboxRecord,
        now_ts: i64,
    ) -> Result<(), DbError> {
        self.prune_expired_transfers(now_ts).await?;

        if self
            .pool
            .fetch_optional(&SeenTransferQuery {
                user_id: rec.user_id.clone(),
                transfer_id: rec.transfer_id.clone(),
            })
            .await?
            .is_some()
        {
            return Err(DbError::Conflict(
                "Duplicate transfer_id replay rejected".to_string(),
            ));
        }

        if let Err(err) = self
            .pool
            .insert(&InsertSeenTransfer {
                user_id: rec.user_id.clone(),
                transfer_id: rec.transfer_id.clone(),
                expires_at: rec.expires_at,
            })
            .await
        {
            if is_unique_violation(&err) {
                return Err(DbError::Conflict(
                    "Duplicate transfer_id replay rejected".to_string(),
                ));
            }
            return Err(DbError::Db(err));
        }

        if let Err(err) = self.pool.insert(rec).await {
            if is_unique_violation(&err) {
                return Err(DbError::Conflict(
                    "Duplicate transfer_id replay rejected".to_string(),
                ));
            }
            return Err(DbError::Db(err));
        }

        Ok(())
    }

    pub async fn list_pending_transfers(
        &self,
        user_id: &str,
        recipient_device_id: &str,
        now_ts: i64,
    ) -> Result<Vec<TransferMailboxRecord>, DbError> {
        Ok(self
            .pool
            .fetch_all(&ListPendingTransfersQuery {
                user_id: user_id.to_string(),
                recipient_device_id: recipient_device_id.to_string(),
                now_ts,
            })
            .await?)
    }

    pub async fn get_pending_transfer(
        &self,
        user_id: &str,
        recipient_device_id: &str,
        transfer_id: &str,
        now_ts: i64,
    ) -> Result<Option<TransferMailboxRecord>, DbError> {
        Ok(self
            .pool
            .fetch_optional(&GetPendingTransferQuery {
                transfer_id: transfer_id.to_string(),
                user_id: user_id.to_string(),
                recipient_device_id: recipient_device_id.to_string(),
                now_ts,
            })
            .await?)
    }

    pub async fn purge_transfer_on_ack(
        &self,
        user_id: &str,
        recipient_device_id: &str,
        transfer_id: &str,
    ) -> Result<bool, DbError> {
        let deleted = self
            .pool
            .delete(&PurgeMailboxAck {
                transfer_id: transfer_id.to_string(),
                user_id: user_id.to_string(),
                recipient_device_id: recipient_device_id.to_string(),
            })
            .await?;
        Ok(deleted == 1)
    }
}

fn is_unique_violation(err: &ParsqlError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("23505") || msg.contains("duplicate") || msg.contains("unique")
}
