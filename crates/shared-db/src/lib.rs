use std::collections::HashMap;
use std::env;
use std::fmt;
use std::sync::Arc;

use clrinf_adapters::AppError;
use clrinf_core::auth::AuthError as ClrinfAuthError;
use clrinf_core::{HealthProbe, ReplayGuard};
use clrinf_parsql::{
    ParsqlErrorExt, ParsqlScramDbReplayGuard, ReplayResultExt, ReplaySchema, ScramDbProbe,
};
use parsql::migrations::AsyncMigrationRunner;
use parsql::scramdb::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{error, info};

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

/// Bridges `shared-db` results into safe, non-leaking HTTP [`clrinf_adapters::AppError`]
/// backed by [`clrinf_parsql::ParsqlResultExt`].
pub trait DbResultExt<T> {
    fn into_api_err(self) -> Result<T, AppError>;
    fn or_conflict(self, code: &'static str) -> Result<T, AppError>;
}

impl<T> DbResultExt<T> for Result<T, DbError> {
    fn into_api_err(self) -> Result<T, AppError> {
        self.or_conflict("CONFLICT")
    }

    fn or_conflict(self, code: &'static str) -> Result<T, AppError> {
        self.map_err(|err| match err {
            DbError::Conflict(msg) => AppError::conflict_code(code, msg),
            DbError::NotFound => AppError::not_found_code("NOT_FOUND", "Requested record was not found"),
            DbError::InvalidState(msg) => {
                error!(error = %msg, "ScramDB invalid record state");
                AppError::unavailable_code("DB_UNAVAILABLE", "Database unavailable")
            }
            DbError::Db(parsql_err) => parsql_err
                .into_app_error_builder()
                .unique_conflict(code, "Resource conflict")
                .unavailable("DB_UNAVAILABLE", "Database unavailable")
                .build(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, SqlEnum)]
#[serde(rename_all = "snake_case")]
#[sql_enum(rename_all = "snake_case")]
pub enum DeviceStatus {
    Trusted,
    Pending,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, FromRow, Insertable, SqlParams)]
#[table("devices")]
pub struct DeviceRecord {
    pub device_id: String,
    pub user_id: String,
    pub device_name: String,
    pub platform: String,
    #[column(sql_enum)]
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

// --- Internal parsql Query / Filter Models ---

#[derive(Insertable, SqlParams)]
#[table("users")]
#[on_conflict("username", do_nothing)]
struct InsertUser<'a> {
    username: &'a str,
    password_hash: &'a str,
    created_at: i64,
    updated_at: i64,
}

#[derive(Filterable, Default)]
#[table("encrypted_vaults")]
#[result(EncryptedVaultRecord)]
#[select_columns]
#[default_order_by("updated_at ASC")]
struct VaultFilter<'a> {
    #[scope]
    #[filter(op = "eq")]
    user_id: &'a str,
    #[filter(op = "gte", column = "updated_at")]
    since_ts: Option<i64>,
    #[paginate]
    page: Option<Pagination>,
}

#[derive(Updateable, UpdateParams)]
#[table("encrypted_vaults")]
#[scope("user_id")]
#[update("parent_vault_id, vault_blob_json, updated_by_device_id, updated_at")]
#[update_expr("deleted_at = NULL")]
#[where_clause("vault_id = :vault_id AND user_id = :user_id")]
struct UpdateEncryptedVault<'a> {
    parent_vault_id: Option<&'a str>,
    vault_blob_json: &'a str,
    updated_by_device_id: &'a str,
    updated_at: i64,
    vault_id: &'a str,
    user_id: &'a str,
    #[version]
    revision: i64,
}

/// Persistent ScramDB (PostgreSQL wire protocol v3) data access layer powered by `parsql` & `clrinf-parsql`.
#[derive(Clone)]
pub struct DbStore {
    pool: Pool,
    jwt_revocations: ParsqlScramDbReplayGuard,
    seen_transfers: ParsqlScramDbReplayGuard,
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
        let jwt_revocations = ParsqlScramDbReplayGuard::from_pool_with_schema(
            pool.clone(),
            ReplaySchema::unscoped("jwt_revocations", "jti", "expires_at"),
        )
        .map_err(|e| DbError::InvalidState(e.to_string()))?;
        let seen_transfers = ParsqlScramDbReplayGuard::from_pool_with_schema(
            pool.clone(),
            ReplaySchema::unscoped("seen_transfers", "transfer_id", "expires_at")
                .with_scope_column("user_id"),
        )
        .map_err(|e| DbError::InvalidState(e.to_string()))?;
        let store = Self {
            pool,
            jwt_revocations,
            seen_transfers,
        };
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

    pub async fn ping(&self) -> Result<(), DbError> {
        let client = self.client().await?;
        client
            .simple_query("SELECT 1")
            .await
            .map_err(|e| DbError::Db(ParsqlError::Database(e.to_string())))?;
        Ok(())
    }

    pub fn health_probe(&self) -> Arc<dyn HealthProbe> {
        Arc::new(ScramDbProbe::from_pool("scramdb", self.pool.clone()))
    }

    /// Apply the embedded Faz 2 schema via `parsql::migrations::AsyncMigrationRunner`
    /// (with concurrent startup retry and advisory-lock graceful fallback on ScramDB).
    pub async fn init_schema(&self) -> Result<(), DbError> {
        let mut runner = AsyncMigrationRunner::new();
        runner.add_sql(
            1,
            "initial_schema",
            include_str!("../migrations/001_initial_schema.sql"),
        );
        let report = runner
            .run_pool(&self.pool)
            .await
            .map_err(|e| DbError::Db(ParsqlError::Database(e.to_string())))?;
        if let Some(failure) = report.failed.first() {
            return Err(DbError::Db(ParsqlError::Database(
                failure
                    .error
                    .clone()
                    .unwrap_or_else(|| "Schema migration failed".to_string()),
            )));
        }
        Ok(())
    }

    pub async fn seed_users_if_missing(
        &self,
        users: &HashMap<String, String>,
        now_ts: i64,
    ) -> Result<(), DbError> {
        let batch: Vec<InsertUser<'_>> = users
            .iter()
            .map(|(username, password_hash)| InsertUser {
                username: username.as_str(),
                password_hash: password_hash.as_str(),
                created_at: now_ts,
                updated_at: now_ts,
            })
            .collect();
        self.pool.insert_many(&batch).await?;
        Ok(())
    }

    pub async fn get_user_password_hash(&self, username: &str) -> Result<Option<String>, DbError> {
        Ok(self
            .pool
            .fetch_scalar_opt(&sql_query!(
                "SELECT password_hash FROM users WHERE username = :username" => String,
                username
            ))
            .await?)
    }

    pub async fn count_trusted_devices(&self, user_id: &str) -> Result<i64, DbError> {
        Ok(self
            .pool
            .fetch_scalar(&sql_query!(
                "SELECT COUNT(*) FROM devices WHERE user_id = :user_id AND status = 'trusted'" => i64,
                user_id
            ))
            .await?)
    }

    pub async fn count_all_devices(&self, user_id: &str) -> Result<i64, DbError> {
        Ok(self
            .pool
            .fetch_scalar(&sql_query!(
                "SELECT COUNT(*) FROM devices WHERE user_id = :user_id" => i64,
                user_id
            ))
            .await?)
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
            .exec(&sql_exec!(
                "INSERT INTO tofu_bootstrap (user_id, device_id, bootstrapped_at) VALUES (:user_id, :device_id, :now_ts)",
                user_id,
                device_id,
                now_ts,
            ))
            .await
        {
            Ok(_) => Ok(true),
            Err(err) if err.is_unique_violation() => Ok(false),
            Err(err) => Err(DbError::Db(err)),
        }
    }

    pub async fn get_device(&self, device_id: &str) -> Result<Option<DeviceRecord>, DbError> {
        Ok(self
            .pool
            .fetch_optional(&sql_query!(
                // Auth / registration lookup by globally unique device_id prior to user scoping.
                unscoped "SELECT :cols(DeviceRecord) FROM devices WHERE device_id = :device_id" => DeviceRecord,
                device_id
            ))
            .await?)
    }

    pub async fn list_devices_for_user(&self, user_id: &str) -> Result<Vec<DeviceRecord>, DbError> {
        Ok(self
            .pool
            .fetch_all(&sql_query!(
                "SELECT :cols(DeviceRecord) FROM devices WHERE user_id = :user_id ORDER BY created_at ASC LIMIT 100" => DeviceRecord,
                user_id
            ))
            .await?)
    }

    pub async fn insert_device(&self, rec: &DeviceRecord) -> Result<(), DbError> {
        if self.get_device(&rec.device_id).await?.is_some() {
            return Err(DbError::Conflict(format!(
                "Device '{}' is already registered",
                rec.device_id
            )));
        }

        if let Err(err) = self.pool.insert(rec).await {
            if err.is_unique_violation() {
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
            .exec(&sql_exec!(
                "UPDATE devices SET status = 'trusted', trust_cert_json = :trust_cert_json, approved_at = :approved_at WHERE device_id = :device_id AND user_id = :user_id AND status = 'pending'",
                trust_cert_json,
                approved_at,
                device_id,
                user_id,
            ))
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
            .exec(&sql_exec!(
                "UPDATE devices SET status = 'revoked', revoked_at = :revoked_at WHERE device_id = :device_id AND user_id = :user_id AND status != 'revoked'",
                revoked_at,
                device_id,
                user_id,
            ))
            .await?;
        Ok(affected == 1)
    }

    pub async fn is_device_trusted(&self, user_id: &str, device_id: &str) -> Result<bool, DbError> {
        Ok(self
            .pool
            .fetch_exists(&sql_query!(
                "SELECT 1 FROM devices WHERE device_id = :device_id AND user_id = :user_id AND status = 'trusted'",
                device_id,
                user_id,
            ))
            .await?)
    }

    pub async fn revoke_jti(&self, jti: &str, expires_at: i64) -> Result<(), DbError> {
        let _ = self.jwt_revocations.purge_expired().await;
        let exp_ms = expires_at.saturating_add(5).saturating_mul(1000);
        self.jwt_revocations
            .revoke("", jti, exp_ms)
            .await
            .into_parsql_error()?;
        Ok(())
    }

    pub async fn is_jti_revoked(&self, jti: &str, _now_ts: i64) -> Result<bool, DbError> {
        Ok(self
            .jwt_revocations
            .is_revoked("", jti)
            .await
            .into_parsql_error()?)
    }

    /// Validates an authenticated JWT session against ScramDB revocation and device trust state.
    pub async fn validate_claims_session(
        &self,
        jti: &str,
        user_id: &str,
        device_id: Option<&str>,
        require_device: bool,
    ) -> Result<(), ClrinfAuthError> {
        if require_device && device_id.is_none() {
            return Err(ClrinfAuthError::Forbidden(
                "Device-bound JWT is required for vault relay operations".to_string(),
            ));
        }
        let now = chrono::Utc::now().timestamp();
        if self
            .is_jti_revoked(jti, now)
            .await
            .map_err(|e| ClrinfAuthError::Other(e.to_string()))?
        {
            return Err(ClrinfAuthError::SessionRevoked);
        }
        if let Some(dev_id) = device_id
            && !self
                .is_device_trusted(user_id, dev_id)
                .await
                .map_err(|e| ClrinfAuthError::Other(e.to_string()))?
        {
            return Err(ClrinfAuthError::SessionRevoked);
        }
        Ok(())
    }

    pub async fn create_challenge(&self, rec: &AuthChallengeRecord) -> Result<(), DbError> {
        self.pool
            .exec(&sql_exec!(
                "DELETE FROM auth_challenges WHERE expires_at < :now_ts OR (user_id = :user_id AND device_id = :device_id AND used_at IS NULL)",
                now_ts = rec.created_at,
                user_id = rec.user_id.as_str(),
                device_id = rec.device_id.as_str(),
            ))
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
        Ok(self
            .pool
            .fetch_optional(&sql_query!(
                "UPDATE auth_challenges SET used_at = :used_at WHERE challenge_id = :challenge_id AND user_id = :user_id AND device_id = :device_id AND used_at IS NULL AND expires_at >= :used_at RETURNING :cols(AuthChallengeRecord)" => AuthChallengeRecord,
                used_at = now_ts,
                challenge_id,
                user_id,
                device_id,
            ))
            .await?)
    }

    pub async fn upsert_encrypted_vault(
        &self,
        rec: &EncryptedVaultRecord,
        expected_revision: Option<i64>,
    ) -> Result<EncryptedVaultRecord, DbError> {
        let existing = self
            .pool
            .fetch_optional(&sql_query!(
                "SELECT revision, created_at FROM encrypted_vaults WHERE vault_id = :vault_id AND user_id = :user_id" => (i64, i64),
                vault_id = rec.vault_id.as_str(),
                user_id = rec.user_id.as_str(),
            ))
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
                    if err.is_unique_violation() {
                        return Err(DbError::Conflict(
                            "Concurrent vault creation conflict".to_string(),
                        ));
                    }
                    return Err(DbError::Db(err));
                }

                Ok(to_insert)
            }
            Some((revision, created_at)) => {
                if expected_revision != Some(revision) || rec.revision != revision + 1 {
                    return Err(DbError::Conflict(format!(
                        "Vault revision conflict: expected {}, next {}",
                        revision,
                        revision + 1
                    )));
                }

                let upd = UpdateEncryptedVault {
                    parent_vault_id: rec.parent_vault_id.as_deref(),
                    vault_blob_json: rec.vault_blob_json.as_str(),
                    updated_by_device_id: rec.updated_by_device_id.as_str(),
                    updated_at: rec.updated_at,
                    vault_id: rec.vault_id.as_str(),
                    user_id: rec.user_id.as_str(),
                    revision,
                };
                if let Err(err) = self.pool.update_optimistic(&upd).await {
                    if err.is_conflict() {
                        return Err(DbError::Conflict(
                            "Concurrent vault revision conflict".to_string(),
                        ));
                    }
                    return Err(DbError::Db(err));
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
        Ok(self
            .pool
            .fetch_optional(&sql_query!(
                "SELECT :cols(EncryptedVaultRecord) FROM encrypted_vaults WHERE vault_id = :vault_id AND user_id = :user_id" => EncryptedVaultRecord,
                vault_id,
                user_id,
            ))
            .await?)
    }

    pub async fn count_user_vaults(&self, user_id: &str) -> Result<i64, DbError> {
        Ok(self
            .pool
            .fetch_scalar(&sql_query!(
                "SELECT COUNT(*) FROM encrypted_vaults WHERE user_id = :user_id" => i64,
                user_id
            ))
            .await?)
    }

    pub async fn list_encrypted_vaults(
        &self,
        user_id: &str,
        since_ts: Option<i64>,
    ) -> Result<Vec<EncryptedVaultRecord>, DbError> {
        Ok(self
            .pool
            .filter(&VaultFilter {
                user_id,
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
        Ok(self
            .pool
            .fetch_scalar_opt(&sql_query!(
                "UPDATE encrypted_vaults SET revision = revision + 1, deleted_at = :now_ts, updated_at = :now_ts, updated_by_device_id = :device_id WHERE vault_id = :vault_id AND user_id = :user_id AND deleted_at IS NULL RETURNING revision" => i64,
                now_ts,
                device_id,
                vault_id,
                user_id,
            ))
            .await?)
    }

    pub async fn count_user_chunks(&self, user_id: &str) -> Result<i64, DbError> {
        Ok(self
            .pool
            .fetch_scalar(&sql_query!(
                "SELECT COUNT(*) FROM encrypted_chunks WHERE user_id = :user_id" => i64,
                user_id
            ))
            .await?)
    }

    pub async fn put_encrypted_chunk(&self, rec: &EncryptedChunkRecord) -> Result<(), DbError> {
        if let Some((vault_id, file_id)) = self
            .pool
            .fetch_optional(&sql_query!(
                "SELECT vault_id, file_id FROM encrypted_chunks WHERE user_id = :user_id AND blob_id = :blob_id" => (String, String),
                user_id = rec.user_id.as_str(),
                blob_id = rec.blob_id.as_str(),
            ))
            .await?
        {
            if vault_id == rec.vault_id && file_id == rec.file_id {
                return Ok(());
            }
            return Err(DbError::Conflict(
                "Chunk blob_id already exists under a different vault/file".to_string(),
            ));
        }

        if let Err(err) = self.pool.insert(rec).await {
            if err.is_unique_violation() {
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
            .fetch_optional(&sql_query!(
                "SELECT :cols(EncryptedChunkRecord) FROM encrypted_chunks WHERE user_id = :user_id AND blob_id = :blob_id" => EncryptedChunkRecord,
                user_id,
                blob_id,
            ))
            .await?)
    }

    pub async fn count_pending_transfers_for_user(
        &self,
        user_id: &str,
        now_ts: i64,
    ) -> Result<i64, DbError> {
        Ok(self
            .pool
            .fetch_scalar(&sql_query!(
                "SELECT COUNT(*) FROM transfer_mailbox WHERE user_id = :user_id AND expires_at >= :now_ts" => i64,
                user_id,
                now_ts,
            ))
            .await?)
    }

    pub async fn prune_expired_transfers(&self, now_ts: i64) -> Result<u64, DbError> {
        let deleted = self
            .pool
            .exec(&sql_exec!(
                // Global TTL expiry cleanup across all users.
                unscoped "DELETE FROM transfer_mailbox WHERE expires_at < :now_ts",
                now_ts
            ))
            .await?;
        let _ = self.seen_transfers.purge_expired().await;
        Ok(deleted)
    }

    pub async fn enqueue_transfer(
        &self,
        rec: &TransferMailboxRecord,
        now_ts: i64,
    ) -> Result<(), DbError> {
        self.prune_expired_transfers(now_ts).await?;

        let ttl_secs = u64::try_from(rec.expires_at.saturating_sub(now_ts).max(1)).unwrap_or(1);
        let ttl_ms = ttl_secs.saturating_mul(1000);
        let claimed = self
            .seen_transfers
            .claim_once(&rec.user_id, &rec.transfer_id, ttl_ms)
            .await
            .into_parsql_error()?;
        if !claimed {
            return Err(DbError::Conflict(
                "Duplicate transfer_id replay rejected".to_string(),
            ));
        }

        if let Err(err) = self.pool.insert(rec).await {
            if err.is_unique_violation() {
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
            .fetch_all(&sql_query!(
                "SELECT :cols(TransferMailboxRecord) FROM transfer_mailbox WHERE user_id = :user_id AND recipient_device_id = :recipient_device_id AND expires_at >= :now_ts ORDER BY created_at ASC LIMIT 200" => TransferMailboxRecord,
                user_id,
                recipient_device_id,
                now_ts,
            ))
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
            .fetch_optional(&sql_query!(
                "SELECT :cols(TransferMailboxRecord) FROM transfer_mailbox WHERE transfer_id = :transfer_id AND user_id = :user_id AND recipient_device_id = :recipient_device_id AND expires_at >= :now_ts" => TransferMailboxRecord,
                transfer_id,
                user_id,
                recipient_device_id,
                now_ts,
            ))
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
            .exec(&sql_exec!(
                "DELETE FROM transfer_mailbox WHERE transfer_id = :transfer_id AND user_id = :user_id AND recipient_device_id = :recipient_device_id",
                transfer_id,
                user_id,
                recipient_device_id,
            ))
            .await?;
        Ok(deleted == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parsql::core::dialect::Postgres;
    use parsql::core::traits::{DynamicQuery, SqlCommand};

    #[test]
    fn scoped_vault_filter_and_update_enforce_user_isolation() {
        let filter = VaultFilter {
            user_id: "alice",
            since_ts: Some(1_700_000_000),
            page: None,
        };
        let (sql, params) = filter.build_query().unwrap();
        assert!(sql.contains("\"user_id\" = $1"), "unexpected SQL: {sql}");
        assert_eq!(params.len(), 2);

        let update_sql = <UpdateEncryptedVault<'_> as SqlCommand<Postgres>>::SQL;
        assert!(update_sql.contains("user_id = $6"), "unexpected SQL: {update_sql}");
        assert!(update_sql.contains("\"revision\" = $7"), "unexpected SQL: {update_sql}");
    }
}
