use std::fmt;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Key as AesKey, Nonce as AesNonce};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};
use thiserror::Error;
use uuid::Uuid;
use vault_core::{DevicePublicIdentity, EncryptedFileChunk, VaultBlob};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const NONCE_LEN: usize = 12;
const WRAP_AAD_DOMAIN: &[u8] = b"crypt-app:mobile-store:v1";

#[derive(Debug, Error)]
pub enum MobileStoreError {
    #[error("SQLite error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("Crypto wrap/unwrap failed")]
    Crypto,
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid input: {0}")]
    InvalidInput(String),
}

/// 256-bit wrapping key protecting sensitive columns in SQLite (`encrypted_secret_blob`,
/// `encrypted_access_token`). In Android/iOS production builds, provide this key via platform
/// Keystore / Secure Enclave bindings implementing [`KeystoreProvider`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterWrapKey([u8; 32]);

impl MasterWrapKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn generate() -> Result<Self, MobileStoreError> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| MobileStoreError::Crypto)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for MasterWrapKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("MasterWrapKey").field(&"[REDACTED]").finish()
    }
}

/// Hardware/OS keystore boundary for obtaining the device-local SQLite secret wrapping key.
///
/// Desktop & integration fallback: [`FileKeystoreProvider`].
/// Mobile target override: wrap/unwrap `MasterWrapKey` using Android Keystore (`AES/GCM`)
/// or iOS Keychain / Secure Enclave (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
pub trait KeystoreProvider: Send + Sync {
    fn load_or_create_master_key(&self) -> Result<MasterWrapKey, MobileStoreError>;
}

/// App-private local file keystore (`0o600` on Unix) used on Desktop and as fallback storage.
#[derive(Debug, Clone)]
pub struct FileKeystoreProvider {
    key_path: PathBuf,
}

impl FileKeystoreProvider {
    pub fn new(key_path: impl Into<PathBuf>) -> Self {
        Self {
            key_path: key_path.into(),
        }
    }
}

fn read_existing_master_key(path: &Path) -> Result<MasterWrapKey, MobileStoreError> {
    let mut buf = Zeroizing::new(Vec::new());
    OpenOptions::new()
        .read(true)
        .open(path)?
        .read_to_end(&mut buf)?;
    let arr: [u8; 32] = buf
        .as_slice()
        .try_into()
        .map_err(|_| MobileStoreError::InvalidInput("Corrupt keystore key length".into()))?;
    Ok(MasterWrapKey::from_bytes(arr))
}

fn write_new_key_file(path: &Path, key: &MasterWrapKey) -> std::io::Result<()> {
    #[cfg(unix)]
    let mut opts = {
        use std::os::unix::fs::OpenOptionsExt;
        let mut o = OpenOptions::new();
        o.mode(0o600);
        o
    };
    #[cfg(not(unix))]
    let mut opts = OpenOptions::new();

    let mut file = opts.write(true).create_new(true).open(path)?;
    file.write_all(key.as_bytes())?;
    file.sync_all()
}

impl KeystoreProvider for FileKeystoreProvider {
    fn load_or_create_master_key(&self) -> Result<MasterWrapKey, MobileStoreError> {
        if self.key_path.exists() {
            return read_existing_master_key(&self.key_path);
        }

        if let Some(parent) = self.key_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
        }

        let key = MasterWrapKey::generate()?;
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|_| MobileStoreError::Crypto)?;
        let mut hex = String::with_capacity(16);
        for b in rnd {
            hex.push_str(&format!("{b:02x}"));
        }
        let file_name = self
            .key_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("keystore.key");
        let tmp_path = self.key_path.with_file_name(format!(".{file_name}.{hex}.tmp"));

        write_new_key_file(&tmp_path, &key)?;
        let link_res = std::fs::hard_link(&tmp_path, &self.key_path);
        let _ = std::fs::remove_file(&tmp_path);

        match link_res {
            Ok(()) => Ok(key),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                read_existing_master_key(&self.key_path)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
                ) =>
            {
                match write_new_key_file(&self.key_path, &key) {
                    Ok(()) => Ok(key),
                    Err(e2) if e2.kind() == std::io::ErrorKind::AlreadyExists => {
                        read_existing_master_key(&self.key_path)
                    }
                    Err(e2) => Err(MobileStoreError::Io(e2)),
                }
            }
            Err(e) => Err(MobileStoreError::Io(e)),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    Synced,
    Dirty,
}

impl SyncState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Synced => "synced",
            Self::Dirty => "dirty",
        }
    }

    fn parse(raw: &str) -> Result<Self, MobileStoreError> {
        match raw {
            "synced" => Ok(Self::Synced),
            "dirty" => Ok(Self::Dirty),
            other => Err(MobileStoreError::InvalidInput(format!(
                "Invalid sync_state: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OutboxKind {
    UpsertVault,
    DeleteVault,
    UploadChunk,
    SubmitTransfer,
    AckTransfer,
}

impl OutboxKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UpsertVault => "upsert_vault",
            Self::DeleteVault => "delete_vault",
            Self::UploadChunk => "upload_chunk",
            Self::SubmitTransfer => "submit_transfer",
            Self::AckTransfer => "ack_transfer",
        }
    }

    fn parse(raw: &str) -> Result<Self, MobileStoreError> {
        match raw {
            "upsert_vault" => Ok(Self::UpsertVault),
            "delete_vault" => Ok(Self::DeleteVault),
            "upload_chunk" => Ok(Self::UploadChunk),
            "submit_transfer" => Ok(Self::SubmitTransfer),
            "ack_transfer" => Ok(Self::AckTransfer),
            other => Err(MobileStoreError::InvalidInput(format!(
                "Invalid outbox kind: {other}"
            ))),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct StoredDeviceRecord {
    #[zeroize(skip)]
    pub user_id: String,
    #[zeroize(skip)]
    pub device_id: String,
    pub secret_json: String,
    #[zeroize(skip)]
    pub public_identity: DevicePublicIdentity,
    #[zeroize(skip)]
    pub updated_at: i64,
}

impl fmt::Debug for StoredDeviceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredDeviceRecord")
            .field("user_id", &self.user_id)
            .field("device_id", &self.device_id)
            .field("secret_json", &"[REDACTED]")
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedVaultRecord {
    pub vault_id: String,
    pub user_id: String,
    pub parent_vault_id: Option<String>,
    pub revision: u64,
    pub vault: VaultBlob,
    pub updated_by_device_id: String,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
    pub sync_state: SyncState,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedChunkRecord {
    pub user_id: String,
    pub blob_id: String,
    pub vault_id: String,
    pub file_id: String,
    pub chunk_index: u32,
    pub chunk: EncryptedFileChunk,
    pub size_bytes: u64,
    pub synced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedTrustedDevice {
    pub device_id: String,
    pub user_id: String,
    pub device_name: String,
    pub platform: String,
    pub status: String,
    pub public_identity: DevicePublicIdentity,
    pub trust_cert_json: Option<String>,
    pub sas_code: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxOpRecord {
    pub op_id: String,
    pub user_id: String,
    pub kind: OutboxKind,
    pub entity_id: String,
    pub payload_json: String,
    pub created_at: i64,
    pub retry_count: i64,
    pub last_error: Option<String>,
}

/// Embedded offline-first SQLite store for Mobile and Desktop Tauri clients.
#[derive(Clone)]
pub struct MobileStore {
    pool: SqlitePool,
    master_key: MasterWrapKey,
}

impl MobileStore {
    /// Open or create a persistent SQLite database at `db_path` with WAL mode & `secure_delete`.
    pub async fn connect_file(
        db_path: &Path,
        master_key: MasterWrapKey,
    ) -> Result<Self, MobileStoreError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let opts = SqliteConnectOptions::new()
            .filename(db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .pragma("secure_delete", "ON");
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await?;

        let store = Self { pool, master_key };
        store.init_schema().await?;
        Ok(store)
    }

    /// Create an ephemeral single-connection in-memory SQLite store (unit tests).
    pub async fn connect_in_memory(master_key: MasterWrapKey) -> Result<Self, MobileStoreError> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")
            .map_err(|e| MobileStoreError::InvalidInput(e.to_string()))?
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;

        let store = Self { pool, master_key };
        store.init_schema().await?;
        Ok(store)
    }

    pub async fn init_schema(&self) -> Result<(), MobileStoreError> {
        let statements = [
            "CREATE TABLE IF NOT EXISTS local_device_identities (
                user_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                public_identity_json TEXT NOT NULL,
                encrypted_secret_blob BLOB NOT NULL,
                encrypted_access_token BLOB,
                updated_at INTEGER NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS local_vaults (
                user_id TEXT NOT NULL,
                vault_id TEXT NOT NULL,
                parent_vault_id TEXT,
                revision INTEGER NOT NULL,
                vault_blob_json TEXT NOT NULL,
                updated_by_device_id TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                deleted_at INTEGER,
                sync_state TEXT NOT NULL CHECK (sync_state IN ('synced', 'dirty')),
                PRIMARY KEY (user_id, vault_id)
            )",
            "CREATE INDEX IF NOT EXISTS idx_local_vaults_user_updated
                ON local_vaults(user_id, updated_at)",
            "CREATE TABLE IF NOT EXISTS local_chunks (
                user_id TEXT NOT NULL,
                blob_id TEXT NOT NULL,
                vault_id TEXT NOT NULL,
                file_id TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                chunk_json TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                synced INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (user_id, blob_id)
            )",
            "CREATE INDEX IF NOT EXISTS idx_local_chunks_unsynced
                ON local_chunks(user_id, synced)",
            "CREATE TABLE IF NOT EXISTS trusted_devices (
                user_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                platform TEXT NOT NULL,
                status TEXT NOT NULL,
                public_identity_json TEXT NOT NULL,
                trust_cert_json TEXT,
                sas_code TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (user_id, device_id)
            )",
            "CREATE TABLE IF NOT EXISTS pending_outbox (
                op_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                kind TEXT NOT NULL CHECK (kind IN ('upsert_vault', 'delete_vault', 'upload_chunk', 'submit_transfer', 'ack_transfer')),
                entity_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            )",
            "CREATE INDEX IF NOT EXISTS idx_pending_outbox_user_created
                ON pending_outbox(user_id, created_at)",
            "CREATE TABLE IF NOT EXISTS seen_transfer_ids (
                user_id TEXT NOT NULL,
                transfer_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (user_id, transfer_id)
            )",
            "CREATE INDEX IF NOT EXISTS idx_seen_transfer_ids_user_exp
                ON seen_transfer_ids(user_id, expires_at)",
        ];

        for stmt in statements {
            sqlx::query(stmt).execute(&self.pool).await?;
        }
        Ok(())
    }

    fn build_aad(purpose: &str, user_id: &str, extra: &[u8]) -> Vec<u8> {
        let mut aad =
            Vec::with_capacity(WRAP_AAD_DOMAIN.len() + purpose.len() + user_id.len() + extra.len() + 8);
        aad.extend_from_slice(WRAP_AAD_DOMAIN);
        aad.extend_from_slice(&(purpose.len() as u32).to_be_bytes());
        aad.extend_from_slice(purpose.as_bytes());
        aad.extend_from_slice(&(user_id.len() as u32).to_be_bytes());
        aad.extend_from_slice(user_id.as_bytes());
        aad.extend_from_slice(&(extra.len() as u32).to_be_bytes());
        aad.extend_from_slice(extra);
        aad
    }

    fn wrap_secret(
        &self,
        purpose: &str,
        user_id: &str,
        extra_aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, MobileStoreError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| MobileStoreError::Crypto)?;

        let key = AesKey::<Aes256GcmSiv>::from(*self.master_key.as_bytes());
        let cipher = Aes256GcmSiv::new(&key);
        let aad = Self::build_aad(purpose, user_id, extra_aad);
        let ct = cipher
            .encrypt(
                &AesNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| MobileStoreError::Crypto)?;

        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn unwrap_secret(
        &self,
        purpose: &str,
        user_id: &str,
        extra_aad: &[u8],
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, MobileStoreError> {
        if blob.len() <= NONCE_LEN {
            return Err(MobileStoreError::Crypto);
        }
        let nonce: [u8; NONCE_LEN] = blob[..NONCE_LEN]
            .try_into()
            .map_err(|_| MobileStoreError::Crypto)?;
        let ct = &blob[NONCE_LEN..];

        let key = AesKey::<Aes256GcmSiv>::from(*self.master_key.as_bytes());
        let cipher = Aes256GcmSiv::new(&key);
        let aad = Self::build_aad(purpose, user_id, extra_aad);
        let plain = cipher
            .decrypt(
                &AesNonce::from(nonce),
                Payload { msg: ct, aad: &aad },
            )
            .map_err(|_| MobileStoreError::Crypto)?;
        Ok(Zeroizing::new(plain))
    }

    // --- Device Identity & Encrypted Bearer Session Token ---

    pub async fn save_device_identity(
        &self,
        user_id: &str,
        secret_json: &str,
        public_identity: &DevicePublicIdentity,
        updated_at: i64,
    ) -> Result<(), MobileStoreError> {
        if user_id.trim().is_empty() || secret_json.trim().is_empty() {
            return Err(MobileStoreError::InvalidInput(
                "user_id and secret_json are required".into(),
            ));
        }

        let public_json = serde_json::to_string(public_identity)?;
        let encrypted_secret = self.wrap_secret(
            "device-secret",
            user_id,
            public_json.as_bytes(),
            secret_json.as_bytes(),
        )?;

        sqlx::query(
            "INSERT INTO local_device_identities
                (user_id, device_id, public_identity_json, encrypted_secret_blob, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(user_id) DO UPDATE SET
                device_id = excluded.device_id,
                public_identity_json = excluded.public_identity_json,
                encrypted_secret_blob = excluded.encrypted_secret_blob,
                updated_at = excluded.updated_at",
        )
        .bind(user_id)
        .bind(&public_identity.device_id)
        .bind(public_json)
        .bind(encrypted_secret)
        .bind(updated_at)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn load_device_identity(
        &self,
        user_id: &str,
    ) -> Result<Option<StoredDeviceRecord>, MobileStoreError> {
        let row = sqlx::query(
            "SELECT device_id, public_identity_json, encrypted_secret_blob, updated_at
             FROM local_device_identities
             WHERE user_id = ?1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        let device_id: String = row.try_get("device_id")?;
        let public_json: String = row.try_get("public_identity_json")?;
        let encrypted_blob: Vec<u8> = row.try_get("encrypted_secret_blob")?;
        let updated_at: i64 = row.try_get("updated_at")?;

        let plain =
            self.unwrap_secret("device-secret", user_id, public_json.as_bytes(), &encrypted_blob)?;
        let secret_str = std::str::from_utf8(plain.as_slice())
            .map_err(|_| MobileStoreError::InvalidInput("Non-UTF8 device secret".into()))?;
        let public_identity: DevicePublicIdentity = serde_json::from_str(&public_json)?;
        if public_identity.device_id != device_id {
            return Err(MobileStoreError::Crypto);
        }

        Ok(Some(StoredDeviceRecord {
            user_id: user_id.to_string(),
            device_id,
            secret_json: secret_str.to_owned(),
            public_identity,
            updated_at,
        }))
    }

    pub async fn save_access_token(
        &self,
        user_id: &str,
        access_token: Option<&str>,
    ) -> Result<(), MobileStoreError> {
        let encrypted_token = match access_token {
            Some(tok) if !tok.trim().is_empty() => Some(self.wrap_secret(
                "access-token",
                user_id,
                b"",
                tok.as_bytes(),
            )?),
            _ => None,
        };

        let res = sqlx::query(
            "UPDATE local_device_identities
             SET encrypted_access_token = ?2
             WHERE user_id = ?1",
        )
        .bind(user_id)
        .bind(encrypted_token)
        .execute(&self.pool)
        .await?;

        if res.rows_affected() == 0 {
            return Err(MobileStoreError::InvalidInput(format!(
                "No local device identity saved for user '{user_id}'"
            )));
        }
        Ok(())
    }

    pub async fn load_access_token(
        &self,
        user_id: &str,
    ) -> Result<Option<String>, MobileStoreError> {
        let row = sqlx::query(
            "SELECT encrypted_access_token
             FROM local_device_identities
             WHERE user_id = ?1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        let encrypted_token: Option<Vec<u8>> = row.try_get("encrypted_access_token")?;
        let Some(blob) = encrypted_token else {
            return Ok(None);
        };

        let plain = self.unwrap_secret("access-token", user_id, b"", &blob)?;
        let token = std::str::from_utf8(plain.as_slice())
            .map_err(|_| MobileStoreError::InvalidInput("Non-UTF8 access token".into()))?;
        Ok(Some(token.to_owned()))
    }

    pub async fn clear_device_identity(&self, user_id: &str) -> Result<(), MobileStoreError> {
        sqlx::query("DELETE FROM local_device_identities WHERE user_id = ?1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // --- Offline-First Vault Cache ---

    pub async fn upsert_local_vault(
        &self,
        user_id: &str,
        vault: &VaultBlob,
        updated_by_device_id: &str,
        updated_at: i64,
        deleted_at: Option<i64>,
        sync_state: SyncState,
    ) -> Result<(), MobileStoreError> {
        let revision = i64::try_from(vault.revision)
            .map_err(|_| MobileStoreError::InvalidInput("Vault revision overflow".into()))?;
        let vault_blob_json = serde_json::to_string(vault)?;

        sqlx::query(
            "INSERT INTO local_vaults
                (vault_id, user_id, parent_vault_id, revision, vault_blob_json, updated_by_device_id, updated_at, deleted_at, sync_state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(user_id, vault_id) DO UPDATE SET
                parent_vault_id = excluded.parent_vault_id,
                revision = excluded.revision,
                vault_blob_json = excluded.vault_blob_json,
                updated_by_device_id = excluded.updated_by_device_id,
                updated_at = excluded.updated_at,
                deleted_at = excluded.deleted_at,
                sync_state = excluded.sync_state",
        )
        .bind(&vault.vault_id)
        .bind(user_id)
        .bind(vault.parent_vault_id.as_deref())
        .bind(revision)
        .bind(vault_blob_json)
        .bind(updated_by_device_id)
        .bind(updated_at)
        .bind(deleted_at)
        .bind(sync_state.as_str())
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn mark_vault_synced(
        &self,
        user_id: &str,
        vault_id: &str,
        revision: u64,
    ) -> Result<bool, MobileStoreError> {
        let rev = i64::try_from(revision)
            .map_err(|_| MobileStoreError::InvalidInput("Vault revision overflow".into()))?;
        let res = sqlx::query(
            "UPDATE local_vaults
             SET sync_state = 'synced', revision = ?3
             WHERE user_id = ?1 AND vault_id = ?2",
        )
        .bind(user_id)
        .bind(vault_id)
        .bind(rev)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn soft_delete_local_vault(
        &self,
        user_id: &str,
        vault_id: &str,
        deleted_at: i64,
        sync_state: SyncState,
    ) -> Result<bool, MobileStoreError> {
        let res = sqlx::query(
            "UPDATE local_vaults
             SET deleted_at = ?3, updated_at = ?3, sync_state = ?4
             WHERE user_id = ?1 AND vault_id = ?2",
        )
        .bind(user_id)
        .bind(vault_id)
        .bind(deleted_at)
        .bind(sync_state.as_str())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn get_local_vault(
        &self,
        user_id: &str,
        vault_id: &str,
    ) -> Result<Option<CachedVaultRecord>, MobileStoreError> {
        let row = sqlx::query(
            "SELECT vault_id, user_id, parent_vault_id, revision, vault_blob_json, updated_by_device_id, updated_at, deleted_at, sync_state
             FROM local_vaults
             WHERE user_id = ?1 AND vault_id = ?2",
        )
        .bind(user_id)
        .bind(vault_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(row_to_cached_vault).transpose()
    }

    pub async fn list_local_vaults(
        &self,
        user_id: &str,
        include_deleted: bool,
    ) -> Result<Vec<CachedVaultRecord>, MobileStoreError> {
        let sql = if include_deleted {
            "SELECT vault_id, user_id, parent_vault_id, revision, vault_blob_json, updated_by_device_id, updated_at, deleted_at, sync_state
             FROM local_vaults
             WHERE user_id = ?1
             ORDER BY updated_at DESC"
        } else {
            "SELECT vault_id, user_id, parent_vault_id, revision, vault_blob_json, updated_by_device_id, updated_at, deleted_at, sync_state
             FROM local_vaults
             WHERE user_id = ?1 AND deleted_at IS NULL
             ORDER BY updated_at DESC"
        };

        let rows = sqlx::query(sql).bind(user_id).fetch_all(&self.pool).await?;
        rows.into_iter().map(row_to_cached_vault).collect()
    }

    // --- Offline-First Content-Addressed Encrypted Chunks ---

    pub async fn put_local_chunk(
        &self,
        user_id: &str,
        blob_id: &str,
        vault_id: &str,
        chunk: &EncryptedFileChunk,
        size_bytes: u64,
        synced: bool,
    ) -> Result<(), MobileStoreError> {
        let size_i64 = i64::try_from(size_bytes)
            .map_err(|_| MobileStoreError::InvalidInput("Chunk size overflow".into()))?;
        let chunk_json = serde_json::to_string(chunk)?;

        sqlx::query(
            "INSERT INTO local_chunks
                (user_id, blob_id, vault_id, file_id, chunk_index, chunk_json, size_bytes, synced)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(user_id, blob_id) DO UPDATE SET
                vault_id = excluded.vault_id,
                file_id = excluded.file_id,
                chunk_index = excluded.chunk_index,
                chunk_json = excluded.chunk_json,
                size_bytes = excluded.size_bytes,
                synced = MAX(local_chunks.synced, excluded.synced)",
        )
        .bind(user_id)
        .bind(blob_id)
        .bind(vault_id)
        .bind(&chunk.file_id)
        .bind(i64::from(chunk.index))
        .bind(chunk_json)
        .bind(size_i64)
        .bind(i64::from(synced))
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn get_local_chunk(
        &self,
        user_id: &str,
        blob_id: &str,
    ) -> Result<Option<CachedChunkRecord>, MobileStoreError> {
        let row = sqlx::query(
            "SELECT user_id, blob_id, vault_id, file_id, chunk_index, chunk_json, size_bytes, synced
             FROM local_chunks
             WHERE user_id = ?1 AND blob_id = ?2",
        )
        .bind(user_id)
        .bind(blob_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(row_to_cached_chunk).transpose()
    }

    pub async fn mark_chunk_synced(
        &self,
        user_id: &str,
        blob_id: &str,
    ) -> Result<bool, MobileStoreError> {
        let res = sqlx::query(
            "UPDATE local_chunks SET synced = 1 WHERE user_id = ?1 AND blob_id = ?2",
        )
        .bind(user_id)
        .bind(blob_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn list_unsynced_chunks(
        &self,
        user_id: &str,
    ) -> Result<Vec<CachedChunkRecord>, MobileStoreError> {
        let rows = sqlx::query(
            "SELECT user_id, blob_id, vault_id, file_id, chunk_index, chunk_json, size_bytes, synced
             FROM local_chunks
             WHERE user_id = ?1 AND synced = 0
             ORDER BY file_id, chunk_index",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(row_to_cached_chunk).collect()
    }

    // --- Trusted Devices Cache ---

    pub async fn replace_trusted_devices(
        &self,
        user_id: &str,
        devices: &[CachedTrustedDevice],
    ) -> Result<(), MobileStoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM trusted_devices WHERE user_id = ?1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;

        for dev in devices {
            if dev.user_id != user_id {
                return Err(MobileStoreError::InvalidInput(
                    "Mismatched user_id in trusted_devices batch".into(),
                ));
            }
            let pub_json = serde_json::to_string(&dev.public_identity)?;
            sqlx::query(
                "INSERT INTO trusted_devices
                    (device_id, user_id, device_name, platform, status, public_identity_json, trust_cert_json, sas_code, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .bind(&dev.device_id)
            .bind(&dev.user_id)
            .bind(&dev.device_name)
            .bind(&dev.platform)
            .bind(&dev.status)
            .bind(pub_json)
            .bind(dev.trust_cert_json.as_deref())
            .bind(&dev.sas_code)
            .bind(dev.updated_at)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    pub async fn list_trusted_devices(
        &self,
        user_id: &str,
    ) -> Result<Vec<CachedTrustedDevice>, MobileStoreError> {
        let rows = sqlx::query(
            "SELECT device_id, user_id, device_name, platform, status, public_identity_json, trust_cert_json, sas_code, updated_at
             FROM trusted_devices
             WHERE user_id = ?1
             ORDER BY updated_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let public_json: String = row.try_get("public_identity_json")?;
            let public_identity: DevicePublicIdentity = serde_json::from_str(&public_json)?;
            out.push(CachedTrustedDevice {
                device_id: row.try_get("device_id")?,
                user_id: row.try_get("user_id")?,
                device_name: row.try_get("device_name")?,
                platform: row.try_get("platform")?,
                status: row.try_get("status")?,
                public_identity,
                trust_cert_json: row.try_get("trust_cert_json")?,
                sas_code: row.try_get("sas_code")?,
                updated_at: row.try_get("updated_at")?,
            });
        }
        Ok(out)
    }

    // --- Pending Offline Outbox ---

    pub async fn enqueue_outbox(
        &self,
        user_id: &str,
        kind: OutboxKind,
        entity_id: &str,
        payload_json: &str,
        created_at: i64,
    ) -> Result<OutboxOpRecord, MobileStoreError> {
        let op_id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO pending_outbox
                (op_id, user_id, kind, entity_id, payload_json, created_at, retry_count, last_error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, NULL)",
        )
        .bind(&op_id)
        .bind(user_id)
        .bind(kind.as_str())
        .bind(entity_id)
        .bind(payload_json)
        .bind(created_at)
        .execute(&self.pool)
        .await?;

        Ok(OutboxOpRecord {
            op_id,
            user_id: user_id.to_string(),
            kind,
            entity_id: entity_id.to_string(),
            payload_json: payload_json.to_string(),
            created_at,
            retry_count: 0,
            last_error: None,
        })
    }

    pub async fn list_outbox(
        &self,
        user_id: &str,
    ) -> Result<Vec<OutboxOpRecord>, MobileStoreError> {
        let rows = sqlx::query(
            "SELECT op_id, user_id, kind, entity_id, payload_json, created_at, retry_count, last_error
             FROM pending_outbox
             WHERE user_id = ?1
             ORDER BY created_at ASC, rowid ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let kind_str: String = row.try_get("kind")?;
            out.push(OutboxOpRecord {
                op_id: row.try_get("op_id")?,
                user_id: row.try_get("user_id")?,
                kind: OutboxKind::parse(&kind_str)?,
                entity_id: row.try_get("entity_id")?,
                payload_json: row.try_get("payload_json")?,
                created_at: row.try_get("created_at")?,
                retry_count: row.try_get("retry_count")?,
                last_error: row.try_get("last_error")?,
            });
        }
        Ok(out)
    }

    pub async fn complete_outbox(
        &self,
        user_id: &str,
        op_id: &str,
    ) -> Result<bool, MobileStoreError> {
        let res = sqlx::query("DELETE FROM pending_outbox WHERE user_id = ?1 AND op_id = ?2")
            .bind(user_id)
            .bind(op_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn record_outbox_failure(
        &self,
        user_id: &str,
        op_id: &str,
        error_message: &str,
    ) -> Result<bool, MobileStoreError> {
        let res = sqlx::query(
            "UPDATE pending_outbox
             SET retry_count = retry_count + 1, last_error = ?3
             WHERE user_id = ?1 AND op_id = ?2",
        )
        .bind(user_id)
        .bind(op_id)
        .bind(error_message)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    // --- Persistent Local Transfer Replay Protection ---

    /// Atomically record `transfer_id` until `expires_at`. Returns `Ok(true)` if fresh and
    /// newly recorded, or `Ok(false)` if already seen (replay attempt).
    pub async fn record_seen_transfer(
        &self,
        user_id: &str,
        transfer_id: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<bool, MobileStoreError> {
        if user_id.trim().is_empty() || transfer_id.trim().is_empty() {
            return Err(MobileStoreError::InvalidInput(
                "user_id and transfer_id are required".into(),
            ));
        }
        if expires_at <= now {
            return Err(MobileStoreError::InvalidInput(
                "Transfer already expired".into(),
            ));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM seen_transfer_ids WHERE user_id = ?1 AND expires_at <= ?2")
            .bind(user_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;

        let res = sqlx::query(
            "INSERT OR IGNORE INTO seen_transfer_ids (user_id, transfer_id, expires_at)
             VALUES (?1, ?2, ?3)",
        )
        .bind(user_id)
        .bind(transfer_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn prune_expired_seen_transfers(&self, now: i64) -> Result<u64, MobileStoreError> {
        let res = sqlx::query("DELETE FROM seen_transfer_ids WHERE expires_at <= ?1")
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
}

fn row_to_cached_vault(row: sqlx::sqlite::SqliteRow) -> Result<CachedVaultRecord, MobileStoreError> {
    let revision_i64: i64 = row.try_get("revision")?;
    let revision = u64::try_from(revision_i64)
        .map_err(|_| MobileStoreError::InvalidInput("Negative cached vault revision".into()))?;
    let vault_json: String = row.try_get("vault_blob_json")?;
    let vault: VaultBlob = serde_json::from_str(&vault_json)?;
    let sync_state_raw: String = row.try_get("sync_state")?;

    Ok(CachedVaultRecord {
        vault_id: row.try_get("vault_id")?,
        user_id: row.try_get("user_id")?,
        parent_vault_id: row.try_get("parent_vault_id")?,
        revision,
        vault,
        updated_by_device_id: row.try_get("updated_by_device_id")?,
        updated_at: row.try_get("updated_at")?,
        deleted_at: row.try_get("deleted_at")?,
        sync_state: SyncState::parse(&sync_state_raw)?,
    })
}

fn row_to_cached_chunk(row: sqlx::sqlite::SqliteRow) -> Result<CachedChunkRecord, MobileStoreError> {
    let chunk_idx_i64: i64 = row.try_get("chunk_index")?;
    let chunk_index = u32::try_from(chunk_idx_i64)
        .map_err(|_| MobileStoreError::InvalidInput("Invalid chunk_index".into()))?;
    let size_i64: i64 = row.try_get("size_bytes")?;
    let size_bytes = u64::try_from(size_i64)
        .map_err(|_| MobileStoreError::InvalidInput("Invalid size_bytes".into()))?;
    let synced_i64: i64 = row.try_get("synced")?;
    let chunk_json: String = row.try_get("chunk_json")?;
    let chunk: EncryptedFileChunk = serde_json::from_str(&chunk_json)?;

    Ok(CachedChunkRecord {
        user_id: row.try_get("user_id")?,
        blob_id: row.try_get("blob_id")?,
        vault_id: row.try_get("vault_id")?,
        file_id: row.try_get("file_id")?,
        chunk_index,
        chunk,
        size_bytes,
        synced: synced_i64 != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::{
        DeviceIdentity, KdfParams, VaultItem, VaultMetadata, VaultPayload, encrypt_file_chunks,
    };

    fn fast_kdf() -> KdfParams {
        KdfParams {
            m_cost_kib: vault_core::PROD_MIN_M_COST_KIB,
            t_cost: vault_core::PROD_MIN_T_COST,
            p_cost: 1,
        }
    }

    #[tokio::test]
    async fn device_identity_and_token_wrap_with_aad_protection() {
        let key = MasterWrapKey::generate().unwrap();
        let store = MobileStore::connect_in_memory(key.clone()).await.unwrap();

        let dev = DeviceIdentity::generate();
        let pub_id = dev.public_identity();
        let secret = dev.export_secret_json().unwrap();

        store
            .save_device_identity("alice", &secret, &pub_id, 1_700_000_000)
            .await
            .unwrap();
        store
            .save_access_token("alice", Some("jwt.header.sig"))
            .await
            .unwrap();

        let loaded = store.load_device_identity("alice").await.unwrap().unwrap();
        assert_eq!(loaded.device_id, pub_id.device_id);
        assert_eq!(loaded.secret_json, secret.as_str());
        assert_eq!(
            store.load_access_token("alice").await.unwrap().as_deref(),
            Some("jwt.header.sig")
        );

        // Wrong master key cannot decrypt stored secret
        let wrong_store = MobileStore {
            pool: store.pool.clone(),
            master_key: MasterWrapKey::generate().unwrap(),
        };
        assert!(matches!(
            wrong_store.load_device_identity("alice").await,
            Err(MobileStoreError::Crypto)
        ));

        store.clear_device_identity("alice").await.unwrap();
        assert!(store.load_device_identity("alice").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn offline_matryoshka_vault_chunks_and_outbox_lifecycle() {
        let dir = std::env::temp_dir().join(format!("crypt-app-ms-{}", Uuid::new_v4()));
        let keystore = FileKeystoreProvider::new(dir.join("keystore.key"));
        let master1 = keystore.load_or_create_master_key().unwrap();
        let master2 = keystore.load_or_create_master_key().unwrap();
        assert_eq!(master1.as_bytes(), master2.as_bytes());

        let store = MobileStore::connect_file(&dir.join("mobile.db"), master1)
            .await
            .unwrap();

        let (root_blob, _rec) = VaultBlob::create_root(
            VaultPayload {
                depth: 1,
                metadata: VaultMetadata {
                    name: "Offline Root".into(),
                    description: None,
                    tags: vec![],
                    created_at: 100,
                    updated_at: 100,
                },
                items: vec![],
            },
            "root-pass",
            fast_kdf(),
            false,
        )
        .unwrap();

        let unlocked_root = root_blob.unlock_with_password("root-pass", None).unwrap();
        let (child_blob, _) = VaultBlob::create_nested(
            &root_blob.vault_id,
            VaultPayload {
                depth: 2,
                metadata: VaultMetadata {
                    name: "Offline Child".into(),
                    description: None,
                    tags: vec![],
                    created_at: 110,
                    updated_at: 110,
                },
                items: vec![],
            },
            "child-pass",
            fast_kdf(),
            false,
        )
        .unwrap();

        let file_bytes = b"mobile-offline-first-chunk-".repeat(1200);
        let (manifest, chunks) = encrypt_file_chunks(
            &child_blob.vault_id,
            "notes.bin",
            "application/octet-stream",
            &file_bytes,
            16 * 1024,
        )
        .unwrap();

        let mut updated_payload = unlocked_root.payload.clone();
        updated_payload.items.push(VaultItem::NestedVault(child_blob.clone()));
        let sealed_root = root_blob
            .seal_update_with_dek(unlocked_root.dek(), &updated_payload)
            .unwrap();

        // Store dirty Matryoshka vault + unsynced chunks + FIFO outbox ops
        store
            .upsert_local_vault("alice", &sealed_root, "dev-mobile-1", 100, None, SyncState::Dirty)
            .await
            .unwrap();
        for (chunk_ref, chunk) in manifest.chunks.iter().zip(chunks.iter()) {
            store
                .put_local_chunk(
                    "alice",
                    &chunk_ref.blob_id,
                    &child_blob.vault_id,
                    chunk,
                    chunk_ref.ciphertext_len,
                    false,
                )
                .await
                .unwrap();
            store
                .enqueue_outbox(
                    "alice",
                    OutboxKind::UploadChunk,
                    &chunk_ref.blob_id,
                    "{}",
                    100,
                )
                .await
                .unwrap();
        }
        let vault_op = store
            .enqueue_outbox(
                "alice",
                OutboxKind::UpsertVault,
                &sealed_root.vault_id,
                "{}",
                101,
            )
            .await
            .unwrap();

        let cached_list = store.list_local_vaults("alice", false).await.unwrap();
        assert_eq!(cached_list.len(), 1);
        assert_eq!(cached_list[0].sync_state, SyncState::Dirty);
        assert_eq!(store.list_unsynced_chunks("alice").await.unwrap().len(), chunks.len());

        // Simulate transient failure then success
        store
            .record_outbox_failure("alice", &vault_op.op_id, "network timeout")
            .await
            .unwrap();
        let queue = store.list_outbox("alice").await.unwrap();
        assert_eq!(queue.last().unwrap().retry_count, 1);
        assert_eq!(
            queue.last().unwrap().last_error.as_deref(),
            Some("network timeout")
        );

        for chunk_ref in &manifest.chunks {
            assert!(store.mark_chunk_synced("alice", &chunk_ref.blob_id).await.unwrap());
        }
        assert!(store.list_unsynced_chunks("alice").await.unwrap().is_empty());
        assert!(
            store
                .mark_vault_synced("alice", &sealed_root.vault_id, sealed_root.revision)
                .await
                .unwrap()
        );
        for op in queue {
            assert!(store.complete_outbox("alice", &op.op_id).await.unwrap());
        }
        assert!(store.list_outbox("alice").await.unwrap().is_empty());

        assert!(
            store
                .soft_delete_local_vault("alice", &sealed_root.vault_id, 200, SyncState::Dirty)
                .await
                .unwrap()
        );
        assert!(store.list_local_vaults("alice", false).await.unwrap().is_empty());
        assert_eq!(store.list_local_vaults("alice", true).await.unwrap().len(), 1);

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn persistent_replay_guard_and_trusted_devices_cache() {
        let store = MobileStore::connect_in_memory(MasterWrapKey::generate().unwrap())
            .await
            .unwrap();

        // Replay isolation: alice's transfer_id does not block bob, and expiry is user-scoped
        assert!(store.record_seen_transfer("alice", "tr-1", 500, 100).await.unwrap());
        assert!(!store.record_seen_transfer("alice", "tr-1", 500, 200).await.unwrap());
        assert!(store.record_seen_transfer("bob", "tr-1", 500, 200).await.unwrap());
        // After expiry, same ID can be cleaned/accepted again
        assert!(store.record_seen_transfer("alice", "tr-1", 900, 500).await.unwrap());

        let dev = DeviceIdentity::generate().public_identity();
        store
            .replace_trusted_devices(
                "alice",
                &[CachedTrustedDevice {
                    device_id: dev.device_id.clone(),
                    user_id: "alice".to_string(),
                    device_name: "Pixel 9".to_string(),
                    platform: "android".to_string(),
                    status: "trusted".to_string(),
                    public_identity: dev.clone(),
                    trust_cert_json: None,
                    sas_code: "123-456".to_string(),
                    updated_at: 42,
                }],
            )
            .await
            .unwrap();
        let devs = store.list_trusted_devices("alice").await.unwrap();
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].device_id, dev.device_id);
    }
}
