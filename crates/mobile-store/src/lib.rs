use std::fmt;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Key as AesKey, Nonce as AesNonce};
use parsql::sqlite::prelude::*;
use std::result::Result;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use vault_core::{DevicePublicIdentity, EncryptedFileChunk, VaultBlob};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const NONCE_LEN: usize = 12;
const WRAP_AAD_DOMAIN: &[u8] = b"crypt-app:mobile-store:v1";

#[derive(Debug, Error)]
pub enum MobileStoreError {
    #[error("SQLite error: {0}")]
    Db(#[from] ParsqlError),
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

// --- Internal parsql SQLite Models ---

#[derive(Insertable, SqlParams)]
#[table("local_device_identities")]
#[on_conflict("user_id", do_update = "device_id, public_identity_json, encrypted_secret_blob, updated_at")]
struct UpsertDeviceIdentity {
    user_id: String,
    device_id: String,
    public_identity_json: String,
    encrypted_secret_blob: Vec<u8>,
    updated_at: i64,
}

#[derive(FromRow)]
struct DeviceIdentityRow {
    device_id: String,
    public_identity_json: String,
    encrypted_secret_blob: Vec<u8>,
    updated_at: i64,
}

#[derive(Queryable, SqlParams)]
#[table("local_device_identities")]
#[result(DeviceIdentityRow)]
#[select("device_id, public_identity_json, encrypted_secret_blob, updated_at")]
#[where_clause("user_id = :user_id")]
struct DeviceIdentityQuery {
    user_id: String,
}

#[derive(Updateable, UpdateParams)]
#[table("local_device_identities")]
#[update("encrypted_access_token")]
#[where_clause("user_id = :user_id")]
struct UpdateAccessToken {
    encrypted_access_token: Option<Vec<u8>>,
    user_id: String,
}

#[derive(FromRow)]
struct AccessTokenRow {
    encrypted_access_token: Option<Vec<u8>>,
}

#[derive(Queryable, SqlParams)]
#[table("local_device_identities")]
#[result(AccessTokenRow)]
#[select("encrypted_access_token")]
#[where_clause("user_id = :user_id")]
struct AccessTokenQuery {
    user_id: String,
}

#[derive(Deletable, SqlParams)]
#[table("local_device_identities")]
#[where_clause("user_id = :user_id")]
struct DeleteDeviceIdentity {
    user_id: String,
}

#[derive(FromRow)]
struct CachedVaultRow {
    vault_id: String,
    user_id: String,
    parent_vault_id: Option<String>,
    revision: i64,
    vault_blob_json: String,
    updated_by_device_id: String,
    updated_at: i64,
    deleted_at: Option<i64>,
    sync_state: String,
}

impl TryFrom<CachedVaultRow> for CachedVaultRecord {
    type Error = MobileStoreError;

    fn try_from(row: CachedVaultRow) -> Result<Self, Self::Error> {
        let revision = u64::try_from(row.revision)
            .map_err(|_| MobileStoreError::InvalidInput("Negative cached vault revision".into()))?;
        Ok(Self {
            vault_id: row.vault_id,
            user_id: row.user_id,
            parent_vault_id: row.parent_vault_id,
            revision,
            vault: serde_json::from_str(&row.vault_blob_json)?,
            updated_by_device_id: row.updated_by_device_id,
            updated_at: row.updated_at,
            deleted_at: row.deleted_at,
            sync_state: SyncState::parse(&row.sync_state)?,
        })
    }
}

#[derive(Insertable, SqlParams)]
#[table("local_vaults")]
#[on_conflict("user_id, vault_id", do_update = "parent_vault_id, revision, vault_blob_json, updated_by_device_id, updated_at, deleted_at, sync_state")]
struct UpsertLocalVault {
    vault_id: String,
    user_id: String,
    parent_vault_id: Option<String>,
    revision: i64,
    vault_blob_json: String,
    updated_by_device_id: String,
    updated_at: i64,
    deleted_at: Option<i64>,
    sync_state: String,
}

#[derive(Updateable, UpdateParams)]
#[table("local_vaults")]
#[update("sync_state, revision")]
#[where_clause("user_id = :user_id AND vault_id = :vault_id")]
struct MarkVaultSynced {
    sync_state: String,
    revision: i64,
    user_id: String,
    vault_id: String,
}

#[derive(Updateable, UpdateParams)]
#[table("local_vaults")]
#[update("deleted_at, updated_at, sync_state")]
#[where_clause("user_id = :user_id AND vault_id = :vault_id")]
struct SoftDeleteLocalVault {
    deleted_at: i64,
    updated_at: i64,
    sync_state: String,
    user_id: String,
    vault_id: String,
}

#[derive(Queryable, SqlParams)]
#[table("local_vaults")]
#[result(CachedVaultRow)]
#[where_clause("user_id = :user_id AND vault_id = :vault_id")]
struct LocalVaultQuery {
    user_id: String,
    vault_id: String,
}

#[derive(Filterable)]
#[table("local_vaults")]
#[result(CachedVaultRow)]
#[default_order_by("updated_at DESC")]
struct LocalVaultFilter {
    #[filter(op = "eq")]
    user_id: String,
    #[filter(op = "is_null", column = "deleted_at")]
    only_active: bool,
}

#[derive(FromRow)]
struct CachedChunkRow {
    user_id: String,
    blob_id: String,
    vault_id: String,
    file_id: String,
    chunk_index: i64,
    chunk_json: String,
    size_bytes: i64,
    synced: i64,
}

impl TryFrom<CachedChunkRow> for CachedChunkRecord {
    type Error = MobileStoreError;

    fn try_from(row: CachedChunkRow) -> Result<Self, Self::Error> {
        Ok(Self {
            user_id: row.user_id,
            blob_id: row.blob_id,
            vault_id: row.vault_id,
            file_id: row.file_id,
            chunk_index: u32::try_from(row.chunk_index)
                .map_err(|_| MobileStoreError::InvalidInput("Invalid chunk_index".into()))?,
            chunk: serde_json::from_str(&row.chunk_json)?,
            size_bytes: u64::try_from(row.size_bytes)
                .map_err(|_| MobileStoreError::InvalidInput("Invalid size_bytes".into()))?,
            synced: row.synced != 0,
        })
    }
}

#[derive(Queryable, SqlParams)]
#[table("local_chunks")]
#[result(CachedChunkRow)]
#[where_clause("user_id = :user_id AND blob_id = :blob_id")]
struct LocalChunkQuery {
    user_id: String,
    blob_id: String,
}

#[derive(Updateable, UpdateParams)]
#[table("local_chunks")]
#[update("synced")]
#[where_clause("user_id = :user_id AND blob_id = :blob_id")]
struct MarkChunkSynced {
    synced: i64,
    user_id: String,
    blob_id: String,
}

#[derive(Queryable, SqlParams)]
#[table("local_chunks")]
#[result(CachedChunkRow)]
#[where_clause("user_id = :user_id AND synced = 0")]
#[order_by("file_id ASC, chunk_index ASC")]
struct UnsyncedChunksQuery {
    user_id: String,
}

#[derive(Deletable, SqlParams)]
#[table("trusted_devices")]
#[where_clause("user_id = :user_id")]
struct DeleteTrustedDevices {
    user_id: String,
}

#[derive(Insertable, SqlParams, FromRow)]
#[table("trusted_devices")]
struct TrustedDeviceRow {
    device_id: String,
    user_id: String,
    device_name: String,
    platform: String,
    status: String,
    public_identity_json: String,
    trust_cert_json: Option<String>,
    sas_code: String,
    updated_at: i64,
}

impl TryFrom<TrustedDeviceRow> for CachedTrustedDevice {
    type Error = MobileStoreError;

    fn try_from(row: TrustedDeviceRow) -> Result<Self, Self::Error> {
        Ok(Self {
            device_id: row.device_id,
            user_id: row.user_id,
            device_name: row.device_name,
            platform: row.platform,
            status: row.status,
            public_identity: serde_json::from_str(&row.public_identity_json)?,
            trust_cert_json: row.trust_cert_json,
            sas_code: row.sas_code,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Queryable, SqlParams)]
#[table("trusted_devices")]
#[result(TrustedDeviceRow)]
#[where_clause("user_id = :user_id")]
#[order_by("updated_at DESC")]
struct ListTrustedDevicesQuery {
    user_id: String,
}

#[derive(Insertable, SqlParams, FromRow)]
#[table("pending_outbox")]
struct OutboxRow {
    op_id: String,
    user_id: String,
    kind: String,
    entity_id: String,
    payload_json: String,
    created_at: i64,
    retry_count: i64,
    last_error: Option<String>,
}

impl TryFrom<OutboxRow> for OutboxOpRecord {
    type Error = MobileStoreError;

    fn try_from(row: OutboxRow) -> Result<Self, Self::Error> {
        Ok(Self {
            op_id: row.op_id,
            user_id: row.user_id,
            kind: OutboxKind::parse(&row.kind)?,
            entity_id: row.entity_id,
            payload_json: row.payload_json,
            created_at: row.created_at,
            retry_count: row.retry_count,
            last_error: row.last_error,
        })
    }
}

#[derive(Queryable, SqlParams)]
#[table("pending_outbox")]
#[result(OutboxRow)]
#[where_clause("user_id = :user_id")]
#[order_by("created_at ASC, rowid ASC")]
struct ListOutboxQuery {
    user_id: String,
}

#[derive(Deletable, SqlParams)]
#[table("pending_outbox")]
#[where_clause("user_id = :user_id AND op_id = :op_id")]
struct DeleteOutboxOp {
    user_id: String,
    op_id: String,
}

#[derive(Deletable, SqlParams)]
#[table("seen_transfer_ids")]
#[where_clause("user_id = :user_id AND expires_at <= :now_ts")]
struct PruneUserSeenTransfers {
    user_id: String,
    now_ts: i64,
}

#[derive(Deletable, SqlParams)]
#[table("seen_transfer_ids")]
#[where_clause("expires_at <= :now_ts")]
struct PruneAllSeenTransfers {
    now_ts: i64,
}

#[derive(Insertable, SqlParams)]
#[table("seen_transfer_ids")]
#[on_conflict("user_id, transfer_id", do_nothing)]
struct InsertSeenTransfer {
    user_id: String,
    transfer_id: String,
    expires_at: i64,
}

/// Embedded offline-first SQLite store for Mobile and Desktop Tauri clients, powered by `parsql`.
#[derive(Clone)]
pub struct MobileStore {
    conn: Arc<Mutex<Connection>>,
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
        let path_buf = db_path.to_path_buf();
        let conn = tokio::task::spawn_blocking(move || -> Result<Connection, MobileStoreError> {
            let conn = Connection::open(&path_buf)
                .map_err(|e| MobileStoreError::Db(ParsqlError::Database(e.to_string())))?;
            conn.execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;",
            )
            .map_err(|e| MobileStoreError::Db(ParsqlError::Database(e.to_string())))?;
            Ok(conn)
        })
        .await
        .map_err(|e| MobileStoreError::InvalidInput(format!("SQLite open task failed: {e}")))??;

        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            master_key,
        };
        store.init_schema().await?;
        Ok(store)
    }

    /// Create an ephemeral single-connection in-memory SQLite store (unit tests).
    pub async fn connect_in_memory(master_key: MasterWrapKey) -> Result<Self, MobileStoreError> {
        let conn = tokio::task::spawn_blocking(|| -> Result<Connection, MobileStoreError> {
            let conn = Connection::open_in_memory()
                .map_err(|e| MobileStoreError::Db(ParsqlError::Database(e.to_string())))?;
            conn.execute_batch("PRAGMA foreign_keys = ON;")
                .map_err(|e| MobileStoreError::Db(ParsqlError::Database(e.to_string())))?;
            Ok(conn)
        })
        .await
        .map_err(|e| MobileStoreError::InvalidInput(format!("SQLite init task failed: {e}")))??;

        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            master_key,
        };
        store.init_schema().await?;
        Ok(store)
    }

    async fn run_db<T, F>(&self, f: F) -> Result<T, MobileStoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, MobileStoreError> + Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| MobileStoreError::InvalidInput("SQLite mutex poisoned".into()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| MobileStoreError::InvalidInput(format!("SQLite task failed: {e}")))?
    }

    pub async fn init_schema(&self) -> Result<(), MobileStoreError> {
        let ddl = "
            CREATE TABLE IF NOT EXISTS local_device_identities (
                user_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                public_identity_json TEXT NOT NULL,
                encrypted_secret_blob BLOB NOT NULL,
                encrypted_access_token BLOB,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS local_vaults (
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
            );
            CREATE INDEX IF NOT EXISTS idx_local_vaults_user_updated
                ON local_vaults(user_id, updated_at);
            CREATE TABLE IF NOT EXISTS local_chunks (
                user_id TEXT NOT NULL,
                blob_id TEXT NOT NULL,
                vault_id TEXT NOT NULL,
                file_id TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                chunk_json TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                synced INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (user_id, blob_id)
            );
            CREATE INDEX IF NOT EXISTS idx_local_chunks_unsynced
                ON local_chunks(user_id, synced);
            CREATE TABLE IF NOT EXISTS trusted_devices (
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
            );
            CREATE TABLE IF NOT EXISTS pending_outbox (
                op_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                kind TEXT NOT NULL CHECK (kind IN ('upsert_vault', 'delete_vault', 'upload_chunk', 'submit_transfer', 'ack_transfer')),
                entity_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_pending_outbox_user_created
                ON pending_outbox(user_id, created_at);
            CREATE TABLE IF NOT EXISTS seen_transfer_ids (
                user_id TEXT NOT NULL,
                transfer_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (user_id, transfer_id)
            );
            CREATE INDEX IF NOT EXISTS idx_seen_transfer_ids_user_exp
                ON seen_transfer_ids(user_id, expires_at);
        ";

        self.run_db(move |conn| {
            conn.execute_batch(ddl)
                .map_err(|e| MobileStoreError::Db(ParsqlError::Database(e.to_string())))
        })
        .await
    }

    fn build_aad(purpose: &str, user_id: &str, extra: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(
            WRAP_AAD_DOMAIN.len() + purpose.len() + user_id.len() + extra.len() + 12,
        );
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
            .decrypt(&AesNonce::from(nonce), Payload { msg: ct, aad: &aad })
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
        let row = UpsertDeviceIdentity {
            user_id: user_id.to_string(),
            device_id: public_identity.device_id.clone(),
            public_identity_json: public_json,
            encrypted_secret_blob: encrypted_secret,
            updated_at,
        };

        self.run_db(move |conn| {
            conn.insert(&row)?;
            Ok(())
        })
        .await
    }

    pub async fn load_device_identity(
        &self,
        user_id: &str,
    ) -> Result<Option<StoredDeviceRecord>, MobileStoreError> {
        let uid = user_id.to_string();
        let row_opt = self
            .run_db(move |conn| {
                Ok(conn.fetch_optional(&DeviceIdentityQuery { user_id: uid })?)
            })
            .await?;

        let Some(row) = row_opt else {
            return Ok(None);
        };

        let plain = self.unwrap_secret(
            "device-secret",
            user_id,
            row.public_identity_json.as_bytes(),
            &row.encrypted_secret_blob,
        )?;
        let secret_str = std::str::from_utf8(plain.as_slice())
            .map_err(|_| MobileStoreError::InvalidInput("Non-UTF8 device secret".into()))?;
        let public_identity: DevicePublicIdentity = serde_json::from_str(&row.public_identity_json)?;
        if public_identity.device_id != row.device_id {
            return Err(MobileStoreError::Crypto);
        }

        Ok(Some(StoredDeviceRecord {
            user_id: user_id.to_string(),
            device_id: row.device_id,
            secret_json: secret_str.to_owned(),
            public_identity,
            updated_at: row.updated_at,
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
        let uid = user_id.to_string();
        let affected = self
            .run_db(move |conn| {
                Ok(conn.update(&UpdateAccessToken {
                    encrypted_access_token: encrypted_token,
                    user_id: uid,
                })?)
            })
            .await?;

        if affected == 0 {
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
        let uid = user_id.to_string();
        let row_opt = self
            .run_db(move |conn| Ok(conn.fetch_optional(&AccessTokenQuery { user_id: uid })?))
            .await?;

        let Some(blob) = row_opt.and_then(|r| r.encrypted_access_token) else {
            return Ok(None);
        };
        let plain = self.unwrap_secret("access-token", user_id, b"", &blob)?;
        let token = std::str::from_utf8(plain.as_slice())
            .map_err(|_| MobileStoreError::InvalidInput("Non-UTF8 access token".into()))?;
        Ok(Some(token.to_owned()))
    }

    pub async fn clear_device_identity(&self, user_id: &str) -> Result<(), MobileStoreError> {
        let uid = user_id.to_string();
        self.run_db(move |conn| {
            conn.delete(&DeleteDeviceIdentity { user_id: uid })?;
            Ok(())
        })
        .await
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
        let row = UpsertLocalVault {
            vault_id: vault.vault_id.clone(),
            user_id: user_id.to_string(),
            parent_vault_id: vault.parent_vault_id.clone(),
            revision,
            vault_blob_json: serde_json::to_string(vault)?,
            updated_by_device_id: updated_by_device_id.to_string(),
            updated_at,
            deleted_at,
            sync_state: sync_state.as_str().to_string(),
        };

        self.run_db(move |conn| {
            conn.insert(&row)?;
            Ok(())
        })
        .await
    }

    pub async fn mark_vault_synced(
        &self,
        user_id: &str,
        vault_id: &str,
        revision: u64,
    ) -> Result<bool, MobileStoreError> {
        let rev = i64::try_from(revision)
            .map_err(|_| MobileStoreError::InvalidInput("Vault revision overflow".into()))?;
        let uid = user_id.to_string();
        let vid = vault_id.to_string();
        self.run_db(move |conn| {
            let affected = conn.update(&MarkVaultSynced {
                sync_state: SyncState::Synced.as_str().to_string(),
                revision: rev,
                user_id: uid,
                vault_id: vid,
            })?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn soft_delete_local_vault(
        &self,
        user_id: &str,
        vault_id: &str,
        deleted_at: i64,
        sync_state: SyncState,
    ) -> Result<bool, MobileStoreError> {
        let uid = user_id.to_string();
        let vid = vault_id.to_string();
        self.run_db(move |conn| {
            let affected = conn.update(&SoftDeleteLocalVault {
                deleted_at,
                updated_at: deleted_at,
                sync_state: sync_state.as_str().to_string(),
                user_id: uid,
                vault_id: vid,
            })?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn get_local_vault(
        &self,
        user_id: &str,
        vault_id: &str,
    ) -> Result<Option<CachedVaultRecord>, MobileStoreError> {
        let uid = user_id.to_string();
        let vid = vault_id.to_string();
        self.run_db(move |conn| {
            conn.fetch_optional(&LocalVaultQuery {
                user_id: uid,
                vault_id: vid,
            })?
            .map(CachedVaultRecord::try_from)
            .transpose()
        })
        .await
    }

    pub async fn list_local_vaults(
        &self,
        user_id: &str,
        include_deleted: bool,
    ) -> Result<Vec<CachedVaultRecord>, MobileStoreError> {
        let uid = user_id.to_string();
        self.run_db(move |conn| {
            conn.filter(&LocalVaultFilter {
                user_id: uid,
                only_active: !include_deleted,
            })?
            .into_iter()
            .map(CachedVaultRecord::try_from)
            .collect()
        })
        .await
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
        let uid = user_id.to_string();
        let bid = blob_id.to_string();
        let vid = vault_id.to_string();
        let fid = chunk.file_id.clone();
        let idx = i64::from(chunk.index);
        let synced_i = i64::from(synced);

        self.run_db(move |conn| {
            let params: &[&dyn SqliteToSql] = &[
                &uid,
                &bid,
                &vid,
                &fid,
                &idx,
                &chunk_json,
                &size_i64,
                &synced_i,
            ];
            conn.execute(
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
                params,
            )
            .map_err(|e| MobileStoreError::Db(ParsqlError::Database(e.to_string())))?;
            Ok(())
        })
        .await
    }

    pub async fn get_local_chunk(
        &self,
        user_id: &str,
        blob_id: &str,
    ) -> Result<Option<CachedChunkRecord>, MobileStoreError> {
        let uid = user_id.to_string();
        let bid = blob_id.to_string();
        self.run_db(move |conn| {
            conn.fetch_optional(&LocalChunkQuery {
                user_id: uid,
                blob_id: bid,
            })?
            .map(CachedChunkRecord::try_from)
            .transpose()
        })
        .await
    }

    pub async fn mark_chunk_synced(
        &self,
        user_id: &str,
        blob_id: &str,
    ) -> Result<bool, MobileStoreError> {
        let uid = user_id.to_string();
        let bid = blob_id.to_string();
        self.run_db(move |conn| {
            let affected = conn.update(&MarkChunkSynced {
                synced: 1,
                user_id: uid,
                blob_id: bid,
            })?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn list_unsynced_chunks(
        &self,
        user_id: &str,
    ) -> Result<Vec<CachedChunkRecord>, MobileStoreError> {
        let uid = user_id.to_string();
        self.run_db(move |conn| {
            conn.fetch_all(&UnsyncedChunksQuery { user_id: uid })?
                .into_iter()
                .map(CachedChunkRecord::try_from)
                .collect()
        })
        .await
    }

    // --- Trusted Devices Cache ---

    pub async fn replace_trusted_devices(
        &self,
        user_id: &str,
        devices: &[CachedTrustedDevice],
    ) -> Result<(), MobileStoreError> {
        let mut rows = Vec::with_capacity(devices.len());
        for dev in devices {
            if dev.user_id != user_id {
                return Err(MobileStoreError::InvalidInput(
                    "Mismatched user_id in trusted_devices batch".into(),
                ));
            }
            rows.push(TrustedDeviceRow {
                device_id: dev.device_id.clone(),
                user_id: dev.user_id.clone(),
                device_name: dev.device_name.clone(),
                platform: dev.platform.clone(),
                status: dev.status.clone(),
                public_identity_json: serde_json::to_string(&dev.public_identity)?,
                trust_cert_json: dev.trust_cert_json.clone(),
                sas_code: dev.sas_code.clone(),
                updated_at: dev.updated_at,
            });
        }

        let uid = user_id.to_string();
        self.run_db(move |conn| {
            let tx = parsql::sqlite::transactional::begin(conn)?;
            tx.delete(&DeleteTrustedDevices { user_id: uid })?;
            tx.insert_many(&rows)?;
            tx.commit().map_err(|e| ParsqlError::Transaction(e.to_string()))?;
            Ok(())
        })
        .await
    }

    pub async fn list_trusted_devices(
        &self,
        user_id: &str,
    ) -> Result<Vec<CachedTrustedDevice>, MobileStoreError> {
        let uid = user_id.to_string();
        self.run_db(move |conn| {
            conn.fetch_all(&ListTrustedDevicesQuery { user_id: uid })?
                .into_iter()
                .map(CachedTrustedDevice::try_from)
                .collect()
        })
        .await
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
        let row = OutboxRow {
            op_id: op_id.clone(),
            user_id: user_id.to_string(),
            kind: kind.as_str().to_string(),
            entity_id: entity_id.to_string(),
            payload_json: payload_json.to_string(),
            created_at,
            retry_count: 0,
            last_error: None,
        };
        let record = OutboxOpRecord {
            op_id,
            user_id: user_id.to_string(),
            kind,
            entity_id: entity_id.to_string(),
            payload_json: payload_json.to_string(),
            created_at,
            retry_count: 0,
            last_error: None,
        };

        self.run_db(move |conn| {
            conn.insert(&row)?;
            Ok(record)
        })
        .await
    }

    pub async fn list_outbox(
        &self,
        user_id: &str,
    ) -> Result<Vec<OutboxOpRecord>, MobileStoreError> {
        let uid = user_id.to_string();
        self.run_db(move |conn| {
            conn.fetch_all(&ListOutboxQuery { user_id: uid })?
                .into_iter()
                .map(OutboxOpRecord::try_from)
                .collect()
        })
        .await
    }

    pub async fn complete_outbox(
        &self,
        user_id: &str,
        op_id: &str,
    ) -> Result<bool, MobileStoreError> {
        let uid = user_id.to_string();
        let oid = op_id.to_string();
        self.run_db(move |conn| {
            let affected = conn.delete(&DeleteOutboxOp {
                user_id: uid,
                op_id: oid,
            })?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn record_outbox_failure(
        &self,
        user_id: &str,
        op_id: &str,
        error_message: &str,
    ) -> Result<bool, MobileStoreError> {
        let uid = user_id.to_string();
        let oid = op_id.to_string();
        let err = error_message.to_string();
        self.run_db(move |conn| {
            let params: &[&dyn SqliteToSql] = &[&uid, &oid, &err];
            let affected = conn
                .execute(
                    "UPDATE pending_outbox SET retry_count = retry_count + 1, last_error = ?3 WHERE user_id = ?1 AND op_id = ?2",
                    params,
                )
                .map_err(|e| MobileStoreError::Db(ParsqlError::Database(e.to_string())))?;
            Ok(affected > 0)
        })
        .await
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

        let uid = user_id.to_string();
        let tid = transfer_id.to_string();
        self.run_db(move |conn| {
            let tx = parsql::sqlite::transactional::begin(conn)?;
            tx.delete(&PruneUserSeenTransfers {
                user_id: uid.clone(),
                now_ts: now,
            })?;
            let affected = tx.insert(&InsertSeenTransfer {
                user_id: uid,
                transfer_id: tid,
                expires_at,
            })?;
            tx.commit().map_err(|e| ParsqlError::Transaction(e.to_string()))?;
            Ok(affected == 1)
        })
        .await
    }

    pub async fn prune_expired_seen_transfers(&self, now: i64) -> Result<u64, MobileStoreError> {
        self.run_db(move |conn| {
            Ok(conn.delete(&PruneAllSeenTransfers { now_ts: now })?)
        })
        .await
    }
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
            conn: store.conn.clone(),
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

        assert!(store.record_seen_transfer("alice", "tr-1", 500, 100).await.unwrap());
        assert!(!store.record_seen_transfer("alice", "tr-1", 500, 200).await.unwrap());
        assert!(store.record_seen_transfer("bob", "tr-1", 500, 200).await.unwrap());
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
