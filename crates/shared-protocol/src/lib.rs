use std::env;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use vault_core::TransferMode;
use zeroize::Zeroizing;

pub const SESSION_COOKIE_NAME: &str = "crypt_session";

pub const VAULT_STREAM_NAME: &str = "vault-stream";
pub const VAULT_TRANSFERS_TOPIC: &str = "vault-transfers";
pub const VAULT_SYNC_TOPIC: &str = "vault-sync";

pub const MAX_VAULT_BLOB_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TRANSFER_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ENCRYPTED_CHUNK_BYTES: usize = 6 * 1024 * 1024;

/// Zero-knowledge event routed over Apache Iggy (`vault-transfers` / `vault-sync`)
/// and delivered over device-isolated WebSocket connections.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum VaultRelayEvent {
    TransferAvailable {
        transfer_id: String,
        user_id: String,
        sender_device_id: String,
        recipient_device_id: String,
        mode: TransferMode,
        envelope_sha256: String,
        expires_at: i64,
    },
    VaultUpdated {
        vault_id: String,
        user_id: String,
        parent_vault_id: Option<String>,
        revision: i64,
        updated_by_device_id: String,
        updated_at: i64,
        deleted: bool,
    },
}

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
    pub code: &'static str,
}

#[derive(Debug, Error)]
pub enum ProtocolConfigError {
    #[error("Missing required environment variable: {0}")]
    MissingEnv(&'static str),
    #[error("Invalid environment variable {0}: {1}")]
    InvalidEnv(&'static str, String),
}

/// Fail-closed Apache Iggy configuration for `vault-relay`.
#[derive(Clone)]
pub struct VaultIggyConfig {
    pub connection_string: Zeroizing<String>,
    pub stream_name: String,
    pub transfers_topic: String,
    pub sync_topic: String,
}

impl fmt::Debug for VaultIggyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultIggyConfig")
            .field("connection_string", &"[REDACTED]")
            .field("stream_name", &self.stream_name)
            .field("transfers_topic", &self.transfers_topic)
            .field("sync_topic", &self.sync_topic)
            .finish()
    }
}

impl VaultIggyConfig {
    pub fn from_env() -> Result<Self, ProtocolConfigError> {
        let conn = env::var("IGGY_CONNECTION_STRING")
            .map_err(|_| ProtocolConfigError::MissingEnv("IGGY_CONNECTION_STRING"))?;
        if conn.trim().is_empty() {
            return Err(ProtocolConfigError::InvalidEnv(
                "IGGY_CONNECTION_STRING",
                "must not be empty".to_string(),
            ));
        }

        let stream_name = env::var("IGGY_STREAM_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| VAULT_STREAM_NAME.to_string());
        let transfers_topic = env::var("IGGY_TRANSFERS_TOPIC")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| VAULT_TRANSFERS_TOPIC.to_string());
        let sync_topic = env::var("IGGY_SYNC_TOPIC")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| VAULT_SYNC_TOPIC.to_string());

        Ok(Self {
            connection_string: Zeroizing::new(conn),
            stream_name,
            transfers_topic,
            sync_topic,
        })
    }
}
