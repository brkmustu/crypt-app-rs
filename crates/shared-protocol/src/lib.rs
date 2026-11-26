use std::env;
use std::fmt;

use backend::EncryptedEnvelope;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

pub const STREAM_NAME: &str = "crypt-stream";
pub const ENCRYPT_TOPIC: &str = "encrypt-jobs";
pub const DECRYPT_TOPIC: &str = "decrypt-jobs";
pub const DEFAULT_CONTEXT: &str = "crypt-app:v1:payload";
pub const SESSION_COOKIE_NAME: &str = "crypt_session";

pub const MAX_PLAINTEXT_BYTES: usize = 256 * 1024;
pub const MAX_ENVELOPE_JSON_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CryptOperation {
    Encrypt,
    Decrypt,
}

/// Job payload published to Apache Iggy (`encrypt-jobs` / `decrypt-jobs`).
/// `payload` is redacted from `Debug` output to avoid plaintext/key material logging.
#[derive(Clone, Serialize, Deserialize)]
pub struct CryptJobMessage {
    pub message_id: String,
    pub user_id: String,
    pub session_id: String,
    pub operation: CryptOperation,
    pub context: String,
    pub payload: String,
}

impl fmt::Debug for CryptJobMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CryptJobMessage")
            .field("message_id", &self.message_id)
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("operation", &self.operation)
            .field("context", &self.context)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// Targeted WebSocket response delivered strictly to `(user_id, session_id)`.
/// `data` is redacted from `Debug` output to prevent plaintext leakage in logs.
#[derive(Clone, Serialize, Deserialize)]
pub struct WebSocketResponse {
    pub success: bool,
    pub message_id: String,
    pub operation: CryptOperation,
    pub data: Option<String>,
    pub error: Option<String>,
}

impl fmt::Debug for WebSocketResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketResponse")
            .field("success", &self.success)
            .field("message_id", &self.message_id)
            .field("operation", &self.operation)
            .field("has_data", &self.data.is_some())
            .field("error", &self.error)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
pub struct EncryptRequest {
    pub plaintext: String,
    pub context: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DecryptRequest {
    pub envelope: EncryptedEnvelope,
    pub context: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AcceptedResponse {
    pub message_id: String,
    pub status: &'static str,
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

/// Fail-closed Apache Iggy connection & stream/topic configuration.
#[derive(Clone)]
pub struct IggyConfig {
    pub connection_string: Zeroizing<String>,
    pub stream_name: String,
    pub encrypt_topic: String,
    pub decrypt_topic: String,
}

impl fmt::Debug for IggyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IggyConfig")
            .field("connection_string", &"[REDACTED]")
            .field("stream_name", &self.stream_name)
            .field("encrypt_topic", &self.encrypt_topic)
            .field("decrypt_topic", &self.decrypt_topic)
            .finish()
    }
}

impl IggyConfig {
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
            .unwrap_or_else(|| STREAM_NAME.to_string());
        let encrypt_topic = env::var("IGGY_ENCRYPT_TOPIC")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ENCRYPT_TOPIC.to_string());
        let decrypt_topic = env::var("IGGY_DECRYPT_TOPIC")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DECRYPT_TOPIC.to_string());

        Ok(Self {
            connection_string: Zeroizing::new(conn),
            stream_name,
            encrypt_topic,
            decrypt_topic,
        })
    }
}

/// Normalize optional client context with default fallback and validation.
pub fn normalize_context(context: Option<&str>) -> Result<String, &'static str> {
    let ctx = context.unwrap_or(DEFAULT_CONTEXT).trim();
    if ctx.is_empty() || ctx.len() > 128 {
        return Err("Invalid context");
    }
    Ok(ctx.to_string())
}
