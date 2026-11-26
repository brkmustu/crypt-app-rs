use thiserror::Error;

/// Internal processing errors mapped to constant, oracle-resistant client strings.
#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("Invalid request")]
    InvalidRequest,
    #[error("Encryption failed")]
    EncryptionFailed,
    #[error("Decryption failed")]
    DecryptionFailed,
}
