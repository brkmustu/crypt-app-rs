use thiserror::Error;

/// Unified error type for `vault-core` with oracle-resistant failure variants.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    /// Uniform error returned on any vault unlock failure (wrong password, wrong recovery key,
    /// lineage/AAD mismatch, corrupt slot, tampered ciphertext, or invalid padding).
    #[error("Vault unlock failed")]
    UnlockFailed,

    /// Uniform error returned on any encrypted file verification or chunk decryption failure.
    #[error("File decryption failed")]
    FileDecryptFailed,

    /// Uniform error returned on any transfer verification or decryption failure.
    #[error("Transfer verification or decryption failed")]
    TransferVerifyFailed,

    /// Returned when a device trust certificate is forged, expired, or inconsistent.
    #[error("Device trust certificate is invalid")]
    TrustCertInvalid,

    /// Returned when nested Matryoshka vault depth exceeds the configured limit.
    #[error("Maximum nested vault depth exceeded (limit: {0})")]
    DepthLimitExceeded(usize),

    /// Returned when Argon2id KDF parameters violate configured bounds.
    #[error("Invalid KDF parameters: {0}")]
    InvalidKdfParams(String),

    /// Returned on invalid caller inputs (empty IDs, invalid lengths, bad bundle headers).
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Generic cryptographic failure (e.g. CSPRNG failure or non-contributory ECDH).
    #[error("Cryptographic operation failed")]
    CryptoError,
}
