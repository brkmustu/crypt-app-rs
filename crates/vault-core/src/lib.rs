pub mod cascade;
pub mod device;
pub mod error;
pub mod files;
pub mod kdf;
pub mod transfer;
pub mod vault;

pub use device::{
    DEVICE_TRUST_VERSION, DeviceIdentity, DevicePublicIdentity, DeviceTrustCert,
    sign_device_auth_challenge, verify_device_auth_challenge, verify_trust_cert,
};
pub use error::VaultError;
pub use files::{
    ChunkRef, DEFAULT_CHUNK_SIZE, EncryptedFileChunk, EncryptedFileManifest,
    FILE_CHUNK_CRYPTO_SUITE, MAX_CHUNK_SIZE, MAX_IN_MEMORY_FILE_BYTES, decrypt_file_chunks,
    encrypt_file_chunks, sha256_hex,
};
pub use kdf::{
    KdfParams, PROD_MAX_M_COST_KIB, PROD_MAX_P_COST, PROD_MAX_T_COST, PROD_MAX_WORK_PRODUCT,
    PROD_MIN_M_COST_KIB, PROD_MIN_P_COST, PROD_MIN_T_COST, RecoveryKey, derive_kek_from_password,
    derive_kek_from_recovery_key,
};
pub use transfer::{
    DeliveryAck, PORTABLE_MAGIC, PORTABLE_VERSION, PortableVaultBundle, TRANSFER_CRYPTO_SUITE,
    TRANSFER_VERSION, TransferEnvelope, TransferMode, open_transfer, seal_transfer,
    sign_delivery_ack, verify_delivery_ack, verify_transfer_envelope_signature,
};
pub use vault::{
    KeySlot, KeySlotKind, MAX_KEY_SLOTS, MAX_PASSWORD_SLOTS, MAX_VAULT_DEPTH, UnlockedVault,
    VAULT_CRYPTO_SUITE, VAULT_FORMAT_VERSION, VaultBlob, VaultItem, VaultMetadata, VaultPayload,
};
