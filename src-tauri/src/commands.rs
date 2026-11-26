use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use mobile_store::{
    CachedTrustedDevice, CachedVaultRecord, MobileStore, OutboxKind, OutboxOpRecord, SyncState,
};
use serde::Serialize;
use tauri::{AppHandle, State};
use tokio::sync::Semaphore;
use vault_core::{
    DeliveryAck, DeviceIdentity, DevicePublicIdentity, EncryptedFileChunk, EncryptedFileManifest,
    KdfParams, MAX_VAULT_DEPTH, PortableVaultBundle, RecoveryKey, TransferEnvelope, TransferMode,
    VaultBlob, VaultPayload, decrypt_file_chunks, encrypt_file_chunks, open_transfer,
    seal_transfer, sign_delivery_ack, sign_device_auth_challenge,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ws_bridge::WsBridgeState;

const MAX_IPC_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_IPC_FILE_BYTES: usize = 16 * 1024 * 1024;

pub struct AppState {
    pub store: MobileStore,
    pub ws: WsBridgeState,
    pub argon2_permits: Arc<Semaphore>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformInfoDto {
    pub runtime: &'static str,
    pub os: &'static str,
    pub platform: &'static str,
    pub native_crypto: bool,
    pub sqlite_offline: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoadedDeviceDto {
    pub secret_json: String,
    pub public_identity: DevicePublicIdentity,
}

pub mod native_ops {
    use super::*;

    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    pub struct CreatedVaultDto {
        #[zeroize(skip)]
        pub vault: VaultBlob,
        pub recovery_key: Option<String>,
        #[zeroize(skip)]
        pub recovery_hint: Option<String>,
    }

    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    pub struct UnlockedVaultDto {
        #[zeroize(skip)]
        pub vault_id: String,
        #[zeroize(skip)]
        pub parent_vault_id: Option<String>,
        #[zeroize(skip)]
        pub revision: u64,
        pub dek_b64: String,
        #[zeroize(skip)]
        pub payload: VaultPayload,
    }

    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    pub struct AddedRecoveryDto {
        #[zeroize(skip)]
        pub vault: VaultBlob,
        pub recovery_key: String,
        #[zeroize(skip)]
        pub recovery_hint: String,
    }

    #[derive(Serialize)]
    pub struct EncryptedFileDto {
        pub manifest: EncryptedFileManifest,
        pub chunks: Vec<EncryptedFileChunk>,
    }

    #[derive(Serialize, Zeroize, ZeroizeOnDrop)]
    pub struct GeneratedDeviceDto {
        pub secret_json: String,
        #[zeroize(skip)]
        pub public_identity: DevicePublicIdentity,
    }

    #[derive(Serialize)]
    pub struct OpenedTransferDto {
        pub bundle: PortableVaultBundle,
        pub ack: DeliveryAck,
    }

    fn parse_kdf_profile(profile: &str) -> Result<KdfParams, String> {
        match profile.trim().to_ascii_lowercase().as_str() {
            "" | "standard" => Ok(KdfParams::standard()),
            "mobile" => Ok(KdfParams::mobile()),
            #[cfg(test)]
            "test_min" => Ok(KdfParams {
                m_cost_kib: vault_core::PROD_MIN_M_COST_KIB,
                t_cost: vault_core::PROD_MIN_T_COST,
                p_cost: 1,
            }),
            other => Err(format!("Unsupported KDF profile: '{other}'")),
        }
    }

    fn decode_dek(dek_b64: &str) -> Result<Zeroizing<[u8; 32]>, String> {
        let raw = Zeroizing::new(
            BASE64
                .decode(dek_b64.trim())
                .map_err(|_| "Invalid dek_b64".to_string())?,
        );
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| "Invalid DEK length".to_string())?;
        Ok(Zeroizing::new(arr))
    }

    fn parse_chunks_input(inline_chunks_json: &str) -> Result<Vec<EncryptedFileChunk>, String> {
        let trimmed = inline_chunks_json.trim();
        if trimmed.is_empty() || trimmed == "[]" || trimmed == "{}" {
            return Ok(Vec::new());
        }
        if trimmed.starts_with('[') {
            serde_json::from_str::<Vec<EncryptedFileChunk>>(trimmed)
                .map_err(|e| format!("Invalid inline chunks array: {e}"))
        } else {
            let map = serde_json::from_str::<std::collections::BTreeMap<String, EncryptedFileChunk>>(
                trimmed,
            )
            .map_err(|e| format!("Invalid inline chunks map: {e}"))?;
            Ok(map.into_values().collect())
        }
    }

    fn format_created_vault(vault: VaultBlob, rec: Option<RecoveryKey>) -> Result<String, String> {
        let (recovery_key, recovery_hint) = match rec {
            Some(r) => {
                let disp = r.to_display_string();
                (Some(disp.to_string()), Some(r.key_hint()))
            }
            None => (None, None),
        };
        serde_json::to_string(&CreatedVaultDto {
            vault,
            recovery_key,
            recovery_hint,
        })
        .map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn create_root_vault(
        payload_json: &str,
        password: &str,
        kdf_profile: &str,
        with_recovery_key: bool,
    ) -> Result<String, String> {
        let payload: VaultPayload = serde_json::from_str(payload_json)
            .map_err(|e| format!("Invalid payload JSON: {e}"))?;
        let kdf = parse_kdf_profile(kdf_profile)?;
        let (vault, rec) = VaultBlob::create_root(payload, password, kdf, with_recovery_key)
            .map_err(|e| e.to_string())?;
        format_created_vault(vault, rec)
    }

    pub fn create_nested_vault(
        parent_vault_id: &str,
        parent_depth: usize,
        payload_json: &str,
        password: &str,
        kdf_profile: &str,
        with_recovery_key: bool,
    ) -> Result<String, String> {
        if parent_depth == 0 {
            return Err("parent_depth must be >= 1".to_string());
        }
        let next_depth = parent_depth
            .checked_add(1)
            .ok_or_else(|| "Depth overflow".to_string())?;
        if next_depth > MAX_VAULT_DEPTH {
            return Err(format!(
                "Maximum nested vault depth ({MAX_VAULT_DEPTH}) exceeded"
            ));
        }

        let mut payload: VaultPayload = serde_json::from_str(payload_json)
            .map_err(|e| format!("Invalid payload JSON: {e}"))?;
        payload.depth = next_depth;

        let kdf = parse_kdf_profile(kdf_profile)?;
        let (vault, rec) =
            VaultBlob::create_nested(parent_vault_id, payload, password, kdf, with_recovery_key)
                .map_err(|e| e.to_string())?;
        format_created_vault(vault, rec)
    }

    pub fn unlock_vault_password(
        vault_json: &str,
        password: &str,
        expected_parent_id: Option<&str>,
    ) -> Result<String, String> {
        let vault: VaultBlob =
            serde_json::from_str(vault_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        let unlocked = vault
            .unlock_with_password(password, expected_parent_id)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&UnlockedVaultDto {
            vault_id: unlocked.vault_id.clone(),
            parent_vault_id: unlocked.parent_vault_id.clone(),
            revision: unlocked.revision,
            dek_b64: BASE64.encode(unlocked.dek()),
            payload: unlocked.payload.clone(),
        })
        .map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn unlock_vault_recovery(
        vault_json: &str,
        recovery_key: &str,
        expected_parent_id: Option<&str>,
    ) -> Result<String, String> {
        let vault: VaultBlob =
            serde_json::from_str(vault_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        let key = RecoveryKey::from_display_string(recovery_key).map_err(|e| e.to_string())?;
        let unlocked = vault
            .unlock_with_recovery_key(&key, expected_parent_id)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&UnlockedVaultDto {
            vault_id: unlocked.vault_id.clone(),
            parent_vault_id: unlocked.parent_vault_id.clone(),
            revision: unlocked.revision,
            dek_b64: BASE64.encode(unlocked.dek()),
            payload: unlocked.payload.clone(),
        })
        .map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn seal_vault_update(
        vault_json: &str,
        dek_b64: &str,
        updated_payload_json: &str,
    ) -> Result<String, String> {
        let vault: VaultBlob =
            serde_json::from_str(vault_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        let dek = decode_dek(dek_b64)?;
        let payload: VaultPayload = serde_json::from_str(updated_payload_json)
            .map_err(|e| format!("Invalid updated payload JSON: {e}"))?;
        let updated = vault
            .seal_update_with_dek(&dek, &payload)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&updated).map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn rotate_vault_password(
        vault_json: &str,
        dek_b64: &str,
        new_password: &str,
        kdf_profile: &str,
    ) -> Result<String, String> {
        let mut vault: VaultBlob =
            serde_json::from_str(vault_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        let dek = decode_dek(dek_b64)?;
        let kdf = parse_kdf_profile(kdf_profile)?;
        vault
            .rotate_password(&dek, new_password, kdf)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&vault).map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn add_vault_recovery_key(vault_json: &str, dek_b64: &str) -> Result<String, String> {
        let mut vault: VaultBlob =
            serde_json::from_str(vault_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        let dek = decode_dek(dek_b64)?;
        let rec = vault.add_recovery_key(&dek).map_err(|e| e.to_string())?;
        let disp = rec.to_display_string();
        serde_json::to_string(&AddedRecoveryDto {
            vault,
            recovery_key: disp.to_string(),
            recovery_hint: rec.key_hint(),
        })
        .map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn revoke_vault_recovery_keys(vault_json: &str, dek_b64: &str) -> Result<String, String> {
        let mut vault: VaultBlob =
            serde_json::from_str(vault_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        let dek = decode_dek(dek_b64)?;
        vault.revoke_recovery_keys(&dek).map_err(|e| e.to_string())?;
        serde_json::to_string(&vault).map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn encrypt_file_chunked(
        vault_id: &str,
        filename: &str,
        mime_type: &str,
        data: &[u8],
        chunk_size: usize,
    ) -> Result<String, String> {
        if data.len() > MAX_IPC_FILE_BYTES {
            return Err("File exceeds native IPC size limit (16 MiB)".to_string());
        }
        let (manifest, chunks) =
            encrypt_file_chunks(vault_id, filename, mime_type, data, chunk_size)
                .map_err(|e| e.to_string())?;
        serde_json::to_string(&EncryptedFileDto { manifest, chunks })
            .map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn decrypt_file_chunked(
        vault_id: &str,
        manifest_json: &str,
        chunks_json: &str,
    ) -> Result<Vec<u8>, String> {
        let manifest: EncryptedFileManifest = serde_json::from_str(manifest_json)
            .map_err(|e| format!("Invalid file manifest JSON: {e}"))?;
        let chunks: Vec<EncryptedFileChunk> = serde_json::from_str(chunks_json)
            .map_err(|e| format!("Invalid file chunks JSON: {e}"))?;
        let plain = decrypt_file_chunks(vault_id, &manifest, &chunks).map_err(|e| e.to_string())?;
        Ok(plain.to_vec())
    }

    pub fn generate_device_identity() -> Result<String, String> {
        let dev = DeviceIdentity::generate();
        let secret_json = dev.export_secret_json().map_err(|e| e.to_string())?;
        serde_json::to_string(&GeneratedDeviceDto {
            secret_json: secret_json.to_string(),
            public_identity: dev.public_identity(),
        })
        .map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn restore_device_public_identity(secret_json: &str) -> Result<String, String> {
        let dev = DeviceIdentity::import_secret_json(secret_json).map_err(|e| e.to_string())?;
        serde_json::to_string(&dev.public_identity()).map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn compute_sas_code(public_identity_json: &str, user_id: &str) -> Result<String, String> {
        let pub_id: DevicePublicIdentity = serde_json::from_str(public_identity_json)
            .map_err(|e| format!("Invalid public identity JSON: {e}"))?;
        pub_id.sas_code(user_id).map_err(|e| e.to_string())
    }

    pub fn issue_device_trust_cert(
        issuer_secret_json: &str,
        user_id: &str,
        subject_public_json: &str,
        ttl_secs: i64,
    ) -> Result<String, String> {
        let issuer =
            DeviceIdentity::import_secret_json(issuer_secret_json).map_err(|e| e.to_string())?;
        let subject: DevicePublicIdentity = serde_json::from_str(subject_public_json)
            .map_err(|e| format!("Invalid subject public identity JSON: {e}"))?;
        let now = Utc::now().timestamp();
        let cert = issuer
            .issue_trust_cert(user_id, &subject, now, ttl_secs)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&cert).map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn sign_auth_challenge(
        device_secret_json: &str,
        user_id: &str,
        challenge_id: &str,
        nonce_b64: &str,
        expires_at: i64,
    ) -> Result<String, String> {
        let dev =
            DeviceIdentity::import_secret_json(device_secret_json).map_err(|e| e.to_string())?;
        sign_device_auth_challenge(&dev, user_id, challenge_id, nonce_b64, expires_at)
            .map_err(|e| e.to_string())
    }

    pub fn seal_device_transfer(
        sender_secret_json: &str,
        recipient_public_json: &str,
        user_id: &str,
        mode: &str,
        ttl_secs: i64,
        vault_json: &str,
        inline_chunks_json: &str,
    ) -> Result<String, String> {
        let sender =
            DeviceIdentity::import_secret_json(sender_secret_json).map_err(|e| e.to_string())?;
        let recipient: DevicePublicIdentity = serde_json::from_str(recipient_public_json)
            .map_err(|e| format!("Invalid recipient public identity: {e}"))?;
        let transfer_mode = match mode.trim().to_ascii_lowercase().as_str() {
            "push_once" | "pushonce" => TransferMode::PushOnce,
            "sync_update" | "syncupdate" => TransferMode::SyncUpdate,
            other => return Err(format!("Invalid transfer mode: '{other}'")),
        };
        let vault: VaultBlob =
            serde_json::from_str(vault_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        let chunks = parse_chunks_input(inline_chunks_json)?;
        let bundle = PortableVaultBundle::new(vault, chunks);
        let bundle_bytes = bundle.to_bytes().map_err(|e| e.to_string())?;

        let now = Utc::now().timestamp();
        let envelope = seal_transfer(
            &sender,
            &recipient,
            user_id,
            transfer_mode,
            now,
            ttl_secs,
            &bundle_bytes,
        )
        .map_err(|e| e.to_string())?;
        serde_json::to_string(&envelope).map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn open_device_transfer(
        recipient_secret_json: &str,
        sender_public_json: &str,
        expected_user_id: &str,
        envelope_json: &str,
    ) -> Result<String, String> {
        let recipient =
            DeviceIdentity::import_secret_json(recipient_secret_json).map_err(|e| e.to_string())?;
        let sender_pub: DevicePublicIdentity = serde_json::from_str(sender_public_json)
            .map_err(|e| format!("Invalid sender public identity: {e}"))?;
        let envelope: TransferEnvelope = serde_json::from_str(envelope_json)
            .map_err(|e| format!("Invalid transfer envelope JSON: {e}"))?;
        let now = Utc::now().timestamp();

        let bytes = open_transfer(&recipient, &sender_pub, expected_user_id, &envelope, now)
            .map_err(|e| e.to_string())?;
        let bundle = PortableVaultBundle::from_bytes(&bytes).map_err(|e| e.to_string())?;
        let ack = sign_delivery_ack(&recipient, &envelope, now).map_err(|e| e.to_string())?;

        serde_json::to_string(&OpenedTransferDto { bundle, ack })
            .map_err(|e| format!("Serialize error: {e}"))
    }

    pub fn export_portable_bundle(
        vault_json: &str,
        inline_chunks_json: &str,
    ) -> Result<Vec<u8>, String> {
        let vault: VaultBlob =
            serde_json::from_str(vault_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        let chunks = parse_chunks_input(inline_chunks_json)?;
        PortableVaultBundle::new(vault, chunks)
            .to_bytes()
            .map_err(|e| e.to_string())
    }

    pub fn parse_portable_bundle(bytes: &[u8]) -> Result<String, String> {
        let bundle = PortableVaultBundle::from_bytes(bytes).map_err(|e| e.to_string())?;
        serde_json::to_string(&bundle).map_err(|e| format!("Serialize error: {e}"))
    }
}

async fn run_blocking<F, T>(work: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| format!("Crypto worker task failed: {e}"))?
}

fn parse_sync_state(raw: &str) -> Result<SyncState, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "synced" => Ok(SyncState::Synced),
        "dirty" => Ok(SyncState::Dirty),
        other => Err(format!("Invalid sync_state: '{other}'")),
    }
}

fn parse_outbox_kind(raw: &str) -> Result<OutboxKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "upsert_vault" => Ok(OutboxKind::UpsertVault),
        "delete_vault" => Ok(OutboxKind::DeleteVault),
        "upload_chunk" => Ok(OutboxKind::UploadChunk),
        "submit_transfer" => Ok(OutboxKind::SubmitTransfer),
        "ack_transfer" => Ok(OutboxKind::AckTransfer),
        other => Err(format!("Invalid outbox kind: '{other}'")),
    }
}

async fn run_argon2_blocking<F, T>(
    permits: &Arc<Semaphore>,
    work: F,
) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    let _permit = permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| "Argon2 semaphore closed".to_string())?;
    run_blocking(work).await
}

fn check_ipc_json(val: &str) -> Result<(), String> {
    if val.len() > MAX_IPC_JSON_BYTES {
        return Err("IPC JSON payload exceeds maximum allowed size".to_string());
    }
    Ok(())
}

// --- Native Rust `vault-core` Tauri IPC Commands ---

#[tauri::command]
pub async fn create_root_vault(
    state: State<'_, AppState>,
    payload_json: String,
    password: String,
    kdf_profile: String,
    with_recovery_key: bool,
) -> Result<String, String> {
    check_ipc_json(&payload_json)?;
    run_argon2_blocking(&state.argon2_permits, move || {
        native_ops::create_root_vault(&payload_json, &password, &kdf_profile, with_recovery_key)
    })
    .await
}

#[tauri::command]
pub async fn create_nested_vault(
    state: State<'_, AppState>,
    parent_vault_id: String,
    parent_depth: usize,
    payload_json: String,
    password: String,
    kdf_profile: String,
    with_recovery_key: bool,
) -> Result<String, String> {
    check_ipc_json(&payload_json)?;
    run_argon2_blocking(&state.argon2_permits, move || {
        native_ops::create_nested_vault(
            &parent_vault_id,
            parent_depth,
            &payload_json,
            &password,
            &kdf_profile,
            with_recovery_key,
        )
    })
    .await
}

#[tauri::command]
pub async fn unlock_vault_password(
    state: State<'_, AppState>,
    vault_json: String,
    password: String,
    expected_parent_id: Option<String>,
) -> Result<String, String> {
    check_ipc_json(&vault_json)?;
    run_argon2_blocking(&state.argon2_permits, move || {
        native_ops::unlock_vault_password(&vault_json, &password, expected_parent_id.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn unlock_vault_recovery(
    vault_json: String,
    recovery_key: String,
    expected_parent_id: Option<String>,
) -> Result<String, String> {
    check_ipc_json(&vault_json)?;
    run_blocking(move || {
        native_ops::unlock_vault_recovery(
            &vault_json,
            &recovery_key,
            expected_parent_id.as_deref(),
        )
    })
    .await
}

#[tauri::command]
pub async fn seal_vault_update(
    vault_json: String,
    dek_b64: String,
    updated_payload_json: String,
) -> Result<String, String> {
    check_ipc_json(&vault_json)?;
    check_ipc_json(&updated_payload_json)?;
    run_blocking(move || {
        native_ops::seal_vault_update(&vault_json, &dek_b64, &updated_payload_json)
    })
    .await
}

#[tauri::command]
pub async fn rotate_vault_password(
    state: State<'_, AppState>,
    vault_json: String,
    dek_b64: String,
    new_password: String,
    kdf_profile: String,
) -> Result<String, String> {
    check_ipc_json(&vault_json)?;
    run_argon2_blocking(&state.argon2_permits, move || {
        native_ops::rotate_vault_password(&vault_json, &dek_b64, &new_password, &kdf_profile)
    })
    .await
}

#[tauri::command]
pub async fn add_vault_recovery_key(
    vault_json: String,
    dek_b64: String,
) -> Result<String, String> {
    check_ipc_json(&vault_json)?;
    run_blocking(move || native_ops::add_vault_recovery_key(&vault_json, &dek_b64)).await
}

#[tauri::command]
pub async fn revoke_vault_recovery_keys(
    vault_json: String,
    dek_b64: String,
) -> Result<String, String> {
    check_ipc_json(&vault_json)?;
    run_blocking(move || native_ops::revoke_vault_recovery_keys(&vault_json, &dek_b64)).await
}

#[tauri::command]
pub async fn encrypt_file_chunked(
    vault_id: String,
    filename: String,
    mime_type: String,
    data: Vec<u8>,
    chunk_size: usize,
) -> Result<String, String> {
    run_blocking(move || {
        native_ops::encrypt_file_chunked(&vault_id, &filename, &mime_type, &data, chunk_size)
    })
    .await
}

#[tauri::command]
pub async fn decrypt_file_chunked(
    vault_id: String,
    manifest_json: String,
    chunks_json: String,
) -> Result<Vec<u8>, String> {
    run_blocking(move || native_ops::decrypt_file_chunked(&vault_id, &manifest_json, &chunks_json))
        .await
}

#[tauri::command]
pub async fn generate_device_identity() -> Result<String, String> {
    run_blocking(native_ops::generate_device_identity).await
}

#[tauri::command]
pub async fn restore_device_public_identity(secret_json: String) -> Result<String, String> {
    run_blocking(move || native_ops::restore_device_public_identity(&secret_json)).await
}

#[tauri::command]
pub async fn compute_sas_code(
    public_identity_json: String,
    user_id: String,
) -> Result<String, String> {
    run_blocking(move || native_ops::compute_sas_code(&public_identity_json, &user_id)).await
}

#[tauri::command]
pub async fn issue_device_trust_cert(
    issuer_secret_json: String,
    user_id: String,
    subject_public_json: String,
    ttl_secs: i64,
) -> Result<String, String> {
    run_blocking(move || {
        native_ops::issue_device_trust_cert(
            &issuer_secret_json,
            &user_id,
            &subject_public_json,
            ttl_secs,
        )
    })
    .await
}

#[tauri::command]
pub async fn sign_auth_challenge(
    device_secret_json: String,
    user_id: String,
    challenge_id: String,
    nonce_b64: String,
    expires_at: i64,
) -> Result<String, String> {
    run_blocking(move || {
        native_ops::sign_auth_challenge(
            &device_secret_json,
            &user_id,
            &challenge_id,
            &nonce_b64,
            expires_at,
        )
    })
    .await
}

#[tauri::command]
pub async fn seal_device_transfer(
    sender_secret_json: String,
    recipient_public_json: String,
    user_id: String,
    mode: String,
    ttl_secs: i64,
    vault_json: String,
    inline_chunks_json: String,
) -> Result<String, String> {
    run_blocking(move || {
        native_ops::seal_device_transfer(
            &sender_secret_json,
            &recipient_public_json,
            &user_id,
            &mode,
            ttl_secs,
            &vault_json,
            &inline_chunks_json,
        )
    })
    .await
}

#[tauri::command]
pub async fn open_device_transfer(
    recipient_secret_json: String,
    sender_public_json: String,
    expected_user_id: String,
    envelope_json: String,
) -> Result<String, String> {
    run_blocking(move || {
        native_ops::open_device_transfer(
            &recipient_secret_json,
            &sender_public_json,
            &expected_user_id,
            &envelope_json,
        )
    })
    .await
}

#[tauri::command]
pub async fn export_portable_bundle(
    vault_json: String,
    inline_chunks_json: String,
) -> Result<Vec<u8>, String> {
    run_blocking(move || native_ops::export_portable_bundle(&vault_json, &inline_chunks_json)).await
}

#[tauri::command]
pub async fn parse_portable_bundle(bytes: Vec<u8>) -> Result<String, String> {
    run_blocking(move || native_ops::parse_portable_bundle(&bytes)).await
}

// --- Platform, SQLite Offline Store & Native WebSocket Commands ---

#[tauri::command]
pub fn mobile_platform_info() -> PlatformInfoDto {
    let os = std::env::consts::OS;
    let platform = match os {
        "android" => "android",
        "ios" => "ios",
        _ => "desktop",
    };
    PlatformInfoDto {
        runtime: "tauri",
        os,
        platform,
        native_crypto: true,
        sqlite_offline: true,
    }
}

#[tauri::command]
pub async fn mobile_save_device(
    state: State<'_, AppState>,
    user_id: String,
    secret_json: String,
    public_identity: DevicePublicIdentity,
) -> Result<(), String> {
    let now = Utc::now().timestamp();
    state
        .store
        .save_device_identity(&user_id, &secret_json, &public_identity, now)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_load_device(
    state: State<'_, AppState>,
    user_id: String,
) -> Result<Option<LoadedDeviceDto>, String> {
    let rec = state
        .store
        .load_device_identity(&user_id)
        .await
        .map_err(|e| e.to_string())?;
    Ok(rec.map(|r| LoadedDeviceDto {
        secret_json: r.secret_json.clone(),
        public_identity: r.public_identity.clone(),
    }))
}

#[tauri::command]
pub async fn mobile_clear_device(
    state: State<'_, AppState>,
    user_id: String,
) -> Result<(), String> {
    state
        .store
        .clear_device_identity(&user_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_save_access_token(
    state: State<'_, AppState>,
    user_id: String,
    access_token: Option<String>,
) -> Result<(), String> {
    state
        .store
        .save_access_token(&user_id, access_token.as_deref())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_load_access_token(
    state: State<'_, AppState>,
    user_id: String,
) -> Result<Option<String>, String> {
    state
        .store
        .load_access_token(&user_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_cache_vault(
    state: State<'_, AppState>,
    user_id: String,
    vault: VaultBlob,
    updated_by_device_id: String,
    updated_at: Option<i64>,
    deleted_at: Option<i64>,
    sync_state: String,
) -> Result<(), String> {
    let parsed_state = parse_sync_state(&sync_state)?;
    let ts = updated_at.unwrap_or_else(|| Utc::now().timestamp());
    state
        .store
        .upsert_local_vault(
            &user_id,
            &vault,
            &updated_by_device_id,
            ts,
            deleted_at,
            parsed_state,
        )
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_list_cached_vaults(
    state: State<'_, AppState>,
    user_id: String,
    include_deleted: Option<bool>,
) -> Result<Vec<CachedVaultRecord>, String> {
    state
        .store
        .list_local_vaults(&user_id, include_deleted.unwrap_or(false))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_mark_vault_synced(
    state: State<'_, AppState>,
    user_id: String,
    vault_id: String,
    revision: u64,
) -> Result<bool, String> {
    state
        .store
        .mark_vault_synced(&user_id, &vault_id, revision)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_soft_delete_cached_vault(
    state: State<'_, AppState>,
    user_id: String,
    vault_id: String,
    sync_state: String,
) -> Result<bool, String> {
    let parsed = parse_sync_state(&sync_state)?;
    let now = Utc::now().timestamp();
    state
        .store
        .soft_delete_local_vault(&user_id, &vault_id, now, parsed)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_cache_chunk(
    state: State<'_, AppState>,
    user_id: String,
    blob_id: String,
    vault_id: String,
    chunk: EncryptedFileChunk,
    size_bytes: u64,
    synced: bool,
) -> Result<(), String> {
    state
        .store
        .put_local_chunk(&user_id, &blob_id, &vault_id, &chunk, size_bytes, synced)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_get_cached_chunk(
    state: State<'_, AppState>,
    user_id: String,
    blob_id: String,
) -> Result<Option<EncryptedFileChunk>, String> {
    let rec = state
        .store
        .get_local_chunk(&user_id, &blob_id)
        .await
        .map_err(|e| e.to_string())?;
    Ok(rec.map(|r| r.chunk))
}

#[tauri::command]
pub async fn mobile_mark_chunk_synced(
    state: State<'_, AppState>,
    user_id: String,
    blob_id: String,
) -> Result<bool, String> {
    state
        .store
        .mark_chunk_synced(&user_id, &blob_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_replace_trusted_devices(
    state: State<'_, AppState>,
    user_id: String,
    devices: Vec<CachedTrustedDevice>,
) -> Result<(), String> {
    state
        .store
        .replace_trusted_devices(&user_id, &devices)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_list_trusted_devices(
    state: State<'_, AppState>,
    user_id: String,
) -> Result<Vec<CachedTrustedDevice>, String> {
    state
        .store
        .list_trusted_devices(&user_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_enqueue_outbox(
    state: State<'_, AppState>,
    user_id: String,
    kind: String,
    entity_id: String,
    payload_json: String,
) -> Result<OutboxOpRecord, String> {
    let parsed = parse_outbox_kind(&kind)?;
    let now = Utc::now().timestamp();
    state
        .store
        .enqueue_outbox(&user_id, parsed, &entity_id, &payload_json, now)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_list_outbox(
    state: State<'_, AppState>,
    user_id: String,
) -> Result<Vec<OutboxOpRecord>, String> {
    state
        .store
        .list_outbox(&user_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_complete_outbox(
    state: State<'_, AppState>,
    user_id: String,
    op_id: String,
) -> Result<bool, String> {
    state
        .store
        .complete_outbox(&user_id, &op_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_record_outbox_failure(
    state: State<'_, AppState>,
    user_id: String,
    op_id: String,
    error_message: String,
) -> Result<bool, String> {
    state
        .store
        .record_outbox_failure(&user_id, &op_id, &error_message)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_record_seen_transfer(
    state: State<'_, AppState>,
    user_id: String,
    transfer_id: String,
    expires_at: i64,
) -> Result<bool, String> {
    let now = Utc::now().timestamp();
    state
        .store
        .record_seen_transfer(&user_id, &transfer_id, expires_at, now)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn mobile_ws_connect(
    app: AppHandle,
    state: State<'_, AppState>,
    ws_url: String,
    bearer_token: String,
) -> Result<(), String> {
    state.ws.connect(app, ws_url, bearer_token).await
}

#[tauri::command]
pub async fn mobile_ws_disconnect(state: State<'_, AppState>) -> Result<(), String> {
    state.ws.disconnect().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::native_ops;
    use mobile_store::{MasterWrapKey, MobileStore, SyncState};
    use serde_json::{Value, json};
    use vault_core::VaultBlob;

    #[tokio::test]
    async fn native_tauri_ops_matryoshka_chunks_transfer_and_sqlite_roundtrip() {
        let root_payload = json!({
            "depth": 1,
            "metadata": {
                "name": "MobileRoot",
                "description": null,
                "tags": ["mobile"],
                "created_at": 100,
                "updated_at": 100
            },
            "items": []
        })
        .to_string();

        let created_root: Value = serde_json::from_str(
            &native_ops::create_root_vault(&root_payload, "root-pass", "test_min", true).unwrap(),
        )
        .unwrap();
        let rec_key = created_root["recovery_key"].as_str().unwrap().to_string();
        let root_json = serde_json::to_string(&created_root["vault"]).unwrap();
        let root_id = created_root["vault"]["vault_id"]
            .as_str()
            .unwrap()
            .to_string();

        let unlocked_root: Value = serde_json::from_str(
            &native_ops::unlock_vault_recovery(&root_json, &rec_key, None).unwrap(),
        )
        .unwrap();
        let root_dek = unlocked_root["dek_b64"].as_str().unwrap();

        let child_payload = json!({
            "depth": 2,
            "metadata": {
                "name": "NestedMobile",
                "description": null,
                "tags": [],
                "created_at": 110,
                "updated_at": 110
            },
            "items": []
        })
        .to_string();
        let created_child: Value = serde_json::from_str(
            &native_ops::create_nested_vault(&root_id, 1, &child_payload, "inner", "test_min", false)
                .unwrap(),
        )
        .unwrap();
        let child_id = created_child["vault"]["vault_id"].as_str().unwrap();

        let plain_file = b"native-tauri-vault-core-chunked-".repeat(1500);
        let enc_file: Value = serde_json::from_str(
            &native_ops::encrypt_file_chunked(
                child_id,
                "passport.pdf",
                "application/pdf",
                &plain_file,
                16 * 1024,
            )
            .unwrap(),
        )
        .unwrap();

        let mut updated_payload = unlocked_root["payload"].clone();
        let mut child_obj = created_child["vault"].as_object().unwrap().clone();
        child_obj.insert("type".to_string(), json!("nested_vault"));
        updated_payload["items"] = Value::Array(vec![Value::Object(child_obj)]);

        let sealed_root_json = native_ops::seal_vault_update(
            &root_json,
            root_dek,
            &serde_json::to_string(&updated_payload).unwrap(),
        )
        .unwrap();
        let sealed_vault: VaultBlob = serde_json::from_str(&sealed_root_json).unwrap();

        let store = MobileStore::connect_in_memory(MasterWrapKey::generate().unwrap())
            .await
            .unwrap();
        store
            .upsert_local_vault("alice", &sealed_vault, "dev-m", 120, None, SyncState::Dirty)
            .await
            .unwrap();

        let dev_a: Value =
            serde_json::from_str(&native_ops::generate_device_identity().unwrap()).unwrap();
        let dev_b: Value =
            serde_json::from_str(&native_ops::generate_device_identity().unwrap()).unwrap();
        let dev_a_sec = dev_a["secret_json"].as_str().unwrap();
        let dev_a_pub = serde_json::to_string(&dev_a["public_identity"]).unwrap();
        let dev_b_sec = dev_b["secret_json"].as_str().unwrap();
        let dev_b_pub = serde_json::to_string(&dev_b["public_identity"]).unwrap();

        let chunks_json = serde_json::to_string(&enc_file["chunks"]).unwrap();
        let manifest_json = serde_json::to_string(&enc_file["manifest"]).unwrap();

        let env_json = native_ops::seal_device_transfer(
            dev_a_sec,
            &dev_b_pub,
            "alice",
            "push_once",
            3600,
            &sealed_root_json,
            &chunks_json,
        )
        .unwrap();

        let opened: Value = serde_json::from_str(
            &native_ops::open_device_transfer(dev_b_sec, &dev_a_pub, "alice", &env_json).unwrap(),
        )
        .unwrap();
        let dec_file =
            native_ops::decrypt_file_chunked(child_id, &manifest_json, &chunks_json).unwrap();
        assert_eq!(dec_file, plain_file);
        assert_eq!(opened["ack"]["user_id"], "alice");
        assert_eq!(store.list_local_vaults("alice", false).await.unwrap().len(), 1);
    }
}
