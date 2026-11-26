pub mod core_ops {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use chrono::Utc;
    use serde::{Deserialize, Serialize};
    use vault_core::{
        DeliveryAck, DeviceIdentity, DevicePublicIdentity, EncryptedFileChunk,
        EncryptedFileManifest, KdfParams, MAX_VAULT_DEPTH, PortableVaultBundle, RecoveryKey,
        TransferEnvelope, TransferMode, VaultBlob, VaultPayload, decrypt_file_chunks,
        encrypt_file_chunks, open_transfer, seal_transfer, sign_delivery_ack,
        sign_device_auth_challenge,
    };
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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
            return Err(format!("Maximum nested vault depth ({MAX_VAULT_DEPTH}) exceeded"));
        }

        let mut payload: VaultPayload = serde_json::from_str(payload_json)
            .map_err(|e| format!("Invalid payload JSON: {e}"))?;
        payload.depth = next_depth;

        let kdf = parse_kdf_profile(kdf_profile)?;
        let (vault, rec) =
            VaultBlob::create_nested(parent_vault_id, payload, password, kdf, with_recovery_key)
                .map_err(|e| e.to_string())?;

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
        let bundle = PortableVaultBundle::new(vault, chunks);
        bundle.to_bytes().map_err(|e| e.to_string())
    }

    pub fn parse_portable_bundle(bytes: &[u8]) -> Result<String, String> {
        let bundle = PortableVaultBundle::from_bytes(bytes).map_err(|e| e.to_string())?;
        serde_json::to_string(&bundle).map_err(|e| format!("Serialize error: {e}"))
    }

    #[allow(dead_code)]
    #[derive(Deserialize)]
    struct UnusedMarker;
}

use wasm_bindgen::prelude::*;

fn to_js_err(msg: String) -> JsValue {
    JsValue::from_str(&msg)
}

#[wasm_bindgen]
pub fn create_root_vault(
    payload_json: &str,
    password: &str,
    kdf_profile: &str,
    with_recovery_key: bool,
) -> Result<String, JsValue> {
    core_ops::create_root_vault(payload_json, password, kdf_profile, with_recovery_key)
        .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn create_nested_vault(
    parent_vault_id: &str,
    parent_depth: usize,
    payload_json: &str,
    password: &str,
    kdf_profile: &str,
    with_recovery_key: bool,
) -> Result<String, JsValue> {
    core_ops::create_nested_vault(
        parent_vault_id,
        parent_depth,
        payload_json,
        password,
        kdf_profile,
        with_recovery_key,
    )
    .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn unlock_vault_password(
    vault_json: &str,
    password: &str,
    expected_parent_id: Option<String>,
) -> Result<String, JsValue> {
    core_ops::unlock_vault_password(vault_json, password, expected_parent_id.as_deref())
        .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn unlock_vault_recovery(
    vault_json: &str,
    recovery_key: &str,
    expected_parent_id: Option<String>,
) -> Result<String, JsValue> {
    core_ops::unlock_vault_recovery(vault_json, recovery_key, expected_parent_id.as_deref())
        .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn seal_vault_update(
    vault_json: &str,
    dek_b64: &str,
    updated_payload_json: &str,
) -> Result<String, JsValue> {
    core_ops::seal_vault_update(vault_json, dek_b64, updated_payload_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn rotate_vault_password(
    vault_json: &str,
    dek_b64: &str,
    new_password: &str,
    kdf_profile: &str,
) -> Result<String, JsValue> {
    core_ops::rotate_vault_password(vault_json, dek_b64, new_password, kdf_profile)
        .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn add_vault_recovery_key(vault_json: &str, dek_b64: &str) -> Result<String, JsValue> {
    core_ops::add_vault_recovery_key(vault_json, dek_b64).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn revoke_vault_recovery_keys(vault_json: &str, dek_b64: &str) -> Result<String, JsValue> {
    core_ops::revoke_vault_recovery_keys(vault_json, dek_b64).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn encrypt_file_chunked(
    vault_id: &str,
    filename: &str,
    mime_type: &str,
    data: &[u8],
    chunk_size: usize,
) -> Result<String, JsValue> {
    core_ops::encrypt_file_chunked(vault_id, filename, mime_type, data, chunk_size)
        .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn decrypt_file_chunked(
    vault_id: &str,
    manifest_json: &str,
    chunks_json: &str,
) -> Result<Vec<u8>, JsValue> {
    core_ops::decrypt_file_chunked(vault_id, manifest_json, chunks_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn generate_device_identity() -> Result<String, JsValue> {
    core_ops::generate_device_identity().map_err(to_js_err)
}

#[wasm_bindgen]
pub fn restore_device_public_identity(secret_json: &str) -> Result<String, JsValue> {
    core_ops::restore_device_public_identity(secret_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn compute_sas_code(public_identity_json: &str, user_id: &str) -> Result<String, JsValue> {
    core_ops::compute_sas_code(public_identity_json, user_id).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn issue_device_trust_cert(
    issuer_secret_json: &str,
    user_id: &str,
    subject_public_json: &str,
    ttl_secs: u32,
) -> Result<String, JsValue> {
    core_ops::issue_device_trust_cert(
        issuer_secret_json,
        user_id,
        subject_public_json,
        i64::from(ttl_secs),
    )
    .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn sign_auth_challenge(
    device_secret_json: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_b64: &str,
    expires_at: f64,
) -> Result<String, JsValue> {
    if !expires_at.is_finite()
        || expires_at < 0.0
        || expires_at > 9_007_199_254_740_991.0
        || expires_at.fract() != 0.0
    {
        return Err(to_js_err("Invalid expires_at timestamp".to_string()));
    }
    core_ops::sign_auth_challenge(
        device_secret_json,
        user_id,
        challenge_id,
        nonce_b64,
        expires_at as i64,
    )
    .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn seal_device_transfer(
    sender_secret_json: &str,
    recipient_public_json: &str,
    user_id: &str,
    mode: &str,
    ttl_secs: u32,
    vault_json: &str,
    inline_chunks_json: &str,
) -> Result<String, JsValue> {
    core_ops::seal_device_transfer(
        sender_secret_json,
        recipient_public_json,
        user_id,
        mode,
        i64::from(ttl_secs),
        vault_json,
        inline_chunks_json,
    )
    .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn open_device_transfer(
    recipient_secret_json: &str,
    sender_public_json: &str,
    expected_user_id: &str,
    envelope_json: &str,
) -> Result<String, JsValue> {
    core_ops::open_device_transfer(
        recipient_secret_json,
        sender_public_json,
        expected_user_id,
        envelope_json,
    )
    .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn export_portable_bundle(
    vault_json: &str,
    inline_chunks_json: &str,
) -> Result<Vec<u8>, JsValue> {
    core_ops::export_portable_bundle(vault_json, inline_chunks_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn parse_portable_bundle(bytes: &[u8]) -> Result<String, JsValue> {
    core_ops::parse_portable_bundle(bytes).map_err(to_js_err)
}

#[cfg(test)]
mod tests {
    use super::core_ops;
    use serde_json::{Value, json};

    #[test]
    fn wasm_wrapper_matryoshka_file_and_transfer_pipeline() {
        let payload_root = json!({
            "depth": 1,
            "metadata": {
                "name": "WasmRoot",
                "description": null,
                "tags": ["web"],
                "created_at": 100,
                "updated_at": 100
            },
            "items": []
        })
        .to_string();

        let created_root: Value = serde_json::from_str(
            &core_ops::create_root_vault(&payload_root, "root-pw", "test_min", true).unwrap(),
        )
        .unwrap();
        let recovery_key = created_root["recovery_key"].as_str().unwrap().to_string();
        let root_json = serde_json::to_string(&created_root["vault"]).unwrap();
        let root_id = created_root["vault"]["vault_id"].as_str().unwrap().to_string();

        let unlocked_root: Value = serde_json::from_str(
            &core_ops::unlock_vault_recovery(&root_json, &recovery_key, None).unwrap(),
        )
        .unwrap();
        let root_dek = unlocked_root["dek_b64"].as_str().unwrap();

        let payload_child = json!({
            "depth": 2,
            "metadata": {
                "name": "ChildVault",
                "description": null,
                "tags": [],
                "created_at": 200,
                "updated_at": 200
            },
            "items": []
        })
        .to_string();
        let created_child: Value = serde_json::from_str(
            &core_ops::create_nested_vault(&root_id, 1, &payload_child, "child-pw", "test_min", false)
                .unwrap(),
        )
        .unwrap();
        let child_id = created_child["vault"]["vault_id"].as_str().unwrap();

        let file_bytes = b"wasm-chunked-aead-payload-".repeat(2500);
        let encrypted_file: Value = serde_json::from_str(
            &core_ops::encrypt_file_chunked(
                child_id,
                "photo.png",
                "image/png",
                &file_bytes,
                16 * 1024,
            )
            .unwrap(),
        )
        .unwrap();

        let mut updated_root_payload = unlocked_root["payload"].clone();
        let mut child_obj = created_child["vault"].as_object().unwrap().clone();
        child_obj.insert("type".to_string(), json!("nested_vault"));
        updated_root_payload["items"] = Value::Array(vec![Value::Object(child_obj)]);

        let sealed_root_json = core_ops::seal_vault_update(
            &root_json,
            root_dek,
            &serde_json::to_string(&updated_root_payload).unwrap(),
        )
        .unwrap();

        let dev_a: Value =
            serde_json::from_str(&core_ops::generate_device_identity().unwrap()).unwrap();
        let dev_b: Value =
            serde_json::from_str(&core_ops::generate_device_identity().unwrap()).unwrap();

        let dev_a_sec = dev_a["secret_json"].as_str().unwrap();
        let dev_a_pub = serde_json::to_string(&dev_a["public_identity"]).unwrap();
        let dev_b_sec = dev_b["secret_json"].as_str().unwrap();
        let dev_b_pub = serde_json::to_string(&dev_b["public_identity"]).unwrap();

        let chunks_json = serde_json::to_string(&encrypted_file["chunks"]).unwrap();
        let manifest_json = serde_json::to_string(&encrypted_file["manifest"]).unwrap();

        let env_json = core_ops::seal_device_transfer(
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
            &core_ops::open_device_transfer(dev_b_sec, &dev_a_pub, "alice", &env_json).unwrap(),
        )
        .unwrap();
        let received_root_json = serde_json::to_string(&opened["bundle"]["vault"]).unwrap();
        let unlocked_b: Value = serde_json::from_str(
            &core_ops::unlock_vault_password(&received_root_json, "root-pw", None).unwrap(),
        )
        .unwrap();
        let child_blob_b = serde_json::to_string(&unlocked_b["payload"]["items"][0]).unwrap();
        assert!(
            core_ops::unlock_vault_password(&child_blob_b, "child-pw", Some(&root_id)).is_ok()
        );

        let dec_file =
            core_ops::decrypt_file_chunked(child_id, &manifest_json, &chunks_json).unwrap();
        assert_eq!(dec_file, file_bytes);
    }
}
