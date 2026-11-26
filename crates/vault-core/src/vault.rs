use std::collections::BTreeMap;
use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::cascade::{
    AadBuilder, CascadeCiphertext, NONCE_INNER_LEN, NONCE_OUTER_LEN, cascade_decrypt,
    cascade_encrypt, derive_cascade_keys_from_ikm, pad_payload, unpad_payload,
};
use crate::error::VaultError;
use crate::files::EncryptedFileManifest;
use crate::kdf::{
    KdfParams, RecoveryKey, derive_kek_from_password, derive_kek_from_recovery_key,
};

pub const VAULT_FORMAT_VERSION: u8 = 1;
pub const VAULT_CRYPTO_SUITE: &str =
    "VAULT-V1-ARGON2ID-HKDFSHA512-AES256GCMSIV-XCHACHA20POLY1305";
pub const MAX_VAULT_DEPTH: usize = 16;
pub const MAX_KEY_SLOTS: usize = 8;
pub const MAX_PASSWORD_SLOTS: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KeySlotKind {
    Password {
        kdf: KdfParams,
        salt_b64: String,
    },
    RecoveryKey {
        salt_b64: String,
        key_hint: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeySlot {
    pub slot_id: String,
    pub kind: KeySlotKind,
    pub nonce_inner_b64: String,
    pub nonce_outer_b64: String,
    pub wrapped_dek_b64: String,
}

/// Recursive encrypted vault container supporting arbitrary Matryoshka nesting and sibling vaults.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultBlob {
    pub version: u8,
    pub suite: String,
    pub vault_id: String,
    pub parent_vault_id: Option<String>,
    pub revision: u64,
    pub key_slots: Vec<KeySlot>,
    pub key_slots_mac_b64: String,
    pub nonce_inner_b64: String,
    pub nonce_outer_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultMetadata {
    pub name: String,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VaultItem {
    Note {
        id: String,
        title: String,
        body: String,
        created_at: i64,
        updated_at: i64,
    },
    Secret {
        id: String,
        title: String,
        fields: BTreeMap<String, String>,
        notes: Option<String>,
        created_at: i64,
        updated_at: i64,
    },
    File(EncryptedFileManifest),
    NestedVault(VaultBlob),
}

fn default_depth() -> usize {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultPayload {
    #[serde(default = "default_depth")]
    pub depth: usize,
    pub metadata: VaultMetadata,
    pub items: Vec<VaultItem>,
}

/// Unlocked vault handle holding the in-memory DEK (zeroized on drop, redacted in `Debug`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct UnlockedVault {
    #[zeroize(skip)]
    pub vault_id: String,
    #[zeroize(skip)]
    pub parent_vault_id: Option<String>,
    #[zeroize(skip)]
    pub revision: u64,
    dek: [u8; 32],
    #[zeroize(skip)]
    pub payload: VaultPayload,
}

impl fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("vault_id", &self.vault_id)
            .field("parent_vault_id", &self.parent_vault_id)
            .field("revision", &self.revision)
            .field("depth", &self.payload.depth)
            .field("items_len", &self.payload.items.len())
            .field("dek", &"[REDACTED]")
            .finish()
    }
}

impl UnlockedVault {
    pub fn dek(&self) -> &[u8; 32] {
        &self.dek
    }

    pub fn depth(&self) -> usize {
        self.payload.depth
    }

    /// Create an encrypted child Matryoshka vault bound to this vault's `vault_id` via AAD,
    /// enforcing `MAX_VAULT_DEPTH`, and insert it into `self.payload.items`.
    pub fn create_nested_child(
        &mut self,
        mut child_payload: VaultPayload,
        password: &str,
        kdf: KdfParams,
        with_recovery_key: bool,
    ) -> Result<(VaultBlob, Option<RecoveryKey>), VaultError> {
        let next_depth = self
            .payload
            .depth
            .checked_add(1)
            .ok_or(VaultError::DepthLimitExceeded(MAX_VAULT_DEPTH))?;
        if next_depth > MAX_VAULT_DEPTH {
            return Err(VaultError::DepthLimitExceeded(MAX_VAULT_DEPTH));
        }
        child_payload.depth = next_depth;

        let (child_blob, recovery) = VaultBlob::create_nested(
            &self.vault_id,
            child_payload,
            password,
            kdf,
            with_recovery_key,
        )?;
        self.payload
            .items
            .push(VaultItem::NestedVault(child_blob.clone()));
        Ok((child_blob, recovery))
    }

    /// Unlock a direct child `NestedVault` inside this vault, automatically enforcing lineage and depth progression.
    pub fn unlock_child_with_password(
        &self,
        child_blob: &VaultBlob,
        password: &str,
    ) -> Result<UnlockedVault, VaultError> {
        let expected_depth = self
            .payload
            .depth
            .checked_add(1)
            .filter(|&d| d <= MAX_VAULT_DEPTH)
            .ok_or(VaultError::UnlockFailed)?;
        let unlocked = child_blob.unlock_with_password(password, Some(self.vault_id.as_str()))?;
        if unlocked.payload.depth != expected_depth {
            return Err(VaultError::UnlockFailed);
        }
        Ok(unlocked)
    }
}

impl VaultBlob {
    /// Create a new root (top-level) vault with an independent random 256-bit DEK.
    pub fn create_root(
        mut payload: VaultPayload,
        password: &str,
        kdf: KdfParams,
        with_recovery_key: bool,
    ) -> Result<(Self, Option<RecoveryKey>), VaultError> {
        if payload.depth == 0 || payload.depth > MAX_VAULT_DEPTH {
            return Err(VaultError::DepthLimitExceeded(MAX_VAULT_DEPTH));
        }
        payload.depth = 1;
        Self::create_internal(None, payload, password, kdf, with_recovery_key)
    }

    /// Create a new nested (Matryoshka) vault bound to `parent_vault_id` via canonical AAD.
    pub fn create_nested(
        parent_vault_id: &str,
        payload: VaultPayload,
        password: &str,
        kdf: KdfParams,
        with_recovery_key: bool,
    ) -> Result<(Self, Option<RecoveryKey>), VaultError> {
        if parent_vault_id.trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "parent_vault_id must not be empty".to_string(),
            ));
        }
        if payload.depth < 2 || payload.depth > MAX_VAULT_DEPTH {
            return Err(VaultError::DepthLimitExceeded(MAX_VAULT_DEPTH));
        }
        Self::create_internal(
            Some(parent_vault_id.to_string()),
            payload,
            password,
            kdf,
            with_recovery_key,
        )
    }

    fn create_internal(
        parent_vault_id: Option<String>,
        payload: VaultPayload,
        password: &str,
        kdf: KdfParams,
        with_recovery_key: bool,
    ) -> Result<(Self, Option<RecoveryKey>), VaultError> {
        let vault_id = Uuid::new_v4().to_string();
        validate_child_lineage(&vault_id, &payload)?;

        let mut dek = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *dek).map_err(|_| VaultError::CryptoError)?;

        let mut key_slots = Vec::with_capacity(if with_recovery_key { 2 } else { 1 });
        key_slots.push(wrap_dek_with_password(
            &vault_id,
            parent_vault_id.as_deref(),
            &dek,
            password,
            kdf,
        )?);

        let recovery = if with_recovery_key {
            let rec = RecoveryKey::generate()?;
            key_slots.push(wrap_dek_with_recovery_key(
                &vault_id,
                parent_vault_id.as_deref(),
                &dek,
                &rec,
            )?);
            Some(rec)
        } else {
            None
        };

        let revision = 1;
        let key_slots_mac_b64 = compute_key_slots_mac(
            &dek,
            &vault_id,
            parent_vault_id.as_deref(),
            &key_slots,
        )?;
        let (nonce_inner, nonce_outer, ciphertext) = encrypt_vault_body(
            &vault_id,
            parent_vault_id.as_deref(),
            revision,
            &dek,
            &payload,
        )?;

        Ok((
            Self {
                version: VAULT_FORMAT_VERSION,
                suite: VAULT_CRYPTO_SUITE.to_string(),
                vault_id,
                parent_vault_id,
                revision,
                key_slots,
                key_slots_mac_b64,
                nonce_inner_b64: BASE64.encode(nonce_inner),
                nonce_outer_b64: BASE64.encode(nonce_outer),
                ciphertext_b64: BASE64.encode(ciphertext),
            },
            recovery,
        ))
    }

    /// Unlock a vault using its password and verify expected `parent_vault_id` lineage.
    pub fn unlock_with_password(
        &self,
        password: &str,
        expected_parent_id: Option<&str>,
    ) -> Result<UnlockedVault, VaultError> {
        if password.is_empty() || password.len() > 4096 {
            return Err(VaultError::UnlockFailed);
        }
        self.check_header(expected_parent_id)?;

        for slot in &self.key_slots {
            if let KeySlotKind::Password { kdf, salt_b64 } = &slot.kind {
                if kdf.validate().is_err() {
                    continue;
                }
                let Ok(salt_vec) = BASE64.decode(salt_b64) else {
                    continue;
                };
                let Ok(salt_arr): Result<[u8; 32], _> = salt_vec.as_slice().try_into() else {
                    continue;
                };
                let Ok(kek) = derive_kek_from_password(password, &salt_arr, kdf) else {
                    continue;
                };
                if let Ok(dek) = self.unwrap_slot(slot, &kek) {
                    return self.decrypt_body_with_dek(dek);
                }
            }
        }

        Err(VaultError::UnlockFailed)
    }

    /// Unlock a vault using an optional offline `RecoveryKey` and verify `parent_vault_id`.
    pub fn unlock_with_recovery_key(
        &self,
        recovery_key: &RecoveryKey,
        expected_parent_id: Option<&str>,
    ) -> Result<UnlockedVault, VaultError> {
        self.check_header(expected_parent_id)?;

        for slot in &self.key_slots {
            if let KeySlotKind::RecoveryKey { salt_b64, .. } = &slot.kind {
                let Ok(salt_vec) = BASE64.decode(salt_b64) else {
                    continue;
                };
                let Ok(salt_arr): Result<[u8; 32], _> = salt_vec.as_slice().try_into() else {
                    continue;
                };
                let Ok(kek) = derive_kek_from_recovery_key(recovery_key, &salt_arr) else {
                    continue;
                };
                if let Ok(dek) = self.unwrap_slot(slot, &kek) {
                    return self.decrypt_body_with_dek(dek);
                }
            }
        }

        Err(VaultError::UnlockFailed)
    }

    /// Re-encrypt modified `VaultPayload` with the same `DEK` and existing `key_slots`, incrementing `revision`.
    pub fn seal_update(&self, unlocked: &UnlockedVault) -> Result<Self, VaultError> {
        if unlocked.vault_id != self.vault_id
            || unlocked.parent_vault_id != self.parent_vault_id
        {
            return Err(VaultError::UnlockFailed);
        }
        self.seal_update_with_dek(unlocked.dek(), &unlocked.payload)
    }

    /// Re-encrypt modified `VaultPayload` using an explicit unlocked `DEK`, incrementing `revision`.
    pub fn seal_update_with_dek(
        &self,
        dek: &[u8; 32],
        updated_payload: &VaultPayload,
    ) -> Result<Self, VaultError> {
        if self.version != VAULT_FORMAT_VERSION
            || self.suite != VAULT_CRYPTO_SUITE
            || self.vault_id.trim().is_empty()
            || self.revision == 0
            || self.key_slots.is_empty()
            || self.key_slots.len() > MAX_KEY_SLOTS
        {
            return Err(VaultError::UnlockFailed);
        }
        validate_depth_for_parent(self.parent_vault_id.as_deref(), updated_payload.depth)
            .map_err(|_| VaultError::DepthLimitExceeded(MAX_VAULT_DEPTH))?;
        validate_child_lineage(&self.vault_id, updated_payload)?;
        self.verify_key_slots_mac(dek)?;

        let next_revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| VaultError::InvalidInput("Vault revision overflow".to_string()))?;

        let (nonce_inner, nonce_outer, ciphertext) = encrypt_vault_body(
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            next_revision,
            dek,
            updated_payload,
        )?;

        Ok(Self {
            version: VAULT_FORMAT_VERSION,
            suite: VAULT_CRYPTO_SUITE.to_string(),
            vault_id: self.vault_id.clone(),
            parent_vault_id: self.parent_vault_id.clone(),
            revision: next_revision,
            key_slots: self.key_slots.clone(),
            key_slots_mac_b64: self.key_slots_mac_b64.clone(),
            nonce_inner_b64: BASE64.encode(nonce_inner),
            nonce_outer_b64: BASE64.encode(nonce_outer),
            ciphertext_b64: BASE64.encode(ciphertext),
        })
    }

    /// Rotate password without re-encrypting vault body or nested vaults (KEK/DEK separation).
    pub fn rotate_password(
        &mut self,
        dek: &[u8; 32],
        new_password: &str,
        new_kdf: KdfParams,
    ) -> Result<(), VaultError> {
        self.verify_key_slots_mac(dek)?;
        let new_slot = wrap_dek_with_password(
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            dek,
            new_password,
            new_kdf,
        )?;
        self.key_slots
            .retain(|slot| !matches!(slot.kind, KeySlotKind::Password { .. }));
        self.key_slots.insert(0, new_slot);
        self.key_slots_mac_b64 = compute_key_slots_mac(
            dek,
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            &self.key_slots,
        )?;
        Ok(())
    }

    /// Add an optional offline `RecoveryKey` slot wrapping the existing `DEK`.
    pub fn add_recovery_key(&mut self, dek: &[u8; 32]) -> Result<RecoveryKey, VaultError> {
        self.verify_key_slots_mac(dek)?;
        if self.key_slots.len() >= MAX_KEY_SLOTS {
            return Err(VaultError::InvalidInput(format!(
                "Maximum key slots ({MAX_KEY_SLOTS}) reached"
            )));
        }
        let recovery = RecoveryKey::generate()?;
        let slot = wrap_dek_with_recovery_key(
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            dek,
            &recovery,
        )?;
        self.key_slots.push(slot);
        self.key_slots_mac_b64 = compute_key_slots_mac(
            dek,
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            &self.key_slots,
        )?;
        Ok(recovery)
    }

    /// Revoke all `RecoveryKey` slots while guaranteeing at least one `Password` slot stays intact.
    pub fn revoke_recovery_keys(&mut self, dek: &[u8; 32]) -> Result<(), VaultError> {
        self.verify_key_slots_mac(dek)?;
        let has_password = self
            .key_slots
            .iter()
            .any(|slot| matches!(slot.kind, KeySlotKind::Password { .. }));
        if !has_password {
            return Err(VaultError::InvalidInput(
                "Cannot revoke recovery keys without an active password slot".to_string(),
            ));
        }
        self.key_slots
            .retain(|slot| !matches!(slot.kind, KeySlotKind::RecoveryKey { .. }));
        self.key_slots_mac_b64 = compute_key_slots_mac(
            dek,
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            &self.key_slots,
        )?;
        Ok(())
    }

    /// Export or move an unlocked vault to a new parent (or top-level root when `new_parent_id` is `None`).
    /// Re-binds all slot and body AAD lineage cleanly under a fresh vault ID if requested.
    pub fn rebind_parent(
        unlocked: &UnlockedVault,
        new_parent_id: Option<String>,
        new_depth: usize,
        password: &str,
        kdf: KdfParams,
        with_recovery_key: bool,
    ) -> Result<(Self, Option<RecoveryKey>), VaultError> {
        if let Some(ref pid) = new_parent_id {
            if pid.trim().is_empty() {
                return Err(VaultError::InvalidInput(
                    "new_parent_id must not be empty".to_string(),
                ));
            }
        }
        validate_depth_for_parent(new_parent_id.as_deref(), new_depth)
            .map_err(|_| VaultError::DepthLimitExceeded(MAX_VAULT_DEPTH))?;
        let mut payload = unlocked.payload.clone();
        payload.depth = new_depth;
        // Nested children inside `payload` still reference their parent's ID (`unlocked.vault_id`),
        // so keeping `vault_id` unchanged preserves every child's AAD lineage unless exported standalone.
        // We re-seal with the new `parent_vault_id`, new key slots, and bumped revision.
        validate_child_lineage(&unlocked.vault_id, &payload)?;

        let mut key_slots = Vec::with_capacity(if with_recovery_key { 2 } else { 1 });
        key_slots.push(wrap_dek_with_password(
            &unlocked.vault_id,
            new_parent_id.as_deref(),
            unlocked.dek(),
            password,
            kdf,
        )?);
        let recovery = if with_recovery_key {
            let rec = RecoveryKey::generate()?;
            key_slots.push(wrap_dek_with_recovery_key(
                &unlocked.vault_id,
                new_parent_id.as_deref(),
                unlocked.dek(),
                &rec,
            )?);
            Some(rec)
        } else {
            None
        };

        let revision = unlocked
            .revision
            .checked_add(1)
            .ok_or_else(|| VaultError::InvalidInput("Vault revision overflow".to_string()))?;
        let key_slots_mac_b64 = compute_key_slots_mac(
            unlocked.dek(),
            &unlocked.vault_id,
            new_parent_id.as_deref(),
            &key_slots,
        )?;
        let (nonce_inner, nonce_outer, ciphertext) = encrypt_vault_body(
            &unlocked.vault_id,
            new_parent_id.as_deref(),
            revision,
            unlocked.dek(),
            &payload,
        )?;

        Ok((
            Self {
                version: VAULT_FORMAT_VERSION,
                suite: VAULT_CRYPTO_SUITE.to_string(),
                vault_id: unlocked.vault_id.clone(),
                parent_vault_id: new_parent_id,
                revision,
                key_slots,
                key_slots_mac_b64,
                nonce_inner_b64: BASE64.encode(nonce_inner),
                nonce_outer_b64: BASE64.encode(nonce_outer),
                ciphertext_b64: BASE64.encode(ciphertext),
            },
            recovery,
        ))
    }

    /// Validate structural depth against `max_depth`. Because nested children are encrypted,
    /// a single sealed `VaultBlob` contributes depth `1`, while `UnlockedVault` validates deeper levels.
    pub fn validate_depth(&self, max_depth: usize) -> Result<usize, VaultError> {
        if max_depth == 0 {
            return Err(VaultError::DepthLimitExceeded(max_depth));
        }
        Ok(1)
    }

    fn check_header(&self, expected_parent_id: Option<&str>) -> Result<(), VaultError> {
        if self.version != VAULT_FORMAT_VERSION
            || self.suite != VAULT_CRYPTO_SUITE
            || self.vault_id.trim().is_empty()
            || self.revision == 0
            || self.key_slots.is_empty()
            || self.key_slots.len() > MAX_KEY_SLOTS
            || self.parent_vault_id.as_deref() != expected_parent_id
        {
            return Err(VaultError::UnlockFailed);
        }
        let password_slot_count = self
            .key_slots
            .iter()
            .filter(|slot| matches!(slot.kind, KeySlotKind::Password { .. }))
            .count();
        if password_slot_count > MAX_PASSWORD_SLOTS {
            return Err(VaultError::UnlockFailed);
        }
        Ok(())
    }

    fn verify_key_slots_mac(&self, dek: &[u8; 32]) -> Result<(), VaultError> {
        let expected_b64 = compute_key_slots_mac(
            dek,
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            &self.key_slots,
        )?;
        let expected = expected_b64.as_bytes();
        let actual = self.key_slots_mac_b64.as_bytes();
        if expected.len() != actual.len() {
            return Err(VaultError::UnlockFailed);
        }
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(actual.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(VaultError::UnlockFailed);
        }
        Ok(())
    }

    fn unwrap_slot(
        &self,
        slot: &KeySlot,
        kek: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let salt_b64 = match &slot.kind {
            KeySlotKind::Password { salt_b64, .. } => salt_b64,
            KeySlotKind::RecoveryKey { salt_b64, .. } => salt_b64,
        };
        let salt_vec = BASE64
            .decode(salt_b64)
            .map_err(|_| VaultError::UnlockFailed)?;
        let (key_inner, key_outer) =
            derive_cascade_keys_from_ikm(kek, &salt_vec, b"crypt-app:keyslot")?;

        let nonce_inner: [u8; NONCE_INNER_LEN] = BASE64
            .decode(&slot.nonce_inner_b64)
            .map_err(|_| VaultError::UnlockFailed)?
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::UnlockFailed)?;
        let nonce_outer: [u8; NONCE_OUTER_LEN] = BASE64
            .decode(&slot.nonce_outer_b64)
            .map_err(|_| VaultError::UnlockFailed)?
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::UnlockFailed)?;
        let wrapped = BASE64
            .decode(&slot.wrapped_dek_b64)
            .map_err(|_| VaultError::UnlockFailed)?;

        let aad_inner = build_slot_aad(
            0x01,
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            &slot.slot_id,
            &slot.kind,
        )?;
        let aad_outer = build_slot_aad(
            0x02,
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            &slot.slot_id,
            &slot.kind,
        )?;

        let dek_vec = cascade_decrypt(
            &key_inner,
            &key_outer,
            &nonce_inner,
            &nonce_outer,
            &wrapped,
            &aad_inner,
            &aad_outer,
        )
        .map_err(|_| VaultError::UnlockFailed)?;

        let dek: [u8; 32] = dek_vec
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::UnlockFailed)?;
        Ok(Zeroizing::new(dek))
    }

    fn decrypt_body_with_dek(
        &self,
        dek: Zeroizing<[u8; 32]>,
    ) -> Result<UnlockedVault, VaultError> {
        self.verify_key_slots_mac(&dek)?;

        let nonce_inner: [u8; NONCE_INNER_LEN] = BASE64
            .decode(&self.nonce_inner_b64)
            .map_err(|_| VaultError::UnlockFailed)?
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::UnlockFailed)?;
        let nonce_outer: [u8; NONCE_OUTER_LEN] = BASE64
            .decode(&self.nonce_outer_b64)
            .map_err(|_| VaultError::UnlockFailed)?
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::UnlockFailed)?;
        let ciphertext = BASE64
            .decode(&self.ciphertext_b64)
            .map_err(|_| VaultError::UnlockFailed)?;

        let (key_inner, key_outer) = derive_cascade_keys_from_ikm(
            dek.as_slice(),
            self.vault_id.as_bytes(),
            b"crypt-app:vault-body",
        )
        .map_err(|_| VaultError::UnlockFailed)?;

        let aad_inner = build_body_aad(
            0x01,
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            self.revision,
        )?;
        let aad_outer = build_body_aad(
            0x02,
            &self.vault_id,
            self.parent_vault_id.as_deref(),
            self.revision,
        )?;

        let padded = cascade_decrypt(
            &key_inner,
            &key_outer,
            &nonce_inner,
            &nonce_outer,
            &ciphertext,
            &aad_inner,
            &aad_outer,
        )
        .map_err(|_| VaultError::UnlockFailed)?;

        let raw_json = unpad_payload(&padded)?;
        let payload: VaultPayload =
            serde_json::from_slice(&raw_json).map_err(|_| VaultError::UnlockFailed)?;
        if validate_depth_for_parent(self.parent_vault_id.as_deref(), payload.depth).is_err() {
            return Err(VaultError::UnlockFailed);
        }

        Ok(UnlockedVault {
            vault_id: self.vault_id.clone(),
            parent_vault_id: self.parent_vault_id.clone(),
            revision: self.revision,
            dek: *dek,
            payload,
        })
    }
}

fn validate_depth_for_parent(
    parent_vault_id: Option<&str>,
    depth: usize,
) -> Result<(), VaultError> {
    match parent_vault_id {
        None if depth == 1 => Ok(()),
        Some(_) if (2..=MAX_VAULT_DEPTH).contains(&depth) => Ok(()),
        _ => Err(VaultError::DepthLimitExceeded(MAX_VAULT_DEPTH)),
    }
}

fn compute_key_slots_mac(
    dek: &[u8; 32],
    vault_id: &str,
    parent_vault_id: Option<&str>,
    key_slots: &[KeySlot],
) -> Result<String, VaultError> {
    let mut msg = AadBuilder::new();
    msg.push_str("crypt-app:vault-slots-mac:v1")?;
    msg.push_u8(VAULT_FORMAT_VERSION);
    msg.push_str(VAULT_CRYPTO_SUITE)?;
    msg.push_str(vault_id)?;
    msg.push_opt_str(parent_vault_id)?;
    let count = u32::try_from(key_slots.len())
        .map_err(|_| VaultError::InvalidInput("Too many key slots".to_string()))?;
    msg.push_u32(count);

    for slot in key_slots {
        msg.push_str(&slot.slot_id)?;
        match &slot.kind {
            KeySlotKind::Password { kdf, salt_b64 } => {
                msg.push_str("password")?;
                msg.push_u32(kdf.m_cost_kib);
                msg.push_u32(kdf.t_cost);
                msg.push_u32(kdf.p_cost);
                msg.push_str(salt_b64)?;
            }
            KeySlotKind::RecoveryKey { salt_b64, key_hint } => {
                msg.push_str("recovery_key")?;
                msg.push_str(salt_b64)?;
                msg.push_str(key_hint)?;
            }
        }
        msg.push_str(&slot.nonce_inner_b64)?;
        msg.push_str(&slot.nonce_outer_b64)?;
        msg.push_str(&slot.wrapped_dek_b64)?;
    }

    let transcript = msg.finish();
    let hk = Hkdf::<Sha512>::new(Some(dek), &transcript);
    let mut mac = [0u8; 32];
    hk.expand(b"crypt-app:key-slots-mac:v1", &mut mac)
        .map_err(|_| VaultError::CryptoError)?;
    Ok(BASE64.encode(mac))
}

fn validate_child_lineage(vault_id: &str, payload: &VaultPayload) -> Result<(), VaultError> {
    for item in &payload.items {
        if let VaultItem::NestedVault(child) = item {
            if child.parent_vault_id.as_deref() != Some(vault_id) {
                return Err(VaultError::InvalidInput(
                    "NestedVault parent_vault_id does not match container vault_id".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn wrap_dek_with_password(
    vault_id: &str,
    parent_vault_id: Option<&str>,
    dek: &[u8; 32],
    password: &str,
    kdf: KdfParams,
) -> Result<KeySlot, VaultError> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::CryptoError)?;
    let kek = derive_kek_from_password(password, &salt, &kdf)?;
    let kind = KeySlotKind::Password {
        kdf,
        salt_b64: BASE64.encode(salt),
    };
    wrap_dek_slot(vault_id, parent_vault_id, dek, &kek, &salt, kind)
}

fn wrap_dek_with_recovery_key(
    vault_id: &str,
    parent_vault_id: Option<&str>,
    dek: &[u8; 32],
    recovery: &RecoveryKey,
) -> Result<KeySlot, VaultError> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::CryptoError)?;
    let kek = derive_kek_from_recovery_key(recovery, &salt)?;
    let kind = KeySlotKind::RecoveryKey {
        salt_b64: BASE64.encode(salt),
        key_hint: recovery.key_hint(),
    };
    wrap_dek_slot(vault_id, parent_vault_id, dek, &kek, &salt, kind)
}

fn wrap_dek_slot(
    vault_id: &str,
    parent_vault_id: Option<&str>,
    dek: &[u8; 32],
    kek: &[u8; 32],
    salt: &[u8; 32],
    kind: KeySlotKind,
) -> Result<KeySlot, VaultError> {
    let slot_id = Uuid::new_v4().to_string();
    let (key_inner, key_outer) = derive_cascade_keys_from_ikm(kek, salt, b"crypt-app:keyslot")?;

    let aad_inner = build_slot_aad(0x01, vault_id, parent_vault_id, &slot_id, &kind)?;
    let aad_outer = build_slot_aad(0x02, vault_id, parent_vault_id, &slot_id, &kind)?;

    let (nonce_inner, nonce_outer, wrapped_dek) =
        cascade_encrypt(&key_inner, &key_outer, dek, &aad_inner, &aad_outer)?;

    Ok(KeySlot {
        slot_id,
        kind,
        nonce_inner_b64: BASE64.encode(nonce_inner),
        nonce_outer_b64: BASE64.encode(nonce_outer),
        wrapped_dek_b64: BASE64.encode(wrapped_dek),
    })
}

fn encrypt_vault_body(
    vault_id: &str,
    parent_vault_id: Option<&str>,
    revision: u64,
    dek: &[u8; 32],
    payload: &VaultPayload,
) -> Result<CascadeCiphertext, VaultError> {
    let raw_json = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|e| VaultError::InvalidInput(format!("Payload serialize error: {e}")))?,
    );
    let padded = pad_payload(&raw_json)?;

    let (key_inner, key_outer) =
        derive_cascade_keys_from_ikm(dek, vault_id.as_bytes(), b"crypt-app:vault-body")?;
    let aad_inner = build_body_aad(0x01, vault_id, parent_vault_id, revision)?;
    let aad_outer = build_body_aad(0x02, vault_id, parent_vault_id, revision)?;

    cascade_encrypt(&key_inner, &key_outer, &padded, &aad_inner, &aad_outer)
}

fn build_slot_aad(
    layer_tag: u8,
    vault_id: &str,
    parent_vault_id: Option<&str>,
    slot_id: &str,
    kind: &KeySlotKind,
) -> Result<Vec<u8>, VaultError> {
    let mut aad = AadBuilder::new();
    aad.push_u8(layer_tag);
    aad.push_u8(VAULT_FORMAT_VERSION);
    aad.push_str(VAULT_CRYPTO_SUITE)?;
    aad.push_str("slot")?;
    aad.push_str(vault_id)?;
    aad.push_opt_str(parent_vault_id)?;
    aad.push_str(slot_id)?;
    match kind {
        KeySlotKind::Password { kdf, salt_b64 } => {
            aad.push_str("password")?;
            aad.push_u32(kdf.m_cost_kib);
            aad.push_u32(kdf.t_cost);
            aad.push_u32(kdf.p_cost);
            aad.push_str(salt_b64)?;
        }
        KeySlotKind::RecoveryKey { salt_b64, key_hint } => {
            aad.push_str("recovery_key")?;
            aad.push_str(salt_b64)?;
            aad.push_str(key_hint)?;
        }
    }
    Ok(aad.finish())
}

fn build_body_aad(
    layer_tag: u8,
    vault_id: &str,
    parent_vault_id: Option<&str>,
    revision: u64,
) -> Result<Vec<u8>, VaultError> {
    let mut aad = AadBuilder::new();
    aad.push_u8(layer_tag);
    aad.push_u8(VAULT_FORMAT_VERSION);
    aad.push_str(VAULT_CRYPTO_SUITE)?;
    aad.push_str("body")?;
    aad.push_str(vault_id)?;
    aad.push_opt_str(parent_vault_id)?;
    aad.push_u64(revision);
    Ok(aad.finish())
}
