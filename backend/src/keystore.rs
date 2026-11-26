use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use ml_kem::MlKem1024;
use ml_kem::Seed;
use ml_kem::kem::{Kem, KeyExport};
use ml_kem::ml_kem_1024::{DecapsulationKey, EncapsulationKey};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypt::{CRYPTO_SUITE, CryptError};

/// Hybrid post-quantum + classical keypair for a single `key_id`.
#[derive(Clone)]
pub struct HybridKeyPair {
    pub(crate) mlkem_dk: DecapsulationKey,
    pub(crate) mlkem_ek: EncapsulationKey,
    pub(crate) x25519_secret: X25519StaticSecret,
    pub(crate) x25519_public: X25519PublicKey,
    pub created_at: String,
}

impl fmt::Debug for HybridKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeyPair")
            .field("created_at", &self.created_at)
            .field("x25519_public_len", &32)
            .field("private_material", &"[REDACTED]")
            .finish()
    }
}

impl HybridKeyPair {
    /// Generate a fresh ML-KEM-1024 + X25519 keypair from OS CSPRNG.
    pub fn generate() -> Self {
        let (mlkem_dk, mlkem_ek) = MlKem1024::generate_keypair();
        let x25519_secret = X25519StaticSecret::random();
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        Self {
            mlkem_dk,
            mlkem_ek,
            x25519_secret,
            x25519_public,
            created_at: Utc::now().to_rfc3339(),
        }
    }

    pub fn mlkem_encapsulation_key(&self) -> &EncapsulationKey {
        &self.mlkem_ek
    }

    pub fn mlkem_decapsulation_key(&self) -> &DecapsulationKey {
        &self.mlkem_dk
    }

    pub fn x25519_public_key(&self) -> &X25519PublicKey {
        &self.x25519_public
    }

    pub fn x25519_static_secret(&self) -> &X25519StaticSecret {
        &self.x25519_secret
    }
}

/// Non-secret metadata exposed to `key-gate` without loading private keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyMetadata {
    pub active_key_id: String,
    pub available_key_ids: Vec<String>,
    pub suite: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredKeyRecord {
    mlkem_seed_b64: String,
    mlkem_ek_b64: String,
    x25519_secret_b64: String,
    x25519_public_b64: String,
    #[zeroize(skip)]
    created_at: String,
}

#[derive(Serialize, Deserialize)]
struct KeyStoreFile {
    version: u8,
    suite: String,
    active_key_id: String,
    keys: HashMap<String, StoredKeyRecord>,
}

/// Public-only view used by `load_metadata_from_file` to avoid decoding secret key material.
#[derive(Deserialize)]
struct KeyStoreMetadataFile {
    version: u8,
    suite: String,
    active_key_id: String,
    keys: HashMap<String, serde::de::IgnoredAny>,
}

/// Persistent keystore supporting key rotation via `key_id`.
#[derive(Clone)]
pub struct KeyStore {
    active_key_id: String,
    keys: HashMap<String, HybridKeyPair>,
}

impl fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyStore")
            .field("active_key_id", &self.active_key_id)
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl KeyStore {
    /// Create an in-memory ephemeral keystore (intended for tests).
    pub fn new_ephemeral(key_id: impl Into<String>) -> Self {
        let key_id = key_id.into();
        let mut keys = HashMap::new();
        keys.insert(key_id.clone(), HybridKeyPair::generate());
        Self {
            active_key_id: key_id,
            keys,
        }
    }

    /// Generate a new keystore and persist it atomically to `path`.
    pub fn generate_and_save(path: &Path, key_id: impl Into<String>) -> Result<Self, CryptError> {
        let store = Self::new_ephemeral(key_id);
        store.save_to_file(path)?;
        Ok(store)
    }

    /// Rotate by generating a new keypair under `new_key_id` while retaining old keys for decryption.
    pub fn rotate_key(&mut self, new_key_id: impl Into<String>) -> Result<(), CryptError> {
        let new_key_id = new_key_id.into();
        if new_key_id.trim().is_empty() {
            return Err(CryptError::KeyStoreError(
                "key_id must not be empty".to_string(),
            ));
        }
        if self.keys.contains_key(&new_key_id) {
            return Err(CryptError::KeyStoreError(format!(
                "key_id '{new_key_id}' already exists"
            )));
        }
        self.keys
            .insert(new_key_id.clone(), HybridKeyPair::generate());
        self.active_key_id = new_key_id;
        Ok(())
    }

    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    pub fn active_keypair(&self) -> Result<&HybridKeyPair, CryptError> {
        self.keys
            .get(&self.active_key_id)
            .ok_or_else(|| CryptError::KeyStoreError("Active key missing from keystore".to_string()))
    }

    pub fn get_keypair(&self, key_id: &str) -> Option<&HybridKeyPair> {
        self.keys.get(key_id)
    }

    pub fn metadata(&self) -> PublicKeyMetadata {
        let mut available_key_ids: Vec<String> = self.keys.keys().cloned().collect();
        available_key_ids.sort();
        PublicKeyMetadata {
            active_key_id: self.active_key_id.clone(),
            available_key_ids,
            suite: CRYPTO_SUITE.to_string(),
        }
    }

    /// Persist keystore atomically using an unpredictable `create_new` temp file; on Unix enforces 0600 permissions.
    pub fn save_to_file(&self, path: &Path) -> Result<(), CryptError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| CryptError::KeyStoreError(format!("Failed to create dir: {e}")))?;
            }
        }

        let mut records = HashMap::with_capacity(self.keys.len());
        for (kid, kp) in &self.keys {
            let seed = kp
                .mlkem_dk
                .to_seed()
                .ok_or_else(|| CryptError::KeyStoreError("ML-KEM seed unavailable".to_string()))?;
            let seed_bytes = Zeroizing::new(seed.as_slice().to_vec());
            let ek_bytes = kp.mlkem_ek.to_bytes();
            let x25519_sec_bytes = Zeroizing::new(kp.x25519_secret.to_bytes());
            let x25519_pub_bytes = kp.x25519_public.to_bytes();

            records.insert(
                kid.clone(),
                StoredKeyRecord {
                    mlkem_seed_b64: BASE64.encode(seed_bytes.as_slice()),
                    mlkem_ek_b64: BASE64.encode(ek_bytes.as_slice()),
                    x25519_secret_b64: BASE64.encode(x25519_sec_bytes.as_slice()),
                    x25519_public_b64: BASE64.encode(x25519_pub_bytes),
                    created_at: kp.created_at.clone(),
                },
            );
        }

        let file_model = KeyStoreFile {
            version: 1,
            suite: CRYPTO_SUITE.to_string(),
            active_key_id: self.active_key_id.clone(),
            keys: records,
        };

        let serialized = Zeroizing::new(
            serde_json::to_vec_pretty(&file_model)
                .map_err(|e| CryptError::KeyStoreError(format!("Serialization error: {e}")))?,
        );

        let tmp_path = unique_temp_path(path)?;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| CryptError::KeyStoreError(format!("Failed to open temp keystore: {e}")))?;

        if let Err(e) = file.write_all(&serialized).and_then(|_| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(CryptError::KeyStoreError(format!(
                "Failed to write keystore: {e}"
            )));
        }
        drop(file);

        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CryptError::KeyStoreError(format!(
                "Failed to finalize keystore: {e}"
            )));
        }

        Ok(())
    }

    /// Load keystore from disk (fail-closed on missing/invalid entries).
    pub fn load_from_file(path: &Path) -> Result<Self, CryptError> {
        let raw = Zeroizing::new(
            fs::read(path)
                .map_err(|e| CryptError::KeyStoreError(format!("Cannot read keystore: {e}")))?,
        );
        let parsed: KeyStoreFile = serde_json::from_slice(&raw)
            .map_err(|e| CryptError::KeyStoreError(format!("Invalid keystore JSON: {e}")))?;

        if parsed.version != 1 || parsed.suite != CRYPTO_SUITE {
            return Err(CryptError::KeyStoreError(
                "Unsupported keystore version or crypto suite".to_string(),
            ));
        }

        if parsed.keys.is_empty() || !parsed.keys.contains_key(&parsed.active_key_id) {
            return Err(CryptError::KeyStoreError(
                "Keystore missing active_key_id".to_string(),
            ));
        }

        let mut keys = HashMap::with_capacity(parsed.keys.len());
        for (kid, rec) in &parsed.keys {
            let seed_vec = Zeroizing::new(
                BASE64
                    .decode(&rec.mlkem_seed_b64)
                    .map_err(|_| CryptError::KeyStoreError(format!("Bad ML-KEM seed for {kid}")))?,
            );
            let seed_arr: Zeroizing<[u8; 64]> = Zeroizing::new(
                seed_vec
                    .as_slice()
                    .try_into()
                    .map_err(|_| {
                        CryptError::KeyStoreError(format!("Invalid ML-KEM seed length for {kid}"))
                    })?,
            );
            let seed = Seed::from(*seed_arr);
            let mlkem_dk = DecapsulationKey::from_seed(seed);
            let mlkem_ek = mlkem_dk.encapsulation_key().clone();

            let expected_ek = BASE64
                .decode(&rec.mlkem_ek_b64)
                .map_err(|_| CryptError::KeyStoreError(format!("Bad ML-KEM ek for {kid}")))?;
            if mlkem_ek.to_bytes().as_slice() != expected_ek.as_slice() {
                return Err(CryptError::KeyStoreError(format!(
                    "ML-KEM encapsulation key mismatch for {kid}"
                )));
            }

            let x_sec_vec = Zeroizing::new(
                BASE64
                    .decode(&rec.x25519_secret_b64)
                    .map_err(|_| CryptError::KeyStoreError(format!("Bad X25519 secret for {kid}")))?,
            );
            let x_sec_arr: Zeroizing<[u8; 32]> = Zeroizing::new(
                x_sec_vec
                    .as_slice()
                    .try_into()
                    .map_err(|_| {
                        CryptError::KeyStoreError(format!("Invalid X25519 secret length for {kid}"))
                    })?,
            );
            let x25519_secret = X25519StaticSecret::from(*x_sec_arr);
            let x25519_public = X25519PublicKey::from(&x25519_secret);

            let expected_xpub = BASE64
                .decode(&rec.x25519_public_b64)
                .map_err(|_| CryptError::KeyStoreError(format!("Bad X25519 public for {kid}")))?;
            if x25519_public.as_bytes().as_slice() != expected_xpub.as_slice() {
                return Err(CryptError::KeyStoreError(format!(
                    "X25519 public key mismatch for {kid}"
                )));
            }

            keys.insert(
                kid.clone(),
                HybridKeyPair {
                    mlkem_dk,
                    mlkem_ek,
                    x25519_secret,
                    x25519_public,
                    created_at: rec.created_at.clone(),
                },
            );
        }

        Ok(Self {
            active_key_id: parsed.active_key_id.clone(),
            keys,
        })
    }

    /// Load only public metadata without decoding secret keys into memory (`key-gate` startup).
    pub fn load_metadata_from_file(path: &Path) -> Result<PublicKeyMetadata, CryptError> {
        let raw = Zeroizing::new(
            fs::read(path)
                .map_err(|e| CryptError::KeyStoreError(format!("Cannot read keystore: {e}")))?,
        );
        let parsed: KeyStoreMetadataFile = serde_json::from_slice(&raw)
            .map_err(|e| CryptError::KeyStoreError(format!("Invalid keystore JSON: {e}")))?;

        if parsed.version != 1 || parsed.suite != CRYPTO_SUITE {
            return Err(CryptError::KeyStoreError(
                "Unsupported keystore version or crypto suite".to_string(),
            ));
        }

        if parsed.keys.is_empty() || !parsed.keys.contains_key(&parsed.active_key_id) {
            return Err(CryptError::KeyStoreError(
                "Keystore missing active_key_id".to_string(),
            ));
        }

        let mut available_key_ids: Vec<String> = parsed.keys.into_keys().collect();
        available_key_ids.sort();

        Ok(PublicKeyMetadata {
            active_key_id: parsed.active_key_id,
            available_key_ids,
            suite: parsed.suite,
        })
    }
}

fn unique_temp_path(target: &Path) -> Result<PathBuf, CryptError> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd)
        .map_err(|e| CryptError::KeyStoreError(format!("CSPRNG error: {e}")))?;
    let mut hex = String::with_capacity(16);
    for b in rnd {
        hex.push_str(&format!("{b:02x}"));
    }
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("keystore.json");
    let tmp_name = format!(".{file_name}.{hex}.tmp");
    Ok(target.with_file_name(tmp_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_metadata_from_file_reads_public_fields_only() {
        let mut ks = KeyStore::new_ephemeral("kek-meta-v1");
        ks.rotate_key("kek-meta-v2").unwrap();

        let temp_path = std::env::temp_dir().join(format!(
            "crypt-app-ks-meta-{}.json",
            std::process::id()
        ));
        ks.save_to_file(&temp_path).unwrap();

        let meta = KeyStore::load_metadata_from_file(&temp_path).unwrap();
        let _ = std::fs::remove_file(&temp_path);

        assert_eq!(meta.active_key_id, "kek-meta-v2");
        assert_eq!(meta.available_key_ids, vec!["kek-meta-v1", "kek-meta-v2"]);
        assert_eq!(meta.suite, CRYPTO_SUITE);
    }
}
