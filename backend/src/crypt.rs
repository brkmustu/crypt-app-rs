use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Key as AesKey, Nonce as AesNonce};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chacha20poly1305::{Key as ChaChaKey, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::ml_kem_1024::Ciphertext as MlKemCiphertext;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use thiserror::Error;
use x25519_dalek::{EphemeralSecret as X25519EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroizing;

use crate::keystore::{KeyStore, PublicKeyMetadata};

/// Envelope schema version.
pub const ENVELOPE_VERSION: u8 = 1;

/// Cryptographic suite identifier stored in envelopes and authenticated via AAD.
pub const CRYPTO_SUITE: &str =
    "MLKEM1024-X25519-HKDFSHA512-AES256GCMSIV-XCHACHA20POLY1305";

const NONCE_INNER_LEN: usize = 12;
const NONCE_OUTER_LEN: usize = 24;
const X25519_PUB_LEN: usize = 32;
const ML_KEM_1024_CT_LEN: usize = 1568;
const AEAD_TAG_LEN: usize = 16;
const MIN_OUTER_CIPHERTEXT_LEN: usize = AEAD_TAG_LEN * 2;

/// Cryptographic error type with constant, oracle-resistant decryption failure output.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptError {
    #[error("Encryption failed")]
    EncryptionFailed,
    #[error("Decryption failed")]
    DecryptionFailed,
    #[error("Keystore error: {0}")]
    KeyStoreError(String),
}

/// Authenticated hybrid post-quantum + cascaded AEAD envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub version: u8,
    pub suite: String,
    pub key_id: String,
    pub kem_ciphertext: String,
    pub ephemeral_pub: String,
    pub nonce_inner: String,
    pub nonce_outer: String,
    pub ciphertext: String,
}

/// Core hybrid cryptographic service.
#[derive(Debug, Clone)]
pub struct CryptService {
    keystore: KeyStore,
}

impl CryptService {
    pub fn new(keystore: KeyStore) -> Self {
        Self { keystore }
    }

    pub fn metadata(&self) -> PublicKeyMetadata {
        self.keystore.metadata()
    }

    /// Encrypt arbitrary plaintext bytes for `user_id` and domain `context`.
    pub fn encrypt(
        &self,
        plaintext: &[u8],
        user_id: &str,
        context: &str,
    ) -> Result<EncryptedEnvelope, CryptError> {
        if user_id.trim().is_empty() || context.trim().is_empty() {
            return Err(CryptError::EncryptionFailed);
        }

        let key_id = self.keystore.active_key_id().to_string();
        let kp = self
            .keystore
            .active_keypair()
            .map_err(|_| CryptError::EncryptionFailed)?;

        // 1. ML-KEM-1024 encapsulation (OS CSPRNG)
        let (kem_ct, ss_pq) = kp.mlkem_encapsulation_key().encapsulate();
        let ss_pq = Zeroizing::new(ss_pq);

        // 2. X25519 ephemeral Diffie-Hellman (OS CSPRNG; SharedSecret zeroizes on drop)
        let eph_secret = X25519EphemeralSecret::random();
        let eph_pub = X25519PublicKey::from(&eph_secret);
        let ss_ecdh = eph_secret.diffie_hellman(kp.x25519_public_key());
        if !ss_ecdh.was_contributory() {
            return Err(CryptError::EncryptionFailed);
        }

        // 3. Derive distinct 256-bit keys for inner and outer AEAD layers via HKDF-SHA-512
        let (key_inner, key_outer) = derive_cascade_keys(
            ss_pq.as_slice(),
            ss_ecdh.as_bytes(),
            eph_pub.as_bytes(),
            kp.x25519_public_key().as_bytes(),
            kem_ct.as_slice(),
            &key_id,
        )?;

        // 4. Fresh OS CSPRNG nonces for inner (12-byte) and outer (24-byte) layers
        let mut nonce_inner_bytes = [0u8; NONCE_INNER_LEN];
        let mut nonce_outer_bytes = [0u8; NONCE_OUTER_LEN];
        getrandom::fill(&mut nonce_inner_bytes).map_err(|_| CryptError::EncryptionFailed)?;
        getrandom::fill(&mut nonce_outer_bytes).map_err(|_| CryptError::EncryptionFailed)?;

        // 5. Canonical length-prefixed AAD for each layer
        let aad_inner = build_aad(
            0x01,
            ENVELOPE_VERSION,
            CRYPTO_SUITE,
            &key_id,
            user_id,
            context,
            kem_ct.as_slice(),
            eph_pub.as_bytes(),
        )
        .map_err(|()| CryptError::EncryptionFailed)?;
        let aad_outer = build_aad(
            0x02,
            ENVELOPE_VERSION,
            CRYPTO_SUITE,
            &key_id,
            user_id,
            context,
            kem_ct.as_slice(),
            eph_pub.as_bytes(),
        )
        .map_err(|()| CryptError::EncryptionFailed)?;

        // 6. Inner AEAD: AES-256-GCM-SIV
        let inner_cipher = Aes256GcmSiv::new(&AesKey::<Aes256GcmSiv>::from(*key_inner));
        let inner_nonce = AesNonce::from(nonce_inner_bytes);
        let inner_ct = Zeroizing::new(
            inner_cipher
                .encrypt(
                    &inner_nonce,
                    Payload {
                        msg: plaintext,
                        aad: &aad_inner,
                    },
                )
                .map_err(|_| CryptError::EncryptionFailed)?,
        );

        // 7. Outer AEAD: XChaCha20-Poly1305
        let outer_cipher = XChaCha20Poly1305::new(&ChaChaKey::from(*key_outer));
        let outer_nonce = XNonce::from(nonce_outer_bytes);
        let outer_ct = outer_cipher
            .encrypt(
                &outer_nonce,
                Payload {
                    msg: inner_ct.as_slice(),
                    aad: &aad_outer,
                },
            )
            .map_err(|_| CryptError::EncryptionFailed)?;

        Ok(EncryptedEnvelope {
            version: ENVELOPE_VERSION,
            suite: CRYPTO_SUITE.to_string(),
            key_id,
            kem_ciphertext: BASE64.encode(kem_ct.as_slice()),
            ephemeral_pub: BASE64.encode(eph_pub.as_bytes()),
            nonce_inner: BASE64.encode(nonce_inner_bytes),
            nonce_outer: BASE64.encode(nonce_outer_bytes),
            ciphertext: BASE64.encode(outer_ct),
        })
    }

    /// Decrypt an `EncryptedEnvelope`, verifying `user_id` and `context` via mandatory AAD.
    /// Every validation, decode, KEM, or AEAD failure returns the uniform `CryptError::DecryptionFailed`.
    pub fn decrypt(
        &self,
        envelope: &EncryptedEnvelope,
        user_id: &str,
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, CryptError> {
        if user_id.trim().is_empty()
            || context.trim().is_empty()
            || envelope.version != ENVELOPE_VERSION
            || envelope.suite != CRYPTO_SUITE
        {
            return Err(CryptError::DecryptionFailed);
        }

        let kp = self
            .keystore
            .get_keypair(&envelope.key_id)
            .ok_or(CryptError::DecryptionFailed)?;

        // Strict panic-free Base64 + fixed-length checks
        let kem_ct_vec = BASE64
            .decode(&envelope.kem_ciphertext)
            .map_err(|_| CryptError::DecryptionFailed)?;
        let kem_ct_arr: [u8; ML_KEM_1024_CT_LEN] = kem_ct_vec
            .as_slice()
            .try_into()
            .map_err(|_| CryptError::DecryptionFailed)?;
        let kem_ct = MlKemCiphertext::from(kem_ct_arr);

        let eph_pub_vec = BASE64
            .decode(&envelope.ephemeral_pub)
            .map_err(|_| CryptError::DecryptionFailed)?;
        let eph_pub_arr: [u8; X25519_PUB_LEN] = eph_pub_vec
            .as_slice()
            .try_into()
            .map_err(|_| CryptError::DecryptionFailed)?;
        let eph_pub = X25519PublicKey::from(eph_pub_arr);

        let nonce_inner_vec = BASE64
            .decode(&envelope.nonce_inner)
            .map_err(|_| CryptError::DecryptionFailed)?;
        let nonce_inner_arr: [u8; NONCE_INNER_LEN] = nonce_inner_vec
            .as_slice()
            .try_into()
            .map_err(|_| CryptError::DecryptionFailed)?;

        let nonce_outer_vec = BASE64
            .decode(&envelope.nonce_outer)
            .map_err(|_| CryptError::DecryptionFailed)?;
        let nonce_outer_arr: [u8; NONCE_OUTER_LEN] = nonce_outer_vec
            .as_slice()
            .try_into()
            .map_err(|_| CryptError::DecryptionFailed)?;

        let outer_ct = BASE64
            .decode(&envelope.ciphertext)
            .map_err(|_| CryptError::DecryptionFailed)?;
        if outer_ct.len() < MIN_OUTER_CIPHERTEXT_LEN {
            return Err(CryptError::DecryptionFailed);
        }

        // Decapsulate ML-KEM-1024 + X25519 DH (SharedSecret zeroizes on drop)
        let ss_pq = Zeroizing::new(kp.mlkem_decapsulation_key().decapsulate(&kem_ct));
        let ss_ecdh = kp.x25519_static_secret().diffie_hellman(&eph_pub);
        if !ss_ecdh.was_contributory() {
            return Err(CryptError::DecryptionFailed);
        }

        let (key_inner, key_outer) = derive_cascade_keys(
            ss_pq.as_slice(),
            ss_ecdh.as_bytes(),
            eph_pub.as_bytes(),
            kp.x25519_public_key().as_bytes(),
            kem_ct.as_slice(),
            &envelope.key_id,
        )
        .map_err(|_| CryptError::DecryptionFailed)?;

        let aad_outer = build_aad(
            0x02,
            envelope.version,
            &envelope.suite,
            &envelope.key_id,
            user_id,
            context,
            kem_ct.as_slice(),
            eph_pub.as_bytes(),
        )
        .map_err(|()| CryptError::DecryptionFailed)?;
        let aad_inner = build_aad(
            0x01,
            envelope.version,
            &envelope.suite,
            &envelope.key_id,
            user_id,
            context,
            kem_ct.as_slice(),
            eph_pub.as_bytes(),
        )
        .map_err(|()| CryptError::DecryptionFailed)?;

        // Verify outer XChaCha20-Poly1305 first
        let outer_cipher = XChaCha20Poly1305::new(&ChaChaKey::from(*key_outer));
        let outer_nonce = XNonce::from(nonce_outer_arr);
        let inner_ct = Zeroizing::new(
            outer_cipher
                .decrypt(
                    &outer_nonce,
                    Payload {
                        msg: outer_ct.as_slice(),
                        aad: &aad_outer,
                    },
                )
                .map_err(|_| CryptError::DecryptionFailed)?,
        );

        // Verify inner AES-256-GCM-SIV
        let inner_cipher = Aes256GcmSiv::new(&AesKey::<Aes256GcmSiv>::from(*key_inner));
        let inner_nonce = AesNonce::from(nonce_inner_arr);
        let plaintext = inner_cipher
            .decrypt(
                &inner_nonce,
                Payload {
                    msg: inner_ct.as_slice(),
                    aad: &aad_inner,
                },
            )
            .map_err(|_| CryptError::DecryptionFailed)?;

        Ok(Zeroizing::new(plaintext))
    }

    /// Decrypt envelope and validate UTF-8 output inside a zeroizing wrapper.
    pub fn decrypt_utf8(
        &self,
        envelope: &EncryptedEnvelope,
        user_id: &str,
        context: &str,
    ) -> Result<Zeroizing<String>, CryptError> {
        let bytes = self.decrypt(envelope, user_id, context)?;
        let s = std::str::from_utf8(bytes.as_slice())
            .map_err(|_| CryptError::DecryptionFailed)?;
        Ok(Zeroizing::new(s.to_owned()))
    }
}

type CascadeKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

fn derive_cascade_keys(
    ss_pq: &[u8],
    ss_ecdh: &[u8],
    eph_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
    kem_ct: &[u8],
    key_id: &str,
) -> Result<CascadeKeys, CryptError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_pq.len() + ss_ecdh.len()));
    ikm.extend_from_slice(ss_pq);
    ikm.extend_from_slice(ss_ecdh);

    let mut salt_hasher = Sha512::new();
    salt_hasher.update(b"crypt-app-hkdf-salt-v1");
    salt_hasher.update(eph_pub);
    salt_hasher.update(recipient_pub);
    salt_hasher.update(kem_ct);
    let salt = salt_hasher.finalize();

    let hkdf = Hkdf::<Sha512>::new(Some(&salt), &ikm);

    let mut info_inner = Vec::with_capacity(32 + key_id.len());
    info_inner.extend_from_slice(b"crypt-app:v1:aes-256-gcm-siv:");
    info_inner.extend_from_slice(key_id.as_bytes());

    let mut info_outer = Vec::with_capacity(34 + key_id.len());
    info_outer.extend_from_slice(b"crypt-app:v1:xchacha20-poly1305:");
    info_outer.extend_from_slice(key_id.as_bytes());

    let mut key_inner = Zeroizing::new([0u8; 32]);
    let mut key_outer = Zeroizing::new([0u8; 32]);
    hkdf.expand(&info_inner, &mut *key_inner)
        .map_err(|_| CryptError::EncryptionFailed)?;
    hkdf.expand(&info_outer, &mut *key_outer)
        .map_err(|_| CryptError::EncryptionFailed)?;

    Ok((key_inner, key_outer))
}

#[allow(clippy::too_many_arguments)]
fn build_aad(
    layer: u8,
    version: u8,
    suite: &str,
    key_id: &str,
    user_id: &str,
    context: &str,
    kem_ct: &[u8],
    eph_pub: &[u8],
) -> Result<Vec<u8>, ()> {
    fn push_lp(buf: &mut Vec<u8>, field: &[u8]) -> Result<(), ()> {
        let len = u32::try_from(field.len()).map_err(|_| ())?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(field);
        Ok(())
    }

    let mut aad = Vec::with_capacity(
        64 + suite.len()
            + key_id.len()
            + user_id.len()
            + context.len()
            + kem_ct.len()
            + eph_pub.len(),
    );
    aad.extend_from_slice(b"crypt-app-aad-v1");
    aad.push(layer);
    aad.push(version);
    push_lp(&mut aad, suite.as_bytes())?;
    push_lp(&mut aad, key_id.as_bytes())?;
    push_lp(&mut aad, user_id.as_bytes())?;
    push_lp(&mut aad, context.as_bytes())?;
    push_lp(&mut aad, kem_ct)?;
    push_lp(&mut aad, eph_pub)?;
    Ok(aad)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_service() -> CryptService {
        CryptService::new(KeyStore::new_ephemeral("kek-test-v1"))
    }

    #[test]
    fn roundtrip_unicode_and_long_payloads() {
        let svc = test_service();
        let cases = [
            "",
            "Test mesajı 123!",
            "öçşğüıİĞÜŞÇÖ 你好 🌟 !@#$%^&*()",
            &"Uzun hibrit kripto testi. ".repeat(120),
        ];

        for msg in cases {
            let env = svc.encrypt(msg.as_bytes(), "alice", "ctx:default").unwrap();
            assert_eq!(env.version, ENVELOPE_VERSION);
            assert_eq!(env.suite, CRYPTO_SUITE);
            assert_eq!(env.key_id, "kek-test-v1");

            let pt = svc.decrypt_utf8(&env, "alice", "ctx:default").unwrap();
            assert_eq!(pt.as_str(), msg);
        }
    }

    #[test]
    fn rejects_wrong_user_or_context_via_aad() {
        let svc = test_service();
        let env = svc
            .encrypt(b"sensitive payload", "alice", "ctx:default")
            .unwrap();

        assert_eq!(
            svc.decrypt(&env, "bob", "ctx:default"),
            Err(CryptError::DecryptionFailed)
        );
        assert_eq!(
            svc.decrypt(&env, "alice", "ctx:other"),
            Err(CryptError::DecryptionFailed)
        );
    }

    #[test]
    fn rejects_tampered_fields_and_invalid_nonce_lengths_without_panicking() {
        let svc = test_service();
        let valid = svc
            .encrypt(b"hello world", "alice", "ctx:default")
            .unwrap();

        // Non-12-byte inner nonce & non-24-byte outer nonce (regression for run-1 panic DoS)
        for bad_inner in ["", "AQID", &BASE64.encode([7u8; 16])] {
            let mut env = valid.clone();
            env.nonce_inner = bad_inner.to_string();
            assert_eq!(
                svc.decrypt(&env, "alice", "ctx:default"),
                Err(CryptError::DecryptionFailed)
            );
        }

        for bad_outer in ["", &BASE64.encode([7u8; 12]), &BASE64.encode([7u8; 32])] {
            let mut env = valid.clone();
            env.nonce_outer = bad_outer.to_string();
            assert_eq!(
                svc.decrypt(&env, "alice", "ctx:default"),
                Err(CryptError::DecryptionFailed)
            );
        }

        // Tampered ciphertext
        let mut ct_bytes = BASE64.decode(&valid.ciphertext).unwrap();
        ct_bytes[0] ^= 0xFF;
        let mut tampered_ct = valid.clone();
        tampered_ct.ciphertext = BASE64.encode(ct_bytes);
        assert_eq!(
            svc.decrypt(&tampered_ct, "alice", "ctx:default"),
            Err(CryptError::DecryptionFailed)
        );

        // Tampered ephemeral_pub, kem_ciphertext, version, suite, key_id
        let mut bad_ver = valid.clone();
        bad_ver.version = 99;
        assert_eq!(
            svc.decrypt(&bad_ver, "alice", "ctx:default"),
            Err(CryptError::DecryptionFailed)
        );

        let mut bad_suite = valid.clone();
        bad_suite.suite = "RSA-PKCS1".to_string();
        assert_eq!(
            svc.decrypt(&bad_suite, "alice", "ctx:default"),
            Err(CryptError::DecryptionFailed)
        );

        let mut bad_kid = valid.clone();
        bad_kid.key_id = "missing-kid".to_string();
        assert_eq!(
            svc.decrypt(&bad_kid, "alice", "ctx:default"),
            Err(CryptError::DecryptionFailed)
        );

        let mut bad_eph = valid.clone();
        bad_eph.ephemeral_pub = BASE64.encode([0u8; 32]);
        assert_eq!(
            svc.decrypt(&bad_eph, "alice", "ctx:default"),
            Err(CryptError::DecryptionFailed)
        );

        let mut bad_kem = valid;
        bad_kem.kem_ciphertext = BASE64.encode([0u8; ML_KEM_1024_CT_LEN]);
        assert_eq!(
            svc.decrypt(&bad_kem, "alice", "ctx:default"),
            Err(CryptError::DecryptionFailed)
        );
    }

    #[test]
    fn key_rotation_preserves_old_decryption_and_persists() {
        let mut ks = KeyStore::new_ephemeral("kek-v1");
        let svc_v1 = CryptService::new(ks.clone());
        let env_v1 = svc_v1.encrypt(b"from v1", "alice", "ctx:a").unwrap();
        assert_eq!(env_v1.key_id, "kek-v1");

        ks.rotate_key("kek-v2").unwrap();
        let temp_path =
            std::env::temp_dir().join(format!("crypt-app-ks-{}.json", std::process::id()));
        ks.save_to_file(&temp_path).unwrap();

        let reloaded = KeyStore::load_from_file(&temp_path).unwrap();
        let _ = std::fs::remove_file(&temp_path);

        let svc_v2 = CryptService::new(reloaded);
        let env_v2 = svc_v2.encrypt(b"from v2", "alice", "ctx:a").unwrap();
        assert_eq!(env_v2.key_id, "kek-v2");

        assert_eq!(
            svc_v2.decrypt_utf8(&env_v1, "alice", "ctx:a").unwrap().as_str(),
            "from v1"
        );
        assert_eq!(
            svc_v2.decrypt_utf8(&env_v2, "alice", "ctx:a").unwrap().as_str(),
            "from v2"
        );
    }
}
