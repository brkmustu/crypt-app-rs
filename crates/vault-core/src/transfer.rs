use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ed25519_dalek::{Signature, Signer};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::ml_kem_1024::Ciphertext as MlKemCiphertext;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use uuid::Uuid;
use x25519_dalek::{EphemeralSecret as X25519EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroizing;

use crate::cascade::{
    AadBuilder, CascadeKeyPair, NONCE_INNER_LEN, NONCE_OUTER_LEN, cascade_decrypt,
    cascade_encrypt,
};
use crate::device::{DeviceIdentity, DevicePublicIdentity};
use crate::error::VaultError;
use crate::files::{EncryptedFileChunk, sha256_hex};
use crate::vault::{MAX_KEY_SLOTS, VAULT_CRYPTO_SUITE, VAULT_FORMAT_VERSION, VaultBlob};

pub const TRANSFER_VERSION: u8 = 1;
pub const TRANSFER_CRYPTO_SUITE: &str =
    "TRANSFER-V1-MLKEM1024-X25519-ED25519-HKDFSHA512-AES256GCMSIV-XCHACHA20POLY1305";
pub const PORTABLE_MAGIC: &str = "CVAULT01";
pub const PORTABLE_VERSION: u8 = 1;
pub const MAX_PORTABLE_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PORTABLE_INLINE_CHUNKS: usize = 256;

const ML_KEM_1024_CT_LEN: usize = 1568;
const X25519_PUB_LEN: usize = 32;
const MAX_CLOCK_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransferMode {
    /// Delivered to recipient and purged from server upon signed `DeliveryAck` or TTL expiry.
    PushOnce,
    /// Persistent encrypted state sync across user's trusted devices.
    SyncUpdate,
}

impl TransferMode {
    fn as_tag(self) -> &'static str {
        match self {
            Self::PushOnce => "push_once",
            Self::SyncUpdate => "sync_update",
        }
    }
}

/// Outer device-to-device Zero-Knowledge authenticated PQ transfer envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferEnvelope {
    pub version: u8,
    pub suite: String,
    pub transfer_id: String,
    pub user_id: String,
    pub sender_device_id: String,
    pub recipient_device_id: String,
    pub mode: TransferMode,
    pub created_at: i64,
    pub expires_at: i64,
    pub kem_ciphertext_b64: String,
    pub ephemeral_pub_b64: String,
    pub nonce_inner_b64: String,
    pub nonce_outer_b64: String,
    pub ciphertext_b64: String,
    pub ciphertext_sha256: String,
    pub sender_signature_b64: String,
}

impl TransferEnvelope {
    /// Canonical length-prefixed hash binding envelope identity, keys, and ciphertext digest for `DeliveryAck`.
    pub fn envelope_sha256(&self) -> String {
        let mut msg = AadBuilder::new();
        let _ = msg.push_str("crypt-app:envelope-digest:v1");
        msg.push_u8(self.version);
        let _ = msg.push_str(&self.suite);
        let _ = msg.push_str(&self.transfer_id);
        let _ = msg.push_str(&self.user_id);
        let _ = msg.push_str(&self.sender_device_id);
        let _ = msg.push_str(&self.recipient_device_id);
        let _ = msg.push_str(self.mode.as_tag());
        msg.push_u64(self.created_at as u64);
        msg.push_u64(self.expires_at as u64);
        let _ = msg.push_str(&self.kem_ciphertext_b64);
        let _ = msg.push_str(&self.ephemeral_pub_b64);
        let _ = msg.push_str(&self.nonce_inner_b64);
        let _ = msg.push_str(&self.nonce_outer_b64);
        let _ = msg.push_str(&self.ciphertext_sha256);
        let _ = msg.push_str(&self.sender_signature_b64);
        sha256_hex(&msg.finish())
    }
}

/// Signed receipt confirming recipient verified and decrypted a `TransferEnvelope`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeliveryAck {
    pub transfer_id: String,
    pub user_id: String,
    pub recipient_device_id: String,
    pub envelope_sha256: String,
    pub received_at: i64,
    pub signature_b64: String,
}

/// Self-contained `.cvault` bundle containing an encrypted vault tree and inline file chunks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortableVaultBundle {
    pub magic: String,
    pub version: u8,
    pub vault: VaultBlob,
    pub inline_chunks: BTreeMap<String, EncryptedFileChunk>,
}

impl PortableVaultBundle {
    pub fn new(vault: VaultBlob, chunks: Vec<EncryptedFileChunk>) -> Self {
        let mut inline_chunks = BTreeMap::new();
        for chunk in chunks {
            let key = format!("{}:{}", chunk.file_id, chunk.index);
            inline_chunks.insert(key, chunk);
        }
        Self {
            magic: PORTABLE_MAGIC.to_string(),
            version: PORTABLE_VERSION,
            vault,
            inline_chunks,
        }
    }

    pub fn chunks_for_file(&self, file_id: &str) -> Vec<EncryptedFileChunk> {
        let mut matched: Vec<EncryptedFileChunk> = self
            .inline_chunks
            .values()
            .filter(|c| c.file_id == file_id)
            .cloned()
            .collect();
        matched.sort_by_key(|c| c.index);
        matched
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        if self.magic != PORTABLE_MAGIC || self.version != PORTABLE_VERSION {
            return Err(VaultError::InvalidInput(
                "Invalid portable vault bundle header".to_string(),
            ));
        }
        serde_json::to_vec(self)
            .map_err(|e| VaultError::InvalidInput(format!("Bundle serialize failed: {e}")))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.is_empty() || bytes.len() > MAX_PORTABLE_BUNDLE_BYTES {
            return Err(VaultError::InvalidInput(
                ".cvault bundle exceeds maximum allowed size".to_string(),
            ));
        }
        let bundle: Self = serde_json::from_slice(bytes)
            .map_err(|_| VaultError::InvalidInput("Malformed .cvault bundle".to_string()))?;
        if bundle.magic != PORTABLE_MAGIC || bundle.version != PORTABLE_VERSION {
            return Err(VaultError::InvalidInput(
                "Unsupported .cvault bundle magic or version".to_string(),
            ));
        }
        if bundle.vault.version != VAULT_FORMAT_VERSION
            || bundle.vault.suite != VAULT_CRYPTO_SUITE
            || bundle.vault.key_slots.is_empty()
            || bundle.vault.key_slots.len() > MAX_KEY_SLOTS
            || bundle.inline_chunks.len() > MAX_PORTABLE_INLINE_CHUNKS
        {
            return Err(VaultError::InvalidInput(
                "Invalid .cvault bundle vault header or chunk count".to_string(),
            ));
        }
        Ok(bundle)
    }
}

/// Seal `payload_bytes` (e.g. a `.cvault` bundle) for `recipient`, signed by `sender`'s Ed25519 key.
pub fn seal_transfer(
    sender: &DeviceIdentity,
    recipient: &DevicePublicIdentity,
    user_id: &str,
    mode: TransferMode,
    now_ts: i64,
    ttl_secs: i64,
    payload_bytes: &[u8],
) -> Result<TransferEnvelope, VaultError> {
    if user_id.trim().is_empty() || ttl_secs <= 0 {
        return Err(VaultError::InvalidInput(
            "Invalid user_id or ttl_secs for transfer".to_string(),
        ));
    }
    recipient.verify_self_consistency()?;

    let expires_at = now_ts
        .checked_add(ttl_secs)
        .ok_or_else(|| VaultError::InvalidInput("Timestamp overflow".to_string()))?;
    let transfer_id = Uuid::new_v4().to_string();

    let recipient_ek = recipient.encapsulation_key()?;
    let recipient_xpub = recipient.x25519_public_key()?;

    // 1. ML-KEM-1024 encapsulation
    let (kem_ct, ss_pq) = recipient_ek.encapsulate();
    let ss_pq = Zeroizing::new(ss_pq);

    // 2. Ephemeral X25519 Diffie-Hellman
    let eph_secret = X25519EphemeralSecret::random();
    let eph_pub = X25519PublicKey::from(&eph_secret);
    let ss_ecdh = eph_secret.diffie_hellman(&recipient_xpub);
    if !ss_ecdh.was_contributory() {
        return Err(VaultError::CryptoError);
    }

    // 3. Derive cascade transfer keys from both shared secrets + full transcript
    let (key_inner, key_outer) = derive_transfer_keys(
        ss_pq.as_slice(),
        ss_ecdh.as_bytes(),
        eph_pub.as_bytes(),
        recipient_xpub.as_bytes(),
        kem_ct.as_slice(),
        &transfer_id,
        user_id,
        &sender.device_id,
        &recipient.device_id,
    )?;

    let aad_inner = build_transfer_aad(
        0x01,
        &transfer_id,
        user_id,
        &sender.device_id,
        &recipient.device_id,
        mode,
        now_ts,
        expires_at,
        kem_ct.as_slice(),
        eph_pub.as_bytes(),
    )?;
    let aad_outer = build_transfer_aad(
        0x02,
        &transfer_id,
        user_id,
        &sender.device_id,
        &recipient.device_id,
        mode,
        now_ts,
        expires_at,
        kem_ct.as_slice(),
        eph_pub.as_bytes(),
    )?;

    let (nonce_inner, nonce_outer, ciphertext) =
        cascade_encrypt(&key_inner, &key_outer, payload_bytes, &aad_inner, &aad_outer)?;
    let ciphertext_sha256 = sha256_hex(&ciphertext);

    let kem_ciphertext_b64 = BASE64.encode(kem_ct.as_slice());
    let ephemeral_pub_b64 = BASE64.encode(eph_pub.as_bytes());
    let nonce_inner_b64 = BASE64.encode(nonce_inner);
    let nonce_outer_b64 = BASE64.encode(nonce_outer);

    let sig_msg = build_transfer_signature_message(
        &transfer_id,
        user_id,
        &sender.device_id,
        &recipient.device_id,
        mode,
        now_ts,
        expires_at,
        &kem_ciphertext_b64,
        &ephemeral_pub_b64,
        &nonce_inner_b64,
        &nonce_outer_b64,
        &ciphertext_sha256,
    )?;
    let signature = sender.signing_key.sign(&sig_msg);

    Ok(TransferEnvelope {
        version: TRANSFER_VERSION,
        suite: TRANSFER_CRYPTO_SUITE.to_string(),
        transfer_id,
        user_id: user_id.to_string(),
        sender_device_id: sender.device_id.clone(),
        recipient_device_id: recipient.device_id.clone(),
        mode,
        created_at: now_ts,
        expires_at,
        kem_ciphertext_b64,
        ephemeral_pub_b64,
        nonce_inner_b64,
        nonce_outer_b64,
        ciphertext_b64: BASE64.encode(ciphertext),
        ciphertext_sha256,
        sender_signature_b64: BASE64.encode(signature.to_bytes()),
    })
}

/// Zero-knowledge relay / recipient verification of sender signature, metadata, TTL, and ciphertext SHA-256
/// without requiring recipient private keys.
pub fn verify_transfer_envelope_signature(
    envelope: &TransferEnvelope,
    sender_pub: &DevicePublicIdentity,
    expected_user_id: &str,
    now_ts: i64,
) -> Result<(), VaultError> {
    if envelope.version != TRANSFER_VERSION
        || envelope.suite != TRANSFER_CRYPTO_SUITE
        || envelope.user_id != expected_user_id
        || envelope.sender_device_id != sender_pub.device_id
        || envelope.expires_at < envelope.created_at
        || now_ts > envelope.expires_at
        || now_ts.saturating_add(MAX_CLOCK_SKEW_SECS) < envelope.created_at
    {
        return Err(VaultError::TransferVerifyFailed);
    }

    sender_pub
        .verify_self_consistency()
        .map_err(|_| VaultError::TransferVerifyFailed)?;

    let sig_vec = BASE64
        .decode(&envelope.sender_signature_b64)
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    let sig_arr: [u8; 64] = sig_vec
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    let signature = Signature::from_bytes(&sig_arr);

    let sig_msg = build_transfer_signature_message(
        &envelope.transfer_id,
        &envelope.user_id,
        &envelope.sender_device_id,
        &envelope.recipient_device_id,
        envelope.mode,
        envelope.created_at,
        envelope.expires_at,
        &envelope.kem_ciphertext_b64,
        &envelope.ephemeral_pub_b64,
        &envelope.nonce_inner_b64,
        &envelope.nonce_outer_b64,
        &envelope.ciphertext_sha256,
    )
    .map_err(|_| VaultError::TransferVerifyFailed)?;

    let sender_vk = sender_pub
        .verifying_key()
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    sender_vk
        .verify_strict(&sig_msg, &signature)
        .map_err(|_| VaultError::TransferVerifyFailed)?;

    let ciphertext = BASE64
        .decode(&envelope.ciphertext_b64)
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    if sha256_hex(&ciphertext) != envelope.ciphertext_sha256 {
        return Err(VaultError::TransferVerifyFailed);
    }

    Ok(())
}

/// Strictly verify sender signature, metadata, expiry, and hash BEFORE decapsulating and decrypting.
pub fn open_transfer(
    recipient: &DeviceIdentity,
    sender_pub: &DevicePublicIdentity,
    expected_user_id: &str,
    envelope: &TransferEnvelope,
    now_ts: i64,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if envelope.recipient_device_id != recipient.device_id {
        return Err(VaultError::TransferVerifyFailed);
    }
    verify_transfer_envelope_signature(envelope, sender_pub, expected_user_id, now_ts)?;

    let ciphertext = BASE64
        .decode(&envelope.ciphertext_b64)
        .map_err(|_| VaultError::TransferVerifyFailed)?;

    let kem_ct_vec = BASE64
        .decode(&envelope.kem_ciphertext_b64)
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    let kem_ct_arr: [u8; ML_KEM_1024_CT_LEN] = kem_ct_vec
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    let kem_ct = MlKemCiphertext::from(kem_ct_arr);

    let eph_pub_vec = BASE64
        .decode(&envelope.ephemeral_pub_b64)
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    let eph_pub_arr: [u8; X25519_PUB_LEN] = eph_pub_vec
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    let eph_pub = X25519PublicKey::from(eph_pub_arr);

    let nonce_inner: [u8; NONCE_INNER_LEN] = BASE64
        .decode(&envelope.nonce_inner_b64)
        .map_err(|_| VaultError::TransferVerifyFailed)?
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    let nonce_outer: [u8; NONCE_OUTER_LEN] = BASE64
        .decode(&envelope.nonce_outer_b64)
        .map_err(|_| VaultError::TransferVerifyFailed)?
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::TransferVerifyFailed)?;

    let ss_pq = Zeroizing::new(recipient.mlkem_dk.decapsulate(&kem_ct));
    let ss_ecdh = recipient.x25519_secret.diffie_hellman(&eph_pub);
    if !ss_ecdh.was_contributory() {
        return Err(VaultError::TransferVerifyFailed);
    }

    let (key_inner, key_outer) = derive_transfer_keys(
        ss_pq.as_slice(),
        ss_ecdh.as_bytes(),
        eph_pub.as_bytes(),
        recipient.x25519_public.as_bytes(),
        kem_ct.as_slice(),
        &envelope.transfer_id,
        &envelope.user_id,
        &envelope.sender_device_id,
        &envelope.recipient_device_id,
    )
    .map_err(|_| VaultError::TransferVerifyFailed)?;

    let aad_inner = build_transfer_aad(
        0x01,
        &envelope.transfer_id,
        &envelope.user_id,
        &envelope.sender_device_id,
        &envelope.recipient_device_id,
        envelope.mode,
        envelope.created_at,
        envelope.expires_at,
        kem_ct.as_slice(),
        eph_pub.as_bytes(),
    )
    .map_err(|_| VaultError::TransferVerifyFailed)?;
    let aad_outer = build_transfer_aad(
        0x02,
        &envelope.transfer_id,
        &envelope.user_id,
        &envelope.sender_device_id,
        &envelope.recipient_device_id,
        envelope.mode,
        envelope.created_at,
        envelope.expires_at,
        kem_ct.as_slice(),
        eph_pub.as_bytes(),
    )
    .map_err(|_| VaultError::TransferVerifyFailed)?;

    cascade_decrypt(
        &key_inner,
        &key_outer,
        &nonce_inner,
        &nonce_outer,
        &ciphertext,
        &aad_inner,
        &aad_outer,
    )
    .map_err(|_| VaultError::TransferVerifyFailed)
}

/// Sign a `DeliveryAck` so the server can safely purge a `PushOnce` envelope.
pub fn sign_delivery_ack(
    recipient: &DeviceIdentity,
    envelope: &TransferEnvelope,
    now_ts: i64,
) -> Result<DeliveryAck, VaultError> {
    if recipient.device_id != envelope.recipient_device_id {
        return Err(VaultError::TransferVerifyFailed);
    }
    let envelope_sha256 = envelope.envelope_sha256();
    let msg = build_ack_message(
        &envelope.transfer_id,
        &envelope.user_id,
        &recipient.device_id,
        &envelope_sha256,
        now_ts,
    )?;
    let sig = recipient.signing_key.sign(&msg);

    Ok(DeliveryAck {
        transfer_id: envelope.transfer_id.clone(),
        user_id: envelope.user_id.clone(),
        recipient_device_id: recipient.device_id.clone(),
        envelope_sha256,
        received_at: now_ts,
        signature_b64: BASE64.encode(sig.to_bytes()),
    })
}

/// Verify a signed `DeliveryAck` against the recipient device's public identity and expected digest.
pub fn verify_delivery_ack(
    ack: &DeliveryAck,
    recipient_pub: &DevicePublicIdentity,
    expected_envelope_sha256: &str,
) -> Result<(), VaultError> {
    if ack.recipient_device_id != recipient_pub.device_id
        || ack.envelope_sha256 != expected_envelope_sha256
    {
        return Err(VaultError::TransferVerifyFailed);
    }
    recipient_pub
        .verify_self_consistency()
        .map_err(|_| VaultError::TransferVerifyFailed)?;

    let sig_vec = BASE64
        .decode(&ack.signature_b64)
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    let sig_arr: [u8; 64] = sig_vec
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    let signature = Signature::from_bytes(&sig_arr);

    let msg = build_ack_message(
        &ack.transfer_id,
        &ack.user_id,
        &ack.recipient_device_id,
        &ack.envelope_sha256,
        ack.received_at,
    )
    .map_err(|_| VaultError::TransferVerifyFailed)?;

    let vk = recipient_pub
        .verifying_key()
        .map_err(|_| VaultError::TransferVerifyFailed)?;
    vk.verify_strict(&msg, &signature)
        .map_err(|_| VaultError::TransferVerifyFailed)
}

#[allow(clippy::too_many_arguments)]
fn derive_transfer_keys(
    ss_pq: &[u8],
    ss_ecdh: &[u8],
    eph_pub: &[u8],
    recipient_xpub: &[u8],
    kem_ct: &[u8],
    transfer_id: &str,
    user_id: &str,
    sender_device_id: &str,
    recipient_device_id: &str,
) -> Result<CascadeKeyPair, VaultError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_pq.len() + ss_ecdh.len()));
    ikm.extend_from_slice(ss_pq);
    ikm.extend_from_slice(ss_ecdh);

    let mut transcript = AadBuilder::new();
    transcript.push_str(TRANSFER_CRYPTO_SUITE)?;
    transcript.push_bytes(eph_pub)?;
    transcript.push_bytes(recipient_xpub)?;
    transcript.push_bytes(kem_ct)?;
    transcript.push_str(transfer_id)?;
    transcript.push_str(user_id)?;
    transcript.push_str(sender_device_id)?;
    transcript.push_str(recipient_device_id)?;
    let transcript_bytes = transcript.finish();

    let hk = Hkdf::<Sha512>::new(Some(&transcript_bytes), &ikm);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(b"crypt-app:transfer-cascade:v1", &mut *okm)
        .map_err(|_| VaultError::CryptoError)?;

    let mut key_inner = Zeroizing::new([0u8; 32]);
    let mut key_outer = Zeroizing::new([0u8; 32]);
    key_inner.copy_from_slice(&okm[..32]);
    key_outer.copy_from_slice(&okm[32..]);

    Ok((key_inner, key_outer))
}

#[allow(clippy::too_many_arguments)]
fn build_transfer_aad(
    layer_tag: u8,
    transfer_id: &str,
    user_id: &str,
    sender_device_id: &str,
    recipient_device_id: &str,
    mode: TransferMode,
    created_at: i64,
    expires_at: i64,
    kem_ct: &[u8],
    eph_pub: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let mut aad = AadBuilder::new();
    aad.push_u8(layer_tag);
    aad.push_u8(TRANSFER_VERSION);
    aad.push_str(TRANSFER_CRYPTO_SUITE)?;
    aad.push_str(transfer_id)?;
    aad.push_str(user_id)?;
    aad.push_str(sender_device_id)?;
    aad.push_str(recipient_device_id)?;
    aad.push_str(mode.as_tag())?;
    aad.push_u64(u64::try_from(created_at).map_err(|_| VaultError::TransferVerifyFailed)?);
    aad.push_u64(u64::try_from(expires_at).map_err(|_| VaultError::TransferVerifyFailed)?);
    aad.push_bytes(kem_ct)?;
    aad.push_bytes(eph_pub)?;
    Ok(aad.finish())
}

#[allow(clippy::too_many_arguments)]
fn build_transfer_signature_message(
    transfer_id: &str,
    user_id: &str,
    sender_device_id: &str,
    recipient_device_id: &str,
    mode: TransferMode,
    created_at: i64,
    expires_at: i64,
    kem_ciphertext_b64: &str,
    ephemeral_pub_b64: &str,
    nonce_inner_b64: &str,
    nonce_outer_b64: &str,
    ciphertext_sha256: &str,
) -> Result<Vec<u8>, VaultError> {
    let mut msg = AadBuilder::new();
    msg.push_str("crypt-app:transfer-sig:v1")?;
    msg.push_u8(TRANSFER_VERSION);
    msg.push_str(TRANSFER_CRYPTO_SUITE)?;
    msg.push_str(transfer_id)?;
    msg.push_str(user_id)?;
    msg.push_str(sender_device_id)?;
    msg.push_str(recipient_device_id)?;
    msg.push_str(mode.as_tag())?;
    msg.push_u64(u64::try_from(created_at).map_err(|_| VaultError::InvalidInput("Bad created_at".to_string()))?);
    msg.push_u64(u64::try_from(expires_at).map_err(|_| VaultError::InvalidInput("Bad expires_at".to_string()))?);
    msg.push_str(kem_ciphertext_b64)?;
    msg.push_str(ephemeral_pub_b64)?;
    msg.push_str(nonce_inner_b64)?;
    msg.push_str(nonce_outer_b64)?;
    msg.push_str(ciphertext_sha256)?;
    Ok(msg.finish())
}

fn build_ack_message(
    transfer_id: &str,
    user_id: &str,
    recipient_device_id: &str,
    envelope_sha256: &str,
    received_at: i64,
) -> Result<Vec<u8>, VaultError> {
    let mut msg = AadBuilder::new();
    msg.push_str("crypt-app:delivery-ack:v1")?;
    msg.push_str(transfer_id)?;
    msg.push_str(user_id)?;
    msg.push_str(recipient_device_id)?;
    msg.push_str(envelope_sha256)?;
    msg.push_u64(u64::try_from(received_at).map_err(|_| VaultError::InvalidInput("Bad received_at".to_string()))?);
    Ok(msg.finish())
}
