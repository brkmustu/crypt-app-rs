use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Key as AesKey, Nonce as AesNonce};
use chacha20poly1305::{Key as ChaChaKey, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::error::VaultError;

pub const NONCE_INNER_LEN: usize = 12;
pub const NONCE_OUTER_LEN: usize = 24;
pub const AEAD_TAG_LEN: usize = 16;
pub const MIN_CASCADE_CIPHERTEXT_LEN: usize = AEAD_TAG_LEN * 2;

pub type CascadeKeyPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);
pub type CascadeCiphertext = ([u8; NONCE_INNER_LEN], [u8; NONCE_OUTER_LEN], Vec<u8>);

const MIN_BUCKET_LEN: usize = 4096;
const LINEAR_BUCKET_MAX: usize = 65_536;
const LINEAR_BUCKET_STEP: usize = 4096;

/// Canonical length-prefixed AAD builder matching `u32` big-endian framing.
#[derive(Default)]
pub struct AadBuilder {
    buf: Vec<u8>,
}

impl AadBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_u8(&mut self, val: u8) {
        self.buf.push(val);
    }

    pub fn push_u32(&mut self, val: u32) {
        self.buf.extend_from_slice(&val.to_be_bytes());
    }

    pub fn push_u64(&mut self, val: u64) {
        self.buf.extend_from_slice(&val.to_be_bytes());
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), VaultError> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| VaultError::InvalidInput("AAD field exceeds 4 GiB".to_string()))?;
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn push_str(&mut self, value: &str) -> Result<(), VaultError> {
        self.push_bytes(value.as_bytes())
    }

    pub fn push_opt_str(&mut self, value: Option<&str>) -> Result<(), VaultError> {
        match value {
            Some(s) => {
                self.push_u8(1);
                self.push_str(s)?;
            }
            None => {
                self.push_u8(0);
            }
        }
        Ok(())
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Derive distinct 256-bit keys for inner (`AES-256-GCM-SIV`) and outer (`XChaCha20-Poly1305`)
/// AEAD layers using `HKDF-SHA-512`.
pub fn derive_cascade_keys_from_ikm(
    ikm: &[u8],
    salt: &[u8],
    info_prefix: &[u8],
) -> Result<CascadeKeyPair, VaultError> {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut info = Vec::with_capacity(info_prefix.len() + 16);
    info.extend_from_slice(info_prefix);
    info.extend_from_slice(b":cascade-v1");

    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| VaultError::CryptoError)?;

    let mut key_inner = Zeroizing::new([0u8; 32]);
    let mut key_outer = Zeroizing::new([0u8; 32]);
    key_inner.copy_from_slice(&okm[..32]);
    key_outer.copy_from_slice(&okm[32..]);

    Ok((key_inner, key_outer))
}

/// Encrypt plaintext through cascaded `AES-256-GCM-SIV` -> `XChaCha20-Poly1305` with fresh OS CSPRNG nonces.
pub fn cascade_encrypt(
    key_inner: &[u8; 32],
    key_outer: &[u8; 32],
    plaintext: &[u8],
    aad_inner: &[u8],
    aad_outer: &[u8],
) -> Result<CascadeCiphertext, VaultError> {
    let mut nonce_inner = [0u8; NONCE_INNER_LEN];
    let mut nonce_outer = [0u8; NONCE_OUTER_LEN];
    getrandom::fill(&mut nonce_inner).map_err(|_| VaultError::CryptoError)?;
    getrandom::fill(&mut nonce_outer).map_err(|_| VaultError::CryptoError)?;

    let inner_cipher = Aes256GcmSiv::new(&AesKey::<Aes256GcmSiv>::from(*key_inner));
    let inner_ct = Zeroizing::new(
        inner_cipher
            .encrypt(
                &AesNonce::from(nonce_inner),
                Payload {
                    msg: plaintext,
                    aad: aad_inner,
                },
            )
            .map_err(|_| VaultError::CryptoError)?,
    );

    let outer_cipher = XChaCha20Poly1305::new(&ChaChaKey::from(*key_outer));
    let outer_ct = outer_cipher
        .encrypt(
            &XNonce::from(nonce_outer),
            Payload {
                msg: inner_ct.as_slice(),
                aad: aad_outer,
            },
        )
        .map_err(|_| VaultError::CryptoError)?;

    Ok((nonce_inner, nonce_outer, outer_ct))
}

/// Verify and decrypt cascaded `XChaCha20-Poly1305` -> `AES-256-GCM-SIV` ciphertext.
pub fn cascade_decrypt(
    key_inner: &[u8; 32],
    key_outer: &[u8; 32],
    nonce_inner: &[u8; NONCE_INNER_LEN],
    nonce_outer: &[u8; NONCE_OUTER_LEN],
    ciphertext: &[u8],
    aad_inner: &[u8],
    aad_outer: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if ciphertext.len() < MIN_CASCADE_CIPHERTEXT_LEN {
        return Err(VaultError::CryptoError);
    }

    let outer_cipher = XChaCha20Poly1305::new(&ChaChaKey::from(*key_outer));
    let inner_ct = Zeroizing::new(
        outer_cipher
            .decrypt(
                &XNonce::from(*nonce_outer),
                Payload {
                    msg: ciphertext,
                    aad: aad_outer,
                },
            )
            .map_err(|_| VaultError::CryptoError)?,
    );

    let inner_cipher = Aes256GcmSiv::new(&AesKey::<Aes256GcmSiv>::from(*key_inner));
    let plaintext = inner_cipher
        .decrypt(
            &AesNonce::from(*nonce_inner),
            Payload {
                msg: inner_ct.as_slice(),
                aad: aad_inner,
            },
        )
        .map_err(|_| VaultError::CryptoError)?;

    Ok(Zeroizing::new(plaintext))
}

/// Apply length-prefixed bucketed zero padding `[u32_be(len) || plaintext || 0x00...]`.
/// Bucket sizes reduce vault-size side-channel leakage across siblings and nested layers.
pub fn pad_payload(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let payload_len = u32::try_from(plaintext.len())
        .map_err(|_| VaultError::InvalidInput("Vault payload exceeds 4 GiB".to_string()))?;
    let raw_len = plaintext
        .len()
        .checked_add(4)
        .ok_or_else(|| VaultError::InvalidInput("Payload length overflow".to_string()))?;

    let target_len = if raw_len <= MIN_BUCKET_LEN {
        MIN_BUCKET_LEN
    } else if raw_len <= LINEAR_BUCKET_MAX {
        raw_len.div_ceil(LINEAR_BUCKET_STEP) * LINEAR_BUCKET_STEP
    } else if let Some(pow2) = raw_len.checked_next_power_of_two() {
        pow2
    } else {
        raw_len
            .checked_next_multiple_of(LINEAR_BUCKET_MAX)
            .ok_or_else(|| VaultError::InvalidInput("Padded length overflow".to_string()))?
    };

    let mut out = Zeroizing::new(vec![0u8; target_len]);
    out[..4].copy_from_slice(&payload_len.to_be_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(out)
}

/// Validate and strip length-prefixed bucketed zero padding.
pub fn unpad_payload(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if padded.len() < 4 {
        return Err(VaultError::UnlockFailed);
    }

    let len_arr: [u8; 4] = padded[..4]
        .try_into()
        .map_err(|_| VaultError::UnlockFailed)?;
    let len = usize::try_from(u32::from_be_bytes(len_arr)).map_err(|_| VaultError::UnlockFailed)?;
    let end = 4usize.checked_add(len).ok_or(VaultError::UnlockFailed)?;
    if end > padded.len() {
        return Err(VaultError::UnlockFailed);
    }

    if padded[end..].iter().any(|&b| b != 0) {
        return Err(VaultError::UnlockFailed);
    }

    Ok(Zeroizing::new(padded[4..end].to_vec()))
}
