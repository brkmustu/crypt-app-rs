use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::cascade::{
    AadBuilder, CascadeKeyPair, MIN_CASCADE_CIPHERTEXT_LEN, NONCE_INNER_LEN, NONCE_OUTER_LEN,
    cascade_decrypt, cascade_encrypt, derive_cascade_keys_from_ikm,
};
use crate::error::VaultError;

pub const FILE_CHUNK_CRYPTO_SUITE: &str =
    "FILECHUNK-V1-HKDFSHA512-AES256GCMSIV-XCHACHA20POLY1305";
pub const DEFAULT_CHUNK_SIZE: usize = 256 * 1024;
pub const MAX_CHUNK_SIZE: usize = 4 * 1024 * 1024;
pub const MAX_IN_MEMORY_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkRef {
    pub index: u32,
    pub blob_id: String,
    pub ciphertext_sha256: String,
    pub ciphertext_len: u64,
}

/// Encrypted file manifest stored inside a `VaultPayload` (never in plaintext outside the vault).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct EncryptedFileManifest {
    #[zeroize(skip)]
    pub file_id: String,
    #[zeroize(skip)]
    pub filename: String,
    #[zeroize(skip)]
    pub mime_type: String,
    #[zeroize(skip)]
    pub total_plaintext_bytes: u64,
    #[zeroize(skip)]
    pub chunk_size: u32,
    #[zeroize(skip)]
    pub chunk_count: u32,
    pub file_key_b64: String,
    #[zeroize(skip)]
    pub plaintext_sha256: String,
    #[zeroize(skip)]
    pub chunks: Vec<ChunkRef>,
}

impl fmt::Debug for EncryptedFileManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileManifest")
            .field("file_id", &self.file_id)
            .field("filename", &self.filename)
            .field("mime_type", &self.mime_type)
            .field("total_plaintext_bytes", &self.total_plaintext_bytes)
            .field("chunk_size", &self.chunk_size)
            .field("chunk_count", &self.chunk_count)
            .field("file_key", &"[REDACTED]")
            .field("plaintext_sha256", &self.plaintext_sha256)
            .field("chunks_len", &self.chunks.len())
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedFileChunk {
    pub file_id: String,
    pub index: u32,
    pub is_final: bool,
    pub nonce_inner_b64: String,
    pub nonce_outer_b64: String,
    pub ciphertext_b64: String,
}

/// Split `data` into authenticated encrypted chunks bound to `vault_id`.
/// Empty (`0`-byte) files produce a single `is_final = true` chunk at `index = 0`.
pub fn encrypt_file_chunks(
    vault_id: &str,
    filename: &str,
    mime_type: &str,
    data: &[u8],
    chunk_size: usize,
) -> Result<(EncryptedFileManifest, Vec<EncryptedFileChunk>), VaultError> {
    if vault_id.trim().is_empty() || filename.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "vault_id and filename must not be empty".to_string(),
        ));
    }
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(VaultError::InvalidInput(format!(
            "chunk_size must be in 1..={MAX_CHUNK_SIZE}"
        )));
    }

    let file_id = Uuid::new_v4().to_string();
    let mut file_key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *file_key).map_err(|_| VaultError::CryptoError)?;

    let plaintext_sha256 = sha256_hex(data);
    let total_plaintext_bytes = u64::try_from(data.len())
        .map_err(|_| VaultError::InvalidInput("File size overflow".to_string()))?;
    let chunk_size_u32 = u32::try_from(chunk_size)
        .map_err(|_| VaultError::InvalidInput("chunk_size overflow".to_string()))?;

    let slices: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(chunk_size).collect()
    };

    let chunk_count = u32::try_from(slices.len())
        .map_err(|_| VaultError::InvalidInput("Too many file chunks".to_string()))?;

    let mut chunk_refs = Vec::with_capacity(slices.len());
    let mut encrypted_chunks = Vec::with_capacity(slices.len());

    for (idx_usize, slice) in slices.into_iter().enumerate() {
        let index = u32::try_from(idx_usize)
            .map_err(|_| VaultError::InvalidInput("Chunk index overflow".to_string()))?;
        let is_final = index == chunk_count - 1;

        let (key_inner, key_outer) = derive_chunk_keys(&file_key, &file_id, index, is_final)?;
        let aad_inner = build_chunk_aad(0x01, vault_id, &file_id, index, chunk_count, is_final)?;
        let aad_outer = build_chunk_aad(0x02, vault_id, &file_id, index, chunk_count, is_final)?;

        let (nonce_inner, nonce_outer, ciphertext) =
            cascade_encrypt(&key_inner, &key_outer, slice, &aad_inner, &aad_outer)?;

        let ciphertext_sha256 = sha256_hex(&ciphertext);
        let ciphertext_len = u64::try_from(ciphertext.len())
            .map_err(|_| VaultError::InvalidInput("Ciphertext length overflow".to_string()))?;

        chunk_refs.push(ChunkRef {
            index,
            blob_id: ciphertext_sha256.clone(),
            ciphertext_sha256,
            ciphertext_len,
        });

        encrypted_chunks.push(EncryptedFileChunk {
            file_id: file_id.clone(),
            index,
            is_final,
            nonce_inner_b64: BASE64.encode(nonce_inner),
            nonce_outer_b64: BASE64.encode(nonce_outer),
            ciphertext_b64: BASE64.encode(ciphertext),
        });
    }

    let manifest = EncryptedFileManifest {
        file_id,
        filename: filename.to_string(),
        mime_type: mime_type.to_string(),
        total_plaintext_bytes,
        chunk_size: chunk_size_u32,
        chunk_count,
        file_key_b64: BASE64.encode(file_key.as_slice()),
        plaintext_sha256,
        chunks: chunk_refs,
    };

    Ok((manifest, encrypted_chunks))
}

/// Verify chunk completeness, sequence, hashes, `is_final` flag, and decrypt full file plaintext.
pub fn decrypt_file_chunks(
    vault_id: &str,
    manifest: &EncryptedFileManifest,
    chunks: &[EncryptedFileChunk],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if vault_id.trim().is_empty()
        || manifest.chunk_count == 0
        || manifest.chunk_size == 0
        || manifest.chunk_size as usize > MAX_CHUNK_SIZE
        || manifest.total_plaintext_bytes > MAX_IN_MEMORY_FILE_BYTES
        || manifest.total_plaintext_bytes
            > u64::from(manifest.chunk_count).saturating_mul(u64::from(manifest.chunk_size))
        || manifest.chunks.len() != manifest.chunk_count as usize
        || chunks.len() != manifest.chunk_count as usize
    {
        return Err(VaultError::FileDecryptFailed);
    }

    let min_ct = u64::try_from(MIN_CASCADE_CIPHERTEXT_LEN).unwrap_or(32);
    let max_ct = u64::try_from(MAX_CHUNK_SIZE + MIN_CASCADE_CIPHERTEXT_LEN)
        .map_err(|_| VaultError::FileDecryptFailed)?;
    let mut declared_plaintext_sum = 0u64;
    for (idx_u32, (chunk_ref, chunk)) in manifest.chunks.iter().zip(chunks.iter()).enumerate() {
        let idx = u32::try_from(idx_u32).map_err(|_| VaultError::FileDecryptFailed)?;
        let expected_final = idx == manifest.chunk_count - 1;
        if chunk_ref.index != idx
            || chunk.index != idx
            || chunk.file_id != manifest.file_id
            || chunk.is_final != expected_final
            || chunk_ref.ciphertext_len < min_ct
            || chunk_ref.ciphertext_len > max_ct
        {
            return Err(VaultError::FileDecryptFailed);
        }
        let expected_b64_len = (chunk_ref.ciphertext_len as usize)
            .div_ceil(3)
            .saturating_mul(4);
        if chunk.ciphertext_b64.len() != expected_b64_len {
            return Err(VaultError::FileDecryptFailed);
        }
        declared_plaintext_sum = declared_plaintext_sum
            .checked_add(chunk_ref.ciphertext_len - min_ct)
            .ok_or(VaultError::FileDecryptFailed)?;
    }
    if declared_plaintext_sum != manifest.total_plaintext_bytes {
        return Err(VaultError::FileDecryptFailed);
    }

    let key_vec = Zeroizing::new(
        BASE64
            .decode(&manifest.file_key_b64)
            .map_err(|_| VaultError::FileDecryptFailed)?,
    );
    let file_key: Zeroizing<[u8; 32]> = Zeroizing::new(
        key_vec
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::FileDecryptFailed)?,
    );

    let expected_cap = usize::try_from(manifest.total_plaintext_bytes)
        .map_err(|_| VaultError::FileDecryptFailed)?;
    let mut output_buf = Vec::new();
    output_buf
        .try_reserve_exact(expected_cap)
        .map_err(|_| VaultError::FileDecryptFailed)?;
    let mut output = Zeroizing::new(output_buf);

    for idx_u32 in 0..manifest.chunk_count {
        let idx = idx_u32 as usize;
        let chunk_ref = &manifest.chunks[idx];
        let chunk = &chunks[idx];

        let ciphertext = BASE64
            .decode(&chunk.ciphertext_b64)
            .map_err(|_| VaultError::FileDecryptFailed)?;
        if u64::try_from(ciphertext.len()).ok() != Some(chunk_ref.ciphertext_len) {
            return Err(VaultError::FileDecryptFailed);
        }
        if sha256_hex(&ciphertext) != chunk_ref.ciphertext_sha256 {
            return Err(VaultError::FileDecryptFailed);
        }

        let nonce_inner: [u8; NONCE_INNER_LEN] = BASE64
            .decode(&chunk.nonce_inner_b64)
            .map_err(|_| VaultError::FileDecryptFailed)?
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::FileDecryptFailed)?;
        let nonce_outer: [u8; NONCE_OUTER_LEN] = BASE64
            .decode(&chunk.nonce_outer_b64)
            .map_err(|_| VaultError::FileDecryptFailed)?
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::FileDecryptFailed)?;

        let (key_inner, key_outer) =
            derive_chunk_keys(&file_key, &manifest.file_id, idx_u32, chunk.is_final)
                .map_err(|_| VaultError::FileDecryptFailed)?;
        let aad_inner = build_chunk_aad(
            0x01,
            vault_id,
            &manifest.file_id,
            idx_u32,
            manifest.chunk_count,
            chunk.is_final,
        )
        .map_err(|_| VaultError::FileDecryptFailed)?;
        let aad_outer = build_chunk_aad(
            0x02,
            vault_id,
            &manifest.file_id,
            idx_u32,
            manifest.chunk_count,
            chunk.is_final,
        )
        .map_err(|_| VaultError::FileDecryptFailed)?;

        let plain_chunk = cascade_decrypt(
            &key_inner,
            &key_outer,
            &nonce_inner,
            &nonce_outer,
            &ciphertext,
            &aad_inner,
            &aad_outer,
        )
        .map_err(|_| VaultError::FileDecryptFailed)?;

        output.extend_from_slice(&plain_chunk);
    }

    if u64::try_from(output.len()).ok() != Some(manifest.total_plaintext_bytes) {
        return Err(VaultError::FileDecryptFailed);
    }
    if sha256_hex(&output) != manifest.plaintext_sha256 {
        return Err(VaultError::FileDecryptFailed);
    }

    Ok(output)
}

fn derive_chunk_keys(
    file_key: &[u8; 32],
    file_id: &str,
    index: u32,
    is_final: bool,
) -> Result<CascadeKeyPair, VaultError> {
    let mut info = Vec::with_capacity(32);
    info.extend_from_slice(b"crypt-app:file-chunk:v1:");
    info.extend_from_slice(&index.to_be_bytes());
    info.push(u8::from(is_final));
    derive_cascade_keys_from_ikm(file_key, file_id.as_bytes(), &info)
}

fn build_chunk_aad(
    layer_tag: u8,
    vault_id: &str,
    file_id: &str,
    index: u32,
    chunk_count: u32,
    is_final: bool,
) -> Result<Vec<u8>, VaultError> {
    let mut aad = AadBuilder::new();
    aad.push_u8(layer_tag);
    aad.push_str(FILE_CHUNK_CRYPTO_SUITE)?;
    aad.push_str(vault_id)?;
    aad.push_str(file_id)?;
    aad.push_u32(index);
    aad.push_u32(chunk_count);
    aad.push_u8(u8::from(is_final));
    Ok(aad.finish())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}
