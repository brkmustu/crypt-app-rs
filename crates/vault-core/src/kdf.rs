use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;

pub const PROD_MIN_M_COST_KIB: u32 = 19_456;
pub const PROD_MAX_M_COST_KIB: u32 = 262_144;
pub const PROD_MIN_T_COST: u32 = 2;
pub const PROD_MAX_T_COST: u32 = 16;
pub const PROD_MIN_P_COST: u32 = 1;
pub const PROD_MAX_P_COST: u32 = 8;
pub const PROD_MAX_WORK_PRODUCT: u64 = 524_288;

/// Argon2id parameters stored per Password `KeySlot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Desktop / Web standard profile (64 MiB, 3 iterations, 1 lane).
    pub const fn standard() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }

    /// Mobile memory-conscious profile (32 MiB, 3 iterations, 1 lane).
    pub const fn mobile() -> Self {
        Self {
            m_cost_kib: 32_768,
            t_cost: 3,
            p_cost: 1,
        }
    }

    /// Lightweight profile for fast unit/integration tests.
    #[cfg(test)]
    pub const fn test_fast() -> Self {
        Self {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// Validate strict OWASP/production Argon2id parameter bounds regardless of build profile.
    pub fn validate_production_bounds(&self) -> Result<(), VaultError> {
        if !(PROD_MIN_M_COST_KIB..=PROD_MAX_M_COST_KIB).contains(&self.m_cost_kib) {
            return Err(VaultError::InvalidKdfParams(format!(
                "m_cost_kib must be in {PROD_MIN_M_COST_KIB}..={PROD_MAX_M_COST_KIB}"
            )));
        }
        if !(PROD_MIN_T_COST..=PROD_MAX_T_COST).contains(&self.t_cost) {
            return Err(VaultError::InvalidKdfParams(format!(
                "t_cost must be in {PROD_MIN_T_COST}..={PROD_MAX_T_COST}"
            )));
        }
        if !(PROD_MIN_P_COST..=PROD_MAX_P_COST).contains(&self.p_cost) {
            return Err(VaultError::InvalidKdfParams(format!(
                "p_cost must be in {PROD_MIN_P_COST}..={PROD_MAX_P_COST}"
            )));
        }
        let work_product = u64::from(self.m_cost_kib).saturating_mul(u64::from(self.t_cost));
        if work_product > PROD_MAX_WORK_PRODUCT {
            return Err(VaultError::InvalidKdfParams(format!(
                "m_cost_kib * t_cost must not exceed {PROD_MAX_WORK_PRODUCT}"
            )));
        }
        Ok(())
    }

    /// Validate Argon2id bounds (uses production bounds in non-test builds).
    pub fn validate(&self) -> Result<(), VaultError> {
        #[cfg(not(test))]
        {
            self.validate_production_bounds()
        }
        #[cfg(test)]
        {
            if !(64..=PROD_MAX_M_COST_KIB).contains(&self.m_cost_kib) {
                return Err(VaultError::InvalidKdfParams(format!(
                    "m_cost_kib must be in 64..={PROD_MAX_M_COST_KIB}"
                )));
            }
            if !(1..=PROD_MAX_T_COST).contains(&self.t_cost) {
                return Err(VaultError::InvalidKdfParams(format!(
                    "t_cost must be in 1..={PROD_MAX_T_COST}"
                )));
            }
            if !(PROD_MIN_P_COST..=PROD_MAX_P_COST).contains(&self.p_cost) {
                return Err(VaultError::InvalidKdfParams(format!(
                    "p_cost must be in {PROD_MIN_P_COST}..={PROD_MAX_P_COST}"
                )));
            }
            Ok(())
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::standard()
    }
}

/// Derive a 256-bit Key Encryption Key (KEK) from a vault password using Argon2id v0x13.
pub fn derive_kek_from_password(
    password: &str,
    salt: &[u8; 32],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if password.is_empty() || password.len() > 4096 {
        return Err(VaultError::InvalidInput(
            "Vault password must be 1..=4096 bytes".to_string(),
        ));
    }
    params.validate()?;

    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| VaultError::InvalidKdfParams(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut kek = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *kek)
        .map_err(|_| VaultError::CryptoError)?;

    Ok(kek)
}

/// Optional high-entropy 256-bit recovery key stored offline by the user.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey {
    bytes: [u8; 32],
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryKey")
            .field("hint", &self.key_hint())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl RecoveryKey {
    /// Generate a fresh 256-bit recovery key from OS CSPRNG.
    pub fn generate() -> Result<Self, VaultError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bytes).map_err(|_| VaultError::CryptoError)?;
        Ok(Self { bytes: *bytes })
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Format as grouped uppercase hex (`XXXX-XXXX-...`, 16 groups of 4 chars).
    pub fn to_display_string(&self) -> Zeroizing<String> {
        let mut hex = String::with_capacity(64 + 15);
        for (idx, byte) in self.bytes.iter().enumerate() {
            if idx > 0 && idx % 2 == 0 {
                hex.push('-');
            }
            use std::fmt::Write;
            let _ = write!(&mut hex, "{byte:02X}");
        }
        Zeroizing::new(hex)
    }

    /// Parse a grouped or ungrouped hex recovery key (ignoring `-` and whitespace).
    pub fn from_display_string(input: &str) -> Result<Self, VaultError> {
        if input.len() > 256 {
            return Err(VaultError::InvalidInput(
                "Recovery key input exceeds maximum length".to_string(),
            ));
        }
        let mut nibbles = Zeroizing::new(Vec::with_capacity(64));
        for b in input.bytes() {
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            if nibbles.len() >= 64 {
                return Err(VaultError::InvalidInput(
                    "Recovery key must contain exactly 64 hex digits".to_string(),
                ));
            }
            let val = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => {
                    return Err(VaultError::InvalidInput(
                        "Invalid character in recovery key".to_string(),
                    ));
                }
            };
            nibbles.push(val);
        }

        if nibbles.len() != 64 {
            return Err(VaultError::InvalidInput(
                "Recovery key must contain exactly 64 hex digits".to_string(),
            ));
        }

        let mut bytes = Zeroizing::new([0u8; 32]);
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
        }

        Ok(Self { bytes: *bytes })
    }

    /// Non-secret 8-character identifier derived via domain-separated SHA-256.
    pub fn key_hint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"crypt-app:recovery-hint:v1");
        hasher.update(self.bytes);
        let digest = hasher.finalize();
        format!(
            "{:02X}{:02X}{:02X}{:02X}",
            digest[0], digest[1], digest[2], digest[3]
        )
    }
}

/// Derive a 256-bit KEK from a 256-bit `RecoveryKey` via `HKDF-SHA-512`.
pub fn derive_kek_from_recovery_key(
    key: &RecoveryKey,
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let hk = Hkdf::<Sha512>::new(Some(salt), key.as_bytes());
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(b"crypt-app:vault-recovery-kek:v1", &mut *kek)
        .map_err(|_| VaultError::CryptoError)?;
    Ok(kek)
}
