use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use ml_kem::kem::{Kem, KeyExport};
use ml_kem::ml_kem_1024::{DecapsulationKey, EncapsulationKey};
use ml_kem::{MlKem1024, Seed};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::cascade::AadBuilder;
use crate::error::VaultError;

pub const DEVICE_TRUST_VERSION: u8 = 1;
const ED25519_PUB_LEN: usize = 32;
const X25519_PUB_LEN: usize = 32;
pub(crate) const MLKEM1024_EK_LEN: usize = 1568;
const MAX_CLOCK_SKEW_SECS: i64 = 300;

type RawDevicePubKeys = ([u8; ED25519_PUB_LEN], [u8; MLKEM1024_EK_LEN], [u8; X25519_PUB_LEN]);

/// Full secret + public cryptographic identity of a client device (Web or Mobile).
/// Secret material is redacted in `Debug` output.
#[derive(Clone)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub(crate) signing_key: SigningKey,
    pub(crate) verifying_key: VerifyingKey,
    pub(crate) mlkem_dk: DecapsulationKey,
    pub(crate) mlkem_ek: EncapsulationKey,
    pub(crate) x25519_secret: X25519StaticSecret,
    pub(crate) x25519_public: X25519PublicKey,
    pub created_at: i64,
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.device_id)
            .field("created_at", &self.created_at)
            .field("private_material", &"[REDACTED]")
            .finish()
    }
}

/// Shareable public keys of a device with self-authenticating `device_id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DevicePublicIdentity {
    pub device_id: String,
    pub ed25519_pub_b64: String,
    pub mlkem_ek_b64: String,
    pub x25519_pub_b64: String,
    pub created_at: i64,
}

/// Signed attestation from an existing trusted device endorsing a new device for `user_id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceTrustCert {
    pub version: u8,
    pub user_id: String,
    pub issuer_device_id: String,
    pub subject: DevicePublicIdentity,
    pub issued_at: i64,
    pub expires_at: i64,
    pub signature_b64: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredDeviceIdentity {
    version: u8,
    #[zeroize(skip)]
    device_id: String,
    ed25519_seed_b64: String,
    mlkem_seed_b64: String,
    x25519_secret_b64: String,
    #[zeroize(skip)]
    created_at: i64,
}

impl DeviceIdentity {
    /// Generate a fresh device identity (`Ed25519` + `ML-KEM-1024` + `X25519`) from OS CSPRNG.
    pub fn generate() -> Self {
        let mut rng = UnwrapErr(SysRng);
        let signing_key = SigningKey::generate(&mut rng);
        let verifying_key = signing_key.verifying_key();
        let (mlkem_dk, mlkem_ek) = MlKem1024::generate_keypair();
        let x25519_secret = X25519StaticSecret::random();
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        let device_id = derive_device_id(
            verifying_key.as_bytes(),
            mlkem_ek.to_bytes().as_slice(),
            x25519_public.as_bytes(),
        );

        Self {
            device_id,
            signing_key,
            verifying_key,
            mlkem_dk,
            mlkem_ek,
            x25519_secret,
            x25519_public,
            created_at: Utc::now().timestamp(),
        }
    }

    pub fn public_identity(&self) -> DevicePublicIdentity {
        DevicePublicIdentity {
            device_id: self.device_id.clone(),
            ed25519_pub_b64: BASE64.encode(self.verifying_key.as_bytes()),
            mlkem_ek_b64: BASE64.encode(self.mlkem_ek.to_bytes().as_slice()),
            x25519_pub_b64: BASE64.encode(self.x25519_public.as_bytes()),
            created_at: self.created_at,
        }
    }

    /// Export device secret keys for protected local storage (Keystore/Secure Enclave/WebCrypto wrapper).
    pub fn export_secret_json(&self) -> Result<Zeroizing<String>, VaultError> {
        let mlkem_seed = self.mlkem_dk.to_seed().ok_or(VaultError::CryptoError)?;
        let mlkem_seed_bytes = Zeroizing::new(mlkem_seed.as_slice().to_vec());
        let ed_seed = Zeroizing::new(self.signing_key.to_bytes());
        let x_sec = Zeroizing::new(self.x25519_secret.to_bytes());

        let record = StoredDeviceIdentity {
            version: DEVICE_TRUST_VERSION,
            device_id: self.device_id.clone(),
            ed25519_seed_b64: BASE64.encode(ed_seed.as_slice()),
            mlkem_seed_b64: BASE64.encode(mlkem_seed_bytes.as_slice()),
            x25519_secret_b64: BASE64.encode(x_sec.as_slice()),
            created_at: self.created_at,
        };

        let json = serde_json::to_string(&record)
            .map_err(|e| VaultError::InvalidInput(format!("Identity serialize failed: {e}")))?;
        Ok(Zeroizing::new(json))
    }

    /// Restore device identity from JSON, strictly verifying `device_id` matches the derived public keys.
    pub fn import_secret_json(raw: &str) -> Result<Self, VaultError> {
        let record: StoredDeviceIdentity = serde_json::from_str(raw)
            .map_err(|_| VaultError::InvalidInput("Invalid device identity JSON".to_string()))?;
        if record.version != DEVICE_TRUST_VERSION {
            return Err(VaultError::InvalidInput(
                "Unsupported device identity version".to_string(),
            ));
        }

        let ed_seed_vec = Zeroizing::new(
            BASE64
                .decode(&record.ed25519_seed_b64)
                .map_err(|_| VaultError::InvalidInput("Invalid Ed25519 seed".to_string()))?,
        );
        let ed_seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            ed_seed_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::InvalidInput("Invalid Ed25519 seed length".to_string()))?,
        );
        let signing_key = SigningKey::from_bytes(&ed_seed);
        let verifying_key = signing_key.verifying_key();

        let mlkem_seed_vec = Zeroizing::new(
            BASE64
                .decode(&record.mlkem_seed_b64)
                .map_err(|_| VaultError::InvalidInput("Invalid ML-KEM seed".to_string()))?,
        );
        let mlkem_seed_arr: Zeroizing<[u8; 64]> = Zeroizing::new(
            mlkem_seed_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::InvalidInput("Invalid ML-KEM seed length".to_string()))?,
        );
        let mlkem_dk = DecapsulationKey::from_seed(Seed::from(*mlkem_seed_arr));
        let mlkem_ek = mlkem_dk.encapsulation_key().clone();

        let x_sec_vec = Zeroizing::new(
            BASE64
                .decode(&record.x25519_secret_b64)
                .map_err(|_| VaultError::InvalidInput("Invalid X25519 secret".to_string()))?,
        );
        let x_sec_arr: Zeroizing<[u8; 32]> = Zeroizing::new(
            x_sec_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::InvalidInput("Invalid X25519 secret length".to_string()))?,
        );
        let x25519_secret = X25519StaticSecret::from(*x_sec_arr);
        let x25519_public = X25519PublicKey::from(&x25519_secret);

        let expected_id = derive_device_id(
            verifying_key.as_bytes(),
            mlkem_ek.to_bytes().as_slice(),
            x25519_public.as_bytes(),
        );
        if expected_id != record.device_id {
            return Err(VaultError::InvalidInput(
                "Device ID does not match restored keys".to_string(),
            ));
        }

        Ok(Self {
            device_id: expected_id,
            signing_key,
            verifying_key,
            mlkem_dk,
            mlkem_ek,
            x25519_secret,
            x25519_public,
            created_at: record.created_at,
        })
    }

    /// Issue a signed `DeviceTrustCert` endorsing `subject` under `user_id`.
    pub fn issue_trust_cert(
        &self,
        user_id: &str,
        subject: &DevicePublicIdentity,
        now_ts: i64,
        ttl_secs: i64,
    ) -> Result<DeviceTrustCert, VaultError> {
        if user_id.trim().is_empty() || ttl_secs <= 0 {
            return Err(VaultError::InvalidInput(
                "Invalid user_id or ttl_secs for trust cert".to_string(),
            ));
        }
        subject.verify_self_consistency()?;

        let expires_at = now_ts
            .checked_add(ttl_secs)
            .ok_or_else(|| VaultError::InvalidInput("Timestamp overflow".to_string()))?;

        let canonical =
            build_trust_cert_message(DEVICE_TRUST_VERSION, user_id, &self.device_id, subject, now_ts, expires_at)?;
        let signature = self.signing_key.sign(&canonical);

        Ok(DeviceTrustCert {
            version: DEVICE_TRUST_VERSION,
            user_id: user_id.to_string(),
            issuer_device_id: self.device_id.clone(),
            subject: subject.clone(),
            issued_at: now_ts,
            expires_at,
            signature_b64: BASE64.encode(signature.to_bytes()),
        })
    }
}

impl DevicePublicIdentity {
    /// Verify that all public keys decode with exact sizes and hash to `self.device_id`.
    pub fn verify_self_consistency(&self) -> Result<(), VaultError> {
        let (ed_bytes, ek_bytes, x_bytes) = self.decode_raw_keys()?;
        if x_bytes.iter().all(|&b| b == 0) {
            return Err(VaultError::TrustCertInvalid);
        }
        let expected_id = derive_device_id(&ed_bytes, &ek_bytes, &x_bytes);
        if expected_id != self.device_id {
            return Err(VaultError::TrustCertInvalid);
        }
        let _ = VerifyingKey::from_bytes(&ed_bytes).map_err(|_| VaultError::TrustCertInvalid)?;
        let _ = EncapsulationKey::new(&ek_bytes.into()).map_err(|_| VaultError::TrustCertInvalid)?;
        Ok(())
    }

    /// Compute Short Authentication String (`"NNN-NNN / XXXXXXXX"`) for out-of-band QR/human pairing checks.
    pub fn sas_code(&self, user_id: &str) -> Result<String, VaultError> {
        if user_id.trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "user_id must not be empty".to_string(),
            ));
        }
        self.verify_self_consistency()?;
        let (ed_bytes, ek_bytes, x_bytes) = self.decode_raw_keys()?;

        let mut msg = AadBuilder::new();
        msg.push_str("crypt-app:sas:v1")?;
        msg.push_str(user_id)?;
        msg.push_str(&self.device_id)?;
        msg.push_bytes(&ed_bytes)?;
        msg.push_bytes(&ek_bytes)?;
        msg.push_bytes(&x_bytes)?;

        let digest = Sha256::digest(msg.finish());
        let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
        let part1 = num / 1000;
        let part2 = num % 1000;

        Ok(format!(
            "{part1:03}-{part2:03} / {:02X}{:02X}{:02X}{:02X}",
            digest[4], digest[5], digest[6], digest[7]
        ))
    }

    pub(crate) fn verifying_key(&self) -> Result<VerifyingKey, VaultError> {
        let (ed_bytes, _, _) = self.decode_raw_keys()?;
        VerifyingKey::from_bytes(&ed_bytes).map_err(|_| VaultError::TrustCertInvalid)
    }

    pub(crate) fn encapsulation_key(&self) -> Result<EncapsulationKey, VaultError> {
        let (_, ek_bytes, _) = self.decode_raw_keys()?;
        EncapsulationKey::new(&ek_bytes.into()).map_err(|_| VaultError::TrustCertInvalid)
    }

    pub(crate) fn x25519_public_key(&self) -> Result<X25519PublicKey, VaultError> {
        let (_, _, x_bytes) = self.decode_raw_keys()?;
        Ok(X25519PublicKey::from(x_bytes))
    }

    fn decode_raw_keys(&self) -> Result<RawDevicePubKeys, VaultError> {
        let ed_vec = BASE64
            .decode(&self.ed25519_pub_b64)
            .map_err(|_| VaultError::TrustCertInvalid)?;
        let ed_bytes: [u8; ED25519_PUB_LEN] = ed_vec
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::TrustCertInvalid)?;

        let ek_vec = BASE64
            .decode(&self.mlkem_ek_b64)
            .map_err(|_| VaultError::TrustCertInvalid)?;
        let ek_bytes: [u8; MLKEM1024_EK_LEN] = ek_vec
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::TrustCertInvalid)?;

        let x_vec = BASE64
            .decode(&self.x25519_pub_b64)
            .map_err(|_| VaultError::TrustCertInvalid)?;
        let x_bytes: [u8; X25519_PUB_LEN] = x_vec
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::TrustCertInvalid)?;

        Ok((ed_bytes, ek_bytes, x_bytes))
    }
}

/// Strictly verify a `DeviceTrustCert` against the issuer's public identity and expected user.
pub fn verify_trust_cert(
    cert: &DeviceTrustCert,
    issuer: &DevicePublicIdentity,
    expected_user_id: &str,
    now_ts: i64,
) -> Result<(), VaultError> {
    if cert.version != DEVICE_TRUST_VERSION
        || cert.user_id != expected_user_id
        || cert.issuer_device_id != issuer.device_id
        || cert.expires_at < cert.issued_at
        || now_ts > cert.expires_at
        || now_ts.saturating_add(MAX_CLOCK_SKEW_SECS) < cert.issued_at
    {
        return Err(VaultError::TrustCertInvalid);
    }

    issuer.verify_self_consistency()?;
    cert.subject.verify_self_consistency()?;

    let sig_vec = BASE64
        .decode(&cert.signature_b64)
        .map_err(|_| VaultError::TrustCertInvalid)?;
    let sig_arr: [u8; 64] = sig_vec
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::TrustCertInvalid)?;
    let signature = Signature::from_bytes(&sig_arr);

    let canonical = build_trust_cert_message(
        cert.version,
        &cert.user_id,
        &cert.issuer_device_id,
        &cert.subject,
        cert.issued_at,
        cert.expires_at,
    )?;

    let vk = issuer.verifying_key()?;
    vk.verify_strict(&canonical, &signature)
        .map_err(|_| VaultError::TrustCertInvalid)
}

/// Sign a single-use server authentication challenge with a device's `Ed25519` private key.
pub fn sign_device_auth_challenge(
    identity: &DeviceIdentity,
    user_id: &str,
    challenge_id: &str,
    nonce_b64: &str,
    expires_at: i64,
) -> Result<String, VaultError> {
    if user_id.trim().is_empty() || challenge_id.trim().is_empty() || nonce_b64.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "Challenge signing fields must not be empty".to_string(),
        ));
    }
    let msg = build_auth_challenge_message(
        user_id,
        &identity.device_id,
        challenge_id,
        nonce_b64,
        expires_at,
    )?;
    let sig = identity.signing_key.sign(&msg);
    Ok(BASE64.encode(sig.to_bytes()))
}

/// Strictly verify a device's `Ed25519` Proof-of-Possession challenge signature.
pub fn verify_device_auth_challenge(
    public_id: &DevicePublicIdentity,
    user_id: &str,
    challenge_id: &str,
    nonce_b64: &str,
    expires_at: i64,
    signature_b64: &str,
) -> Result<(), VaultError> {
    if user_id.trim().is_empty() || challenge_id.trim().is_empty() || nonce_b64.trim().is_empty() {
        return Err(VaultError::TrustCertInvalid);
    }
    public_id.verify_self_consistency()?;

    let sig_vec = BASE64
        .decode(signature_b64)
        .map_err(|_| VaultError::TrustCertInvalid)?;
    let sig_arr: [u8; 64] = sig_vec
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::TrustCertInvalid)?;
    let signature = Signature::from_bytes(&sig_arr);

    let msg = build_auth_challenge_message(
        user_id,
        &public_id.device_id,
        challenge_id,
        nonce_b64,
        expires_at,
    )?;

    let vk = public_id.verifying_key()?;
    vk.verify_strict(&msg, &signature)
        .map_err(|_| VaultError::TrustCertInvalid)
}

fn build_auth_challenge_message(
    user_id: &str,
    device_id: &str,
    challenge_id: &str,
    nonce_b64: &str,
    expires_at: i64,
) -> Result<Vec<u8>, VaultError> {
    let mut buf = AadBuilder::new();
    buf.push_str("crypt-app:device-auth-challenge:v1")?;
    buf.push_str(user_id)?;
    buf.push_str(device_id)?;
    buf.push_str(challenge_id)?;
    buf.push_str(nonce_b64)?;
    buf.push_u64(u64::try_from(expires_at).map_err(|_| VaultError::TrustCertInvalid)?);
    Ok(buf.finish())
}

fn derive_device_id(ed25519_pub: &[u8], mlkem_ek: &[u8], x25519_pub: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"crypt-app:device-id:v1");
    hasher.update((ed25519_pub.len() as u32).to_be_bytes());
    hasher.update(ed25519_pub);
    hasher.update((mlkem_ek.len() as u32).to_be_bytes());
    hasher.update(mlkem_ek);
    hasher.update((x25519_pub.len() as u32).to_be_bytes());
    hasher.update(x25519_pub);
    let digest = hasher.finalize();

    let mut hex = String::with_capacity(4 + 32);
    hex.push_str("dev-");
    for b in &digest[..16] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn build_trust_cert_message(
    version: u8,
    user_id: &str,
    issuer_device_id: &str,
    subject: &DevicePublicIdentity,
    issued_at: i64,
    expires_at: i64,
) -> Result<Vec<u8>, VaultError> {
    let mut buf = AadBuilder::new();
    buf.push_str("crypt-app:device-trust-cert:v1")?;
    buf.push_u8(version);
    buf.push_str(user_id)?;
    buf.push_str(issuer_device_id)?;
    buf.push_str(&subject.device_id)?;
    buf.push_str(&subject.ed25519_pub_b64)?;
    buf.push_str(&subject.mlkem_ek_b64)?;
    buf.push_str(&subject.x25519_pub_b64)?;
    buf.push_u64(u64::try_from(subject.created_at).map_err(|_| VaultError::TrustCertInvalid)?);
    buf.push_u64(u64::try_from(issued_at).map_err(|_| VaultError::TrustCertInvalid)?);
    buf.push_u64(u64::try_from(expires_at).map_err(|_| VaultError::TrustCertInvalid)?);
    Ok(buf.finish())
}
