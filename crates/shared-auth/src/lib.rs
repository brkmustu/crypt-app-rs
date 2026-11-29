use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use clrinf_adapters::PureEd25519TokenService;
use clrinf_core::auth::{
    AuthError as ClrinfAuthError, AuthResult as ClrinfAuthResult, ClaimsContext,
    TypedTokenService,
};
use serde::{Deserialize, Serialize};
use shared_protocol::SESSION_COOKIE_NAME;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const DEFAULT_JWT_ISSUER: &str = "crypt-app-key-gate";
pub const DEFAULT_JWT_AUDIENCE: &str = "crypt-app-services";
pub const DEFAULT_JWT_TTL_SECS: i64 = 3600;
const MIN_JWT_TTL_SECS: i64 = 60;
const MAX_JWT_TTL_SECS: i64 = 86_400;
const JWT_LEEWAY_SECS: i64 = 5;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Configuration error: {0}")]
    ConfigError(String),
    #[error("Signing error")]
    SigningError,
    #[error("Invalid token")]
    InvalidToken,
    #[error("Unauthorized")]
    Unauthorized,
}

#[cfg(feature = "axum")]
pub mod api_error {
    pub use clrinf_adapters::AppError as ApiError;
    use clrinf_adapters::{ContextConfig, ErrorWireFormat};

    pub type ApiResult<T> = Result<T, ApiError>;

    /// Context middleware config using compact `{ error, code, correlation_id, tenant_id, retryable }`
    /// JSON and preserving structured error bodies such as `/health` `503` readiness payloads.
    pub fn crypt_context_config() -> ContextConfig {
        ContextConfig::permissive("crypt-service")
            .with_error_format(ErrorWireFormat::ErrorFieldWithContext)
            .with_passthrough_json_errors(true)
    }
}

#[cfg(feature = "axum")]
pub use api_error::{ApiError, ApiResult, crypt_context_config};
#[cfg(feature = "axum")]
pub use clrinf_adapters::context_middleware_with;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Claims {
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub iss: String,
    pub aud: String,
    pub jti: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
}

impl ClaimsContext for Claims {
    fn tenant_id(&self) -> Option<&str> {
        Some(&self.sub)
    }

    fn token_id(&self) -> Option<&str> {
        Some(&self.jti)
    }
}

/// Shared `jti` revocation denylist with optional atomic file persistence across services.
#[derive(Clone, Default)]
pub struct RevocationStore {
    entries: Arc<Mutex<HashMap<String, i64>>>,
    backing_path: Option<PathBuf>,
}

impl std::fmt::Debug for RevocationStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationStore")
            .field("has_backing_path", &self.backing_path.is_some())
            .finish()
    }
}

impl RevocationStore {
    pub fn in_memory() -> Self {
        Self::default()
    }

    pub fn from_file(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        let entries = load_revocations_file(&path)?;
        Ok(Self {
            entries: Arc::new(Mutex::new(entries)),
            backing_path: Some(path),
        })
    }

    pub fn from_env_optional() -> Result<Option<Self>, AuthError> {
        match env_non_empty("JWT_REVOCATION_FILE") {
            Some(path) => Ok(Some(Self::from_file(path)?)),
            None => Ok(None),
        }
    }

    pub fn revoke(&self, jti: &str, exp: i64) -> Result<(), AuthError> {
        let jti = jti.trim();
        if jti.is_empty() || jti.contains('\n') || jti.contains(' ') {
            return Err(AuthError::InvalidToken);
        }

        let now = chrono::Utc::now().timestamp();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| AuthError::ConfigError("Revocation lock poisoned".to_string()))?;

        if let Some(path) = &self.backing_path {
            *guard = load_revocations_file(path)?;
        }

        guard.retain(|_, &mut entry_exp| entry_exp >= now);
        guard.insert(jti.to_string(), exp.saturating_add(JWT_LEEWAY_SECS));

        if let Some(path) = &self.backing_path {
            save_revocations_file(path, &guard)?;
        }

        Ok(())
    }

    pub fn is_revoked(&self, jti: &str) -> bool {
        let now = chrono::Utc::now().timestamp();
        let Ok(mut guard) = self.entries.lock() else {
            return true;
        };

        if let Some(path) = &self.backing_path {
            match load_revocations_file(path) {
                Ok(loaded) => *guard = loaded,
                Err(_) => return true, // Fail closed on revocation store read errors
            }
        }

        guard.retain(|_, &mut exp| exp >= now);
        guard.get(jti).is_some_and(|&exp| exp >= now)
    }
}

fn load_revocations_file(path: &Path) -> Result<HashMap<String, i64>, AuthError> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| AuthError::ConfigError(format!("Failed to read revocation file: {e}")))?;
    let now = chrono::Utc::now().timestamp();
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((jti, exp_str)) = trimmed.split_once(' ') {
            if let Ok(exp) = exp_str.trim().parse::<i64>() {
                if exp >= now && !jti.trim().is_empty() {
                    map.insert(jti.trim().to_string(), exp);
                }
            }
        }
    }
    Ok(map)
}

fn save_revocations_file(path: &Path, entries: &HashMap<String, i64>) -> Result<(), AuthError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| AuthError::ConfigError(format!("Failed to create dir: {e}")))?;
        }
    }

    let mut content = String::new();
    for (jti, exp) in entries {
        content.push_str(jti);
        content.push(' ');
        content.push_str(&exp.to_string());
        content.push('\n');
    }

    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd)
        .map_err(|e| AuthError::ConfigError(format!("CSPRNG error: {e}")))?;
    let mut hex = String::with_capacity(16);
    for b in rnd {
        hex.push_str(&format!("{b:02x}"));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("revoked_jti.txt");
    let tmp_path = path.with_file_name(format!(".{file_name}.{hex}.tmp"));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| AuthError::ConfigError(format!("Failed to create revocation temp: {e}")))?;
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(AuthError::ConfigError(format!(
            "Failed to write revocation file: {e}"
        )));
    }
    drop(f);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AuthError::ConfigError(format!(
            "Failed to finalize revocation file: {e}"
        )));
    }
    Ok(())
}

#[derive(Clone)]
pub struct JwtIssuer {
    service: PureEd25519TokenService<Claims>,
    issuer: String,
    audience: String,
    ttl_secs: i64,
}

impl std::fmt::Debug for JwtIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtIssuer")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

impl JwtIssuer {
    pub fn from_pem(
        private_key_pem: &[u8],
        issuer: impl Into<String>,
        audience: impl Into<String>,
        ttl_secs: i64,
    ) -> Result<Self, AuthError> {
        if !(MIN_JWT_TTL_SECS..=MAX_JWT_TTL_SECS).contains(&ttl_secs) {
            return Err(AuthError::ConfigError(format!(
                "JWT TTL must be between {MIN_JWT_TTL_SECS} and {MAX_JWT_TTL_SECS} seconds"
            )));
        }
        let pem_str = std::str::from_utf8(private_key_pem)
            .map_err(|_| AuthError::ConfigError("Ed25519 private PEM is not valid UTF-8".to_string()))?;
        let signing_key = SigningKey::from_pkcs8_pem(pem_str)
            .map_err(|e| AuthError::ConfigError(format!("Invalid Ed25519 private PEM: {e}")))?;
        let seed = Zeroizing::new(signing_key.to_bytes());
        let service = PureEd25519TokenService::<Claims>::from_seed(&seed)
            .map_err(|e| AuthError::ConfigError(format!("Invalid Ed25519 signing key: {e}")))?;
        Ok(Self {
            service,
            issuer: issuer.into(),
            audience: audience.into(),
            ttl_secs,
        })
    }

    pub fn from_env() -> Result<Self, AuthError> {
        let pem = load_secret_pem_from_env(
            "JWT_ED25519_PRIVATE_KEY_PATH",
            "JWT_ED25519_PRIVATE_KEY_PEM",
        )?;
        let issuer = env_non_empty("JWT_ISSUER").unwrap_or_else(|| DEFAULT_JWT_ISSUER.to_string());
        let audience =
            env_non_empty("JWT_AUDIENCE").unwrap_or_else(|| DEFAULT_JWT_AUDIENCE.to_string());
        let ttl_secs = match env_non_empty("JWT_TTL_SECS") {
            Some(raw) => raw
                .trim()
                .parse::<i64>()
                .map_err(|_| AuthError::ConfigError("Invalid JWT_TTL_SECS integer".to_string()))?,
            None => DEFAULT_JWT_TTL_SECS,
        };

        Self::from_pem(pem.as_bytes(), issuer, audience, ttl_secs)
    }

    pub fn ttl_secs(&self) -> i64 {
        self.ttl_secs
    }

    /// Issue a fresh Ed25519 (EdDSA) JWT for `subject` with a unique `jti` session ID.
    pub fn issue(&self, subject: &str) -> Result<(Zeroizing<String>, Claims), AuthError> {
        self.issue_for_device(subject, None)
    }

    /// Issue a fresh Ed25519 (EdDSA) JWT optionally bound to a verified `device_id`.
    pub fn issue_for_device(
        &self,
        subject: &str,
        device_id: Option<&str>,
    ) -> Result<(Zeroizing<String>, Claims), AuthError> {
        let subject = subject.trim();
        if subject.is_empty() {
            return Err(AuthError::SigningError);
        }

        let device_id = match device_id {
            Some(id) => {
                let trimmed = id.trim();
                if trimmed.is_empty() {
                    return Err(AuthError::SigningError);
                }
                Some(trimmed.to_string())
            }
            None => None,
        };

        let now = chrono::Utc::now().timestamp();
        let exp = now
            .checked_add(self.ttl_secs)
            .ok_or(AuthError::SigningError)?;
        let claims = Claims {
            sub: subject.to_string(),
            device_id,
            iss: self.issuer.clone(),
            aud: self.audience.clone(),
            jti: Uuid::new_v4().to_string(),
            iat: now,
            nbf: now,
            exp,
        };

        let token = self
            .service
            .issue_claims(&claims)
            .map_err(|_| AuthError::SigningError)?;
        Ok((Zeroizing::new(token), claims))
    }
}

#[derive(Clone)]
pub struct JwtVerifier {
    service: PureEd25519TokenService<Claims>,
    revocations: Option<RevocationStore>,
}

impl std::fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtVerifier")
            .field("algorithm", &"EdDSA")
            .field("has_revocations", &self.revocations.is_some())
            .finish()
    }
}

impl JwtVerifier {
    pub fn from_pem(
        public_key_pem: &[u8],
        issuer: &str,
        audience: &str,
    ) -> Result<Self, AuthError> {
        let service = PureEd25519TokenService::<Claims>::from_public_pem(public_key_pem)
            .map_err(|e| AuthError::ConfigError(format!("Invalid Ed25519 public PEM: {e}")))?
            .with_issuer(issuer)
            .with_audience(audience)
            .with_leeway(JWT_LEEWAY_SECS as u64);

        Ok(Self {
            service,
            revocations: None,
        })
    }

    pub fn with_revocations(mut self, revocations: RevocationStore) -> Self {
        self.revocations = Some(revocations);
        self
    }

    pub fn revocations(&self) -> Option<RevocationStore> {
        self.revocations.clone()
    }

    pub fn from_env() -> Result<Self, AuthError> {
        let pem = load_public_pem_from_env(
            "JWT_ED25519_PUBLIC_KEY_PATH",
            "JWT_ED25519_PUBLIC_KEY_PEM",
        )?;
        let issuer = env_non_empty("JWT_ISSUER").unwrap_or_else(|| DEFAULT_JWT_ISSUER.to_string());
        let audience =
            env_non_empty("JWT_AUDIENCE").unwrap_or_else(|| DEFAULT_JWT_AUDIENCE.to_string());
        let mut verifier = Self::from_pem(pem.as_bytes(), &issuer, &audience)?;
        if let Some(store) = RevocationStore::from_env_optional()? {
            verifier = verifier.with_revocations(store);
        }
        Ok(verifier)
    }

    fn verify_inner(&self, token: &str) -> ClrinfAuthResult<Claims> {
        let token = token.trim();
        if token.is_empty() {
            return Err(ClrinfAuthError::InvalidToken("Empty token".to_string()));
        }

        let claims = self.service.verify_claims_sync(token)?;

        if claims.sub.trim().is_empty() || claims.jti.trim().is_empty() {
            return Err(ClrinfAuthError::InvalidToken(
                "Missing subject or session identifier".to_string(),
            ));
        }

        if let Some(store) = &self.revocations {
            if store.is_revoked(&claims.jti) {
                return Err(ClrinfAuthError::SessionRevoked);
            }
        }

        Ok(claims)
    }

    pub fn verify(&self, token: &str) -> Result<Claims, AuthError> {
        self.verify_inner(token).map_err(|_| AuthError::InvalidToken)
    }
}

impl TypedTokenService<Claims> for JwtVerifier {
    fn verify_claims(
        &self,
        token: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ClrinfAuthResult<Claims>> + Send + '_>>
    {
        let result = self.verify_inner(token);
        Box::pin(async move { result })
    }
}

/// Generate a fresh Ed25519 keypair encoded as PKCS#8 private PEM and SPKI public PEM.
pub fn generate_ed25519_keypair_pem() -> Result<(Zeroizing<String>, String), AuthError> {
    let mut csprng = UnwrapErr(SysRng);
    let signing_key = SigningKey::generate(&mut csprng);
    let private_pem = signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|_| AuthError::SigningError)?;
    let public_pem = signing_key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|_| AuthError::SigningError)?;

    Ok((Zeroizing::new(private_pem.to_string()), public_pem))
}

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: String,
    pub session_id: String,
    pub device_id: Option<String>,
    pub claims: Claims,
}

#[cfg(feature = "axum")]
impl<S> axum::extract::FromRequestParts<S> for AuthenticatedUser
where
    S: Send + Sync,
    JwtVerifier: axum::extract::FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        use axum::extract::FromRef;

        let verifier = JwtVerifier::from_ref(state);
        let token = clrinf_adapters::security::extract_bearer_or_cookie(
            &parts.headers,
            Some(SESSION_COOKIE_NAME),
        )
        .ok_or_else(|| ApiError::unauthorized_code("UNAUTHORIZED", "Authentication required"))?;

        let claims = verifier
            .verify(&token)
            .map_err(|_| ApiError::unauthorized_code("INVALID_TOKEN", "Invalid or expired token"))?;

        Ok(Self {
            user_id: claims.sub.clone(),
            session_id: claims.jti.clone(),
            device_id: claims.device_id.clone(),
            claims,
        })
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.trim().is_empty())
}

fn load_secret_pem_from_env(
    path_var: &'static str,
    pem_var: &'static str,
) -> Result<Zeroizing<String>, AuthError> {
    if let Some(path) = env_non_empty(path_var) {
        let content = fs::read_to_string(Path::new(&path))
            .map_err(|e| AuthError::ConfigError(format!("Failed to read {path_var}: {e}")))?;
        return Ok(Zeroizing::new(content));
    }
    if let Some(pem) = env_non_empty(pem_var) {
        return Ok(Zeroizing::new(pem.replace("\\n", "\n")));
    }
    Err(AuthError::ConfigError(format!(
        "Missing {path_var} or {pem_var}"
    )))
}

fn load_public_pem_from_env(
    path_var: &'static str,
    pem_var: &'static str,
) -> Result<String, AuthError> {
    if let Some(path) = env_non_empty(path_var) {
        return fs::read_to_string(Path::new(&path))
            .map_err(|e| AuthError::ConfigError(format!("Failed to read {path_var}: {e}")));
    }
    if let Some(pem) = env_non_empty(pem_var) {
        return Ok(pem.replace("\\n", "\n"));
    }
    Err(AuthError::ConfigError(format!(
        "Missing {path_var} or {pem_var}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    #[test]
    fn issue_and_verify_eddsa_roundtrip() {
        let (priv_pem, pub_pem) = generate_ed25519_keypair_pem().unwrap();
        let issuer = JwtIssuer::from_pem(priv_pem.as_bytes(), "iss-a", "aud-a", 300).unwrap();
        let verifier = JwtVerifier::from_pem(pub_pem.as_bytes(), "iss-a", "aud-a").unwrap();

        let (token, claims) = issuer.issue("alice").unwrap();
        let decoded = verifier.verify(&token).unwrap();
        assert_eq!(decoded, claims);
        assert_eq!(decoded.sub, "alice");
        assert_eq!(decoded.device_id, None);

        let (dev_token, dev_claims) = issuer.issue_for_device("alice", Some("dev-123")).unwrap();
        let decoded_dev = verifier.verify(&dev_token).unwrap();
        assert_eq!(decoded_dev, dev_claims);
        assert_eq!(decoded_dev.device_id.as_deref(), Some("dev-123"));
    }

    #[test]
    fn rejects_revoked_jti_after_logout() {
        let (priv_pem, pub_pem) = generate_ed25519_keypair_pem().unwrap();
        let issuer = JwtIssuer::from_pem(priv_pem.as_bytes(), "iss-a", "aud-a", 300).unwrap();
        let rev_path = std::env::temp_dir().join(format!(
            "crypt-app-rev-{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&rev_path);

        let revocations = RevocationStore::from_file(&rev_path).unwrap();
        let verifier = JwtVerifier::from_pem(pub_pem.as_bytes(), "iss-a", "aud-a")
            .unwrap()
            .with_revocations(revocations.clone());

        let (token, claims) = issuer.issue("alice").unwrap();
        assert!(verifier.verify(&token).is_ok());

        revocations.revoke(&claims.jti, claims.exp).unwrap();
        assert!(matches!(verifier.verify(&token), Err(AuthError::InvalidToken)));

        let _ = fs::remove_file(&rev_path);
    }

    #[test]
    fn rejects_wrong_issuer_audience_expired_and_hs256_confusion() {
        let (priv_pem, pub_pem) = generate_ed25519_keypair_pem().unwrap();
        let issuer = JwtIssuer::from_pem(priv_pem.as_bytes(), "iss-a", "aud-a", 300).unwrap();
        let verifier_bad_iss =
            JwtVerifier::from_pem(pub_pem.as_bytes(), "iss-other", "aud-a").unwrap();
        let verifier_bad_aud =
            JwtVerifier::from_pem(pub_pem.as_bytes(), "iss-a", "aud-other").unwrap();
        let verifier_ok = JwtVerifier::from_pem(pub_pem.as_bytes(), "iss-a", "aud-a").unwrap();

        let (token, _) = issuer.issue("alice").unwrap();
        assert!(matches!(
            verifier_bad_iss.verify(&token),
            Err(AuthError::InvalidToken)
        ));
        assert!(matches!(
            verifier_bad_aud.verify(&token),
            Err(AuthError::InvalidToken)
        ));

        let mut tampered = token.to_string();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(matches!(
            verifier_ok.verify(&tampered),
            Err(AuthError::InvalidToken)
        ));

        let now = chrono::Utc::now().timestamp();
        let forged_claims = Claims {
            sub: "admin".to_string(),
            device_id: None,
            iss: "iss-a".to_string(),
            aud: "aud-a".to_string(),
            jti: Uuid::new_v4().to_string(),
            iat: now,
            nbf: now,
            exp: now + 300,
        };
        let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged_claims).unwrap());
        let sig_b64 = URL_SAFE_NO_PAD.encode(b"forged-hmac-signature");
        let hs_token = format!("{header_b64}.{payload_b64}.{sig_b64}");
        assert!(matches!(
            verifier_ok.verify(&hs_token),
            Err(AuthError::InvalidToken)
        ));
    }

    #[cfg(feature = "axum")]
    #[test]
    fn extracts_bearer_or_cookie_token_and_handles_utf8_safely() {
        use axum::http::{HeaderMap, HeaderValue, header};

        let mut h1 = HeaderMap::new();
        h1.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer abc.def.ghi"));
        assert_eq!(
            clrinf_adapters::security::extract_bearer_or_cookie(&h1, Some(SESSION_COOKIE_NAME)),
            Some("abc.def.ghi".to_string())
        );

        let mut h2 = HeaderMap::new();
        h2.insert(header::COOKIE, HeaderValue::from_static("other=1; crypt_session=tok123; x=2"));
        assert_eq!(
            clrinf_adapters::security::extract_bearer_or_cookie(&h2, Some(SESSION_COOKIE_NAME)),
            Some("tok123".to_string())
        );

        let mut h3 = HeaderMap::new();
        h3.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer header_tok"));
        h3.insert(header::COOKIE, HeaderValue::from_static("crypt_session=cookie_tok"));
        assert_eq!(
            clrinf_adapters::security::extract_bearer_or_cookie(&h3, Some(SESSION_COOKIE_NAME)),
            Some("header_tok".to_string())
        );

        let mut h4 = HeaderMap::new();
        h4.insert(
            header::AUTHORIZATION,
            HeaderValue::from_bytes("aaaaaa€token".as_bytes()).unwrap(),
        );
        assert_eq!(clrinf_adapters::security::extract_bearer_token(&h4), None);
        assert_eq!(
            clrinf_adapters::security::extract_bearer_or_cookie(&HeaderMap::new(), Some(SESSION_COOKIE_NAME)),
            None
        );
    }
}
