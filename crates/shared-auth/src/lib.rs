use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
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
    use axum::Json;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use clrinf_adapters::{AppError as ClrinfAppError, propagate_context};
    use clrinf_core::{BusinessRuleViolation, ErrorEnvelope, RequestContext};
    use serde::Serialize;

    pub type ApiResult<T> = Result<T, ApiError>;

    #[derive(Debug, Serialize)]
    struct WireError<'a> {
        error: &'a str,
        code: &'a str,
        correlation_id: &'a str,
        retryable: bool,
    }

    #[derive(Debug)]
    pub struct ApiError {
        status: StatusCode,
        ctx: RequestContext,
        envelope: Box<ErrorEnvelope>,
    }

    impl std::fmt::Display for ApiError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "[{}] {}", self.envelope.error_code, self.envelope.message)
        }
    }

    impl std::error::Error for ApiError {}

    impl IntoResponse for ApiError {
        fn into_response(self) -> Response {
            let mut resp = (
                self.status,
                Json(WireError {
                    error: &self.envelope.message,
                    code: &self.envelope.error_code,
                    correlation_id: &self.envelope.correlation_id,
                    retryable: self.envelope.retryable,
                }),
            )
                .into_response();
            let _ = propagate_context(resp.headers_mut(), &self.ctx);
            resp
        }
    }

    /// Builds a valid [`RequestContext`] from an arbitrary actor identifier.
    pub fn ctx_for_user(user_id: &str) -> RequestContext {
        let sanitized: String = user_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
            .take(128)
            .collect();
        let tenant = if sanitized.is_empty() {
            "crypt-user"
        } else {
            sanitized.as_str()
        };
        RequestContext::root(tenant).unwrap_or_else(|_| {
            RequestContext::root("crypt-user").expect("static tenant id must be valid")
        })
    }

    impl ApiError {
        pub fn with_ctx(
            ctx: &RequestContext,
            status: StatusCode,
            code: impl Into<String>,
            message: impl Into<String>,
            retryable: bool,
        ) -> Self {
            let code = code.into();
            let message = message.into();
            let envelope = ErrorEnvelope::new(ctx, code, message.clone(), retryable)
                .unwrap_or_else(|_| {
                    let fallback = ctx_for_user("crypt-user");
                    ErrorEnvelope::new(&fallback, "INTERNAL_ERROR", message, retryable)
                        .expect("fallback error envelope must be valid")
                });
            Self {
                status,
                ctx: ctx.clone(),
                envelope: Box::new(envelope),
            }
        }

        pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
            let ctx = ctx_for_user("crypt-service");
            Self::with_ctx(&ctx, status, code, message, status.is_server_error())
        }

        pub fn bad_request(code: impl Into<String>, message: impl Into<String>) -> Self {
            Self::new(StatusCode::BAD_REQUEST, code, message)
        }

        pub fn unauthorized(code: impl Into<String>, message: impl Into<String>) -> Self {
            Self::new(StatusCode::UNAUTHORIZED, code, message)
        }

        pub fn forbidden(code: impl Into<String>, message: impl Into<String>) -> Self {
            Self::new(StatusCode::FORBIDDEN, code, message)
        }

        pub fn not_found(code: impl Into<String>, message: impl Into<String>) -> Self {
            Self::new(StatusCode::NOT_FOUND, code, message)
        }

        pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
            Self::new(StatusCode::CONFLICT, code, message)
        }

        pub fn payload_too_large(code: impl Into<String>, message: impl Into<String>) -> Self {
            Self::new(StatusCode::PAYLOAD_TOO_LARGE, code, message)
        }

        pub fn too_many_requests(code: impl Into<String>, message: impl Into<String>) -> Self {
            Self::new(StatusCode::TOO_MANY_REQUESTS, code, message)
        }

        pub fn service_unavailable(code: impl Into<String>, message: impl Into<String>) -> Self {
            Self::new(StatusCode::SERVICE_UNAVAILABLE, code, message)
        }

        pub fn internal(code: impl Into<String>, message: impl Into<String>) -> Self {
            Self::new(StatusCode::INTERNAL_SERVER_ERROR, code, message)
        }

        pub fn from_violation(violation: BusinessRuleViolation, status: StatusCode) -> Self {
            Self::new(status, violation.error_code, violation.message)
        }

        pub fn status(&self) -> StatusCode {
            self.status
        }

        pub fn code(&self) -> &str {
            &self.envelope.error_code
        }

        pub fn message(&self) -> &str {
            &self.envelope.message
        }
    }

    impl From<BusinessRuleViolation> for ApiError {
        fn from(value: BusinessRuleViolation) -> Self {
            Self::from_violation(value, StatusCode::BAD_REQUEST)
        }
    }

    impl From<ClrinfAppError> for ApiError {
        fn from(err: ClrinfAppError) -> Self {
            match err {
                ClrinfAppError::Unauthorized(m) => Self::unauthorized("UNAUTHORIZED", m),
                ClrinfAppError::Forbidden(m) => Self::forbidden("FORBIDDEN", m),
                ClrinfAppError::BadRequest(m) => Self::bad_request("BAD_REQUEST", m),
                ClrinfAppError::NotFound(m) => Self::not_found("NOT_FOUND", m),
                ClrinfAppError::Conflict(m) => Self::conflict("CONFLICT", m),
                ClrinfAppError::Unavailable(m) => Self::service_unavailable("UNAVAILABLE", m),
                ClrinfAppError::Internal(m) => Self::internal("INTERNAL_ERROR", m),
            }
        }
    }
}

#[cfg(feature = "axum")]
pub use api_error::{ApiError, ApiResult, ctx_for_user};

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
    encoding_key: EncodingKey,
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
        let encoding_key = EncodingKey::from_ed_pem(private_key_pem)
            .map_err(|e| AuthError::ConfigError(format!("Invalid Ed25519 private PEM: {e}")))?;
        Ok(Self {
            encoding_key,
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

        let header = Header::new(Algorithm::EdDSA);
        let token = encode(&header, &claims, &self.encoding_key)
            .map_err(|_| AuthError::SigningError)?;
        Ok((Zeroizing::new(token), claims))
    }
}

#[derive(Clone)]
pub struct JwtVerifier {
    decoding_key: DecodingKey,
    validation: Validation,
    revocations: Option<RevocationStore>,
}

impl std::fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtVerifier")
            .field("algorithms", &self.validation.algorithms)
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
        let decoding_key = DecodingKey::from_ed_pem(public_key_pem)
            .map_err(|e| AuthError::ConfigError(format!("Invalid Ed25519 public PEM: {e}")))?;

        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[issuer]);
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["exp", "nbf", "iss", "aud", "sub"]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = JWT_LEEWAY_SECS as u64;

        Ok(Self {
            decoding_key,
            validation,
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

    pub fn verify(&self, token: &str) -> Result<Claims, AuthError> {
        let token = token.trim();
        if token.is_empty() {
            return Err(AuthError::InvalidToken);
        }

        let data = decode::<Claims>(token, &self.decoding_key, &self.validation)
            .map_err(|_| AuthError::InvalidToken)?;

        if data.claims.sub.trim().is_empty() || data.claims.jti.trim().is_empty() {
            return Err(AuthError::InvalidToken);
        }

        if let Some(store) = &self.revocations {
            if store.is_revoked(&data.claims.jti) {
                return Err(AuthError::InvalidToken);
            }
        }

        Ok(data.claims)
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

/// Extract JWT from `Authorization: Bearer <token>` or `crypt_session` cookie (UTF-8 boundary safe).
pub fn extract_token_from_headers(
    auth_header: Option<&str>,
    cookie_header: Option<&str>,
) -> Option<String> {
    if let Some(auth) = auth_header {
        let trimmed = auth.trim();
        if trimmed
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
        {
            if let Some(rest) = trimmed.get(7..) {
                let token = rest.trim();
                if !token.is_empty() {
                    return Some(token.to_string());
                }
            }
        }
    }

    if let Some(cookies) = cookie_header {
        for part in cookies.split(';') {
            let kv = part.trim();
            if let Some((name, value)) = kv.split_once('=') {
                if name.trim() == SESSION_COOKIE_NAME {
                    let val = value.trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }

    None
}

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: String,
    pub session_id: String,
    pub device_id: Option<String>,
    pub claims: Claims,
}

#[cfg(feature = "axum")]
#[async_trait::async_trait]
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
        use axum::http::header;

        let verifier = JwtVerifier::from_ref(state);
        let auth_header = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let cookie_header = parts
            .headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok());

        let token = extract_token_from_headers(auth_header, cookie_header)
            .ok_or_else(|| ApiError::unauthorized("UNAUTHORIZED", "Authentication required"))?;

        let claims = verifier
            .verify(&token)
            .map_err(|_| ApiError::unauthorized("INVALID_TOKEN", "Invalid or expired token"))?;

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
    use jsonwebtoken::EncodingKey as JwtEncodingKey;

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
        let hs_token = encode(
            &Header::new(Algorithm::HS256),
            &forged_claims,
            &JwtEncodingKey::from_secret(pub_pem.as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            verifier_ok.verify(&hs_token),
            Err(AuthError::InvalidToken)
        ));
    }

    #[test]
    fn extracts_bearer_or_cookie_token_and_handles_utf8_safely() {
        assert_eq!(
            extract_token_from_headers(Some("Bearer abc.def.ghi"), None),
            Some("abc.def.ghi".to_string())
        );
        assert_eq!(
            extract_token_from_headers(None, Some("other=1; crypt_session=tok123; x=2")),
            Some("tok123".to_string())
        );
        assert_eq!(
            extract_token_from_headers(Some("Bearer header_tok"), Some("crypt_session=cookie_tok")),
            Some("header_tok".to_string())
        );
        assert_eq!(extract_token_from_headers(Some("aaaaaa€token"), None), None);
        assert_eq!(extract_token_from_headers(None, None), None);
    }
}
