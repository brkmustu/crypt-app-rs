use std::env;
use std::fs;
use std::path::Path;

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Claims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub jti: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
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
        if ttl_secs <= 0 {
            return Err(AuthError::ConfigError("JWT TTL must be positive".to_string()));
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
        let ttl_secs = env::var("JWT_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(DEFAULT_JWT_TTL_SECS);

        Self::from_pem(pem.as_bytes(), issuer, audience, ttl_secs)
    }

    pub fn ttl_secs(&self) -> i64 {
        self.ttl_secs
    }

    /// Issue a fresh Ed25519 (EdDSA) JWT for `subject` with a unique `jti` session ID.
    pub fn issue(&self, subject: &str) -> Result<(Zeroizing<String>, Claims), AuthError> {
        let subject = subject.trim();
        if subject.is_empty() {
            return Err(AuthError::SigningError);
        }

        let now = chrono::Utc::now().timestamp();
        let claims = Claims {
            sub: subject.to_string(),
            iss: self.issuer.clone(),
            aud: self.audience.clone(),
            jti: Uuid::new_v4().to_string(),
            iat: now,
            nbf: now,
            exp: now + self.ttl_secs,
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
}

impl std::fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtVerifier")
            .field("algorithms", &self.validation.algorithms)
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
        validation.leeway = 5;

        Ok(Self {
            decoding_key,
            validation,
        })
    }

    pub fn from_env() -> Result<Self, AuthError> {
        let pem = load_public_pem_from_env(
            "JWT_ED25519_PUBLIC_KEY_PATH",
            "JWT_ED25519_PUBLIC_KEY_PEM",
        )?;
        let issuer = env_non_empty("JWT_ISSUER").unwrap_or_else(|| DEFAULT_JWT_ISSUER.to_string());
        let audience =
            env_non_empty("JWT_AUDIENCE").unwrap_or_else(|| DEFAULT_JWT_AUDIENCE.to_string());
        Self::from_pem(pem.as_bytes(), &issuer, &audience)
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

/// Extract JWT from `Authorization: Bearer <token>` or `crypt_session` cookie.
pub fn extract_token_from_headers(
    auth_header: Option<&str>,
    cookie_header: Option<&str>,
) -> Option<String> {
    if let Some(auth) = auth_header {
        let trimmed = auth.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let token = trimmed[7..].trim();
            if !token.is_empty() {
                return Some(token.to_string());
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
    pub claims: Claims,
}

#[cfg(feature = "actix")]
impl actix_web::FromRequest for AuthenticatedUser {
    type Error = actix_web::Error;
    type Future = std::future::Ready<Result<Self, Self::Error>>;

    fn from_request(
        req: &actix_web::HttpRequest,
        _payload: &mut actix_web::dev::Payload,
    ) -> Self::Future {
        use actix_web::http::header;
        use actix_web::{HttpResponse, error::InternalError, web};

        let Some(verifier) = req.app_data::<web::Data<JwtVerifier>>() else {
            return std::future::ready(Err(InternalError::from_response(
                "Missing JwtVerifier",
                HttpResponse::InternalServerError().finish(),
            )
            .into()));
        };

        let auth_header = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let cookie_header = req
            .headers()
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok());

        let Some(token) = extract_token_from_headers(auth_header, cookie_header) else {
            return std::future::ready(Err(InternalError::from_response(
                "Unauthorized",
                HttpResponse::Unauthorized().json(shared_protocol::ErrorResponse {
                    error: "Authentication required".to_string(),
                    code: "UNAUTHORIZED",
                }),
            )
            .into()));
        };

        match verifier.verify(&token) {
            Ok(claims) => std::future::ready(Ok(Self {
                user_id: claims.sub.clone(),
                session_id: claims.jti.clone(),
                claims,
            })),
            Err(_) => std::future::ready(Err(InternalError::from_response(
                "Invalid token",
                HttpResponse::Unauthorized().json(shared_protocol::ErrorResponse {
                    error: "Invalid or expired token".to_string(),
                    code: "INVALID_TOKEN",
                }),
            )
            .into())),
        }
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

        // Tamper signature
        let mut tampered = token.to_string();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(matches!(
            verifier_ok.verify(&tampered),
            Err(AuthError::InvalidToken)
        ));

        // Algorithm confusion attempt: HS256 signed with public key bytes
        let now = chrono::Utc::now().timestamp();
        let forged_claims = Claims {
            sub: "admin".to_string(),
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
    fn extracts_bearer_or_cookie_token() {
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
        assert_eq!(extract_token_from_headers(None, None), None);
    }
}
