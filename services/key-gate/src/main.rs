use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use backend::{KeyStore, PublicKeyMetadata};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use clrinf_adapters::{
    ConcurrencyGuard, ServiceBuilder, SessionCookieBuilder, TypedAuthConfig, VerifiedSession,
    health_router, typed_auth_middleware, with_no_store,
};
use clrinf_core::auth::{AuthError as ClrinfAuthError, AuthResult as ClrinfAuthResult, SessionValidator};
use clrinf_core::{RequestContext, RulePipeline};
use serde::{Deserialize, Serialize};
use shared_auth::{
    ApiError, ApiResult, Claims, JwtIssuer, JwtVerifier, RevocationStore,
    crypt_context_config, generate_ed25519_keypair_pem,
};
use shared_db::{AuthChallengeRecord, DbResultExt, DbStore, DeviceRecord, DeviceStatus};
use shared_protocol::SESSION_COOKIE_NAME;
use tracing::{error, info, warn};
use uuid::Uuid;
use vault_core::{
    DevicePublicIdentity, DeviceTrustCert, verify_device_auth_challenge, verify_trust_cert,
};
use zeroize::Zeroizing;

const MAX_PASSWORD_BYTES: usize = 1024;
const DEFAULT_ARGON2_MAX_CONCURRENCY: usize = 4;
const CHALLENGE_TTL_SECS: i64 = 120;
const MAX_DEVICES_PER_USER: i64 = 32;
const MAX_TRUST_CERT_TTL_SECS: i64 = 365 * 86_400;

#[derive(Debug, Deserialize, Serialize)]
struct AuthUsersFile {
    users: HashMap<String, String>,
}

#[derive(Clone)]
struct AppState {
    issuer: JwtIssuer,
    users: Arc<HashMap<String, String>>,
    dummy_hash: Arc<String>,
    key_meta: PublicKeyMetadata,
    cookie_secure: bool,
    argon2_guard: ConcurrencyGuard,
    revocations: Option<RevocationStore>,
    db: Option<DbStore>,
}

struct KeyGateSessionValidator {
    db: Option<DbStore>,
}

impl SessionValidator<Claims> for KeyGateSessionValidator {
    fn validate_session(
        &self,
        claims: &Claims,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ClrinfAuthResult<()>> + Send + '_>> {
        let jti = claims.jti.clone();
        let user_id = claims.sub.clone();
        let device_id = claims.device_id.clone();
        Box::pin(async move {
            let Some(db) = &self.db else {
                return Ok(());
            };
            let now = chrono::Utc::now().timestamp();
            if db
                .is_jti_revoked(&jti, now)
                .await
                .map_err(|e| ClrinfAuthError::Other(e.to_string()))?
            {
                return Err(ClrinfAuthError::SessionRevoked);
            }
            if let Some(dev_id) = device_id {
                if !db
                    .is_device_trusted(&user_id, &dev_id)
                    .await
                    .map_err(|e| ClrinfAuthError::Other(e.to_string()))?
                {
                    return Err(ClrinfAuthError::SessionRevoked);
                }
            }
            Ok(())
        })
    }
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
    device_id: Option<String>,
    include_token: Option<bool>,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username", &self.username)
            .field("device_id", &self.device_id)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
struct LoginResponse {
    username: String,
    expires_at: i64,
    active_key_id: String,
    suite: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct RegisterDeviceRequest {
    device_name: String,
    platform: String,
    public_identity: DevicePublicIdentity,
    self_trust_cert: Option<DeviceTrustCert>,
}

#[derive(Deserialize)]
struct ApproveDeviceRequest {
    trust_cert: DeviceTrustCert,
}

#[derive(Deserialize)]
struct ChallengeRequest {
    username: String,
    device_id: String,
}

#[derive(Deserialize)]
struct ChallengeVerifyRequest {
    username: String,
    device_id: String,
    challenge_id: String,
    signature_b64: String,
}

#[derive(Serialize)]
struct DeviceListEntry {
    device_id: String,
    user_id: String,
    device_name: String,
    platform: String,
    status: DeviceStatus,
    sas_code: String,
    public_identity: serde_json::Value,
    trust_cert: Option<serde_json::Value>,
    created_at: i64,
    approved_at: Option<i64>,
    revoked_at: Option<i64>,
}

fn require_db<'a>(db: &'a Option<DbStore>, feature: &str) -> ApiResult<&'a DbStore> {
    db.as_ref().ok_or_else(|| {
        ApiError::unavailable_code("DB_REQUIRED", format!("{feature} requires ScramDB configuration"))
    })
}

fn build_session_cookie(
    token: &str,
    cookie_secure: bool,
    ttl_secs: Option<i64>,
) -> ApiResult<HeaderValue> {
    let mut builder = SessionCookieBuilder::new(SESSION_COOKIE_NAME, token);
    if !cookie_secure {
        builder = builder.insecure_for_local_dev();
    }
    if let Some(secs) = ttl_secs {
        builder = builder.with_max_age_secs(secs);
        builder.build_header_value()
    } else {
        builder.build_clear_header_value()
    }
}

fn with_cookie_no_store(resp: Response, set_cookie: HeaderValue) -> Response {
    let mut resp = with_no_store(resp);
    resp.headers_mut().insert(header::SET_COOKIE, set_cookie);
    resp
}

async fn login(
    State(state): State<AppState>,
    Json(mut payload): Json<LoginRequest>,
) -> ApiResult<Response> {
    let username = payload.username.trim().to_string();
    let password = Zeroizing::new(std::mem::take(&mut payload.password));

    if username.is_empty()
        || password.is_empty()
        || username.len() > 128
        || password.len() > MAX_PASSWORD_BYTES
    {
        return Err(ApiError::unauthorized_code("INVALID_CREDENTIALS", "Invalid credentials"));
    }

    let _permit = state.argon2_guard.acquire().await?;

    let stored_hash_opt = if let Some(db) = &state.db {
        db.get_user_password_hash(&username).await.into_api_err()?
    } else {
        state.users.get(&username).cloned()
    };

    let user_found = stored_hash_opt.is_some();
    let hash_to_verify = stored_hash_opt.unwrap_or_else(|| (*state.dummy_hash).clone());

    let verify_result = tokio::task::spawn_blocking(move || {
        let Ok(parsed) = PasswordHash::new(&hash_to_verify) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    })
    .await;

    if !matches!(verify_result, Ok(true)) || !user_found {
        warn!(username = ?username, "Failed login attempt");
        return Err(ApiError::unauthorized_code("INVALID_CREDENTIALS", "Invalid credentials"));
    }

    // Security invariant: password-only login ALWAYS mints a deviceless JWT (`device_id: None`).
    // Device-bound JWTs require Ed25519 Proof-of-Possession via `/device-auth/verify`.
    let (token, claims) = state.issuer.issue(&username).map_err(|_| {
        error!("Failed to sign JWT");
        ApiError::internal_code("AUTH_ERROR", "Authentication service error")
    })?;

    let cookie = build_session_cookie(
        token.as_str(),
        state.cookie_secure,
        Some(state.issuer.ttl_secs()),
    )?;
    let access_token = (payload.include_token == Some(true)).then(|| token.to_string());

    info!(
        username = ?username,
        session_id = %claims.jti,
        "User authenticated (password session)"
    );

    Ok(with_cookie_no_store(
        Json(LoginResponse {
            username,
            expires_at: claims.exp,
            active_key_id: state.key_meta.active_key_id.clone(),
            suite: state.key_meta.suite.clone(),
            device_id: None,
            access_token,
        })
        .into_response(),
        cookie,
    ))
}

async fn logout(
    VerifiedSession(claims): VerifiedSession<Claims>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    if let Some(db) = &state.db {
        db.revoke_jti(&claims.jti, claims.exp)
            .await
            .map_err(|err| {
                error!(session_id = %claims.jti, "Failed to persist ScramDB revocation: {err}");
                ApiError::internal_code("LOGOUT_ERROR", "Logout failed")
            })?;
    }

    if let Some(revocations) = &state.revocations {
        revocations
            .revoke(&claims.jti, claims.exp)
            .map_err(|err| {
                error!(session_id = %claims.jti, "Failed to persist file revocation: {err}");
                ApiError::internal_code("LOGOUT_ERROR", "Logout failed")
            })?;
    }

    let cookie = build_session_cookie("", state.cookie_secure, None)?;
    info!(username = %claims.sub, session_id = %claims.jti, "User logged out");

    Ok(with_cookie_no_store(
        Json(serde_json::json!({ "status": "logged_out" })).into_response(),
        cookie,
    ))
}

async fn me(
    VerifiedSession(claims): VerifiedSession<Claims>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    Ok(with_no_store(
        Json(serde_json::json!({
            "username": claims.sub,
            "session_id": claims.jti,
            "device_id": claims.device_id,
            "active_key_id": state.key_meta.active_key_id,
            "available_key_ids": state.key_meta.available_key_ids,
            "suite": state.key_meta.suite,
        }))
        .into_response(),
    ))
}

async fn register_device(
    VerifiedSession(claims): VerifiedSession<Claims>,
    Extension(ctx): Extension<RequestContext>,
    State(state): State<AppState>,
    Json(req): Json<RegisterDeviceRequest>,
) -> ApiResult<Response> {
    let db = require_db(&state.db, "Device registry")?;

    let device_name = req.device_name.trim().to_string();
    let platform = req.platform.trim().to_ascii_lowercase();

    RulePipeline::new()
        .check_with_status(
            10,
            StatusCode::BAD_REQUEST.as_u16(),
            "INVALID_DEVICE_REQUEST",
            |in_req: &(&str, &str, &DevicePublicIdentity), _| {
                !in_req.0.is_empty()
                    && in_req.0.len() <= 64
                    && matches!(in_req.1, "web" | "android" | "ios" | "desktop")
            },
            "Invalid device_name or platform",
        )
        .check_with_status(
            20,
            StatusCode::BAD_REQUEST.as_u16(),
            "INVALID_PUBLIC_IDENTITY",
            |in_req, _| in_req.2.verify_self_consistency().is_ok(),
            "Device public identity failed cryptographic self-consistency",
        )
        .evaluate(&(device_name.as_str(), platform.as_str(), &req.public_identity), &ctx)
        .await?;

    let sas_code = req
        .public_identity
        .sas_code(&claims.sub)
        .map_err(|_| ApiError::bad_request_code("INVALID_PUBLIC_IDENTITY", "Failed to derive SAS verification code"))?;

    let device_count = db.count_all_devices(&claims.sub).await.into_api_err()?;
    if device_count >= MAX_DEVICES_PER_USER {
        return Err(ApiError::too_many_requests_code(
            "DEVICE_LIMIT_EXCEEDED",
            "Maximum registered devices per user reached",
            None,
        ));
    }

    let now = chrono::Utc::now().timestamp();
    let allow_tofu = if device_count == 0 {
        db.claim_tofu_bootstrap(&claims.sub, &req.public_identity.device_id, now)
            .await
            .into_api_err()?
    } else {
        false
    };

    let (status, trust_cert_json, approved_at) = if allow_tofu {
        let cert = req.self_trust_cert.as_ref().ok_or_else(|| {
            ApiError::bad_request_code(
                "SELF_CERT_REQUIRED",
                "First device bootstrap requires a valid self-signed trust certificate",
            )
        })?;
        if cert.issuer_device_id != req.public_identity.device_id
            || cert.subject != req.public_identity
            || cert.expires_at.saturating_sub(cert.issued_at) > MAX_TRUST_CERT_TTL_SECS
            || verify_trust_cert(cert, &req.public_identity, &claims.sub, now).is_err()
        {
            return Err(ApiError::bad_request_code(
                "INVALID_TRUST_CERT",
                "Invalid self-signed device trust certificate",
            ));
        }
        let cert_json = serde_json::to_string(cert)
            .map_err(|_| ApiError::bad_request_code("INVALID_TRUST_CERT", "Failed to serialize trust certificate"))?;
        (DeviceStatus::Trusted, Some(cert_json), Some(now))
    } else {
        (DeviceStatus::Pending, None, None)
    };

    let public_identity_json = serde_json::to_string(&req.public_identity)
        .map_err(|_| ApiError::bad_request_code("INVALID_PUBLIC_IDENTITY", "Failed to serialize public identity"))?;

    let rec = DeviceRecord {
        device_id: req.public_identity.device_id.clone(),
        user_id: claims.sub.clone(),
        device_name,
        platform,
        status,
        public_identity_json,
        trust_cert_json,
        sas_code: sas_code.clone(),
        created_at: now,
        approved_at,
        revoked_at: None,
    };

    db.insert_device(&rec).await.or_conflict("DEVICE_EXISTS")?;

    info!(
        user_id = %claims.sub,
        device_id = %rec.device_id,
        status = %rec.status.as_str(),
        "Registered client device"
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "device_id": rec.device_id,
            "status": rec.status,
            "sas_code": sas_code,
            "qr_pairing_payload": {
                "user_id": claims.sub,
                "public_identity": req.public_identity,
                "sas_code": rec.sas_code,
            }
        })),
    )
        .into_response())
}

async fn list_devices(
    VerifiedSession(claims): VerifiedSession<Claims>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    let db = require_db(&state.db, "Device registry")?;

    let records = db.list_devices_for_user(&claims.sub).await.into_api_err()?;

    let mut entries = Vec::with_capacity(records.len());
    for rec in records {
        let Ok(public_identity) = serde_json::from_str(&rec.public_identity_json) else {
            continue;
        };
        let trust_cert = rec
            .trust_cert_json
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok());
        entries.push(DeviceListEntry {
            device_id: rec.device_id,
            user_id: rec.user_id,
            device_name: rec.device_name,
            platform: rec.platform,
            status: rec.status,
            sas_code: rec.sas_code,
            public_identity,
            trust_cert,
            created_at: rec.created_at,
            approved_at: rec.approved_at,
            revoked_at: rec.revoked_at,
        });
    }

    Ok(Json(serde_json::json!({ "devices": entries })).into_response())
}

async fn approve_device(
    VerifiedSession(claims): VerifiedSession<Claims>,
    State(state): State<AppState>,
    Json(req): Json<ApproveDeviceRequest>,
) -> ApiResult<Response> {
    let db = require_db(&state.db, "Device registry")?;

    let caller_device_id = claims.device_id.as_deref().ok_or_else(|| {
        ApiError::forbidden_code(
            "TRUSTED_DEVICE_REQUIRED",
            "Approving a new device requires an active trusted-device session",
        )
    })?;

    let caller_record = match db.get_device(caller_device_id).await.into_api_err()? {
        Some(rec) if rec.user_id == claims.sub && rec.status == DeviceStatus::Trusted => rec,
        _ => return Err(ApiError::forbidden_code("TRUSTED_DEVICE_REQUIRED", "Caller device is not trusted")),
    };

    if req.trust_cert.issuer_device_id != caller_device_id
        || req.trust_cert.subject.device_id == caller_device_id
    {
        return Err(ApiError::bad_request_code(
            "INVALID_TRUST_CERT",
            "Trust certificate issuer must match caller trusted device",
        ));
    }

    let caller_pub: DevicePublicIdentity = serde_json::from_str(&caller_record.public_identity_json)
        .map_err(|_| ApiError::internal_code("CORRUPT_DEVICE_RECORD", "Stored caller device record invalid"))?;

    let target_device_id = &req.trust_cert.subject.device_id;
    let target_record = db
        .get_device(target_device_id)
        .await
        .into_api_err()?
        .filter(|rec| rec.user_id == claims.sub)
        .ok_or_else(|| ApiError::not_found_code("DEVICE_NOT_FOUND", "Target device not found"))?;

    if target_record.status != DeviceStatus::Pending {
        return Err(ApiError::conflict_code("DEVICE_NOT_PENDING", "Target device is not in pending state"));
    }

    let target_pub: DevicePublicIdentity = serde_json::from_str(&target_record.public_identity_json)
        .map_err(|_| ApiError::internal_code("CORRUPT_DEVICE_RECORD", "Stored target device record invalid"))?;

    if target_pub != req.trust_cert.subject {
        return Err(ApiError::bad_request_code(
            "SUBJECT_MISMATCH",
            "Certificate subject does not match registered device keys",
        ));
    }

    let now = chrono::Utc::now().timestamp();
    if req.trust_cert.expires_at.saturating_sub(req.trust_cert.issued_at) > MAX_TRUST_CERT_TTL_SECS
        || verify_trust_cert(&req.trust_cert, &caller_pub, &claims.sub, now).is_err()
    {
        return Err(ApiError::bad_request_code(
            "INVALID_TRUST_CERT",
            "Device trust certificate signature or timestamp invalid",
        ));
    }

    let cert_json = serde_json::to_string(&req.trust_cert)
        .map_err(|_| ApiError::bad_request_code("INVALID_TRUST_CERT", "Failed to serialize trust certificate"))?;

    let approved = db
        .approve_device(&claims.sub, target_device_id, &cert_json, now)
        .await
        .into_api_err()?;
    if !approved {
        return Err(ApiError::conflict_code("DEVICE_NOT_PENDING", "Target device status changed concurrently"));
    }

    info!(
        user_id = %claims.sub,
        issuer_device_id = %caller_device_id,
        approved_device_id = %target_device_id,
        "Approved pending client device via DeviceTrustCert"
    );
    Ok(Json(serde_json::json!({
        "device_id": target_device_id,
        "status": "trusted",
        "approved_at": now
    }))
    .into_response())
}

async fn revoke_device_endpoint(
    VerifiedSession(claims): VerifiedSession<Claims>,
    AxumPath(target_device_id): AxumPath<String>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    if claims.device_id.is_none() {
        return Err(ApiError::forbidden_code(
            "DEVICE_TOKEN_REQUIRED",
            "Revoking a device requires an active trusted-device PoP session",
        ));
    }
    let db = require_db(&state.db, "Device registry")?;

    let now = chrono::Utc::now().timestamp();
    if !db.revoke_device(&claims.sub, &target_device_id, now).await.into_api_err()? {
        return Err(ApiError::not_found_code("DEVICE_NOT_FOUND", "Active device not found"));
    }

    info!(
        user_id = %claims.sub,
        revoked_device_id = %target_device_id,
        "Revoked client device"
    );
    Ok(Json(serde_json::json!({
        "device_id": target_device_id,
        "status": "revoked",
        "revoked_at": now
    }))
    .into_response())
}

async fn device_auth_challenge(
    State(state): State<AppState>,
    Json(req): Json<ChallengeRequest>,
) -> ApiResult<Response> {
    let db = require_db(&state.db, "Device authentication")?;

    let username = req.username.trim().to_string();
    let device_id = req.device_id.trim().to_string();
    if username.is_empty() || device_id.is_empty() || username.len() > 128 || device_id.len() > 128 {
        return Err(ApiError::unauthorized_code("INVALID_CREDENTIALS", "Authentication failed"));
    }

    if !db.is_device_trusted(&username, &device_id).await.into_api_err()? {
        return Err(ApiError::unauthorized_code("INVALID_CREDENTIALS", "Authentication failed"));
    }

    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)
        .map_err(|_| ApiError::internal_code("AUTH_ERROR", "Challenge generation failed"))?;
    let nonce_b64 = BASE64.encode(nonce);
    let challenge_id = Uuid::new_v4().to_string();
    let now = chrono::Utc::now().timestamp();
    let expires_at = now + CHALLENGE_TTL_SECS;

    let rec = AuthChallengeRecord {
        challenge_id: challenge_id.clone(),
        user_id: username,
        device_id,
        nonce_b64: nonce_b64.clone(),
        created_at: now,
        expires_at,
    };

    db.create_challenge(&rec).await.into_api_err()?;

    Ok(Json(serde_json::json!({
        "challenge_id": challenge_id,
        "nonce_b64": nonce_b64,
        "expires_at": expires_at
    }))
    .into_response())
}

async fn device_auth_verify(
    Extension(ctx): Extension<RequestContext>,
    State(state): State<AppState>,
    Json(req): Json<ChallengeVerifyRequest>,
) -> ApiResult<Response> {
    let db = require_db(&state.db, "Device authentication")?;

    let username = req.username.trim().to_string();
    let device_id = req.device_id.trim().to_string();
    let challenge_id = req.challenge_id.trim().to_string();
    let signature_b64 = req.signature_b64.trim();

    RulePipeline::new()
        .check_with_status(
            10,
            StatusCode::UNAUTHORIZED.as_u16(),
            "INVALID_CREDENTIALS",
            |in_req: &[&str; 4], _| {
                in_req.iter().all(|s| !s.is_empty())
                    && in_req[0].len() <= 128
                    && in_req[1].len() <= 128
                    && in_req[2].len() <= 128
                    && in_req[3].len() <= 256
            },
            "Device authentication failed",
        )
        .evaluate(&[&username, &device_id, &challenge_id, signature_b64], &ctx)
        .await?;

    let device_rec = match db.get_device(&device_id).await.into_api_err()? {
        Some(rec) if rec.user_id == username && rec.status == DeviceStatus::Trusted => rec,
        _ => return Err(ApiError::unauthorized_code("INVALID_CREDENTIALS", "Device authentication failed")),
    };

    let now = chrono::Utc::now().timestamp();
    let challenge = db
        .consume_challenge(&challenge_id, &username, &device_id, now)
        .await
        .into_api_err()?
        .ok_or_else(|| ApiError::unauthorized_code("INVALID_CREDENTIALS", "Device authentication failed"))?;

    let pub_id: DevicePublicIdentity = serde_json::from_str(&device_rec.public_identity_json)
        .map_err(|_| ApiError::internal_code("AUTH_ERROR", "Invalid stored device public identity"))?;

    if verify_device_auth_challenge(
        &pub_id,
        &username,
        &challenge.challenge_id,
        &challenge.nonce_b64,
        challenge.expires_at,
        signature_b64,
    )
    .is_err()
    {
        warn!(username = ?username, device_id = ?device_id, "Failed device Ed25519 PoP signature");
        return Err(ApiError::unauthorized_code("INVALID_CREDENTIALS", "Device authentication failed"));
    }

    let (token, claims) = state.issuer.issue_for_device(&username, Some(&device_id)).map_err(|_| {
        error!("Failed to sign device JWT");
        ApiError::internal_code("AUTH_ERROR", "Authentication service error")
    })?;

    let cookie = build_session_cookie(
        token.as_str(),
        state.cookie_secure,
        Some(state.issuer.ttl_secs()),
    )?;
    info!(username = ?username, device_id = ?device_id, session_id = %claims.jti, "Device authenticated via Ed25519 PoP");

    Ok(with_cookie_no_store(
        Json(LoginResponse {
            username,
            expires_at: claims.exp,
            active_key_id: state.key_meta.active_key_id.clone(),
            suite: state.key_meta.suite.clone(),
            device_id: Some(device_id),
            access_token: Some(token.to_string()),
        })
        .into_response(),
        cookie,
    ))
}

fn load_users_file(path: &Path) -> Result<HashMap<String, String>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read AUTH_USERS_FILE '{}': {e}", path.display()))?;
    let parsed: AuthUsersFile = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid AUTH_USERS_FILE JSON: {e}"))?;
    if parsed.users.is_empty() {
        return Err("AUTH_USERS_FILE contains no users".to_string());
    }
    for (user, hash) in &parsed.users {
        if user.trim().is_empty() || user.trim() != user {
            return Err("AUTH_USERS_FILE contains invalid or padded username".to_string());
        }
        PasswordHash::new(hash)
            .map_err(|e| format!("Invalid Argon2 PHC hash for user '{user}': {e}"))?;
    }
    Ok(parsed.users)
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| format!("CSPRNG error: {e}"))?;
    let mut hex = String::with_capacity(16);
    for b in rnd {
        hex.push_str(&format!("{b:02x}"));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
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
        .map_err(|e| format!("Failed to create '{}': {e}", tmp_path.display()))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write '{}': {e}", tmp_path.display()));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to finalize '{}': {e}", path.display()));
    }
    Ok(())
}

fn generate_random_password() -> Result<Zeroizing<String>, String> {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*";
    let mut rnd = [0u8; 24];
    getrandom::fill(&mut rnd).map_err(|e| format!("CSPRNG error: {e}"))?;
    let pw: String = rnd
        .iter()
        .map(|b| CHARSET[(*b as usize) % CHARSET.len()] as char)
        .collect();
    Ok(Zeroizing::new(pw))
}

fn init_dev_secrets(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("Failed to create secrets dir '{}': {e}", dir.display()))?;

    let priv_path = dir.join("jwt_ed25519_private.pem");
    let pub_path = dir.join("jwt_ed25519_public.pem");
    if !priv_path.exists() && !pub_path.exists() {
        let (priv_pem, pub_pem) =
            generate_ed25519_keypair_pem().map_err(|e| format!("Ed25519 keygen failed: {e}"))?;
        write_restricted_file(&priv_path, priv_pem.as_bytes())?;
        fs::write(&pub_path, pub_pem.as_bytes())
            .map_err(|e| format!("Failed to write public key: {e}"))?;
        println!("Generated Ed25519 JWT keypair in {}", dir.display());
    }

    let keystore_path = dir.join("keystore.json");
    if !keystore_path.exists() {
        KeyStore::generate_and_save(&keystore_path, "kek-2026-11-v1")
            .map_err(|e| format!("Failed to generate keystore: {e}"))?;
        println!(
            "Generated hybrid ML-KEM-1024 + X25519 keystore at {}",
            keystore_path.display()
        );
    }

    let users_path = dir.join("users.json");
    if !users_path.exists() {
        let username = env::var("DEV_ADMIN_USERNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "admin".to_string());

        let (password, generated) = match env::var("DEV_ADMIN_PASSWORD") {
            Ok(pw) if !pw.is_empty() => (Zeroizing::new(pw), false),
            _ => (generate_random_password()?, true),
        };

        let hash = Argon2::default()
            .hash_password(password.as_bytes())
            .map_err(|e| format!("Failed to hash dev password: {e}"))?
            .to_string();

        let mut users = HashMap::new();
        users.insert(username.clone(), hash);
        let serialized = Zeroizing::new(
            serde_json::to_vec_pretty(&AuthUsersFile { users })
                .map_err(|e| format!("Failed to serialize users.json: {e}"))?,
        );
        write_restricted_file(&users_path, &serialized)?;
        println!("Initialized dev user '{username}' in {}", users_path.display());
        if generated {
            println!("DEV_ADMIN_PASSWORD (generated once): {}", password.as_str());
        }
    }

    Ok(())
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() == 3 && args[1] == "--init-dev-secrets" {
        if let Err(err) = init_dev_secrets(Path::new(&args[2])) {
            eprintln!("Bootstrap error: {err}");
            std::process::exit(1);
        }
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let issuer = JwtIssuer::from_env().unwrap_or_else(|e| {
        error!("Fail-closed JWT issuer config error: {e}");
        std::process::exit(1);
    });
    let verifier = JwtVerifier::from_env().unwrap_or_else(|e| {
        error!("Fail-closed JWT verifier config error: {e}");
        std::process::exit(1);
    });
    let revocations = verifier.revocations();
    let db = DbStore::from_env_optional().await.unwrap_or_else(|e| {
        error!("Fail-closed ScramDB config error: {e}");
        std::process::exit(1);
    });

    let users_map = match env::var("AUTH_USERS_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(users_file) => load_users_file(Path::new(&users_file)).unwrap_or_else(|e| {
            error!("{e}");
            std::process::exit(1);
        }),
        None => {
            if db.is_none() {
                error!("Missing required AUTH_USERS_FILE or DATABASE_URL env var");
                std::process::exit(1);
            }
            HashMap::new()
        }
    };

    if let Some(db_store) = &db {
        if !users_map.is_empty() {
            let now = chrono::Utc::now().timestamp();
            db_store
                .seed_users_if_missing(&users_map, now)
                .await
                .unwrap_or_else(|e| {
                    error!("Failed to seed users into ScramDB: {e}");
                    std::process::exit(1);
                });
        }
    }
    let users = Arc::new(users_map);

    let keystore_path = env::var("CRYPT_KEYSTORE_PATH").unwrap_or_else(|_| {
        error!("Missing required CRYPT_KEYSTORE_PATH env var");
        std::process::exit(1);
    });
    let key_meta =
        KeyStore::load_metadata_from_file(Path::new(&keystore_path)).unwrap_or_else(|e| {
            error!("Failed to load keystore metadata: {e}");
            std::process::exit(1);
        });

    let dummy_hash = Arc::new(
        Argon2::default()
            .hash_password(b"crypt-app-constant-time-dummy-pad")
            .expect("dummy Argon2id hash")
            .to_string(),
    );

    let cookie_secure = env::var("COOKIE_SECURE")
        .map(|v| !v.trim().eq_ignore_ascii_case("false"))
        .unwrap_or(true);

    let argon2_max = env::var("ARGON2_MAX_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_ARGON2_MAX_CONCURRENCY)
        .clamp(1, 16);

    let bind_addr = env::var("KEY_GATE_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8082".to_string());

    let argon2_guard = ConcurrencyGuard::new(argon2_max)
        .with_wait_timeout(Duration::from_secs(2))
        .with_error_code("RATE_LIMITED", "Too many concurrent login requests");

    let auth_cfg = TypedAuthConfig::new(Arc::new(verifier))
        .with_cookie_name(SESSION_COOKIE_NAME)
        .with_session_validator(Arc::new(KeyGateSessionValidator { db: db.clone() }));

    let state = AppState {
        issuer,
        users,
        dummy_hash,
        key_meta,
        cookie_secure,
        argon2_guard,
        revocations,
        db,
    };

    info!(
        bind = %bind_addr,
        cookie_secure,
        argon2_max,
        has_db = state.db.is_some(),
        "Starting key-gate"
    );

    let health_probes: Vec<_> = state.db.as_ref().map(DbStore::health_probe).into_iter().collect();

    let public_routes = Router::new()
        .route("/login", post(login))
        .route("/device-auth/challenge", post(device_auth_challenge))
        .route("/device-auth/verify", post(device_auth_verify));

    let authed_routes = Router::new()
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/devices/register", post(register_device))
        .route("/devices", get(list_devices))
        .route("/devices/approve", post(approve_device))
        .route("/devices/{device_id}/revoke", post(revoke_device_endpoint))
        .route_layer(from_fn_with_state(auth_cfg, typed_auth_middleware));

    let mut app = public_routes.merge(authed_routes).with_state(state);
    if health_probes.is_empty() {
        app = app.merge(health_router(vec![]));
    }

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    ServiceBuilder::new()
        .with_router(app)
        .with_health_probes(health_probes)
        .with_body_limit(64 * 1024)
        .with_context(crypt_context_config())
        .serve(listener)
        .await
}
