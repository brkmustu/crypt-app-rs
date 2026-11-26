use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use actix_web::cookie::{Cookie, SameSite, time::Duration as CookieDuration};
use actix_web::{App, HttpResponse, HttpServer, get, post, web};
use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use backend::{KeyStore, PublicKeyMetadata};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use shared_auth::{
    AuthenticatedUser, JwtIssuer, JwtVerifier, RevocationStore, generate_ed25519_keypair_pem,
};
use shared_db::{AuthChallengeRecord, DbError, DbStore, DeviceRecord, DeviceStatus};
use shared_protocol::SESSION_COOKIE_NAME;
use tokio::sync::Semaphore;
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
    argon2_permits: Arc<Semaphore>,
    revocations: Option<RevocationStore>,
    db: Option<DbStore>,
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

fn error_json(status: actix_web::http::StatusCode, code: &str, msg: &str) -> HttpResponse {
    HttpResponse::build(status).json(serde_json::json!({
        "error": msg,
        "code": code,
    }))
}

async fn ensure_active_session(
    user: &AuthenticatedUser,
    state: &AppState,
) -> Result<(), Box<HttpResponse>> {
    let Some(db) = &state.db else {
        return Ok(());
    };

    let now = chrono::Utc::now().timestamp();
    match db.is_jti_revoked(&user.session_id, now).await {
        Ok(true) => {
            return Err(Box::new(error_json(
                actix_web::http::StatusCode::UNAUTHORIZED,
                "TOKEN_REVOKED",
                "Token has been revoked",
            )));
        }
        Err(err) => {
            error!("ScramDB revocation lookup failed: {err}");
            return Err(Box::new(error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )));
        }
        Ok(false) => {}
    }

    if let Some(device_id) = &user.device_id {
        match db.is_device_trusted(&user.user_id, device_id).await {
            Ok(true) => {}
            Ok(false) => {
                return Err(Box::new(error_json(
                    actix_web::http::StatusCode::UNAUTHORIZED,
                    "DEVICE_UNTRUSTED",
                    "Device is not trusted",
                )));
            }
            Err(err) => {
                error!("ScramDB device lookup failed: {err}");
                return Err(Box::new(error_json(
                    actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                    "DB_UNAVAILABLE",
                    "Database unavailable",
                )));
            }
        }
    }

    Ok(())
}

fn build_session_cookie(token: &str, cookie_secure: bool, ttl_secs: i64) -> Cookie<'_> {
    Cookie::build(SESSION_COOKIE_NAME, token)
        .path("/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(cookie_secure)
        .max_age(CookieDuration::seconds(ttl_secs))
        .finish()
}

#[post("/login")]
async fn login(
    req: web::Json<LoginRequest>,
    state: web::Data<AppState>,
) -> HttpResponse {
    let mut payload = req.into_inner();
    let username = payload.username.trim().to_string();
    let password = Zeroizing::new(std::mem::take(&mut payload.password));

    if username.is_empty()
        || password.is_empty()
        || username.len() > 128
        || password.len() > MAX_PASSWORD_BYTES
    {
        return error_json(
            actix_web::http::StatusCode::UNAUTHORIZED,
            "INVALID_CREDENTIALS",
            "Invalid credentials",
        );
    }

    let Ok(_permit) = tokio::time::timeout(
        Duration::from_secs(2),
        Arc::clone(&state.argon2_permits).acquire_owned(),
    )
    .await
    .map_err(|_| ())
    .and_then(|res| res.map_err(|_| ())) else {
        warn!("Login rate limited due to Argon2id concurrency saturation");
        return error_json(
            actix_web::http::StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "Too many concurrent login requests",
        );
    };

    let stored_hash_opt = if let Some(db) = &state.db {
        match db.get_user_password_hash(&username).await {
            Ok(found) => found,
            Err(err) => {
                error!("ScramDB user lookup failed: {err}");
                return error_json(
                    actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                    "DB_UNAVAILABLE",
                    "Authentication store unavailable",
                );
            }
        }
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

    let password_ok = matches!(verify_result, Ok(true)) && user_found;
    if !password_ok {
        warn!(username = ?username, "Failed login attempt");
        return error_json(
            actix_web::http::StatusCode::UNAUTHORIZED,
            "INVALID_CREDENTIALS",
            "Invalid credentials",
        );
    }

    // Security invariant: password-only login ALWAYS mints a deviceless JWT (`device_id: None`).
    // Device-bound JWTs require Ed25519 Proof-of-Possession via `/device-auth/verify`.
    let Ok((token, claims)) = state.issuer.issue(&username) else {
        error!("Failed to sign JWT");
        return error_json(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            "AUTH_ERROR",
            "Authentication service error",
        );
    };

    let cookie = build_session_cookie(token.as_str(), state.cookie_secure, state.issuer.ttl_secs());
    let access_token = if payload.include_token == Some(true) {
        Some(token.to_string())
    } else {
        None
    };

    info!(
        username = ?username,
        session_id = %claims.jti,
        "User authenticated (password session)"
    );

    HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .insert_header(("Pragma", "no-cache"))
        .cookie(cookie)
        .json(LoginResponse {
            username,
            expires_at: claims.exp,
            active_key_id: state.key_meta.active_key_id.clone(),
            suite: state.key_meta.suite.clone(),
            device_id: None,
            access_token,
        })
}

#[post("/logout")]
async fn logout(user: AuthenticatedUser, state: web::Data<AppState>) -> HttpResponse {
    if let Err(resp) = ensure_active_session(&user, &state).await {
        return *resp;
    }

    if let Some(db) = &state.db {
        if let Err(err) = db.revoke_jti(&user.session_id, user.claims.exp).await {
            error!(session_id = %user.session_id, "Failed to persist ScramDB revocation: {err}");
            return error_json(
                actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                "LOGOUT_ERROR",
                "Logout failed",
            );
        }
    }

    if let Some(revocations) = &state.revocations {
        if let Err(err) = revocations.revoke(&user.session_id, user.claims.exp) {
            error!(session_id = %user.session_id, "Failed to persist file revocation: {err}");
            return error_json(
                actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                "LOGOUT_ERROR",
                "Logout failed",
            );
        }
    }

    let cookie = build_session_cookie("", state.cookie_secure, 0);
    info!(username = %user.user_id, session_id = %user.session_id, "User logged out");

    HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .insert_header(("Pragma", "no-cache"))
        .cookie(cookie)
        .json(serde_json::json!({
            "status": "logged_out"
        }))
}

#[get("/me")]
async fn me(user: AuthenticatedUser, state: web::Data<AppState>) -> HttpResponse {
    if let Err(resp) = ensure_active_session(&user, &state).await {
        return *resp;
    }

    HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .insert_header(("Pragma", "no-cache"))
        .json(serde_json::json!({
            "username": user.user_id,
            "session_id": user.session_id,
            "device_id": user.device_id,
            "active_key_id": state.key_meta.active_key_id,
            "available_key_ids": state.key_meta.available_key_ids,
            "suite": state.key_meta.suite,
        }))
}

#[post("/devices/register")]
async fn register_device(
    user: AuthenticatedUser,
    req: web::Json<RegisterDeviceRequest>,
    state: web::Data<AppState>,
) -> HttpResponse {
    if let Err(resp) = ensure_active_session(&user, &state).await {
        return *resp;
    }

    let Some(db) = &state.db else {
        return error_json(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "DB_REQUIRED",
            "Device registry requires ScramDB configuration",
        );
    };

    let device_name = req.device_name.trim().to_string();
    let platform = req.platform.trim().to_ascii_lowercase();
    if device_name.is_empty()
        || device_name.len() > 64
        || !matches!(platform.as_str(), "web" | "android" | "ios" | "desktop")
    {
        return error_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_DEVICE_REQUEST",
            "Invalid device_name or platform",
        );
    }

    if req.public_identity.verify_self_consistency().is_err() {
        return error_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_PUBLIC_IDENTITY",
            "Device public identity failed cryptographic self-consistency",
        );
    }

    let Ok(sas_code) = req.public_identity.sas_code(&user.user_id) else {
        return error_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_PUBLIC_IDENTITY",
            "Failed to derive SAS verification code",
        );
    };

    let device_count = match db.count_all_devices(&user.user_id).await {
        Ok(cnt) => cnt,
        Err(err) => {
            error!("ScramDB count_all_devices failed: {err}");
            return error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };
    if device_count >= MAX_DEVICES_PER_USER {
        return error_json(
            actix_web::http::StatusCode::TOO_MANY_REQUESTS,
            "DEVICE_LIMIT_EXCEEDED",
            "Maximum registered devices per user reached",
        );
    }

    let now = chrono::Utc::now().timestamp();
    let allow_tofu = if device_count == 0 {
        match db
            .claim_tofu_bootstrap(&user.user_id, &req.public_identity.device_id, now)
            .await
        {
            Ok(claimed) => claimed,
            Err(err) => {
                error!("ScramDB claim_tofu_bootstrap failed: {err}");
                return error_json(
                    actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                    "DB_UNAVAILABLE",
                    "Database unavailable",
                );
            }
        }
    } else {
        false
    };

    let (status, trust_cert_json, approved_at) = if allow_tofu {
        let Some(cert) = &req.self_trust_cert else {
            return error_json(
                actix_web::http::StatusCode::BAD_REQUEST,
                "SELF_CERT_REQUIRED",
                "First device bootstrap requires a valid self-signed trust certificate",
            );
        };
        if cert.issuer_device_id != req.public_identity.device_id
            || cert.subject != req.public_identity
            || cert.expires_at.saturating_sub(cert.issued_at) > MAX_TRUST_CERT_TTL_SECS
            || verify_trust_cert(cert, &req.public_identity, &user.user_id, now).is_err()
        {
            return error_json(
                actix_web::http::StatusCode::BAD_REQUEST,
                "INVALID_TRUST_CERT",
                "Invalid self-signed device trust certificate",
            );
        }
        let Ok(cert_json) = serde_json::to_string(cert) else {
            return error_json(
                actix_web::http::StatusCode::BAD_REQUEST,
                "INVALID_TRUST_CERT",
                "Failed to serialize trust certificate",
            );
        };
        (DeviceStatus::Trusted, Some(cert_json), Some(now))
    } else {
        (DeviceStatus::Pending, None, None)
    };

    let Ok(public_identity_json) = serde_json::to_string(&req.public_identity) else {
        return error_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_PUBLIC_IDENTITY",
            "Failed to serialize public identity",
        );
    };

    let rec = DeviceRecord {
        device_id: req.public_identity.device_id.clone(),
        user_id: user.user_id.clone(),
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

    match db.insert_device(&rec).await {
        Ok(()) => {
            info!(
                user_id = %user.user_id,
                device_id = %rec.device_id,
                status = %rec.status.as_str(),
                "Registered client device"
            );
            HttpResponse::Created().json(serde_json::json!({
                "device_id": rec.device_id,
                "status": rec.status,
                "sas_code": sas_code,
                "qr_pairing_payload": {
                    "user_id": user.user_id,
                    "public_identity": req.public_identity,
                    "sas_code": rec.sas_code,
                }
            }))
        }
        Err(DbError::Conflict(msg)) => {
            error_json(actix_web::http::StatusCode::CONFLICT, "DEVICE_EXISTS", &msg)
        }
        Err(err) => {
            error!("ScramDB insert_device failed: {err}");
            error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )
        }
    }
}

#[get("/devices")]
async fn list_devices(user: AuthenticatedUser, state: web::Data<AppState>) -> HttpResponse {
    if let Err(resp) = ensure_active_session(&user, &state).await {
        return *resp;
    }
    let Some(db) = &state.db else {
        return error_json(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "DB_REQUIRED",
            "Device registry requires ScramDB configuration",
        );
    };

    let records = match db.list_devices_for_user(&user.user_id).await {
        Ok(list) => list,
        Err(err) => {
            error!("ScramDB list_devices_for_user failed: {err}");
            return error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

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

    HttpResponse::Ok().json(serde_json::json!({ "devices": entries }))
}

#[post("/devices/approve")]
async fn approve_device(
    user: AuthenticatedUser,
    req: web::Json<ApproveDeviceRequest>,
    state: web::Data<AppState>,
) -> HttpResponse {
    if let Err(resp) = ensure_active_session(&user, &state).await {
        return *resp;
    }
    let Some(db) = &state.db else {
        return error_json(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "DB_REQUIRED",
            "Device registry requires ScramDB configuration",
        );
    };

    let Some(caller_device_id) = user.device_id.as_deref() else {
        return error_json(
            actix_web::http::StatusCode::FORBIDDEN,
            "TRUSTED_DEVICE_REQUIRED",
            "Approving a new device requires an active trusted-device session",
        );
    };

    let caller_record = match db.get_device(caller_device_id).await {
        Ok(Some(rec)) if rec.user_id == user.user_id && rec.status == DeviceStatus::Trusted => rec,
        Ok(_) => {
            return error_json(
                actix_web::http::StatusCode::FORBIDDEN,
                "TRUSTED_DEVICE_REQUIRED",
                "Caller device is not trusted",
            );
        }
        Err(err) => {
            error!("ScramDB get_device (caller) failed: {err}");
            return error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

    if req.trust_cert.issuer_device_id != caller_device_id
        || req.trust_cert.subject.device_id == caller_device_id
    {
        return error_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_TRUST_CERT",
            "Trust certificate issuer must match caller trusted device",
        );
    }

    let Ok(caller_pub) =
        serde_json::from_str::<DevicePublicIdentity>(&caller_record.public_identity_json)
    else {
        return error_json(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            "CORRUPT_DEVICE_RECORD",
            "Stored caller device record invalid",
        );
    };

    let target_device_id = &req.trust_cert.subject.device_id;
    let target_record = match db.get_device(target_device_id).await {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            return error_json(
                actix_web::http::StatusCode::NOT_FOUND,
                "DEVICE_NOT_FOUND",
                "Target device not found",
            );
        }
        Err(err) => {
            error!("ScramDB get_device (target) failed: {err}");
            return error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

    if target_record.user_id != user.user_id {
        return error_json(
            actix_web::http::StatusCode::NOT_FOUND,
            "DEVICE_NOT_FOUND",
            "Target device not found",
        );
    }
    if target_record.status != DeviceStatus::Pending {
        return error_json(
            actix_web::http::StatusCode::CONFLICT,
            "DEVICE_NOT_PENDING",
            "Target device is not in pending state",
        );
    }

    let Ok(target_pub) =
        serde_json::from_str::<DevicePublicIdentity>(&target_record.public_identity_json)
    else {
        return error_json(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            "CORRUPT_DEVICE_RECORD",
            "Stored target device record invalid",
        );
    };

    if target_pub != req.trust_cert.subject {
        return error_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "SUBJECT_MISMATCH",
            "Certificate subject does not match registered device keys",
        );
    }

    let now = chrono::Utc::now().timestamp();
    if req.trust_cert.expires_at.saturating_sub(req.trust_cert.issued_at) > MAX_TRUST_CERT_TTL_SECS
        || verify_trust_cert(&req.trust_cert, &caller_pub, &user.user_id, now).is_err()
    {
        return error_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_TRUST_CERT",
            "Device trust certificate signature or timestamp invalid",
        );
    }

    let Ok(cert_json) = serde_json::to_string(&req.trust_cert) else {
        return error_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_TRUST_CERT",
            "Failed to serialize trust certificate",
        );
    };

    match db
        .approve_device(&user.user_id, target_device_id, &cert_json, now)
        .await
    {
        Ok(true) => {
            info!(
                user_id = %user.user_id,
                issuer_device_id = %caller_device_id,
                approved_device_id = %target_device_id,
                "Approved pending client device via DeviceTrustCert"
            );
            HttpResponse::Ok().json(serde_json::json!({
                "device_id": target_device_id,
                "status": "trusted",
                "approved_at": now
            }))
        }
        Ok(false) => error_json(
            actix_web::http::StatusCode::CONFLICT,
            "DEVICE_NOT_PENDING",
            "Target device status changed concurrently",
        ),
        Err(err) => {
            error!("ScramDB approve_device failed: {err}");
            error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )
        }
    }
}

#[post("/devices/{device_id}/revoke")]
async fn revoke_device_endpoint(
    user: AuthenticatedUser,
    path: web::Path<String>,
    state: web::Data<AppState>,
) -> HttpResponse {
    if let Err(resp) = ensure_active_session(&user, &state).await {
        return *resp;
    }
    let Some(caller_device_id) = user.device_id.as_deref() else {
        return error_json(
            actix_web::http::StatusCode::FORBIDDEN,
            "DEVICE_TOKEN_REQUIRED",
            "Revoking a device requires an active trusted-device PoP session",
        );
    };
    let Some(db) = &state.db else {
        return error_json(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "DB_REQUIRED",
            "Device registry requires ScramDB configuration",
        );
    };
    match db.is_device_trusted(&user.user_id, caller_device_id).await {
        Ok(true) => {}
        Ok(false) => {
            return error_json(
                actix_web::http::StatusCode::UNAUTHORIZED,
                "DEVICE_UNTRUSTED",
                "Caller device is not trusted",
            );
        }
        Err(err) => {
            error!("ScramDB is_device_trusted failed on revoke: {err}");
            return error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    }

    let target_device_id = path.into_inner();
    let now = chrono::Utc::now().timestamp();
    match db.revoke_device(&user.user_id, &target_device_id, now).await {
        Ok(true) => {
            info!(
                user_id = %user.user_id,
                revoked_device_id = %target_device_id,
                "Revoked client device"
            );
            HttpResponse::Ok().json(serde_json::json!({
                "device_id": target_device_id,
                "status": "revoked",
                "revoked_at": now
            }))
        }
        Ok(false) => error_json(
            actix_web::http::StatusCode::NOT_FOUND,
            "DEVICE_NOT_FOUND",
            "Active device not found",
        ),
        Err(err) => {
            error!("ScramDB revoke_device failed: {err}");
            error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )
        }
    }
}

#[post("/device-auth/challenge")]
async fn device_auth_challenge(
    req: web::Json<ChallengeRequest>,
    state: web::Data<AppState>,
) -> HttpResponse {
    let Some(db) = &state.db else {
        return error_json(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "DB_REQUIRED",
            "Device authentication requires ScramDB configuration",
        );
    };

    let username = req.username.trim().to_string();
    let device_id = req.device_id.trim().to_string();
    if username.is_empty()
        || device_id.is_empty()
        || username.len() > 128
        || device_id.len() > 128
    {
        return error_json(
            actix_web::http::StatusCode::UNAUTHORIZED,
            "INVALID_CREDENTIALS",
            "Authentication failed",
        );
    }

    match db.is_device_trusted(&username, &device_id).await {
        Ok(true) => {}
        Ok(false) => {
            return error_json(
                actix_web::http::StatusCode::UNAUTHORIZED,
                "INVALID_CREDENTIALS",
                "Authentication failed",
            );
        }
        Err(err) => {
            error!("ScramDB is_device_trusted failed: {err}");
            return error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    }

    let mut nonce = [0u8; 32];
    if getrandom::fill(&mut nonce).is_err() {
        return error_json(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            "AUTH_ERROR",
            "Challenge generation failed",
        );
    }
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

    if let Err(err) = db.create_challenge(&rec).await {
        error!("ScramDB create_challenge failed: {err}");
        return error_json(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "DB_UNAVAILABLE",
            "Database unavailable",
        );
    }

    HttpResponse::Ok().json(serde_json::json!({
        "challenge_id": challenge_id,
        "nonce_b64": nonce_b64,
        "expires_at": expires_at
    }))
}

#[post("/device-auth/verify")]
async fn device_auth_verify(
    req: web::Json<ChallengeVerifyRequest>,
    state: web::Data<AppState>,
) -> HttpResponse {
    let Some(db) = &state.db else {
        return error_json(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "DB_REQUIRED",
            "Device authentication requires ScramDB configuration",
        );
    };

    let username = req.username.trim().to_string();
    let device_id = req.device_id.trim().to_string();
    let challenge_id = req.challenge_id.trim().to_string();
    let signature_b64 = req.signature_b64.trim();

    if username.is_empty()
        || device_id.is_empty()
        || challenge_id.is_empty()
        || signature_b64.is_empty()
        || username.len() > 128
        || device_id.len() > 128
        || challenge_id.len() > 128
        || signature_b64.len() > 256
    {
        return error_json(
            actix_web::http::StatusCode::UNAUTHORIZED,
            "INVALID_CREDENTIALS",
            "Device authentication failed",
        );
    }

    let device_rec = match db.get_device(&device_id).await {
        Ok(Some(rec)) if rec.user_id == username && rec.status == DeviceStatus::Trusted => rec,
        Ok(_) => {
            return error_json(
                actix_web::http::StatusCode::UNAUTHORIZED,
                "INVALID_CREDENTIALS",
                "Device authentication failed",
            );
        }
        Err(err) => {
            error!("ScramDB get_device failed: {err}");
            return error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

    let now = chrono::Utc::now().timestamp();
    let challenge = match db
        .consume_challenge(&challenge_id, &username, &device_id, now)
        .await
    {
        Ok(Some(ch)) => ch,
        Ok(None) => {
            return error_json(
                actix_web::http::StatusCode::UNAUTHORIZED,
                "INVALID_CREDENTIALS",
                "Device authentication failed",
            );
        }
        Err(err) => {
            error!("ScramDB consume_challenge failed: {err}");
            return error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

    let Ok(pub_id) = serde_json::from_str::<DevicePublicIdentity>(&device_rec.public_identity_json)
    else {
        return error_json(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            "AUTH_ERROR",
            "Invalid stored device public identity",
        );
    };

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
        return error_json(
            actix_web::http::StatusCode::UNAUTHORIZED,
            "INVALID_CREDENTIALS",
            "Device authentication failed",
        );
    }

    let Ok((token, claims)) = state.issuer.issue_for_device(&username, Some(&device_id)) else {
        error!("Failed to sign device JWT");
        return error_json(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            "AUTH_ERROR",
            "Authentication service error",
        );
    };

    let cookie = build_session_cookie(token.as_str(), state.cookie_secure, state.issuer.ttl_secs());
    info!(username = ?username, device_id = ?device_id, session_id = %claims.jti, "Device authenticated via Ed25519 PoP");

    HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .insert_header(("Pragma", "no-cache"))
        .cookie(cookie)
        .json(LoginResponse {
            username,
            expires_at: claims.exp,
            active_key_id: state.key_meta.active_key_id.clone(),
            suite: state.key_meta.suite.clone(),
            device_id: Some(device_id),
            access_token: Some(token.to_string()),
        })
}

#[get("/health")]
async fn health(state: web::Data<AppState>) -> HttpResponse {
    if let Some(db) = &state.db {
        if let Err(err) = db.ping().await {
            error!("ScramDB health ping failed: {err}");
            return error_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    }

    HttpResponse::Ok().json(serde_json::json!({ "status": "ok" }))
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

#[actix_web::main]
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

    let state = web::Data::new(AppState {
        issuer,
        users,
        dummy_hash,
        key_meta,
        cookie_secure,
        argon2_permits: Arc::new(Semaphore::new(argon2_max)),
        revocations,
        db,
    });
    let verifier_data = web::Data::new(verifier);

    info!(
        bind = %bind_addr,
        cookie_secure,
        argon2_max,
        has_db = state.db.is_some(),
        "Starting key-gate"
    );

    HttpServer::new(move || {
        App::new()
            .app_data(web::JsonConfig::default().limit(64 * 1024))
            .app_data(state.clone())
            .app_data(verifier_data.clone())
            .service(login)
            .service(logout)
            .service(me)
            .service(register_device)
            .service(list_devices)
            .service(approve_device)
            .service(revoke_device_endpoint)
            .service(device_auth_challenge)
            .service(device_auth_verify)
            .service(health)
    })
    .bind(&bind_addr)?
    .run()
    .await
}
