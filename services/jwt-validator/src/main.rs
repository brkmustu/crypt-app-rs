use std::env;

use axum::extract::{FromRef, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use shared_auth::{AuthenticatedUser, JwtVerifier};
use shared_db::DbStore;
use tracing::{error, info, warn};

#[derive(Clone)]
struct ValidatorState {
    db: Option<DbStore>,
    verifier: JwtVerifier,
}

impl FromRef<ValidatorState> for JwtVerifier {
    fn from_ref(state: &ValidatorState) -> Self {
        state.verifier.clone()
    }
}

async fn verify(
    headers: HeaderMap,
    user: AuthenticatedUser,
    State(state): State<ValidatorState>,
) -> Response {
    let original_uri = headers
        .get("X-Original-URI")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if (original_uri.starts_with("/api/vault/") || original_uri.starts_with("/ws/vault/"))
        && user.device_id.is_none()
    {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Device-bound PoP token required for vault endpoints",
                "code": "DEVICE_TOKEN_REQUIRED"
            })),
        )
            .into_response();
    }

    if let Some(db) = &state.db {
        let now = chrono::Utc::now().timestamp();
        match db.is_jti_revoked(&user.session_id, now).await {
            Ok(true) => {
                warn!(session_id = %user.session_id, "Rejected revoked JWT in jwt-validator");
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({
                        "error": "Token has been revoked",
                        "code": "TOKEN_REVOKED"
                    })),
                )
                    .into_response();
            }
            Err(err) => {
                error!("ScramDB revocation lookup failed: {err}");
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({
                        "error": "Session verification unavailable",
                        "code": "UNAUTHORIZED"
                    })),
                )
                    .into_response();
            }
            Ok(false) => {}
        }

        if let Some(device_id) = &user.device_id {
            match db.is_device_trusted(&user.user_id, device_id).await {
                Ok(true) => {}
                Ok(false) => {
                    warn!(user_id = %user.user_id, device_id = %device_id, "Rejected untrusted or revoked device token");
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({
                            "error": "Device is no longer trusted",
                            "code": "DEVICE_UNTRUSTED"
                        })),
                    )
                        .into_response();
                }
                Err(err) => {
                    error!("ScramDB device lookup failed: {err}");
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({
                            "error": "Device verification unavailable",
                            "code": "UNAUTHORIZED"
                        })),
                    )
                        .into_response();
                }
            }
        }
    }

    let mut resp_headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(&user.user_id) {
        resp_headers.insert("X-Auth-Sub", v);
    }
    if let Ok(v) = HeaderValue::from_str(&user.session_id) {
        resp_headers.insert("X-Auth-Session", v);
    }
    if let Some(device_id) = user.device_id {
        if let Ok(v) = HeaderValue::from_str(&device_id) {
            resp_headers.insert("X-Auth-Device", v);
        }
    }
    (StatusCode::NO_CONTENT, resp_headers).into_response()
}

async fn health(State(state): State<ValidatorState>) -> Response {
    if let Some(db) = &state.db {
        if let Err(err) = db.ping().await {
            error!("ScramDB health ping failed: {err}");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "status": "degraded",
                    "db": "unavailable"
                })),
            )
                .into_response();
        }
    }

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"status":"ok"}"#,
    )
        .into_response()
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let verifier = JwtVerifier::from_env().unwrap_or_else(|e| {
        error!("Fail-closed JWT verifier config error: {e}");
        std::process::exit(1);
    });

    let db = DbStore::from_env_optional().await.unwrap_or_else(|e| {
        error!("Fail-closed ScramDB connection error: {e}");
        std::process::exit(1);
    });
    let state = ValidatorState { db, verifier };

    let bind_addr = env::var("JWT_VALIDATOR_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8084".to_string());

    info!(
        bind = %bind_addr,
        has_db = state.db.is_some(),
        "Starting jwt-validator"
    );

    let app = Router::new()
        .route("/verify", get(verify))
        .route("/health", get(health))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    axum::serve(listener, app).await
}
