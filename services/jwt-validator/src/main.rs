use std::env;

use axum::Router;
use axum::extract::{FromRef, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use clrinf_adapters::{ServiceBuilder, health_router};
use shared_auth::{ApiError, ApiResult, AuthenticatedUser, JwtVerifier, crypt_context_config};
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
) -> ApiResult<Response> {
    let original_uri = headers
        .get("X-Original-URI")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if (original_uri.starts_with("/api/vault/") || original_uri.starts_with("/ws/vault/"))
        && user.device_id.is_none()
    {
        return Err(ApiError::forbidden_code(
            "DEVICE_TOKEN_REQUIRED",
            "Device-bound PoP token required for vault endpoints",
        ));
    }

    if let Some(db) = &state.db {
        let now = chrono::Utc::now().timestamp();
        let revoked = db.is_jti_revoked(&user.session_id, now).await.map_err(|err| {
            error!("ScramDB revocation lookup failed: {err}");
            ApiError::unauthorized_code("UNAUTHORIZED", "Session verification unavailable")
        })?;
        if revoked {
            warn!(session_id = %user.session_id, "Rejected revoked JWT in jwt-validator");
            return Err(ApiError::unauthorized_code("TOKEN_REVOKED", "Token has been revoked"));
        }

        if let Some(device_id) = &user.device_id {
            let trusted = db.is_device_trusted(&user.user_id, device_id).await.map_err(|err| {
                error!("ScramDB device lookup failed: {err}");
                ApiError::unauthorized_code("UNAUTHORIZED", "Device verification unavailable")
            })?;
            if !trusted {
                warn!(user_id = %user.user_id, device_id = %device_id, "Rejected untrusted or revoked device token");
                return Err(ApiError::unauthorized_code("DEVICE_UNTRUSTED", "Device is no longer trusted"));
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
    Ok((StatusCode::NO_CONTENT, resp_headers).into_response())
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
    let probes: Vec<_> = db.as_ref().map(DbStore::health_probe).into_iter().collect();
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

    let mut app = Router::new().route("/verify", get(verify)).with_state(state);
    if probes.is_empty() {
        app = app.merge(health_router(vec![]));
    }

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    ServiceBuilder::new()
        .with_router(app)
        .with_health_probes(probes)
        .with_context(crypt_context_config())
        .serve(listener)
        .await
}
