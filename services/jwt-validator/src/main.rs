use std::env;

use actix_web::{App, HttpResponse, HttpServer, get, http::StatusCode, web};
use shared_auth::{ApiError, ApiResult, AuthenticatedUser, JwtVerifier, ctx_for_user};
use shared_db::DbStore;
use tracing::{error, info, warn};

#[derive(Clone)]
struct ValidatorState {
    db: Option<DbStore>,
}

#[get("/verify")]
async fn verify(
    req: actix_web::HttpRequest,
    user: AuthenticatedUser,
    state: web::Data<ValidatorState>,
) -> ApiResult<HttpResponse> {
    let ctx = ctx_for_user(&user.user_id);
    let original_uri = req
        .headers()
        .get("X-Original-URI")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if (original_uri.starts_with("/api/vault/") || original_uri.starts_with("/ws/vault/"))
        && user.device_id.is_none()
    {
        return Err(ApiError::with_ctx(
            &ctx,
            StatusCode::FORBIDDEN,
            "DEVICE_TOKEN_REQUIRED",
            "Device-bound PoP token required for vault endpoints",
            false,
        ));
    }

    if let Some(db) = &state.db {
        let now = chrono::Utc::now().timestamp();
        let revoked = db.is_jti_revoked(&user.session_id, now).await.map_err(|err| {
            error!("ScramDB revocation lookup failed: {err}");
            ApiError::with_ctx(&ctx, StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Session verification unavailable", true)
        })?;
        if revoked {
            warn!(session_id = %user.session_id, "Rejected revoked JWT in jwt-validator");
            return Err(ApiError::with_ctx(&ctx, StatusCode::UNAUTHORIZED, "TOKEN_REVOKED", "Token has been revoked", false));
        }

        if let Some(device_id) = &user.device_id {
            let trusted = db.is_device_trusted(&user.user_id, device_id).await.map_err(|err| {
                error!("ScramDB device lookup failed: {err}");
                ApiError::with_ctx(&ctx, StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Device verification unavailable", true)
            })?;
            if !trusted {
                warn!(user_id = %user.user_id, device_id = %device_id, "Rejected untrusted or revoked device token");
                return Err(ApiError::with_ctx(&ctx, StatusCode::UNAUTHORIZED, "DEVICE_UNTRUSTED", "Device is no longer trusted", false));
            }
        }
    }

    let mut builder = HttpResponse::NoContent();
    builder
        .insert_header(("X-Auth-Sub", user.user_id))
        .insert_header(("X-Auth-Session", user.session_id));
    if let Some(device_id) = user.device_id {
        builder.insert_header(("X-Auth-Device", device_id));
    }
    Ok(builder.finish())
}

#[get("/health")]
async fn health(state: web::Data<ValidatorState>) -> HttpResponse {
    if let Some(db) = &state.db {
        if let Err(err) = db.ping().await {
            error!("ScramDB health ping failed: {err}");
            return HttpResponse::ServiceUnavailable().json(serde_json::json!({
                "status": "degraded",
                "db": "unavailable"
            }));
        }
    }

    HttpResponse::Ok()
        .content_type("application/json")
        .body(r#"{"status":"ok"}"#)
}

#[actix_web::main]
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
    let verifier_data = web::Data::new(verifier);

    let db = DbStore::from_env_optional().await.unwrap_or_else(|e| {
        error!("Fail-closed ScramDB connection error: {e}");
        std::process::exit(1);
    });
    let state = web::Data::new(ValidatorState { db });

    let bind_addr = env::var("JWT_VALIDATOR_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8084".to_string());

    info!(
        bind = %bind_addr,
        has_db = state.db.is_some(),
        "Starting jwt-validator"
    );

    HttpServer::new(move || {
        App::new()
            .app_data(verifier_data.clone())
            .app_data(state.clone())
            .service(verify)
            .service(health)
    })
    .bind(&bind_addr)?
    .run()
    .await
}
