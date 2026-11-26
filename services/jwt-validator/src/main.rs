use std::env;

use actix_web::{App, HttpResponse, HttpServer, get, web};
use shared_auth::{AuthenticatedUser, JwtVerifier};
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
) -> HttpResponse {
    let original_uri = req
        .headers()
        .get("X-Original-URI")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if (original_uri.starts_with("/api/vault/") || original_uri.starts_with("/ws/vault/"))
        && user.device_id.is_none()
    {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Device-bound PoP token required for vault endpoints",
            "code": "DEVICE_TOKEN_REQUIRED"
        }));
    }

    if let Some(db) = &state.db {
        let now = chrono::Utc::now().timestamp();
        match db.is_jti_revoked(&user.session_id, now).await {
            Ok(true) => {
                warn!(session_id = %user.session_id, "Rejected revoked JWT in jwt-validator");
                return HttpResponse::Unauthorized().json(serde_json::json!({
                    "error": "Token has been revoked",
                    "code": "TOKEN_REVOKED"
                }));
            }
            Err(err) => {
                error!("ScramDB revocation lookup failed: {err}");
                return HttpResponse::Unauthorized().json(serde_json::json!({
                    "error": "Session verification unavailable",
                    "code": "UNAUTHORIZED"
                }));
            }
            Ok(false) => {}
        }

        if let Some(device_id) = &user.device_id {
            match db.is_device_trusted(&user.user_id, device_id).await {
                Ok(true) => {}
                Ok(false) => {
                    warn!(user_id = %user.user_id, device_id = %device_id, "Rejected untrusted or revoked device token");
                    return HttpResponse::Unauthorized().json(serde_json::json!({
                        "error": "Device is no longer trusted",
                        "code": "DEVICE_UNTRUSTED"
                    }));
                }
                Err(err) => {
                    error!("ScramDB device lookup failed: {err}");
                    return HttpResponse::Unauthorized().json(serde_json::json!({
                        "error": "Device verification unavailable",
                        "code": "UNAUTHORIZED"
                    }));
                }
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
    builder.finish()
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
