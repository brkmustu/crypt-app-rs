use std::env;

use actix_web::{App, HttpResponse, HttpServer, get, web};
use shared_auth::{AuthenticatedUser, JwtVerifier};
use tracing::{error, info};

#[get("/verify")]
async fn verify(user: AuthenticatedUser) -> HttpResponse {
    HttpResponse::NoContent()
        .insert_header(("X-Auth-Sub", user.user_id))
        .insert_header(("X-Auth-Session", user.session_id))
        .finish()
}

#[get("/health")]
async fn health() -> HttpResponse {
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

    let bind_addr = env::var("JWT_VALIDATOR_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8084".to_string());

    info!(bind = %bind_addr, "Starting jwt-validator");

    HttpServer::new(move || {
        App::new()
            .app_data(verifier_data.clone())
            .service(verify)
            .service(health)
    })
    .bind(&bind_addr)?
    .run()
    .await
}
