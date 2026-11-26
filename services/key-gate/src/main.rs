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
use serde::{Deserialize, Serialize};
use shared_auth::{
    AuthenticatedUser, JwtIssuer, JwtVerifier, RevocationStore, generate_ed25519_keypair_pem,
};
use shared_protocol::SESSION_COOKIE_NAME;
use tokio::sync::Semaphore;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

const MAX_PASSWORD_BYTES: usize = 1024;
const DEFAULT_ARGON2_MAX_CONCURRENCY: usize = 4;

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
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username", &self.username)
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
}

#[post("/login")]
async fn login(
    req: web::Json<LoginRequest>,
    state: web::Data<AppState>,
) -> HttpResponse {
    let username = req.username.trim().to_string();
    let password = Zeroizing::new(req.password.clone());

    if username.is_empty()
        || password.is_empty()
        || username.len() > 128
        || password.len() > MAX_PASSWORD_BYTES
    {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "Invalid credentials",
            "code": "INVALID_CREDENTIALS"
        }));
    }

    let Ok(_permit) = tokio::time::timeout(
        Duration::from_secs(2),
        Arc::clone(&state.argon2_permits).acquire_owned(),
    )
    .await
    .map_err(|_| ())
    .and_then(|res| res.map_err(|_| ())) else {
        warn!("Login rate limited due to Argon2id concurrency saturation");
        return HttpResponse::TooManyRequests().json(serde_json::json!({
            "error": "Too many concurrent login requests",
            "code": "RATE_LIMITED"
        }));
    };

    let user_found = state.users.contains_key(&username);
    let stored_hash = state
        .users
        .get(&username)
        .cloned()
        .unwrap_or_else(|| (*state.dummy_hash).clone());

    let verify_result = tokio::task::spawn_blocking(move || {
        let Ok(parsed) = PasswordHash::new(&stored_hash) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    })
    .await;

    let password_ok = matches!(verify_result, Ok(true)) && user_found;
    if !password_ok {
        warn!(username = %username, "Failed login attempt");
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "Invalid credentials",
            "code": "INVALID_CREDENTIALS"
        }));
    }

    let Ok((token, claims)) = state.issuer.issue(&username) else {
        error!("Failed to sign JWT");
        return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": "Authentication service error",
            "code": "AUTH_ERROR"
        }));
    };

    let cookie = Cookie::build(SESSION_COOKIE_NAME, token.as_str())
        .path("/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(state.cookie_secure)
        .max_age(CookieDuration::seconds(state.issuer.ttl_secs()))
        .finish();

    info!(username = %username, session_id = %claims.jti, "User authenticated");

    HttpResponse::Ok().cookie(cookie).json(LoginResponse {
        username,
        expires_at: claims.exp,
        active_key_id: state.key_meta.active_key_id.clone(),
        suite: state.key_meta.suite.clone(),
    })
}

#[post("/logout")]
async fn logout(user: AuthenticatedUser, state: web::Data<AppState>) -> HttpResponse {
    if let Some(revocations) = &state.revocations {
        if let Err(err) = revocations.revoke(&user.session_id, user.claims.exp) {
            error!(session_id = %user.session_id, "Failed to persist JWT revocation: {err}");
            return HttpResponse::InternalServerError().json(serde_json::json!({
                "error": "Logout failed",
                "code": "LOGOUT_ERROR"
            }));
        }
    }

    let cookie = Cookie::build(SESSION_COOKIE_NAME, "")
        .path("/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(state.cookie_secure)
        .max_age(CookieDuration::ZERO)
        .finish();

    info!(username = %user.user_id, session_id = %user.session_id, "User logged out");

    HttpResponse::Ok().cookie(cookie).json(serde_json::json!({
        "status": "logged_out"
    }))
}

#[get("/me")]
async fn me(user: AuthenticatedUser, state: web::Data<AppState>) -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({
        "username": user.user_id,
        "session_id": user.session_id,
        "active_key_id": state.key_meta.active_key_id,
        "available_key_ids": state.key_meta.available_key_ids,
        "suite": state.key_meta.suite,
    }))
}

#[get("/health")]
async fn health() -> HttpResponse {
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
    let revocations = RevocationStore::from_env_optional().unwrap_or_else(|e| {
        error!("Fail-closed JWT revocation store config error: {e}");
        std::process::exit(1);
    });

    let users_file = env::var("AUTH_USERS_FILE").unwrap_or_else(|_| {
        error!("Missing required AUTH_USERS_FILE env var");
        std::process::exit(1);
    });
    let users = Arc::new(load_users_file(Path::new(&users_file)).unwrap_or_else(|e| {
        error!("{e}");
        std::process::exit(1);
    }));

    let keystore_path = env::var("CRYPT_KEYSTORE_PATH").unwrap_or_else(|_| {
        error!("Missing required CRYPT_KEYSTORE_PATH env var");
        std::process::exit(1);
    });
    let key_meta = KeyStore::load_metadata_from_file(Path::new(&keystore_path)).unwrap_or_else(|e| {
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
    });
    let verifier_data = web::Data::new(verifier);

    info!(
        bind = %bind_addr,
        cookie_secure,
        argon2_max,
        "Starting key-gate"
    );

    HttpServer::new(move || {
        App::new()
            .app_data(web::JsonConfig::default().limit(16 * 1024))
            .app_data(state.clone())
            .app_data(verifier_data.clone())
            .service(login)
            .service(logout)
            .service(me)
            .service(health)
    })
    .bind(&bind_addr)?
    .run()
    .await
}
