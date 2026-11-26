use std::collections::{HashMap, HashSet};
use std::env;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use actix_web::{Error, HttpRequest, HttpResponse, get, http::header, web};
use actix_ws::Message as WsMessage;
use futures_util::StreamExt;
use shared_auth::{AuthenticatedUser, extract_token_from_headers};
use shared_db::DbStore;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

const WS_CHANNEL_CAPACITY: usize = 64;
const MAX_CONNS_PER_DEVICE: usize = 4;
const MAX_CONNS_PER_USER: usize = 16;
const MAX_TOTAL_CONNS: usize = 1024;
const MAX_WS_FRAME_BYTES: usize = 16 * 1024;
const PING_INTERVAL: Duration = Duration::from_secs(20);
const PONG_TIMEOUT: Duration = Duration::from_secs(60);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Hash, Eq, PartialEq)]
struct DeviceKey {
    user_id: String,
    device_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegisterError {
    CapacityExceeded,
}

type DeviceConnections = HashMap<Uuid, mpsc::Sender<String>>;
type DeviceRegistry = Arc<Mutex<HashMap<DeviceKey, DeviceConnections>>>;

/// Device-isolated WebSocket registry keyed by `(user_id, device_id)`.
#[derive(Clone, Default)]
pub struct DeviceWsManager {
    devices: DeviceRegistry,
}

impl DeviceWsManager {
    pub fn new() -> Self {
        Self {
            devices: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn register(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<(Uuid, mpsc::Receiver<String>), RegisterError> {
        let mut devices = self.devices.lock().await;

        devices.retain(|_, conns| {
            conns.retain(|_, tx| !tx.is_closed());
            !conns.is_empty()
        });

        let total_conns: usize = devices.values().map(|m| m.len()).sum();
        if total_conns >= MAX_TOTAL_CONNS {
            return Err(RegisterError::CapacityExceeded);
        }

        let user_conns: usize = devices
            .iter()
            .filter(|(k, _)| k.user_id == user_id)
            .map(|(_, m)| m.len())
            .sum();
        if user_conns >= MAX_CONNS_PER_USER {
            return Err(RegisterError::CapacityExceeded);
        }

        let key = DeviceKey {
            user_id: user_id.to_string(),
            device_id: device_id.to_string(),
        };
        let entry = devices.entry(key).or_default();
        if entry.len() >= MAX_CONNS_PER_DEVICE {
            return Err(RegisterError::CapacityExceeded);
        }

        let conn_id = Uuid::new_v4();
        let (tx, rx) = mpsc::channel(WS_CHANNEL_CAPACITY);
        entry.insert(conn_id, tx);
        Ok((conn_id, rx))
    }

    /// Deliver a Zero-Knowledge event strictly to `(user_id, recipient_device_id)`.
    pub async fn deliver_to_device(
        &self,
        user_id: &str,
        device_id: &str,
        payload: &str,
    ) -> usize {
        let key = DeviceKey {
            user_id: user_id.to_string(),
            device_id: device_id.to_string(),
        };

        let mut devices = self.devices.lock().await;
        let Some(conns) = devices.get_mut(&key) else {
            return 0;
        };

        let delivered = send_to_conns(conns, user_id, payload);
        if conns.is_empty() {
            devices.remove(&key);
        }
        delivered
    }

    /// Deliver `VaultUpdated` sync notifications to every OTHER connected device of `user_id`.
    pub async fn deliver_to_other_devices(
        &self,
        user_id: &str,
        exclude_device_id: &str,
        payload: &str,
    ) -> usize {
        let mut devices = self.devices.lock().await;
        let mut total_delivered = 0usize;

        devices.retain(|key, conns| {
            if key.user_id == user_id && key.device_id != exclude_device_id {
                total_delivered += send_to_conns(conns, user_id, payload);
            } else {
                conns.retain(|_, tx| !tx.is_closed());
            }
            !conns.is_empty()
        });

        total_delivered
    }

    pub async fn remove(&self, user_id: &str, device_id: &str, conn_id: Uuid) {
        let key = DeviceKey {
            user_id: user_id.to_string(),
            device_id: device_id.to_string(),
        };
        let mut devices = self.devices.lock().await;
        if let Some(conns) = devices.get_mut(&key) {
            conns.remove(&conn_id);
            if conns.is_empty() {
                devices.remove(&key);
            }
        }
    }
}

fn send_to_conns(conns: &mut DeviceConnections, user_id: &str, payload: &str) -> usize {
    let mut delivered = 0usize;
    conns.retain(|conn_id, tx| match tx.try_send(payload.to_string()) {
        Ok(()) => {
            delivered += 1;
            true
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            warn!(conn_id = %conn_id, user_id = %user_id, "Dropping slow WebSocket consumer");
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    });
    delivered
}

/// Fail-closed WebSocket `Origin` allowlist supporting browser origins and cookie-free native Bearer clients.
#[derive(Clone, Debug)]
pub struct OriginAllowlist {
    allowed: HashSet<String>,
}

impl OriginAllowlist {
    pub fn from_env() -> Result<Self, String> {
        let raw = env::var("ALLOWED_ORIGINS")
            .map_err(|_| "Missing required ALLOWED_ORIGINS env var".to_string())?;
        let allowed: HashSet<String> = raw
            .split(',')
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if allowed.is_empty() {
            return Err("ALLOWED_ORIGINS must list at least one origin".to_string());
        }
        Ok(Self { allowed })
    }

    pub fn is_allowed_request(
        &self,
        origin_header: Option<&str>,
        auth_header: Option<&str>,
        cookie_header: Option<&str>,
    ) -> bool {
        if let Some(origin) = origin_header {
            let normalized = origin.trim().trim_end_matches('/');
            return self.allowed.contains(normalized);
        }

        // Native mobile/Tauri WebSocket clients omit `Origin`, allowed ONLY with Bearer auth and zero cookies.
        let has_bearer = extract_token_from_headers(auth_header, None).is_some();
        let has_cookie = cookie_header.is_some_and(|c| !c.trim().is_empty());
        has_bearer && !has_cookie
    }
}

fn remaining_token_ttl(exp_unix: i64) -> Duration {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let secs = (exp_unix - now).max(0) as u64;
    Duration::from_secs(secs)
}

fn single_utf8_header(
    headers: &actix_web::http::header::HeaderMap,
    name: header::HeaderName,
) -> Result<Option<&str>, ()> {
    let mut vals = headers.get_all(name);
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

async fn is_ws_session_valid(
    db: &DbStore,
    user_id: &str,
    device_id: &str,
    session_id: &str,
) -> bool {
    let now = chrono::Utc::now().timestamp();
    if !matches!(db.is_jti_revoked(session_id, now).await, Ok(false)) {
        return false;
    }
    matches!(db.is_device_trusted(user_id, device_id).await, Ok(true))
}

#[get("/ws")]
pub async fn websocket(
    req: HttpRequest,
    body: web::Payload,
    user: AuthenticatedUser,
    manager: web::Data<DeviceWsManager>,
    origins: web::Data<OriginAllowlist>,
    db: web::Data<DbStore>,
) -> Result<HttpResponse, Error> {
    let Ok(origin_header) = single_utf8_header(req.headers(), header::ORIGIN) else {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Invalid Origin header",
            "code": "ORIGIN_FORBIDDEN"
        })));
    };
    let Ok(auth_header) = single_utf8_header(req.headers(), header::AUTHORIZATION) else {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Invalid Authorization header",
            "code": "ORIGIN_FORBIDDEN"
        })));
    };
    let mut has_invalid_cookie = false;
    let mut first_cookie: Option<&str> = None;
    for val in req.headers().get_all(header::COOKIE) {
        match val.to_str() {
            Ok(s) if !s.trim().is_empty() && first_cookie.is_none() => first_cookie = Some(s),
            Ok(_) => {}
            Err(_) => {
                has_invalid_cookie = true;
                break;
            }
        }
    }
    if has_invalid_cookie {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Invalid Cookie header",
            "code": "ORIGIN_FORBIDDEN"
        })));
    }

    if !origins.is_allowed_request(origin_header, auth_header, first_cookie) {
        warn!(user_id = %user.user_id, "Rejected WebSocket upgrade due to Origin/CSWSH policy");
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Disallowed origin",
            "code": "ORIGIN_FORBIDDEN"
        })));
    }

    let Some(device_id) = user.device_id.clone() else {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Device-bound JWT required for vault WebSocket stream",
            "code": "DEVICE_TOKEN_REQUIRED"
        })));
    };

    let now = chrono::Utc::now().timestamp();
    match db.is_jti_revoked(&user.session_id, now).await {
        Ok(true) => {
            return Ok(HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "Session token revoked",
                "code": "TOKEN_REVOKED"
            })));
        }
        Err(err) => {
            error!("ScramDB revocation check failed on WS upgrade: {err}");
            return Ok(HttpResponse::ServiceUnavailable().json(serde_json::json!({
                "error": "Database unavailable",
                "code": "DB_UNAVAILABLE"
            })));
        }
        Ok(false) => {}
    }

    match db.is_device_trusted(&user.user_id, &device_id).await {
        Ok(true) => {}
        Ok(false) => {
            return Ok(HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "Device is untrusted or revoked",
                "code": "DEVICE_UNTRUSTED"
            })));
        }
        Err(err) => {
            error!("ScramDB device check failed on WS upgrade: {err}");
            return Ok(HttpResponse::ServiceUnavailable().json(serde_json::json!({
                "error": "Database unavailable",
                "code": "DB_UNAVAILABLE"
            })));
        }
    }

    let (conn_id, mut rx) = match manager.register(&user.user_id, &device_id).await {
        Ok(pair) => pair,
        Err(RegisterError::CapacityExceeded) => {
            return Ok(HttpResponse::TooManyRequests().json(serde_json::json!({
                "error": "Too many active WebSocket connections for device",
                "code": "WS_CAPACITY_EXCEEDED"
            })));
        }
    };

    let (response, mut session, msg_stream) = match actix_ws::handle(&req, body) {
        Ok(parts) => parts,
        Err(err) => {
            manager.remove(&user.user_id, &device_id, conn_id).await;
            return Err(err);
        }
    };
    let mut msg_stream = msg_stream.max_frame_size(MAX_WS_FRAME_BYTES);

    let manager_clone = manager.get_ref().clone();
    let db_task = db.get_ref().clone();
    let user_id = user.user_id;
    let session_id = user.session_id;
    let token_ttl = remaining_token_ttl(user.claims.exp);

    info!(conn_id = %conn_id, user_id = %user_id, device_id = %device_id, "Device WebSocket connected");

    actix_web::rt::spawn(async move {
        let mut ping_timer = tokio::time::interval(PING_INTERVAL);
        let mut last_pong = Instant::now();
        let token_expiry = tokio::time::sleep(token_ttl);
        tokio::pin!(token_expiry);

        loop {
            tokio::select! {
                _ = &mut token_expiry => {
                    debug!(conn_id = %conn_id, user_id = %user_id, "Closing WebSocket on JWT expiration");
                    break;
                }
                incoming = msg_stream.next() => {
                    match incoming {
                        Some(Ok(WsMessage::Ping(bytes))) => {
                            last_pong = Instant::now();
                            if !matches!(tokio::time::timeout(SEND_TIMEOUT, session.pong(&bytes)).await, Ok(Ok(()))) {
                                break;
                            }
                        }
                        Some(Ok(WsMessage::Pong(_))) => {
                            last_pong = Instant::now();
                        }
                        Some(Ok(WsMessage::Text(_)))
                        | Some(Ok(WsMessage::Binary(_)))
                        | Some(Ok(WsMessage::Continuation(_)))
                        | Some(Ok(WsMessage::Close(_)))
                        | Some(Err(_))
                        | None => break,
                        _ => {}
                    }
                }
                outbound = rx.recv() => {
                    match outbound {
                        Some(msg) => {
                            if !is_ws_session_valid(&db_task, &user_id, &device_id, &session_id).await {
                                warn!(conn_id = %conn_id, user_id = %user_id, device_id = %device_id, "Closing WS on post-upgrade revocation");
                                break;
                            }
                            if !matches!(tokio::time::timeout(SEND_TIMEOUT, session.text(msg)).await, Ok(Ok(()))) {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                _ = ping_timer.tick() => {
                    if !is_ws_session_valid(&db_task, &user_id, &device_id, &session_id).await {
                        warn!(conn_id = %conn_id, user_id = %user_id, device_id = %device_id, "Evicting revoked device/session WebSocket");
                        break;
                    }
                    if last_pong.elapsed() > PONG_TIMEOUT {
                        warn!(conn_id = %conn_id, user_id = %user_id, "Closing unresponsive WebSocket");
                        break;
                    }
                    if !matches!(tokio::time::timeout(SEND_TIMEOUT, session.ping(b"")).await, Ok(Ok(()))) {
                        break;
                    }
                }
            }
        }

        let _ = session.close(None).await;
        manager_clone.remove(&user_id, &device_id, conn_id).await;
        debug!(conn_id = %conn_id, user_id = %user_id, device_id = %device_id, "Device WebSocket disconnected");
    });

    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn delivers_only_to_matching_user_and_device() {
        let mgr = DeviceWsManager::new();
        let (_id_a1, mut rx_a1) = mgr.register("alice", "dev-1").await.unwrap();
        let (_id_a2, mut rx_a2) = mgr.register("alice", "dev-2").await.unwrap();
        let (_id_b1, mut rx_b1) = mgr.register("bob", "dev-1").await.unwrap();

        let delivered = mgr.deliver_to_device("alice", "dev-2", "transfer-secret").await;
        assert_eq!(delivered, 1);

        assert_eq!(rx_a2.try_recv().unwrap(), "transfer-secret");
        assert!(rx_a1.try_recv().is_err());
        assert!(rx_b1.try_recv().is_err());

        let sync_delivered = mgr
            .deliver_to_other_devices("alice", "dev-1", "vault-sync-event")
            .await;
        assert_eq!(sync_delivered, 1);
        assert_eq!(rx_a2.try_recv().unwrap(), "vault-sync-event");
        assert!(rx_a1.try_recv().is_err());
        assert!(rx_b1.try_recv().is_err());
    }

    #[tokio::test]
    async fn enforces_per_device_connection_limit_and_prunes_closed_slots() {
        let mgr = DeviceWsManager::new();
        let mut rxs = Vec::new();
        for _ in 0..MAX_CONNS_PER_DEVICE {
            let (_id, rx) = mgr.register("alice", "dev-1").await.unwrap();
            rxs.push(rx);
        }
        assert_eq!(
            mgr.register("alice", "dev-1").await.unwrap_err(),
            RegisterError::CapacityExceeded
        );

        rxs.pop();
        assert!(mgr.register("alice", "dev-1").await.is_ok());
    }

    #[test]
    fn origin_allowlist_requires_exact_match_and_allows_native_bearer_without_cookie() {
        let mut allowed = HashSet::new();
        allowed.insert("http://localhost:5173".to_string());
        let list = OriginAllowlist { allowed };

        assert!(list.is_allowed_request(Some("http://localhost:5173"), None, Some("crypt_session=a")));
        assert!(list.is_allowed_request(Some("http://localhost:5173/"), None, None));
        assert!(!list.is_allowed_request(Some("http://evil.example"), Some("Bearer tok"), None));
        // Native Bearer without Origin and without Cookie -> allowed
        assert!(list.is_allowed_request(None, Some("Bearer tok"), None));
        // Missing Origin WITH cookie -> blocked (CSWSH defense)
        assert!(!list.is_allowed_request(None, Some("Bearer tok"), Some("crypt_session=a")));
        assert!(!list.is_allowed_request(None, None, None));
    }
}
