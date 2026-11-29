use std::collections::HashMap;
use std::env;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{FromRequestParts, Request, State, ws::{Message as WsMessage, WebSocket, WebSocketUpgrade}};
use axum::response::{IntoResponse, Response};
use clrinf_adapters::VerifiedSession;
pub use clrinf_adapters::security::{MissingOriginPolicy, OriginAllowlist, origin_allowlist_middleware};
use shared_auth::{ApiError, ApiResult, Claims};
use shared_db::DbStore;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;
use tracing::{debug, info, warn};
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

/// Builds a fail-closed CSWSH `OriginAllowlist` from `ALLOWED_ORIGINS`, permitting missing
/// `Origin` only for cookie-free native/mobile clients carrying `Authorization: Bearer`.
pub fn load_origin_allowlist() -> Result<OriginAllowlist, String> {
    let raw = env::var("ALLOWED_ORIGINS")
        .map_err(|_| "Missing required ALLOWED_ORIGINS env var".to_string())?;
    let mut has_origin = false;
    for entry in raw.split(',') {
        if !entry.trim().trim_end_matches('/').is_empty() {
            has_origin = true;
            break;
        }
    }
    if !has_origin {
        return Err("ALLOWED_ORIGINS must list at least one origin".to_string());
    }
    Ok(OriginAllowlist::from_csv(&raw)
        .with_missing_origin_policy(MissingOriginPolicy::AllowOnlyWithBearerAndNoCookie))
}

fn remaining_token_ttl(exp_unix: i64) -> Duration {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let secs = (exp_unix - now).max(0) as u64;
    Duration::from_secs(secs)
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

pub async fn websocket(
    VerifiedSession(claims): VerifiedSession<Claims>,
    State(manager): State<DeviceWsManager>,
    State(db): State<DbStore>,
    req: Request,
) -> ApiResult<Response> {
    let (mut parts, _body) = req.into_parts();

    let device_id = claims.device_id.ok_or_else(|| {
        ApiError::forbidden_code(
            "DEVICE_TOKEN_REQUIRED",
            "Device-bound JWT required for vault WebSocket stream",
        )
    })?;

    let (conn_id, rx) = manager.register(&claims.sub, &device_id).await.map_err(|_| {
        ApiError::too_many_requests_code(
            "WS_CAPACITY_EXCEEDED",
            "Too many active WebSocket connections for device",
            None,
        )
    })?;

    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
        Ok(ws) => ws,
        Err(err) => {
            manager.remove(&claims.sub, &device_id, conn_id).await;
            return Ok(err.into_response());
        }
    };

    let user_id = claims.sub;
    let session_id = claims.jti;
    let token_ttl = remaining_token_ttl(claims.exp);

    info!(conn_id = %conn_id, user_id = %user_id, device_id = %device_id, "Device WebSocket connected");

    Ok(ws.max_frame_size(MAX_WS_FRAME_BYTES).on_upgrade(move |socket| {
        handle_socket(socket, manager, db, user_id, device_id, session_id, conn_id, rx, token_ttl)
    }))
}

#[allow(clippy::too_many_arguments)]
async fn handle_socket(
    mut socket: WebSocket,
    manager: DeviceWsManager,
    db: DbStore,
    user_id: String,
    device_id: String,
    session_id: String,
    conn_id: Uuid,
    mut rx: mpsc::Receiver<String>,
    token_ttl: Duration,
) {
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
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(WsMessage::Ping(bytes))) => {
                        last_pong = Instant::now();
                        if !matches!(tokio::time::timeout(SEND_TIMEOUT, socket.send(WsMessage::Pong(bytes))).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Pong(_))) => {
                        last_pong = Instant::now();
                    }
                    Some(Ok(WsMessage::Text(_)))
                    | Some(Ok(WsMessage::Binary(_)))
                    | Some(Ok(WsMessage::Close(_)))
                    | Some(Err(_))
                    | None => break,
                }
            }
            outbound = rx.recv() => {
                match outbound {
                    Some(msg) => {
                        if !is_ws_session_valid(&db, &user_id, &device_id, &session_id).await {
                            warn!(conn_id = %conn_id, user_id = %user_id, device_id = %device_id, "Closing WS on post-upgrade revocation");
                            break;
                        }
                        if !matches!(tokio::time::timeout(SEND_TIMEOUT, socket.send(WsMessage::Text(msg.into()))).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                    None => break,
                }
            }
            _ = ping_timer.tick() => {
                if !is_ws_session_valid(&db, &user_id, &device_id, &session_id).await {
                    warn!(conn_id = %conn_id, user_id = %user_id, device_id = %device_id, "Evicting revoked device/session WebSocket");
                    break;
                }
                if last_pong.elapsed() > PONG_TIMEOUT {
                    warn!(conn_id = %conn_id, user_id = %user_id, "Closing unresponsive WebSocket");
                    break;
                }
                if !matches!(tokio::time::timeout(SEND_TIMEOUT, socket.send(WsMessage::Ping(Bytes::new()))).await, Ok(Ok(()))) {
                    break;
                }
            }
        }
    }

    let _ = socket.send(WsMessage::Close(None)).await;
    manager.remove(&user_id, &device_id, conn_id).await;
    debug!(conn_id = %conn_id, user_id = %user_id, device_id = %device_id, "Device WebSocket disconnected");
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
        use axum::http::{HeaderMap, HeaderValue, StatusCode, header};

        let list = OriginAllowlist::from_csv("http://localhost:5173/")
            .with_missing_origin_policy(MissingOriginPolicy::AllowOnlyWithBearerAndNoCookie);

        let validate = |origins: &[&str], auth: Option<&str>, cookie: Option<&str>| {
            let mut headers = HeaderMap::new();
            for o in origins {
                headers.append(header::ORIGIN, HeaderValue::from_str(o).unwrap());
            }
            if let Some(a) = auth {
                headers.insert(header::AUTHORIZATION, HeaderValue::from_str(a).unwrap());
            }
            if let Some(c) = cookie {
                headers.insert(header::COOKIE, HeaderValue::from_str(c).unwrap());
            }
            list.validate_headers(&headers)
        };

        assert!(validate(&["http://localhost:5173"], None, Some("crypt_session=a")).is_ok());
        assert!(validate(&["http://localhost:5173/"], None, None).is_ok());
        assert_eq!(
            validate(&["http://evil.example"], Some("Bearer tok"), None).unwrap_err().status(),
            StatusCode::FORBIDDEN
        );
        // Duplicate Origin headers -> fail closed (MULTIPLE_ORIGINS)
        assert_eq!(
            validate(&["http://localhost:5173", "http://evil.example"], Some("Bearer tok"), None)
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );
        // Native Bearer without Origin and without Cookie -> allowed
        assert!(validate(&[], Some("Bearer tok"), None).is_ok());
        // Missing Origin WITH cookie -> blocked (CSWSH defense)
        assert_eq!(
            validate(&[], Some("Bearer tok"), Some("crypt_session=a")).unwrap_err().status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(validate(&[], None, None).unwrap_err().status(), StatusCode::FORBIDDEN);
    }
}
