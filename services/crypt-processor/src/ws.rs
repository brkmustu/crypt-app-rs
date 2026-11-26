use std::collections::{HashMap, HashSet};
use std::env;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use actix_web::{Error, HttpRequest, HttpResponse, get, http::header, web};
use actix_ws::Message as WsMessage;
use futures_util::StreamExt;
use shared_auth::AuthenticatedUser;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;
use tracing::{debug, info, warn};
use uuid::Uuid;

const WS_CHANNEL_CAPACITY: usize = 64;
const MAX_CONNS_PER_SESSION: usize = 8;
const MAX_TOTAL_CONNS: usize = 1024;
const PING_INTERVAL: Duration = Duration::from_secs(20);
const PONG_TIMEOUT: Duration = Duration::from_secs(60);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Hash, Eq, PartialEq)]
struct SessionKey {
    user_id: String,
    session_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegisterError {
    CapacityExceeded,
}

type SessionConnections = HashMap<Uuid, mpsc::Sender<String>>;
type SessionRegistry = Arc<Mutex<HashMap<SessionKey, SessionConnections>>>;

/// Session-isolated WebSocket connection registry with bounded per-connection channels.
/// Never broadcasts globally and never buffers or replays messages across connections.
#[derive(Clone, Default)]
pub struct WebSocketManager {
    sessions: SessionRegistry,
}

impl WebSocketManager {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn register(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> Result<(Uuid, mpsc::Receiver<String>), RegisterError> {
        let mut sessions = self.sessions.lock().await;

        // Prune any closed senders from aborted/failed upgrades before enforcing capacity caps.
        sessions.retain(|_, conns| {
            conns.retain(|_, tx| !tx.is_closed());
            !conns.is_empty()
        });

        let total_conns: usize = sessions.values().map(|m| m.len()).sum();
        if total_conns >= MAX_TOTAL_CONNS {
            return Err(RegisterError::CapacityExceeded);
        }

        let key = SessionKey {
            user_id: user_id.to_string(),
            session_id: session_id.to_string(),
        };
        let entry = sessions.entry(key).or_default();
        if entry.len() >= MAX_CONNS_PER_SESSION {
            return Err(RegisterError::CapacityExceeded);
        }

        let conn_id = Uuid::new_v4();
        let (tx, rx) = mpsc::channel(WS_CHANNEL_CAPACITY);
        entry.insert(conn_id, tx);
        Ok((conn_id, rx))
    }

    /// Deliver `payload` strictly to connections belonging to `(user_id, session_id)`.
    pub async fn deliver_to_session(&self, user_id: &str, session_id: &str, payload: String) -> usize {
        let key = SessionKey {
            user_id: user_id.to_string(),
            session_id: session_id.to_string(),
        };

        let mut sessions = self.sessions.lock().await;
        let Some(conns) = sessions.get_mut(&key) else {
            return 0;
        };

        let mut delivered = 0usize;
        conns.retain(|conn_id, tx| match tx.try_send(payload.clone()) {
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

        if conns.is_empty() {
            sessions.remove(&key);
        }

        delivered
    }

    pub async fn remove(&self, user_id: &str, session_id: &str, conn_id: Uuid) {
        let key = SessionKey {
            user_id: user_id.to_string(),
            session_id: session_id.to_string(),
        };
        let mut sessions = self.sessions.lock().await;
        if let Some(conns) = sessions.get_mut(&key) {
            conns.remove(&conn_id);
            if conns.is_empty() {
                sessions.remove(&key);
            }
        }
    }
}

/// Fail-closed WebSocket `Origin` header allowlist.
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

    pub fn is_allowed(&self, origin_header: Option<&str>) -> bool {
        let Some(origin) = origin_header else {
            return false;
        };
        let normalized = origin.trim().trim_end_matches('/');
        self.allowed.contains(normalized)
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

#[get("/ws")]
pub async fn websocket(
    req: HttpRequest,
    body: web::Payload,
    user: AuthenticatedUser,
    manager: web::Data<WebSocketManager>,
    origins: web::Data<OriginAllowlist>,
) -> Result<HttpResponse, Error> {
    let origin_header = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok());
    if !origins.is_allowed(origin_header) {
        warn!(user_id = %user.user_id, "Rejected WebSocket upgrade due to disallowed Origin");
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Disallowed origin",
            "code": "ORIGIN_FORBIDDEN"
        })));
    }

    let (conn_id, mut rx) = match manager.register(&user.user_id, &user.session_id).await {
        Ok(pair) => pair,
        Err(RegisterError::CapacityExceeded) => {
            return Ok(HttpResponse::TooManyRequests().json(serde_json::json!({
                "error": "Too many active WebSocket connections",
                "code": "WS_CAPACITY_EXCEEDED"
            })));
        }
    };

    let (response, mut session, mut msg_stream) = match actix_ws::handle(&req, body) {
        Ok(parts) => parts,
        Err(err) => {
            manager.remove(&user.user_id, &user.session_id, conn_id).await;
            return Err(err);
        }
    };

    let manager_clone = manager.get_ref().clone();
    let user_id = user.user_id;
    let session_id = user.session_id;
    let token_ttl = remaining_token_ttl(user.claims.exp);

    info!(conn_id = %conn_id, user_id = %user_id, "Authenticated WebSocket connected");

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
                        Some(Ok(WsMessage::Close(_))) | None => break,
                        Some(Err(_)) => break,
                        _ => {}
                    }
                }
                outbound = rx.recv() => {
                    match outbound {
                        Some(msg) => {
                            if !matches!(tokio::time::timeout(SEND_TIMEOUT, session.text(msg)).await, Ok(Ok(()))) {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                _ = ping_timer.tick() => {
                    if last_pong.elapsed() > PONG_TIMEOUT {
                        warn!(conn_id = %conn_id, user_id = %user_id, "Closing stale WebSocket after Pong timeout");
                        break;
                    }
                    if !matches!(tokio::time::timeout(SEND_TIMEOUT, session.ping(b"")).await, Ok(Ok(()))) {
                        break;
                    }
                }
            }
        }

        manager_clone.remove(&user_id, &session_id, conn_id).await;
        debug!(conn_id = %conn_id, user_id = %user_id, "WebSocket disconnected");
    });

    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn delivers_only_to_matching_user_and_session() {
        let mgr = WebSocketManager::new();
        let (id_a1, mut rx_a1) = mgr.register("alice", "sess-1").await.unwrap();
        let (_id_a2, mut rx_a2) = mgr.register("alice", "sess-2").await.unwrap();
        let (_id_b1, mut rx_b1) = mgr.register("bob", "sess-1").await.unwrap();

        let delivered = mgr
            .deliver_to_session("alice", "sess-1", "{\"ok\":true}".to_string())
            .await;
        assert_eq!(delivered, 1);

        assert_eq!(rx_a1.try_recv().unwrap(), "{\"ok\":true}");
        assert!(rx_a2.try_recv().is_err());
        assert!(rx_b1.try_recv().is_err());

        mgr.remove("alice", "sess-1", id_a1).await;
        assert_eq!(
            mgr.deliver_to_session("alice", "sess-1", "after-remove".to_string())
                .await,
            0
        );
    }

    #[tokio::test]
    async fn enforces_per_session_connection_limit_and_prunes_closed_slots() {
        let mgr = WebSocketManager::new();
        let mut live_rxs = Vec::new();
        for _ in 0..MAX_CONNS_PER_SESSION {
            let (_id, rx) = mgr.register("alice", "sess-1").await.unwrap();
            live_rxs.push(rx);
        }
        let overflow = mgr.register("alice", "sess-1").await;
        assert_eq!(overflow.err(), Some(RegisterError::CapacityExceeded));

        // Drop all receivers (simulating failed/closed sockets) and ensure register prunes them.
        drop(live_rxs);
        let (_id_new, _rx_new) = mgr.register("alice", "sess-1").await.unwrap();
    }

    #[test]
    fn origin_allowlist_requires_exact_match() {
        let allowlist = OriginAllowlist {
            allowed: ["http://localhost", "https://app.example.com"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        };
        assert!(allowlist.is_allowed(Some("http://localhost")));
        assert!(allowlist.is_allowed(Some("http://localhost/")));
        assert!(!allowlist.is_allowed(None));
        assert!(!allowlist.is_allowed(Some("https://evil.example")));
    }
}
