use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use tauri::{AppHandle, Emitter};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::http::{HeaderValue, Uri};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{debug, warn};
use zeroize::Zeroizing;

const MAX_WS_MESSAGE_BYTES: usize = 64 * 1024;

/// Validate relay WebSocket URL (strict `wss://`, with `ws://` permitted ONLY on loopback).
pub fn validate_relay_ws_url(ws_url: &str) -> Result<String, String> {
    let trimmed = ws_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.contains('#')
    {
        return Err("Invalid WebSocket URL".to_string());
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|_| "Malformed WebSocket URL".to_string())?;
    let authority = uri
        .authority()
        .ok_or_else(|| "Missing WebSocket host".to_string())?;
    if authority.as_str().contains('@') {
        return Err("Userinfo not allowed in WebSocket URL".to_string());
    }
    let scheme = uri.scheme_str().unwrap_or("");
    let host = uri
        .host()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");
    match scheme {
        "wss" => {}
        "ws" if is_loopback => {}
        "ws" => {
            return Err("Cleartext ws:// is permitted only for loopback development".to_string());
        }
        _ => return Err("WebSocket URL scheme must be wss://".to_string()),
    }
    let path = uri.path();
    if path != "/ws/vault/" && path != "/ws" {
        return Err("Invalid WebSocket endpoint path".to_string());
    }
    Ok(trimmed.to_string())
}

/// Manages the native Bearer-authenticated WebSocket listener for `vault-relay` on Mobile/Desktop.
#[derive(Clone, Default)]
pub struct WsBridgeState {
    task: Arc<Mutex<Option<JoinHandle<()>>>>,
    connect_lock: Arc<Mutex<()>>,
}

impl WsBridgeState {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn disconnect(&self) {
        let _guard = self.connect_lock.lock().await;
        if let Some(handle) = self.task.lock().await.take() {
            handle.abort();
        }
    }

    pub async fn connect(
        &self,
        app: AppHandle,
        ws_url: String,
        bearer_token: String,
    ) -> Result<(), String> {
        let _guard = self.connect_lock.lock().await;
        let validated_url = validate_relay_ws_url(&ws_url)?;
        let token = Zeroizing::new(bearer_token.trim().to_string());
        if token.is_empty() || token.chars().any(char::is_whitespace) {
            return Err("Invalid Bearer token".to_string());
        }

        let mut request = validated_url
            .as_str()
            .into_client_request()
            .map_err(|e| format!("Invalid WebSocket URL: {e}"))?;
        let header_val = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
            .map_err(|_| "Invalid Bearer token header value".to_string())?;
        request.headers_mut().insert(AUTHORIZATION, header_val);

        if let Some(prev) = self.task.lock().await.take() {
            prev.abort();
        }
        let _ = app.emit("vault-ws-status", "connecting");

        let mut ws_config = WebSocketConfig::default();
        ws_config.max_message_size = Some(MAX_WS_MESSAGE_BYTES);
        ws_config.max_frame_size = Some(MAX_WS_MESSAGE_BYTES);

        let (ws_stream, _) =
            tokio_tungstenite::connect_async_with_config(request, Some(ws_config), false)
                .await
                .map_err(|e| {
                    let _ = app.emit("vault-ws-status", "error");
                    format!("WebSocket connect failed: {e}")
                })?;

        let _ = app.emit("vault-ws-status", "connected");

        let handle = tokio::spawn(async move {
            let (mut write, mut read) = ws_stream.split();
            while let Some(frame) = read.next().await {
                match frame {
                    Ok(Message::Text(text)) => {
                        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text) {
                            let _ = app.emit("vault-ws-event", parsed);
                        }
                    }
                    Ok(Message::Ping(payload)) => {
                        if let Err(err) = write.send(Message::Pong(payload)).await {
                            debug!(error = %err, "Failed to send WS Pong");
                            break;
                        }
                    }
                    Ok(Message::Close(_)) => {
                        break;
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn!(error = %err, "Native mobile WebSocket error");
                        let _ = app.emit("vault-ws-status", "error");
                        break;
                    }
                }
            }
            let _ = app.emit("vault-ws-status", "disconnected");
        });

        *self.task.lock().await = Some(handle);
        Ok(())
    }
}
