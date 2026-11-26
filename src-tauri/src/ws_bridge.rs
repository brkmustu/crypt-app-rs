use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use tauri::{AppHandle, Emitter};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tracing::{debug, warn};

/// Manages the native Bearer-authenticated WebSocket listener for `vault-relay` on Mobile/Desktop.
#[derive(Clone, Default)]
pub struct WsBridgeState {
    task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl WsBridgeState {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn disconnect(&self) {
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
        if ws_url.trim().is_empty() || bearer_token.trim().is_empty() {
            return Err("ws_url and bearer_token are required".to_string());
        }

        let mut request = ws_url
            .as_str()
            .into_client_request()
            .map_err(|e| format!("Invalid WebSocket URL: {e}"))?;
        let header_val = HeaderValue::from_str(&format!("Bearer {}", bearer_token.trim()))
            .map_err(|_| "Invalid Bearer token header value".to_string())?;
        request.headers_mut().insert(AUTHORIZATION, header_val);

        self.disconnect().await;
        let _ = app.emit("vault-ws-status", "connecting");

        let (ws_stream, _) = tokio_tungstenite::connect_async(request)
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
