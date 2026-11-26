mod error;
mod ws;

use std::env;
use std::path::Path;
use std::sync::Arc;

use actix_web::{App, HttpResponse, HttpServer, get, web};
use backend::{CryptService, EncryptedEnvelope, KeyStore};
use error::ProcessError;
use futures_util::StreamExt;
use iggy::prelude::*;
use shared_auth::JwtVerifier;
use shared_protocol::{
    CryptJobMessage, CryptOperation, IggyConfig, WebSocketResponse, normalize_context,
};
use tracing::{error, info, warn};
use ws::{OriginAllowlist, WebSocketManager, websocket};
use zeroize::Zeroizing;

#[get("/health")]
async fn health() -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({ "status": "ok" }))
}

async fn process_job(
    job: CryptJobMessage,
    expected_op: CryptOperation,
    crypt_service: Arc<CryptService>,
) -> WebSocketResponse {
    if job.operation != expected_op {
        warn!(
            message_id = %job.message_id,
            user_id = %job.user_id,
            "Rejected job with mismatched topic operation"
        );
        return WebSocketResponse {
            success: false,
            message_id: job.message_id,
            operation: expected_op,
            data: None,
            error: Some(ProcessError::InvalidRequest.to_string()),
        };
    }

    let Ok(context) = normalize_context(Some(&job.context)) else {
        return WebSocketResponse {
            success: false,
            message_id: job.message_id,
            operation: job.operation,
            data: None,
            error: Some(ProcessError::InvalidRequest.to_string()),
        };
    };

    let user_id = job.user_id.clone();
    let payload = Zeroizing::new(job.payload);
    let op = job.operation;

    let result = tokio::task::spawn_blocking(move || match op {
        CryptOperation::Encrypt => {
            let envelope = crypt_service
                .encrypt(payload.as_bytes(), &user_id, &context)
                .map_err(|_| ProcessError::EncryptionFailed)?;
            serde_json::to_string(&envelope).map_err(|_| ProcessError::EncryptionFailed)
        }
        CryptOperation::Decrypt => {
            let envelope: EncryptedEnvelope =
                serde_json::from_str(&payload).map_err(|_| ProcessError::DecryptionFailed)?;
            let plaintext = crypt_service
                .decrypt_utf8(&envelope, &user_id, &context)
                .map_err(|_| ProcessError::DecryptionFailed)?;
            Ok(plaintext.to_string())
        }
    })
    .await;

    match result {
        Ok(Ok(data)) => WebSocketResponse {
            success: true,
            message_id: job.message_id,
            operation: job.operation,
            data: Some(data),
            error: None,
        },
        Ok(Err(err)) => WebSocketResponse {
            success: false,
            message_id: job.message_id,
            operation: job.operation,
            data: None,
            error: Some(err.to_string()),
        },
        Err(join_err) => {
            error!(message_id = %job.message_id, "Crypto worker task panicked: {join_err}");
            WebSocketResponse {
                success: false,
                message_id: job.message_id,
                operation: job.operation,
                data: None,
                error: Some(match job.operation {
                    CryptOperation::Encrypt => ProcessError::EncryptionFailed.to_string(),
                    CryptOperation::Decrypt => ProcessError::DecryptionFailed.to_string(),
                }),
            }
        }
    }
}

async fn run_topic_consumer(
    client: IggyClient,
    consumer_name: &'static str,
    stream_name: String,
    topic_name: String,
    expected_op: CryptOperation,
    crypt_service: Arc<CryptService>,
    ws_manager: WebSocketManager,
) -> Result<(), String> {
    let mut consumer = client
        .consumer(consumer_name, &stream_name, &topic_name)
        .map_err(|e| format!("Consumer builder failed for {topic_name}: {e}"))?
        .partitions([0])
        .poll_options(PollOptions {
            commit: CommitPolicy::Auto(AutoCommit {
                interval: Some(NonZeroIggyDuration::ONE_SECOND),
                every: Some(CommitEvery::Message),
                after: CommitAfter::Processing,
            }),
            ..PollOptions::wait(IggyDuration::ONE_SECOND)
        })
        .polling_strategy(PollingStrategy::next())
        .init_retries(60, NonZeroIggyDuration::ONE_SECOND)
        .build();

    consumer
        .init()
        .await
        .map_err(|e| format!("Consumer init failed for {topic_name}: {e}"))?;

    info!(topic = %topic_name, consumer = %consumer_name, "Apache Iggy consumer started");

    let mut err_backoff = std::time::Duration::from_millis(100);
    const MAX_ERR_BACKOFF: std::time::Duration = std::time::Duration::from_secs(5);

    while let Some(item) = consumer.next().await {
        let received = match item {
            Ok(msg) => {
                err_backoff = std::time::Duration::from_millis(100);
                msg
            }
            Err(err) => {
                warn!(topic = %topic_name, backoff_ms = err_backoff.as_millis(), "Iggy consumer read warning: {err}");
                tokio::time::sleep(err_backoff).await;
                err_backoff = (err_backoff * 2).min(MAX_ERR_BACKOFF);
                continue;
            }
        };

        let raw_payload = Zeroizing::new(received.message.payload.to_vec());
        let job: CryptJobMessage = match serde_json::from_slice(&raw_payload) {
            Ok(parsed) => parsed,
            Err(err) => {
                warn!(
                    topic = %topic_name,
                    offset = received.checkpoint().offset(),
                    "Skipping malformed CryptJobMessage JSON: {err}"
                );
                continue;
            }
        };

        let message_id = job.message_id.clone();
        let user_id = job.user_id.clone();
        let session_id = job.session_id.clone();

        let response = process_job(job, expected_op, Arc::clone(&crypt_service)).await;
        let success = response.success;

        if let Ok(json_payload) = serde_json::to_string(&response) {
            let delivered = ws_manager
                .deliver_to_session(&user_id, &session_id, json_payload)
                .await;
            info!(
                message_id = %message_id,
                user_id = %user_id,
                success,
                delivered,
                "Processed crypto job"
            );
        }
    }

    Err(format!("Iggy consumer stream ended unexpectedly for {topic_name}"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
    let iggy_cfg = IggyConfig::from_env().unwrap_or_else(|e| {
        error!("Fail-closed Apache Iggy config error: {e}");
        std::process::exit(1);
    });
    let origins = OriginAllowlist::from_env().unwrap_or_else(|e| {
        error!("Fail-closed OriginAllowlist config error: {e}");
        std::process::exit(1);
    });

    let keystore_path = env::var("CRYPT_KEYSTORE_PATH").unwrap_or_else(|_| {
        error!("Missing required CRYPT_KEYSTORE_PATH env var");
        std::process::exit(1);
    });
    let keystore = KeyStore::load_from_file(Path::new(&keystore_path)).unwrap_or_else(|e| {
        error!("Failed to load keystore: {e}");
        std::process::exit(1);
    });
    let crypt_service = Arc::new(CryptService::new(keystore));

    let bind_addr = env::var("CRYPT_PROCESSOR_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8083".to_string());

    let ws_manager = WebSocketManager::new();
    let ws_manager_data = web::Data::new(ws_manager.clone());
    let verifier_data = web::Data::new(verifier);
    let origins_data = web::Data::new(origins);

    let encrypt_iggy_client =
        IggyClient::builder_from_connection_string(iggy_cfg.connection_string.as_str())?
            .build()?;
    encrypt_iggy_client.connect().await?;

    let decrypt_iggy_client =
        IggyClient::builder_from_connection_string(iggy_cfg.connection_string.as_str())?
            .build()?;
    decrypt_iggy_client.connect().await?;

    let server = HttpServer::new(move || {
        App::new()
            .app_data(ws_manager_data.clone())
            .app_data(verifier_data.clone())
            .app_data(origins_data.clone())
            .service(websocket)
            .service(health)
    })
    .bind(&bind_addr)?
    .run();

    info!(bind = %bind_addr, stream = %iggy_cfg.stream_name, "Starting crypt-processor");

    let mut encrypt_handle = tokio::spawn(run_topic_consumer(
        encrypt_iggy_client,
        "crypt-processor-encrypt",
        iggy_cfg.stream_name.clone(),
        iggy_cfg.encrypt_topic.clone(),
        CryptOperation::Encrypt,
        Arc::clone(&crypt_service),
        ws_manager.clone(),
    ));

    let mut decrypt_handle = tokio::spawn(run_topic_consumer(
        decrypt_iggy_client,
        "crypt-processor-decrypt",
        iggy_cfg.stream_name.clone(),
        iggy_cfg.decrypt_topic.clone(),
        CryptOperation::Decrypt,
        Arc::clone(&crypt_service),
        ws_manager.clone(),
    ));

    tokio::select! {
        res = server => {
            res?;
        }
        res = &mut encrypt_handle => {
            match res {
                Ok(Err(e)) => return Err(e.into()),
                Err(e) => return Err(format!("Encrypt consumer task aborted: {e}").into()),
                Ok(Ok(())) => return Err("Encrypt consumer exited unexpectedly".into()),
            }
        }
        res = &mut decrypt_handle => {
            match res {
                Ok(Err(e)) => return Err(e.into()),
                Err(e) => return Err(format!("Decrypt consumer task aborted: {e}").into()),
                Ok(Ok(())) => return Err("Decrypt consumer exited unexpectedly".into()),
            }
        }
    }

    Ok(())
}
