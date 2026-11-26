mod middleware;

use std::env;
use std::sync::Arc;

use actix_web::{App, HttpResponse, HttpServer, get, post, web};
use iggy::prelude::*;
use middleware::ServiceError;
use shared_auth::{AuthenticatedUser, JwtVerifier};
use shared_protocol::{
    AcceptedResponse, CryptJobMessage, CryptOperation, DecryptRequest, EncryptRequest, IggyConfig,
    MAX_ENVELOPE_JSON_BYTES, MAX_PLAINTEXT_BYTES, normalize_context,
};
use tracing::{error, info};
use uuid::Uuid;

struct AppState {
    encrypt_producer: Arc<IggyProducer>,
    decrypt_producer: Arc<IggyProducer>,
}

#[post("/encrypt")]
async fn encrypt(
    user: AuthenticatedUser,
    req: web::Json<EncryptRequest>,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ServiceError> {
    let req = req.into_inner();
    if req.plaintext.is_empty() {
        return Err(ServiceError::BadRequest(
            "Plaintext must not be empty".to_string(),
        ));
    }
    if req.plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(ServiceError::PayloadTooLarge(format!(
            "Plaintext exceeds maximum allowed size ({MAX_PLAINTEXT_BYTES} bytes)"
        )));
    }

    let context = normalize_context(req.context.as_deref())
        .map_err(|msg| ServiceError::BadRequest(msg.to_string()))?;

    let message_id = Uuid::new_v4().to_string();
    let job = CryptJobMessage {
        message_id: message_id.clone(),
        user_id: user.user_id.clone(),
        session_id: user.session_id.clone(),
        operation: CryptOperation::Encrypt,
        context,
        payload: req.plaintext,
    };

    publish_job(&state.encrypt_producer, &job).await?;
    info!(message_id = %message_id, user_id = %user.user_id, "Enqueued encrypt job");

    Ok(HttpResponse::Accepted().json(AcceptedResponse {
        message_id,
        status: "processing",
    }))
}

#[post("/decrypt")]
async fn decrypt(
    user: AuthenticatedUser,
    req: web::Json<DecryptRequest>,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ServiceError> {
    let req = req.into_inner();
    let context = normalize_context(req.context.as_deref())
        .map_err(|msg| ServiceError::BadRequest(msg.to_string()))?;

    let serialized_envelope =
        serde_json::to_string(&req.envelope).map_err(|_| ServiceError::InternalError)?;
    if serialized_envelope.len() > MAX_ENVELOPE_JSON_BYTES {
        return Err(ServiceError::PayloadTooLarge(format!(
            "Encrypted envelope exceeds maximum allowed size ({MAX_ENVELOPE_JSON_BYTES} bytes)"
        )));
    }

    let message_id = Uuid::new_v4().to_string();
    let job = CryptJobMessage {
        message_id: message_id.clone(),
        user_id: user.user_id.clone(),
        session_id: user.session_id.clone(),
        operation: CryptOperation::Decrypt,
        context,
        payload: serialized_envelope,
    };

    publish_job(&state.decrypt_producer, &job).await?;
    info!(message_id = %message_id, user_id = %user.user_id, "Enqueued decrypt job");

    Ok(HttpResponse::Accepted().json(AcceptedResponse {
        message_id,
        status: "processing",
    }))
}

#[get("/health")]
async fn health() -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({ "status": "ok" }))
}

async fn publish_job(producer: &IggyProducer, job: &CryptJobMessage) -> Result<(), ServiceError> {
    let bytes = serde_json::to_vec(job).map_err(|_| ServiceError::InternalError)?;
    let msg = IggyMessage::builder()
        .payload(bytes.into())
        .build()
        .map_err(|e| {
            error!("Failed to build IggyMessage: {e}");
            ServiceError::QueueError
        })?;

    producer.send(vec![msg]).await.map_err(|e| {
        error!(message_id = %job.message_id, "Failed to publish job to Apache Iggy: {e}");
        ServiceError::QueueError
    })?;

    Ok(())
}

async fn init_topic_producer(
    client: &IggyClient,
    stream: &str,
    topic: &str,
) -> Result<IggyProducer, IggyError> {
    let producer = client
        .producer(stream, topic)?
        .direct(DirectConfig::builder().build())
        .partitioning(Partitioning::balanced())
        .topic_durability(Durability::Persisted)
        .create_stream_if_not_exists()
        .create_topic_if_not_exists(1, IggyExpiry::ServerDefault, MaxTopicSize::ServerDefault)
        .build();
    producer.init().await?;
    Ok(producer)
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
    let iggy_cfg = IggyConfig::from_env().unwrap_or_else(|e| {
        error!("Fail-closed Apache Iggy config error: {e}");
        std::process::exit(1);
    });

    let iggy_client = IggyClient::builder_from_connection_string(iggy_cfg.connection_string.as_str())
        .unwrap_or_else(|e| {
            error!("Invalid Iggy connection string: {e}");
            std::process::exit(1);
        })
        .build()
        .unwrap_or_else(|e| {
            error!("Failed to build Iggy client: {e}");
            std::process::exit(1);
        });

    iggy_client.connect().await.unwrap_or_else(|e| {
        error!("Failed to connect to Apache Iggy: {e}");
        std::process::exit(1);
    });

    let encrypt_producer = init_topic_producer(
        &iggy_client,
        &iggy_cfg.stream_name,
        &iggy_cfg.encrypt_topic,
    )
    .await
    .unwrap_or_else(|e| {
        error!("Failed to initialize encrypt Iggy producer: {e}");
        std::process::exit(1);
    });

    let decrypt_producer = init_topic_producer(
        &iggy_client,
        &iggy_cfg.stream_name,
        &iggy_cfg.decrypt_topic,
    )
    .await
    .unwrap_or_else(|e| {
        error!("Failed to initialize decrypt Iggy producer: {e}");
        std::process::exit(1);
    });

    let bind_addr = env::var("CRYPT_GATE_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8081".to_string());

    let state = web::Data::new(AppState {
        encrypt_producer: Arc::new(encrypt_producer),
        decrypt_producer: Arc::new(decrypt_producer),
    });
    let verifier_data = web::Data::new(verifier);

    info!(bind = %bind_addr, stream = %iggy_cfg.stream_name, "Starting crypt-gate");

    HttpServer::new(move || {
        App::new()
            .app_data(web::JsonConfig::default().limit(MAX_ENVELOPE_JSON_BYTES))
            .app_data(state.clone())
            .app_data(verifier_data.clone())
            .service(encrypt)
            .service(decrypt)
            .service(health)
    })
    .bind(&bind_addr)?
    .run()
    .await
}
