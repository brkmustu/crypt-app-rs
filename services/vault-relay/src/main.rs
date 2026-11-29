mod ws;

use std::env;
use std::future::IntoFuture;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, FromRef, Path, Query, State};
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use clrinf_adapters::{
    ServiceBuilder, TypedAuthConfig, VerifiedSession, graceful_shutdown_signal,
    typed_auth_middleware,
};
use clrinf_core::auth::{AuthError as ClrinfAuthError, AuthResult as ClrinfAuthResult, SessionValidator};
use clrinf_core::{RequestContext, RulePipeline};
use futures_util::StreamExt;
use iggy::prelude::*;
use serde::{Deserialize, Serialize};
use shared_auth::{ApiError, ApiResult, Claims, JwtVerifier, crypt_context_config};
use shared_db::{
    DbResultExt, DbStore, DeviceStatus, EncryptedChunkRecord, EncryptedVaultRecord,
    TransferMailboxRecord,
};
use shared_protocol::{
    MAX_ENCRYPTED_CHUNK_BYTES, MAX_TRANSFER_ENVELOPE_BYTES, MAX_VAULT_BLOB_BYTES,
    SESSION_COOKIE_NAME, VaultIggyConfig, VaultRelayEvent,
};
use tracing::{error, info, warn};
use vault_core::{
    DeliveryAck, DevicePublicIdentity, EncryptedFileChunk, MAX_KEY_SLOTS, TransferEnvelope,
    TransferMode, VAULT_CRYPTO_SUITE, VAULT_FORMAT_VERSION, VaultBlob, sha256_hex,
    verify_delivery_ack, verify_transfer_envelope_signature,
};
use ws::{DeviceWsManager, load_origin_allowlist, origin_allowlist_middleware, websocket};
use zeroize::Zeroizing;

const MAX_TRANSFER_TTL_SECS: i64 = 7 * 86_400;
const MAX_VAULTS_PER_USER: i64 = 500;
const MAX_CHUNKS_PER_USER: i64 = 5000;
const MAX_PENDING_TRANSFERS_PER_USER: i64 = 200;
const SWEEPER_INTERVAL_SECS: u64 = 60;

#[derive(Clone)]
struct AppState {
    db: DbStore,
    transfers_producer: Arc<IggyProducer>,
    sync_producer: Arc<IggyProducer>,
    ws_manager: DeviceWsManager,
}

impl FromRef<AppState> for DeviceWsManager {
    fn from_ref(state: &AppState) -> Self {
        state.ws_manager.clone()
    }
}

impl FromRef<AppState> for DbStore {
    fn from_ref(state: &AppState) -> Self {
        state.db.clone()
    }
}

struct VaultDeviceSessionValidator {
    db: DbStore,
}

impl SessionValidator<Claims> for VaultDeviceSessionValidator {
    fn validate_session(
        &self,
        claims: &Claims,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ClrinfAuthResult<()>> + Send + '_>> {
        let jti = claims.jti.clone();
        let user_id = claims.sub.clone();
        let device_id = claims.device_id.clone();
        Box::pin(async move {
            let Some(dev_id) = device_id else {
                return Err(ClrinfAuthError::Forbidden(
                    "Device-bound JWT is required for vault relay operations".to_string(),
                ));
            };
            let now = chrono::Utc::now().timestamp();
            if self
                .db
                .is_jti_revoked(&jti, now)
                .await
                .map_err(|e| ClrinfAuthError::Other(e.to_string()))?
            {
                return Err(ClrinfAuthError::SessionRevoked);
            }
            if !self
                .db
                .is_device_trusted(&user_id, &dev_id)
                .await
                .map_err(|e| ClrinfAuthError::Other(e.to_string()))?
            {
                return Err(ClrinfAuthError::SessionRevoked);
            }
            Ok(())
        })
    }
}

#[derive(Deserialize)]
struct UpsertVaultRequest {
    expected_revision: Option<i64>,
    vault: VaultBlob,
}

#[derive(Deserialize)]
struct ListVaultsQuery {
    since: Option<i64>,
}

#[derive(Deserialize)]
struct UploadChunkRequest {
    vault_id: String,
    chunk: EncryptedFileChunk,
}

#[derive(Serialize)]
struct VaultSyncEntry {
    vault_id: String,
    parent_vault_id: Option<String>,
    revision: i64,
    updated_by_device_id: String,
    created_at: i64,
    updated_at: i64,
    deleted_at: Option<i64>,
    vault: serde_json::Value,
}

fn verified_device_id(claims: &Claims) -> ApiResult<&str> {
    claims.device_id.as_deref().ok_or_else(|| {
        ApiError::forbidden_code(
            "DEVICE_TOKEN_REQUIRED",
            "Device-bound JWT is required for vault relay operations",
        )
    })
}

fn mode_as_str(mode: TransferMode) -> &'static str {
    match mode {
        TransferMode::PushOnce => "push_once",
        TransferMode::SyncUpdate => "sync_update",
    }
}

async fn publish_iggy_event(producer: &IggyProducer, event: &VaultRelayEvent) -> ApiResult<()> {
    let bytes = serde_json::to_vec(event)
        .map_err(|_| ApiError::internal_code("SERIALIZE_ERROR", "Failed to serialize relay event"))?;
    let msg = IggyMessage::builder().payload(bytes.into()).build().map_err(|e| {
        error!("Failed to build IggyMessage: {e}");
        ApiError::unavailable_code("QUEUE_ERROR", "Messaging broker unavailable")
    })?;

    producer.send(vec![msg]).await.map_err(|e| {
        error!("Failed to publish relay event to Apache Iggy: {e}");
        ApiError::unavailable_code("QUEUE_ERROR", "Messaging broker unavailable")
    })?;

    Ok(())
}

async fn submit_transfer(
    VerifiedSession(claims): VerifiedSession<Claims>,
    Extension(ctx): Extension<RequestContext>,
    State(state): State<AppState>,
    Json(envelope): Json<TransferEnvelope>,
) -> ApiResult<Response> {
    let caller_device_id = verified_device_id(&claims)?.to_string();

    if envelope.user_id != claims.sub || envelope.sender_device_id != caller_device_id {
        return Err(ApiError::forbidden_code(
            "SENDER_MISMATCH",
            "Transfer sender does not match authenticated device session",
        ));
    }

    let now = chrono::Utc::now().timestamp();
    RulePipeline::new()
        .check_with_status(
            10,
            StatusCode::BAD_REQUEST.as_u16(),
            "INVALID_TRANSFER",
            |env: &TransferEnvelope, _| {
                !env.recipient_device_id.trim().is_empty() && !env.transfer_id.trim().is_empty()
            },
            "Missing transfer_id or recipient_device_id",
        )
        .check_with_status(
            20,
            StatusCode::BAD_REQUEST.as_u16(),
            "INVALID_TRANSFER_TTL",
            move |env: &TransferEnvelope, _| {
                env.expires_at > now && env.expires_at - now <= MAX_TRANSFER_TTL_SECS
            },
            "Transfer TTL must be between 1 second and 7 days",
        )
        .evaluate(&envelope, &ctx)
        .await?;

    let envelope_json = serde_json::to_string(&envelope)
        .map_err(|_| ApiError::bad_request_code("INVALID_TRANSFER", "Failed to serialize transfer envelope"))?;
    if envelope_json.len() > MAX_TRANSFER_ENVELOPE_BYTES {
        return Err(ApiError::payload_too_large_code(
            "TRANSFER_TOO_LARGE",
            "Transfer envelope exceeds size limit",
        ));
    }

    let sender_rec = match state.db.get_device(&caller_device_id).await.into_api_err()? {
        Some(rec) if rec.user_id == claims.sub && rec.status == DeviceStatus::Trusted => rec,
        _ => return Err(ApiError::unauthorized_code("DEVICE_UNTRUSTED", "Sender device is not trusted")),
    };

    match state.db.get_device(&envelope.recipient_device_id).await.into_api_err()? {
        Some(rec) if rec.user_id == claims.sub && rec.status == DeviceStatus::Trusted => {}
        _ => {
            return Err(ApiError::bad_request_code(
                "RECIPIENT_UNTRUSTED",
                "Recipient device does not exist or is not trusted for this user",
            ));
        }
    };

    let sender_pub: DevicePublicIdentity = serde_json::from_str(&sender_rec.public_identity_json)
        .map_err(|_| ApiError::internal_code("CORRUPT_DEVICE_RECORD", "Invalid stored sender identity"))?;

    if verify_transfer_envelope_signature(&envelope, &sender_pub, &claims.sub, now).is_err() {
        return Err(ApiError::bad_request_code(
            "INVALID_TRANSFER_SIGNATURE",
            "Transfer envelope Ed25519 signature, metadata, or digest invalid",
        ));
    }

    let envelope_sha256 = envelope.envelope_sha256();
    let rec = TransferMailboxRecord {
        transfer_id: envelope.transfer_id.clone(),
        user_id: claims.sub.clone(),
        sender_device_id: caller_device_id.clone(),
        recipient_device_id: envelope.recipient_device_id.clone(),
        mode: mode_as_str(envelope.mode).to_string(),
        envelope_sha256: envelope_sha256.clone(),
        envelope_json,
        created_at: now,
        expires_at: envelope.expires_at,
    };

    let pending_cnt = state
        .db
        .count_pending_transfers_for_user(&claims.sub, now)
        .await
        .into_api_err()?;
    if pending_cnt >= MAX_PENDING_TRANSFERS_PER_USER {
        return Err(ApiError::too_many_requests_code(
            "MAILBOX_QUOTA_EXCEEDED",
            "Too many pending transfers for account",
            None,
        ));
    }

    state.db.enqueue_transfer(&rec, now).await.or_conflict("TRANSFER_REPLAY")?;

    let event = VaultRelayEvent::TransferAvailable {
        transfer_id: envelope.transfer_id.clone(),
        user_id: claims.sub,
        sender_device_id: caller_device_id,
        recipient_device_id: envelope.recipient_device_id,
        mode: envelope.mode,
        envelope_sha256,
        expires_at: envelope.expires_at,
    };
    if let Err(err) = publish_iggy_event(&state.transfers_producer, &event).await {
        warn!(transfer_id = %rec.transfer_id, "Transfer persisted in ScramDB; real-time Iggy push degraded: {err:?}");
    }

    info!(transfer_id = %rec.transfer_id, "Queued Zero-Knowledge device transfer");
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "transfer_id": rec.transfer_id,
            "status": "queued",
            "expires_at": rec.expires_at
        })),
    )
        .into_response())
}

async fn list_pending_transfers(
    VerifiedSession(claims): VerifiedSession<Claims>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    let caller_device_id = verified_device_id(&claims)?;

    let now = chrono::Utc::now().timestamp();
    let rows = state
        .db
        .list_pending_transfers(&claims.sub, caller_device_id, now)
        .await
        .into_api_err()?;

    let mut transfers = Vec::with_capacity(rows.len());
    for row in rows {
        if let Ok(env_val) = serde_json::from_str::<serde_json::Value>(&row.envelope_json) {
            transfers.push(env_val);
        }
    }

    Ok(Json(serde_json::json!({ "transfers": transfers })).into_response())
}

async fn get_transfer(
    VerifiedSession(claims): VerifiedSession<Claims>,
    Path(transfer_id): Path<String>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    let caller_device_id = verified_device_id(&claims)?;

    let now = chrono::Utc::now().timestamp();
    let row = state
        .db
        .get_pending_transfer(&claims.sub, caller_device_id, &transfer_id, now)
        .await
        .into_api_err()?
        .ok_or_else(|| ApiError::not_found_code("TRANSFER_NOT_FOUND", "Transfer not found or already acknowledged"))?;

    let env_val: serde_json::Value = serde_json::from_str(&row.envelope_json)
        .map_err(|_| ApiError::internal_code("CORRUPT_MAILBOX", "Stored envelope corrupt"))?;
    Ok(Json(serde_json::json!({ "transfer": env_val })).into_response())
}

async fn ack_transfer(
    VerifiedSession(claims): VerifiedSession<Claims>,
    Path(transfer_id): Path<String>,
    State(state): State<AppState>,
    Json(ack): Json<DeliveryAck>,
) -> ApiResult<Response> {
    let caller_device_id = verified_device_id(&claims)?;

    if ack.transfer_id != transfer_id
        || ack.user_id != claims.sub
        || ack.recipient_device_id != caller_device_id
    {
        return Err(ApiError::forbidden_code(
            "ACK_MISMATCH",
            "DeliveryAck does not match authenticated recipient device",
        ));
    }

    let caller_rec = match state.db.get_device(caller_device_id).await.into_api_err()? {
        Some(rec) if rec.user_id == claims.sub && rec.status == DeviceStatus::Trusted => rec,
        _ => return Err(ApiError::unauthorized_code("DEVICE_UNTRUSTED", "Device record unavailable or revoked")),
    };
    let caller_pub: DevicePublicIdentity = serde_json::from_str(&caller_rec.public_identity_json)
        .map_err(|_| ApiError::internal_code("CORRUPT_DEVICE_RECORD", "Invalid device public identity"))?;

    let now = chrono::Utc::now().timestamp();
    let mailbox_rec = state
        .db
        .get_pending_transfer(&claims.sub, caller_device_id, &transfer_id, now)
        .await
        .into_api_err()?
        .ok_or_else(|| ApiError::not_found_code("TRANSFER_NOT_FOUND", "Transfer not found"))?;

    if verify_delivery_ack(&ack, &caller_pub, &mailbox_rec.envelope_sha256).is_err() {
        return Err(ApiError::bad_request_code(
            "INVALID_ACK_SIGNATURE",
            "DeliveryAck Ed25519 signature or digest invalid",
        ));
    }

    let purged = state
        .db
        .purge_transfer_on_ack(&claims.sub, caller_device_id, &transfer_id)
        .await
        .into_api_err()?;
    if !purged {
        return Err(ApiError::not_found_code("TRANSFER_NOT_FOUND", "Transfer already purged"));
    }

    info!(transfer_id = %transfer_id, recipient_device_id = %caller_device_id, "Purged acknowledged transfer from mailbox");
    Ok(Json(serde_json::json!({
        "transfer_id": transfer_id,
        "status": "acknowledged_and_purged"
    }))
    .into_response())
}

async fn upsert_vault(
    VerifiedSession(claims): VerifiedSession<Claims>,
    Extension(ctx): Extension<RequestContext>,
    Path(vault_id): Path<String>,
    State(state): State<AppState>,
    Json(payload): Json<UpsertVaultRequest>,
) -> ApiResult<Response> {
    let caller_device_id = verified_device_id(&claims)?.to_string();

    let vault = payload.vault;
    RulePipeline::new()
        .check_with_status(
            10,
            StatusCode::BAD_REQUEST.as_u16(),
            "INVALID_VAULT_BLOB",
            |in_req: &(&String, &VaultBlob), _| {
                let (vid, v) = *in_req;
                !vid.trim().is_empty()
                    && vid.len() <= 128
                    && v.vault_id == *vid
                    && v.version == VAULT_FORMAT_VERSION
                    && v.suite == VAULT_CRYPTO_SUITE
                    && !v.key_slots.is_empty()
                    && v.key_slots.len() <= MAX_KEY_SLOTS
                    && v.revision > 0
            },
            "VaultBlob header, key_slots, or revision invalid",
        )
        .evaluate(&(&vault_id, &vault), &ctx)
        .await?;

    let revision_i64 = i64::try_from(vault.revision)
        .map_err(|_| ApiError::bad_request_code("INVALID_VAULT_BLOB", "Vault revision out of range"))?;
    let vault_blob_json = serde_json::to_string(&vault)
        .map_err(|_| ApiError::bad_request_code("INVALID_VAULT_BLOB", "Failed to serialize VaultBlob"))?;
    if vault_blob_json.len() > MAX_VAULT_BLOB_BYTES {
        return Err(ApiError::payload_too_large_code(
            "VAULT_TOO_LARGE",
            "Encrypted VaultBlob exceeds size limit",
        ));
    }

    if payload.expected_revision.is_none() {
        let cnt = state.db.count_user_vaults(&claims.sub).await.into_api_err()?;
        if cnt >= MAX_VAULTS_PER_USER {
            return Err(ApiError::too_many_requests_code(
                "VAULT_QUOTA_EXCEEDED",
                "Maximum encrypted vaults per user reached",
                None,
            ));
        }
    }

    let now = chrono::Utc::now().timestamp();
    let rec = EncryptedVaultRecord {
        vault_id: vault_id.clone(),
        user_id: claims.sub.clone(),
        parent_vault_id: vault.parent_vault_id.clone(),
        revision: revision_i64,
        vault_blob_json,
        updated_by_device_id: caller_device_id.clone(),
        created_at: now,
        updated_at: now,
        deleted_at: None,
    };

    let saved = state
        .db
        .upsert_encrypted_vault(&rec, payload.expected_revision)
        .await
        .or_conflict("REVISION_CONFLICT")?;

    let sync_event = VaultRelayEvent::VaultUpdated {
        vault_id: saved.vault_id.clone(),
        user_id: claims.sub,
        parent_vault_id: saved.parent_vault_id,
        revision: saved.revision,
        updated_by_device_id: caller_device_id,
        updated_at: saved.updated_at,
        deleted: false,
    };
    if let Err(err) = publish_iggy_event(&state.sync_producer, &sync_event).await {
        warn!(vault_id = %saved.vault_id, "Vault persisted in ScramDB; real-time Iggy push degraded: {err:?}");
    }

    Ok(Json(serde_json::json!({
        "vault_id": saved.vault_id,
        "revision": saved.revision,
        "updated_at": saved.updated_at
    }))
    .into_response())
}

async fn list_vaults(
    VerifiedSession(claims): VerifiedSession<Claims>,
    Query(query): Query<ListVaultsQuery>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    let records = state
        .db
        .list_encrypted_vaults(&claims.sub, query.since)
        .await
        .into_api_err()?;

    let mut vaults = Vec::with_capacity(records.len());
    for rec in records {
        if let Ok(vault_val) = serde_json::from_str::<serde_json::Value>(&rec.vault_blob_json) {
            vaults.push(VaultSyncEntry {
                vault_id: rec.vault_id,
                parent_vault_id: rec.parent_vault_id,
                revision: rec.revision,
                updated_by_device_id: rec.updated_by_device_id,
                created_at: rec.created_at,
                updated_at: rec.updated_at,
                deleted_at: rec.deleted_at,
                vault: vault_val,
            });
        }
    }

    Ok(Json(serde_json::json!({ "vaults": vaults })).into_response())
}

async fn get_vault(
    VerifiedSession(claims): VerifiedSession<Claims>,
    Path(vault_id): Path<String>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    let rec = state
        .db
        .get_encrypted_vault(&claims.sub, &vault_id)
        .await
        .into_api_err()?
        .ok_or_else(|| ApiError::not_found_code("VAULT_NOT_FOUND", "Vault not found"))?;

    let vault_val: serde_json::Value = serde_json::from_str(&rec.vault_blob_json)
        .map_err(|_| ApiError::internal_code("CORRUPT_VAULT", "Stored encrypted vault corrupt"))?;
    Ok(Json(VaultSyncEntry {
        vault_id: rec.vault_id,
        parent_vault_id: rec.parent_vault_id,
        revision: rec.revision,
        updated_by_device_id: rec.updated_by_device_id,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
        deleted_at: rec.deleted_at,
        vault: vault_val,
    })
    .into_response())
}

async fn delete_vault(
    VerifiedSession(claims): VerifiedSession<Claims>,
    Path(vault_id): Path<String>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    let caller_device_id = verified_device_id(&claims)?.to_string();

    let now = chrono::Utc::now().timestamp();
    let new_rev = state
        .db
        .soft_delete_encrypted_vault(&claims.sub, &vault_id, &caller_device_id, now)
        .await
        .into_api_err()?
        .ok_or_else(|| ApiError::not_found_code("VAULT_NOT_FOUND", "Vault not found"))?;

    let sync_event = VaultRelayEvent::VaultUpdated {
        vault_id: vault_id.clone(),
        user_id: claims.sub,
        parent_vault_id: None,
        revision: new_rev,
        updated_by_device_id: caller_device_id,
        updated_at: now,
        deleted: true,
    };
    if let Err(err) = publish_iggy_event(&state.sync_producer, &sync_event).await {
        warn!(vault_id = %vault_id, "Vault soft-deleted in ScramDB; real-time Iggy push degraded: {err:?}");
    }
    Ok(Json(serde_json::json!({
        "vault_id": vault_id,
        "revision": new_rev,
        "deleted": true
    }))
    .into_response())
}

async fn upload_chunk(
    VerifiedSession(claims): VerifiedSession<Claims>,
    Extension(ctx): Extension<RequestContext>,
    Path(blob_id): Path<String>,
    State(state): State<AppState>,
    Json(payload): Json<UploadChunkRequest>,
) -> ApiResult<Response> {
    RulePipeline::new()
        .check_with_status(
            10,
            StatusCode::BAD_REQUEST.as_u16(),
            "INVALID_CHUNK",
            |in_req: &(&String, &UploadChunkRequest), _| {
                let (bid, p) = *in_req;
                !bid.trim().is_empty()
                    && bid.len() == 64
                    && !p.vault_id.trim().is_empty()
                    && p.vault_id.len() <= 128
                    && !p.chunk.file_id.trim().is_empty()
                    && p.chunk.file_id.len() <= 128
            },
            "Invalid blob_id, vault_id, or file_id",
        )
        .evaluate(&(&blob_id, &payload), &ctx)
        .await?;

    let max_b64_len = (MAX_ENCRYPTED_CHUNK_BYTES / 3).saturating_mul(4) + 16;
    if payload.chunk.ciphertext_b64.len() > max_b64_len {
        return Err(ApiError::payload_too_large_code(
            "CHUNK_TOO_LARGE",
            "Encrypted chunk ciphertext exceeds size limit",
        ));
    }

    let cnt = state.db.count_user_chunks(&claims.sub).await.into_api_err()?;
    if cnt >= MAX_CHUNKS_PER_USER {
        return Err(ApiError::too_many_requests_code(
            "CHUNK_QUOTA_EXCEEDED",
            "Maximum encrypted chunks per user reached",
            None,
        ));
    }

    let ct_bytes = BASE64
        .decode(&payload.chunk.ciphertext_b64)
        .map_err(|_| ApiError::bad_request_code("INVALID_CHUNK", "Invalid chunk base64 ciphertext"))?;
    if sha256_hex(&ct_bytes) != blob_id {
        return Err(ApiError::bad_request_code(
            "BLOB_DIGEST_MISMATCH",
            "blob_id must match SHA-256 hex digest of chunk ciphertext",
        ));
    }

    let chunk_json = serde_json::to_string(&payload.chunk)
        .map_err(|_| ApiError::bad_request_code("INVALID_CHUNK", "Failed to serialize encrypted chunk"))?;
    if chunk_json.len() > MAX_ENCRYPTED_CHUNK_BYTES {
        return Err(ApiError::payload_too_large_code(
            "CHUNK_TOO_LARGE",
            "Encrypted chunk exceeds size limit",
        ));
    }

    let chunk_index = i32::try_from(payload.chunk.index)
        .map_err(|_| ApiError::bad_request_code("INVALID_CHUNK", "chunk.index out of range"))?;
    let size_bytes = i64::try_from(ct_bytes.len())
        .map_err(|_| ApiError::bad_request_code("INVALID_CHUNK", "chunk size out of range"))?;

    let rec = EncryptedChunkRecord {
        user_id: claims.sub,
        blob_id: blob_id.clone(),
        vault_id: payload.vault_id.clone(),
        file_id: payload.chunk.file_id.clone(),
        chunk_index,
        chunk_json,
        size_bytes,
        created_at: chrono::Utc::now().timestamp(),
    };

    state.db.put_encrypted_chunk(&rec).await.or_conflict("CHUNK_CONFLICT")?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "blob_id": blob_id,
            "vault_id": payload.vault_id,
            "file_id": rec.file_id,
            "chunk_index": chunk_index
        })),
    )
        .into_response())
}

async fn get_chunk(
    VerifiedSession(claims): VerifiedSession<Claims>,
    Path(blob_id): Path<String>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    let rec = state
        .db
        .get_encrypted_chunk(&claims.sub, &blob_id)
        .await
        .into_api_err()?
        .ok_or_else(|| ApiError::not_found_code("CHUNK_NOT_FOUND", "Encrypted chunk not found"))?;

    let chunk_val: serde_json::Value = serde_json::from_str(&rec.chunk_json)
        .map_err(|_| ApiError::internal_code("CORRUPT_CHUNK", "Stored encrypted chunk corrupt"))?;
    Ok(Json(serde_json::json!({
        "blob_id": rec.blob_id,
        "vault_id": rec.vault_id,
        "file_id": rec.file_id,
        "chunk": chunk_val
    }))
    .into_response())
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

async fn run_relay_consumer(
    client: IggyClient,
    consumer_name: &'static str,
    stream_name: String,
    topic_name: String,
    ws_manager: DeviceWsManager,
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

    info!(topic = %topic_name, consumer = %consumer_name, "Apache Iggy vault-relay consumer started");

    let mut err_backoff = Duration::from_millis(100);
    const MAX_ERR_BACKOFF: Duration = Duration::from_secs(5);

    while let Some(item) = consumer.next().await {
        let received = match item {
            Ok(msg) => {
                err_backoff = Duration::from_millis(100);
                msg
            }
            Err(err) => {
                warn!(
                    topic = %topic_name,
                    backoff_ms = err_backoff.as_millis(),
                    "Iggy consumer read warning: {err}"
                );
                tokio::time::sleep(err_backoff).await;
                err_backoff = (err_backoff * 2).min(MAX_ERR_BACKOFF);
                continue;
            }
        };

        let raw_payload = Zeroizing::new(received.message.payload.to_vec());
        let event: VaultRelayEvent = match serde_json::from_slice(&raw_payload) {
            Ok(ev) => ev,
            Err(err) => {
                warn!(
                    topic = %topic_name,
                    offset = received.checkpoint().offset(),
                    "Skipping malformed VaultRelayEvent JSON: {err}"
                );
                continue;
            }
        };

        let Ok(payload_str) = serde_json::to_string(&event) else {
            continue;
        };

        match event {
            VaultRelayEvent::TransferAvailable {
                ref transfer_id,
                ref user_id,
                ref recipient_device_id,
                ..
            } => {
                let delivered = ws_manager
                    .deliver_to_device(user_id, recipient_device_id, &payload_str)
                    .await;
                info!(
                    transfer_id = %transfer_id,
                    user_id = %user_id,
                    recipient_device_id = %recipient_device_id,
                    delivered,
                    "Dispatched TransferAvailable event"
                );
            }
            VaultRelayEvent::VaultUpdated {
                ref vault_id,
                ref user_id,
                ref updated_by_device_id,
                revision,
                ..
            } => {
                let delivered = ws_manager
                    .deliver_to_other_devices(user_id, updated_by_device_id, &payload_str)
                    .await;
                info!(
                    vault_id = %vault_id,
                    user_id = %user_id,
                    revision,
                    delivered,
                    "Dispatched VaultUpdated sync event"
                );
            }
        }
    }

    Err(format!(
        "Iggy consumer stream ended unexpectedly for {topic_name}"
    ))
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
    let iggy_cfg = VaultIggyConfig::from_env().unwrap_or_else(|e| {
        error!("Fail-closed Apache Iggy config error: {e}");
        std::process::exit(1);
    });
    let origins = load_origin_allowlist().unwrap_or_else(|e| {
        error!("Fail-closed OriginAllowlist config error: {e}");
        std::process::exit(1);
    });
    let db = match DbStore::from_env_optional().await {
        Ok(Some(store)) => store,
        Ok(None) => {
            error!("Missing required DATABASE_URL env var for vault-relay");
            std::process::exit(1);
        }
        Err(err) => {
            error!("Fail-closed ScramDB connection error: {err}");
            std::process::exit(1);
        }
    };

    let producer_client =
        IggyClient::builder_from_connection_string(iggy_cfg.connection_string.as_str())?.build()?;
    producer_client.connect().await?;

    let transfers_producer = Arc::new(
        init_topic_producer(&producer_client, &iggy_cfg.stream_name, &iggy_cfg.transfers_topic)
            .await?,
    );
    let sync_producer = Arc::new(
        init_topic_producer(&producer_client, &iggy_cfg.stream_name, &iggy_cfg.sync_topic).await?,
    );

    let transfers_consumer_client =
        IggyClient::builder_from_connection_string(iggy_cfg.connection_string.as_str())?.build()?;
    transfers_consumer_client.connect().await?;
    let sync_consumer_client =
        IggyClient::builder_from_connection_string(iggy_cfg.connection_string.as_str())?.build()?;
    sync_consumer_client.connect().await?;

    let auth_cfg = TypedAuthConfig::new(Arc::new(verifier))
        .with_cookie_name(SESSION_COOKIE_NAME)
        .with_session_validator(Arc::new(VaultDeviceSessionValidator { db: db.clone() }));

    let ws_manager = DeviceWsManager::new();
    let health_probes = vec![db.health_probe()];
    let app_state = AppState {
        db: db.clone(),
        transfers_producer,
        sync_producer,
        ws_manager: ws_manager.clone(),
    };

    let sweeper_db = db;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(SWEEPER_INTERVAL_SECS));
        loop {
            interval.tick().await;
            let now = chrono::Utc::now().timestamp();
            if let Err(err) = sweeper_db.prune_expired_transfers(now).await {
                warn!("Periodic expired transfer cleanup failed: {err}");
            }
        }
    });

    let bind_addr = env::var("VAULT_RELAY_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8085".to_string());

    info!(
        bind = %bind_addr,
        stream = %iggy_cfg.stream_name,
        transfers_topic = %iggy_cfg.transfers_topic,
        sync_topic = %iggy_cfg.sync_topic,
        "Starting vault-relay"
    );

    let transfers_handle = tokio::spawn(run_relay_consumer(
        transfers_consumer_client,
        "vault-transfers-consumer",
        iggy_cfg.stream_name.clone(),
        iggy_cfg.transfers_topic.clone(),
        ws_manager.clone(),
    ));
    let sync_handle = tokio::spawn(run_relay_consumer(
        sync_consumer_client,
        "vault-sync-consumer",
        iggy_cfg.stream_name,
        iggy_cfg.sync_topic,
        ws_manager,
    ));

    let ws_route = Router::new()
        .route("/ws", get(websocket))
        .route_layer(from_fn_with_state(auth_cfg.clone(), typed_auth_middleware))
        .route_layer(from_fn_with_state(origins, origin_allowlist_middleware));

    let authed_routes = Router::new()
        .route("/transfers", post(submit_transfer))
        .route("/transfers/pending", get(list_pending_transfers))
        .route("/transfers/{transfer_id}", get(get_transfer))
        .route("/transfers/{transfer_id}/ack", post(ack_transfer))
        .route("/vaults/{vault_id}", put(upsert_vault).get(get_vault).delete(delete_vault))
        .route("/vaults", get(list_vaults))
        .route("/chunks/{blob_id}", put(upload_chunk).get(get_chunk))
        .route_layer(from_fn_with_state(auth_cfg, typed_auth_middleware))
        .merge(ws_route)
        .with_state(app_state);

    let app = ServiceBuilder::new()
        .with_router(authed_routes)
        .with_health_probes(health_probes)
        .with_body_limit(8 * 1024 * 1024)
        .with_context(crypt_context_config())
        .build();

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(graceful_shutdown_signal())
        .into_future();

    tokio::select! {
        res = server => res?,
        res = transfers_handle => {
            let reason = match res {
                Ok(Err(e)) => e,
                Ok(Ok(())) => "transfers consumer exited".to_string(),
                Err(e) => format!("transfers consumer panicked: {e}"),
            };
            return Err(std::io::Error::other(reason).into());
        }
        res = sync_handle => {
            let reason = match res {
                Ok(Err(e)) => e,
                Ok(Ok(())) => "sync consumer exited".to_string(),
                Err(e) => format!("sync consumer panicked: {e}"),
            };
            return Err(std::io::Error::other(reason).into());
        }
    }

    Ok(())
}
