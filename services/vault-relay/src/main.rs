mod ws;

use std::env;
use std::future::IntoFuture;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{DefaultBodyLimit, FromRef, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use clrinf_core::{BusinessRule, RulePipeline, RuleResult};
use futures_util::StreamExt;
use iggy::prelude::*;
use serde::{Deserialize, Serialize};
use shared_auth::{ApiError, ApiResult, AuthenticatedUser, JwtVerifier, ctx_for_user};
use shared_db::{
    DbError, DbStore, DeviceStatus, EncryptedChunkRecord, EncryptedVaultRecord,
    TransferMailboxRecord,
};
use shared_protocol::{
    MAX_ENCRYPTED_CHUNK_BYTES, MAX_TRANSFER_ENVELOPE_BYTES, MAX_VAULT_BLOB_BYTES, VaultIggyConfig,
    VaultRelayEvent,
};
use tracing::{error, info, warn};
use vault_core::{
    DeliveryAck, DevicePublicIdentity, EncryptedFileChunk, MAX_KEY_SLOTS, TransferEnvelope,
    TransferMode, VAULT_CRYPTO_SUITE, VAULT_FORMAT_VERSION, VaultBlob, sha256_hex,
    verify_delivery_ack, verify_transfer_envelope_signature,
};
use ws::{DeviceWsManager, OriginAllowlist, websocket};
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
    verifier: JwtVerifier,
    ws_manager: DeviceWsManager,
    origins: OriginAllowlist,
}

impl FromRef<AppState> for JwtVerifier {
    fn from_ref(state: &AppState) -> Self {
        state.verifier.clone()
    }
}

impl FromRef<AppState> for DeviceWsManager {
    fn from_ref(state: &AppState) -> Self {
        state.ws_manager.clone()
    }
}

impl FromRef<AppState> for OriginAllowlist {
    fn from_ref(state: &AppState) -> Self {
        state.origins.clone()
    }
}

impl FromRef<AppState> for DbStore {
    fn from_ref(state: &AppState) -> Self {
        state.db.clone()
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

fn db_unavailable(context: &str, err: impl std::fmt::Display) -> ApiError {
    error!("{context}: {err}");
    ApiError::service_unavailable("DB_UNAVAILABLE", "Database unavailable")
}

struct TransferInput<'a> {
    envelope: &'a TransferEnvelope,
    now: i64,
}

struct TransferFieldsRule;

#[async_trait]
impl<'a> BusinessRule<TransferInput<'a>> for TransferFieldsRule {
    fn priority(&self) -> i32 {
        10
    }

    async fn evaluate(&self, input: &TransferInput<'a>, _ctx: &clrinf_core::RequestContext) -> RuleResult {
        if input.envelope.recipient_device_id.trim().is_empty()
            || input.envelope.transfer_id.trim().is_empty()
        {
            RuleResult::failed("INVALID_TRANSFER", "Missing transfer_id or recipient_device_id")
        } else {
            RuleResult::success()
        }
    }
}

struct TransferTtlRule;

#[async_trait]
impl<'a> BusinessRule<TransferInput<'a>> for TransferTtlRule {
    fn priority(&self) -> i32 {
        20
    }

    async fn evaluate(&self, input: &TransferInput<'a>, _ctx: &clrinf_core::RequestContext) -> RuleResult {
        if input.envelope.expires_at <= input.now
            || input.envelope.expires_at - input.now > MAX_TRANSFER_TTL_SECS
        {
            RuleResult::failed("INVALID_TRANSFER_TTL", "Transfer TTL must be between 1 second and 7 days")
        } else {
            RuleResult::success()
        }
    }
}

struct VaultUpsertInput<'a> {
    vault_id: &'a str,
    vault: &'a VaultBlob,
}

struct VaultHeaderRule;

#[async_trait]
impl<'a> BusinessRule<VaultUpsertInput<'a>> for VaultHeaderRule {
    fn priority(&self) -> i32 {
        10
    }

    async fn evaluate(&self, input: &VaultUpsertInput<'a>, _ctx: &clrinf_core::RequestContext) -> RuleResult {
        if input.vault_id.trim().is_empty()
            || input.vault_id.len() > 128
            || input.vault.vault_id != input.vault_id
            || input.vault.version != VAULT_FORMAT_VERSION
            || input.vault.suite != VAULT_CRYPTO_SUITE
            || input.vault.key_slots.is_empty()
            || input.vault.key_slots.len() > MAX_KEY_SLOTS
            || input.vault.revision == 0
        {
            RuleResult::failed("INVALID_VAULT_BLOB", "VaultBlob header, key_slots, or revision invalid")
        } else {
            RuleResult::success()
        }
    }
}

struct ChunkUploadInput<'a> {
    blob_id: &'a str,
    vault_id: &'a str,
    file_id: &'a str,
}

struct ChunkMetadataRule;

#[async_trait]
impl<'a> BusinessRule<ChunkUploadInput<'a>> for ChunkMetadataRule {
    fn priority(&self) -> i32 {
        10
    }

    async fn evaluate(&self, input: &ChunkUploadInput<'a>, _ctx: &clrinf_core::RequestContext) -> RuleResult {
        if input.blob_id.trim().is_empty()
            || input.blob_id.len() != 64
            || input.vault_id.trim().is_empty()
            || input.vault_id.len() > 128
            || input.file_id.trim().is_empty()
            || input.file_id.len() > 128
        {
            RuleResult::failed("INVALID_CHUNK", "Invalid blob_id, vault_id, or file_id")
        } else {
            RuleResult::success()
        }
    }
}

async fn require_trusted_device(user: &AuthenticatedUser, db: &DbStore) -> ApiResult<String> {
    let device_id = user.device_id.as_deref().ok_or_else(|| {
        ApiError::forbidden(
            "DEVICE_TOKEN_REQUIRED",
            "Device-bound JWT is required for vault relay operations",
        )
    })?;

    let now = chrono::Utc::now().timestamp();
    if db
        .is_jti_revoked(&user.session_id, now)
        .await
        .map_err(|e| db_unavailable("ScramDB revocation lookup failed", e))?
    {
        return Err(ApiError::unauthorized("TOKEN_REVOKED", "Session token has been revoked"));
    }

    let trusted = db
        .is_device_trusted(&user.user_id, device_id)
        .await
        .map_err(|e| db_unavailable("ScramDB device trust check failed", e))?;
    if !trusted {
        return Err(ApiError::unauthorized("DEVICE_UNTRUSTED", "Device is untrusted or revoked"));
    }

    Ok(device_id.to_string())
}

fn mode_as_str(mode: TransferMode) -> &'static str {
    match mode {
        TransferMode::PushOnce => "push_once",
        TransferMode::SyncUpdate => "sync_update",
    }
}

async fn publish_iggy_event(producer: &IggyProducer, event: &VaultRelayEvent) -> ApiResult<()> {
    let bytes = serde_json::to_vec(event)
        .map_err(|_| ApiError::internal("SERIALIZE_ERROR", "Failed to serialize relay event"))?;
    let msg = IggyMessage::builder().payload(bytes.into()).build().map_err(|e| {
        error!("Failed to build IggyMessage: {e}");
        ApiError::service_unavailable("QUEUE_ERROR", "Messaging broker unavailable")
    })?;

    producer.send(vec![msg]).await.map_err(|e| {
        error!("Failed to publish relay event to Apache Iggy: {e}");
        ApiError::service_unavailable("QUEUE_ERROR", "Messaging broker unavailable")
    })?;

    Ok(())
}

async fn submit_transfer(
    user: AuthenticatedUser,
    State(state): State<AppState>,
    Json(envelope): Json<TransferEnvelope>,
) -> ApiResult<Response> {
    let caller_device_id = require_trusted_device(&user, &state.db).await?;

    if envelope.user_id != user.user_id || envelope.sender_device_id != caller_device_id {
        return Err(ApiError::forbidden(
            "SENDER_MISMATCH",
            "Transfer sender does not match authenticated device session",
        ));
    }

    let now = chrono::Utc::now().timestamp();
    let ctx = ctx_for_user(&user.user_id);
    RulePipeline::new()
        .add_rule(TransferFieldsRule)
        .add_rule(TransferTtlRule)
        .evaluate(&TransferInput { envelope: &envelope, now }, &ctx)
        .await?;

    let envelope_json = serde_json::to_string(&envelope)
        .map_err(|_| ApiError::bad_request("INVALID_TRANSFER", "Failed to serialize transfer envelope"))?;
    if envelope_json.len() > MAX_TRANSFER_ENVELOPE_BYTES {
        return Err(ApiError::payload_too_large("TRANSFER_TOO_LARGE", "Transfer envelope exceeds size limit"));
    }

    let sender_rec = match state.db.get_device(&caller_device_id).await {
        Ok(Some(rec)) if rec.user_id == user.user_id && rec.status == DeviceStatus::Trusted => rec,
        Ok(_) => return Err(ApiError::unauthorized("DEVICE_UNTRUSTED", "Sender device is not trusted")),
        Err(e) => return Err(db_unavailable("ScramDB get sender device failed", e)),
    };

    match state.db.get_device(&envelope.recipient_device_id).await {
        Ok(Some(rec)) if rec.user_id == user.user_id && rec.status == DeviceStatus::Trusted => {}
        Ok(_) => {
            return Err(ApiError::bad_request(
                "RECIPIENT_UNTRUSTED",
                "Recipient device does not exist or is not trusted for this user",
            ));
        }
        Err(e) => return Err(db_unavailable("ScramDB get recipient device failed", e)),
    };

    let sender_pub: DevicePublicIdentity = serde_json::from_str(&sender_rec.public_identity_json)
        .map_err(|_| ApiError::internal("CORRUPT_DEVICE_RECORD", "Invalid stored sender identity"))?;

    if verify_transfer_envelope_signature(&envelope, &sender_pub, &user.user_id, now).is_err() {
        return Err(ApiError::bad_request(
            "INVALID_TRANSFER_SIGNATURE",
            "Transfer envelope Ed25519 signature, metadata, or digest invalid",
        ));
    }

    let envelope_sha256 = envelope.envelope_sha256();
    let rec = TransferMailboxRecord {
        transfer_id: envelope.transfer_id.clone(),
        user_id: user.user_id.clone(),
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
        .count_pending_transfers_for_user(&user.user_id, now)
        .await
        .map_err(|e| db_unavailable("ScramDB count_pending_transfers failed", e))?;
    if pending_cnt >= MAX_PENDING_TRANSFERS_PER_USER {
        return Err(ApiError::too_many_requests(
            "MAILBOX_QUOTA_EXCEEDED",
            "Too many pending transfers for account",
        ));
    }

    state.db.enqueue_transfer(&rec, now).await.map_err(|err| match err {
        DbError::Conflict(msg) => ApiError::conflict("TRANSFER_REPLAY", msg),
        other => db_unavailable("ScramDB enqueue_transfer failed", other),
    })?;

    let event = VaultRelayEvent::TransferAvailable {
        transfer_id: envelope.transfer_id.clone(),
        user_id: user.user_id,
        sender_device_id: caller_device_id,
        recipient_device_id: envelope.recipient_device_id,
        mode: envelope.mode,
        envelope_sha256,
        expires_at: envelope.expires_at,
    };
    if let Err(err) = publish_iggy_event(&state.transfers_producer, &event).await {
        warn!(transfer_id = %rec.transfer_id, "Transfer persisted in ScramDB; real-time Iggy push degraded: {:?}", err.status());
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
    user: AuthenticatedUser,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    let caller_device_id = require_trusted_device(&user, &state.db).await?;

    let now = chrono::Utc::now().timestamp();
    let rows = state
        .db
        .list_pending_transfers(&user.user_id, &caller_device_id, now)
        .await
        .map_err(|e| db_unavailable("ScramDB list_pending_transfers failed", e))?;

    let mut transfers = Vec::with_capacity(rows.len());
    for row in rows {
        if let Ok(env_val) = serde_json::from_str::<serde_json::Value>(&row.envelope_json) {
            transfers.push(env_val);
        }
    }

    Ok(Json(serde_json::json!({ "transfers": transfers })).into_response())
}

async fn get_transfer(
    user: AuthenticatedUser,
    Path(transfer_id): Path<String>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    let caller_device_id = require_trusted_device(&user, &state.db).await?;

    let now = chrono::Utc::now().timestamp();
    let row = state
        .db
        .get_pending_transfer(&user.user_id, &caller_device_id, &transfer_id, now)
        .await
        .map_err(|e| db_unavailable("ScramDB get_pending_transfer failed", e))?
        .ok_or_else(|| ApiError::not_found("TRANSFER_NOT_FOUND", "Transfer not found or already acknowledged"))?;

    let env_val: serde_json::Value = serde_json::from_str(&row.envelope_json)
        .map_err(|_| ApiError::internal("CORRUPT_MAILBOX", "Stored envelope corrupt"))?;
    Ok(Json(serde_json::json!({ "transfer": env_val })).into_response())
}

async fn ack_transfer(
    user: AuthenticatedUser,
    Path(transfer_id): Path<String>,
    State(state): State<AppState>,
    Json(ack): Json<DeliveryAck>,
) -> ApiResult<Response> {
    let caller_device_id = require_trusted_device(&user, &state.db).await?;

    if ack.transfer_id != transfer_id
        || ack.user_id != user.user_id
        || ack.recipient_device_id != caller_device_id
    {
        return Err(ApiError::forbidden(
            "ACK_MISMATCH",
            "DeliveryAck does not match authenticated recipient device",
        ));
    }

    let caller_rec = match state.db.get_device(&caller_device_id).await {
        Ok(Some(rec)) if rec.user_id == user.user_id && rec.status == DeviceStatus::Trusted => rec,
        Ok(_) => return Err(ApiError::unauthorized("DEVICE_UNTRUSTED", "Device record unavailable or revoked")),
        Err(e) => return Err(db_unavailable("ScramDB get caller device failed on ack", e)),
    };
    let caller_pub: DevicePublicIdentity = serde_json::from_str(&caller_rec.public_identity_json)
        .map_err(|_| ApiError::internal("CORRUPT_DEVICE_RECORD", "Invalid device public identity"))?;

    let now = chrono::Utc::now().timestamp();
    let mailbox_rec = state
        .db
        .get_pending_transfer(&user.user_id, &caller_device_id, &transfer_id, now)
        .await
        .map_err(|e| db_unavailable("ScramDB get_pending_transfer failed", e))?
        .ok_or_else(|| ApiError::not_found("TRANSFER_NOT_FOUND", "Transfer not found"))?;

    if verify_delivery_ack(&ack, &caller_pub, &mailbox_rec.envelope_sha256).is_err() {
        return Err(ApiError::bad_request(
            "INVALID_ACK_SIGNATURE",
            "DeliveryAck Ed25519 signature or digest invalid",
        ));
    }

    let purged = state
        .db
        .purge_transfer_on_ack(&user.user_id, &caller_device_id, &transfer_id)
        .await
        .map_err(|e| db_unavailable("ScramDB purge_transfer_on_ack failed", e))?;
    if !purged {
        return Err(ApiError::not_found("TRANSFER_NOT_FOUND", "Transfer already purged"));
    }

    info!(transfer_id = %transfer_id, recipient_device_id = %caller_device_id, "Purged acknowledged transfer from mailbox");
    Ok(Json(serde_json::json!({
        "transfer_id": transfer_id,
        "status": "acknowledged_and_purged"
    }))
    .into_response())
}

async fn upsert_vault(
    user: AuthenticatedUser,
    Path(vault_id): Path<String>,
    State(state): State<AppState>,
    Json(payload): Json<UpsertVaultRequest>,
) -> ApiResult<Response> {
    let caller_device_id = require_trusted_device(&user, &state.db).await?;

    let vault = payload.vault;
    let ctx = ctx_for_user(&user.user_id);

    RulePipeline::new()
        .add_rule(VaultHeaderRule)
        .evaluate(&VaultUpsertInput { vault_id: &vault_id, vault: &vault }, &ctx)
        .await?;

    let revision_i64 = i64::try_from(vault.revision)
        .map_err(|_| ApiError::bad_request("INVALID_VAULT_BLOB", "Vault revision out of range"))?;
    let vault_blob_json = serde_json::to_string(&vault)
        .map_err(|_| ApiError::bad_request("INVALID_VAULT_BLOB", "Failed to serialize VaultBlob"))?;
    if vault_blob_json.len() > MAX_VAULT_BLOB_BYTES {
        return Err(ApiError::payload_too_large("VAULT_TOO_LARGE", "Encrypted VaultBlob exceeds size limit"));
    }

    if payload.expected_revision.is_none() {
        let cnt = state
            .db
            .count_user_vaults(&user.user_id)
            .await
            .map_err(|e| db_unavailable("ScramDB count_user_vaults failed", e))?;
        if cnt >= MAX_VAULTS_PER_USER {
            return Err(ApiError::too_many_requests(
                "VAULT_QUOTA_EXCEEDED",
                "Maximum encrypted vaults per user reached",
            ));
        }
    }

    let now = chrono::Utc::now().timestamp();
    let rec = EncryptedVaultRecord {
        vault_id: vault_id.clone(),
        user_id: user.user_id.clone(),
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
        .map_err(|err| match err {
            DbError::Conflict(msg) => ApiError::conflict("REVISION_CONFLICT", msg),
            DbError::NotFound => ApiError::not_found("VAULT_NOT_FOUND", "Vault not found"),
            other => db_unavailable("ScramDB upsert_encrypted_vault failed", other),
        })?;

    let sync_event = VaultRelayEvent::VaultUpdated {
        vault_id: saved.vault_id.clone(),
        user_id: user.user_id,
        parent_vault_id: saved.parent_vault_id,
        revision: saved.revision,
        updated_by_device_id: caller_device_id,
        updated_at: saved.updated_at,
        deleted: false,
    };
    if let Err(err) = publish_iggy_event(&state.sync_producer, &sync_event).await {
        warn!(vault_id = %saved.vault_id, "Vault persisted in ScramDB; real-time Iggy push degraded: {:?}", err.status());
    }

    Ok(Json(serde_json::json!({
        "vault_id": saved.vault_id,
        "revision": saved.revision,
        "updated_at": saved.updated_at
    }))
    .into_response())
}

async fn list_vaults(
    user: AuthenticatedUser,
    Query(query): Query<ListVaultsQuery>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    require_trusted_device(&user, &state.db).await?;

    let records = state
        .db
        .list_encrypted_vaults(&user.user_id, query.since)
        .await
        .map_err(|e| db_unavailable("ScramDB list_encrypted_vaults failed", e))?;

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
    user: AuthenticatedUser,
    Path(vault_id): Path<String>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    require_trusted_device(&user, &state.db).await?;

    let rec = state
        .db
        .get_encrypted_vault(&user.user_id, &vault_id)
        .await
        .map_err(|e| db_unavailable("ScramDB get_encrypted_vault failed", e))?
        .ok_or_else(|| ApiError::not_found("VAULT_NOT_FOUND", "Vault not found"))?;

    let vault_val: serde_json::Value = serde_json::from_str(&rec.vault_blob_json)
        .map_err(|_| ApiError::internal("CORRUPT_VAULT", "Stored encrypted vault corrupt"))?;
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
    user: AuthenticatedUser,
    Path(vault_id): Path<String>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    let caller_device_id = require_trusted_device(&user, &state.db).await?;

    let now = chrono::Utc::now().timestamp();
    let new_rev = state
        .db
        .soft_delete_encrypted_vault(&user.user_id, &vault_id, &caller_device_id, now)
        .await
        .map_err(|e| db_unavailable("ScramDB soft_delete_encrypted_vault failed", e))?
        .ok_or_else(|| ApiError::not_found("VAULT_NOT_FOUND", "Vault not found"))?;

    let sync_event = VaultRelayEvent::VaultUpdated {
        vault_id: vault_id.clone(),
        user_id: user.user_id,
        parent_vault_id: None,
        revision: new_rev,
        updated_by_device_id: caller_device_id,
        updated_at: now,
        deleted: true,
    };
    if let Err(err) = publish_iggy_event(&state.sync_producer, &sync_event).await {
        warn!(vault_id = %vault_id, "Vault soft-deleted in ScramDB; real-time Iggy push degraded: {:?}", err.status());
    }
    Ok(Json(serde_json::json!({
        "vault_id": vault_id,
        "revision": new_rev,
        "deleted": true
    }))
    .into_response())
}

async fn upload_chunk(
    user: AuthenticatedUser,
    Path(blob_id): Path<String>,
    State(state): State<AppState>,
    Json(payload): Json<UploadChunkRequest>,
) -> ApiResult<Response> {
    require_trusted_device(&user, &state.db).await?;

    let ctx = ctx_for_user(&user.user_id);

    RulePipeline::new()
        .add_rule(ChunkMetadataRule)
        .evaluate(
            &ChunkUploadInput {
                blob_id: &blob_id,
                vault_id: &payload.vault_id,
                file_id: &payload.chunk.file_id,
            },
            &ctx,
        )
        .await?;

    let max_b64_len = (MAX_ENCRYPTED_CHUNK_BYTES / 3).saturating_mul(4) + 16;
    if payload.chunk.ciphertext_b64.len() > max_b64_len {
        return Err(ApiError::payload_too_large(
            "CHUNK_TOO_LARGE",
            "Encrypted chunk ciphertext exceeds size limit",
        ));
    }

    let cnt = state
        .db
        .count_user_chunks(&user.user_id)
        .await
        .map_err(|e| db_unavailable("ScramDB count_user_chunks failed", e))?;
    if cnt >= MAX_CHUNKS_PER_USER {
        return Err(ApiError::too_many_requests(
            "CHUNK_QUOTA_EXCEEDED",
            "Maximum encrypted chunks per user reached",
        ));
    }

    let ct_bytes = BASE64
        .decode(&payload.chunk.ciphertext_b64)
        .map_err(|_| ApiError::bad_request("INVALID_CHUNK", "Invalid chunk base64 ciphertext"))?;
    if sha256_hex(&ct_bytes) != blob_id {
        return Err(ApiError::bad_request(
            "BLOB_DIGEST_MISMATCH",
            "blob_id must match SHA-256 hex digest of chunk ciphertext",
        ));
    }

    let chunk_json = serde_json::to_string(&payload.chunk)
        .map_err(|_| ApiError::bad_request("INVALID_CHUNK", "Failed to serialize encrypted chunk"))?;
    if chunk_json.len() > MAX_ENCRYPTED_CHUNK_BYTES {
        return Err(ApiError::payload_too_large("CHUNK_TOO_LARGE", "Encrypted chunk exceeds size limit"));
    }

    let chunk_index = i32::try_from(payload.chunk.index)
        .map_err(|_| ApiError::bad_request("INVALID_CHUNK", "chunk.index out of range"))?;
    let size_bytes = i64::try_from(ct_bytes.len())
        .map_err(|_| ApiError::bad_request("INVALID_CHUNK", "chunk size out of range"))?;

    let rec = EncryptedChunkRecord {
        user_id: user.user_id,
        blob_id: blob_id.clone(),
        vault_id: payload.vault_id.clone(),
        file_id: payload.chunk.file_id.clone(),
        chunk_index,
        chunk_json,
        size_bytes,
        created_at: chrono::Utc::now().timestamp(),
    };

    state.db.put_encrypted_chunk(&rec).await.map_err(|err| match err {
        DbError::Conflict(msg) => ApiError::conflict("CHUNK_CONFLICT", msg),
        other => db_unavailable("ScramDB put_encrypted_chunk failed", other),
    })?;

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
    user: AuthenticatedUser,
    Path(blob_id): Path<String>,
    State(state): State<AppState>,
) -> ApiResult<Response> {
    require_trusted_device(&user, &state.db).await?;

    let rec = state
        .db
        .get_encrypted_chunk(&user.user_id, &blob_id)
        .await
        .map_err(|e| db_unavailable("ScramDB get_encrypted_chunk failed", e))?
        .ok_or_else(|| ApiError::not_found("CHUNK_NOT_FOUND", "Encrypted chunk not found"))?;

    let chunk_val: serde_json::Value = serde_json::from_str(&rec.chunk_json)
        .map_err(|_| ApiError::internal("CORRUPT_CHUNK", "Stored encrypted chunk corrupt"))?;
    Ok(Json(serde_json::json!({
        "blob_id": rec.blob_id,
        "vault_id": rec.vault_id,
        "file_id": rec.file_id,
        "chunk": chunk_val
    }))
    .into_response())
}

async fn health(State(state): State<AppState>) -> ApiResult<Response> {
    state
        .db
        .ping()
        .await
        .map_err(|e| db_unavailable("ScramDB health ping failed", e))?;
    Ok(Json(serde_json::json!({ "status": "ok" })).into_response())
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
    let origins = OriginAllowlist::from_env().unwrap_or_else(|e| {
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

    let ws_manager = DeviceWsManager::new();
    let app_state = AppState {
        db: db.clone(),
        transfers_producer,
        sync_producer,
        verifier,
        ws_manager: ws_manager.clone(),
        origins,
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

    let app = Router::new()
        .route("/transfers", post(submit_transfer))
        .route("/transfers/pending", get(list_pending_transfers))
        .route("/transfers/:transfer_id", get(get_transfer))
        .route("/transfers/:transfer_id/ack", post(ack_transfer))
        .route("/vaults/:vault_id", put(upsert_vault).get(get_vault).delete(delete_vault))
        .route("/vaults", get(list_vaults))
        .route("/chunks/:blob_id", put(upload_chunk).get(get_chunk))
        .route("/ws", get(websocket))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
        .with_state(app_state);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    let server = axum::serve(listener, app).into_future();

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
