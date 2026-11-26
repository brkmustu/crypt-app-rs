mod ws;

use std::env;
use std::sync::Arc;
use std::time::Duration;

use actix_web::{App, HttpResponse, HttpServer, delete, get, post, put, web};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use futures_util::StreamExt;
use iggy::prelude::*;
use serde::{Deserialize, Serialize};
use shared_auth::{AuthenticatedUser, JwtVerifier};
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

struct AppState {
    db: DbStore,
    transfers_producer: Arc<IggyProducer>,
    sync_producer: Arc<IggyProducer>,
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

fn err_json(status: actix_web::http::StatusCode, code: &str, msg: &str) -> HttpResponse {
    HttpResponse::build(status).json(serde_json::json!({
        "error": msg,
        "code": code,
    }))
}

async fn require_trusted_device(
    user: &AuthenticatedUser,
    db: &DbStore,
) -> Result<String, Box<HttpResponse>> {
    let Some(device_id) = user.device_id.as_deref() else {
        return Err(Box::new(err_json(
            actix_web::http::StatusCode::FORBIDDEN,
            "DEVICE_TOKEN_REQUIRED",
            "Device-bound JWT is required for vault relay operations",
        )));
    };

    let now = chrono::Utc::now().timestamp();
    match db.is_jti_revoked(&user.session_id, now).await {
        Ok(true) => {
            return Err(Box::new(err_json(
                actix_web::http::StatusCode::UNAUTHORIZED,
                "TOKEN_REVOKED",
                "Session token has been revoked",
            )));
        }
        Err(err) => {
            error!("ScramDB revocation lookup failed: {err}");
            return Err(Box::new(err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )));
        }
        Ok(false) => {}
    }

    match db.is_device_trusted(&user.user_id, device_id).await {
        Ok(true) => Ok(device_id.to_string()),
        Ok(false) => Err(Box::new(err_json(
            actix_web::http::StatusCode::UNAUTHORIZED,
            "DEVICE_UNTRUSTED",
            "Device is untrusted or revoked",
        ))),
        Err(err) => {
            error!("ScramDB device trust check failed: {err}");
            Err(Box::new(err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )))
        }
    }
}

fn mode_as_str(mode: TransferMode) -> &'static str {
    match mode {
        TransferMode::PushOnce => "push_once",
        TransferMode::SyncUpdate => "sync_update",
    }
}

async fn publish_iggy_event(
    producer: &IggyProducer,
    event: &VaultRelayEvent,
) -> Result<(), Box<HttpResponse>> {
    let bytes = serde_json::to_vec(event).map_err(|_| {
        Box::new(err_json(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            "SERIALIZE_ERROR",
            "Failed to serialize relay event",
        ))
    })?;
    let msg = IggyMessage::builder().payload(bytes.into()).build().map_err(|e| {
        error!("Failed to build IggyMessage: {e}");
        Box::new(err_json(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "QUEUE_ERROR",
            "Messaging broker unavailable",
        ))
    })?;

    producer.send(vec![msg]).await.map_err(|e| {
        error!("Failed to publish relay event to Apache Iggy: {e}");
        Box::new(err_json(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "QUEUE_ERROR",
            "Messaging broker unavailable",
        ))
    })?;

    Ok(())
}

#[post("/transfers")]
async fn submit_transfer(
    user: AuthenticatedUser,
    req: web::Json<TransferEnvelope>,
    state: web::Data<AppState>,
) -> HttpResponse {
    let caller_device_id = match require_trusted_device(&user, &state.db).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };

    let envelope = req.into_inner();
    if envelope.user_id != user.user_id || envelope.sender_device_id != caller_device_id {
        return err_json(
            actix_web::http::StatusCode::FORBIDDEN,
            "SENDER_MISMATCH",
            "Transfer sender does not match authenticated device session",
        );
    }
    if envelope.recipient_device_id.trim().is_empty()
        || envelope.transfer_id.trim().is_empty()
    {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_TRANSFER",
            "Missing transfer_id or recipient_device_id",
        );
    }

    let now = chrono::Utc::now().timestamp();
    if envelope.expires_at <= now || envelope.expires_at - now > MAX_TRANSFER_TTL_SECS {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_TRANSFER_TTL",
            "Transfer TTL must be between 1 second and 7 days",
        );
    }

    let Ok(envelope_json) = serde_json::to_string(&envelope) else {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_TRANSFER",
            "Failed to serialize transfer envelope",
        );
    };
    if envelope_json.len() > MAX_TRANSFER_ENVELOPE_BYTES {
        return err_json(
            actix_web::http::StatusCode::PAYLOAD_TOO_LARGE,
            "TRANSFER_TOO_LARGE",
            "Transfer envelope exceeds size limit",
        );
    }

    let sender_rec = match state.db.get_device(&caller_device_id).await {
        Ok(Some(rec)) if rec.user_id == user.user_id && rec.status == DeviceStatus::Trusted => rec,
        Ok(_) => {
            return err_json(
                actix_web::http::StatusCode::UNAUTHORIZED,
                "DEVICE_UNTRUSTED",
                "Sender device is not trusted",
            );
        }
        Err(err) => {
            error!("ScramDB get sender device failed: {err}");
            return err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

    match state.db.get_device(&envelope.recipient_device_id).await {
        Ok(Some(rec)) if rec.user_id == user.user_id && rec.status == DeviceStatus::Trusted => {}
        Ok(_) => {
            return err_json(
                actix_web::http::StatusCode::BAD_REQUEST,
                "RECIPIENT_UNTRUSTED",
                "Recipient device does not exist or is not trusted for this user",
            );
        }
        Err(err) => {
            error!("ScramDB get recipient device failed: {err}");
            return err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

    let Ok(sender_pub) =
        serde_json::from_str::<DevicePublicIdentity>(&sender_rec.public_identity_json)
    else {
        return err_json(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            "CORRUPT_DEVICE_RECORD",
            "Invalid stored sender identity",
        );
    };

    if verify_transfer_envelope_signature(&envelope, &sender_pub, &user.user_id, now).is_err() {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_TRANSFER_SIGNATURE",
            "Transfer envelope Ed25519 signature, metadata, or digest invalid",
        );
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

    match state
        .db
        .count_pending_transfers_for_user(&user.user_id, now)
        .await
    {
        Ok(cnt) if cnt >= MAX_PENDING_TRANSFERS_PER_USER => {
            return err_json(
                actix_web::http::StatusCode::TOO_MANY_REQUESTS,
                "MAILBOX_QUOTA_EXCEEDED",
                "Too many pending transfers for account",
            );
        }
        Ok(_) => {}
        Err(err) => {
            error!("ScramDB count_pending_transfers failed: {err}");
            return err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    }

    match state.db.enqueue_transfer(&rec, now).await {
        Ok(()) => {}
        Err(DbError::Conflict(msg)) => {
            return err_json(
                actix_web::http::StatusCode::CONFLICT,
                "TRANSFER_REPLAY",
                &msg,
            );
        }
        Err(err) => {
            error!("ScramDB enqueue_transfer failed: {err}");
            return err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    }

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
    HttpResponse::Accepted().json(serde_json::json!({
        "transfer_id": rec.transfer_id,
        "status": "queued",
        "expires_at": rec.expires_at
    }))
}

#[get("/transfers/pending")]
async fn list_pending_transfers(
    user: AuthenticatedUser,
    state: web::Data<AppState>,
) -> HttpResponse {
    let caller_device_id = match require_trusted_device(&user, &state.db).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };

    let now = chrono::Utc::now().timestamp();
    let rows = match state
        .db
        .list_pending_transfers(&user.user_id, &caller_device_id, now)
        .await
    {
        Ok(r) => r,
        Err(err) => {
            error!("ScramDB list_pending_transfers failed: {err}");
            return err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

    let mut transfers = Vec::with_capacity(rows.len());
    for row in rows {
        if let Ok(env_val) = serde_json::from_str::<serde_json::Value>(&row.envelope_json) {
            transfers.push(env_val);
        }
    }

    HttpResponse::Ok().json(serde_json::json!({ "transfers": transfers }))
}

#[get("/transfers/{transfer_id}")]
async fn get_transfer(
    user: AuthenticatedUser,
    path: web::Path<String>,
    state: web::Data<AppState>,
) -> HttpResponse {
    let caller_device_id = match require_trusted_device(&user, &state.db).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };

    let transfer_id = path.into_inner();
    let now = chrono::Utc::now().timestamp();
    match state
        .db
        .get_pending_transfer(&user.user_id, &caller_device_id, &transfer_id, now)
        .await
    {
        Ok(Some(row)) => match serde_json::from_str::<serde_json::Value>(&row.envelope_json) {
            Ok(env_val) => HttpResponse::Ok().json(serde_json::json!({ "transfer": env_val })),
            Err(_) => err_json(
                actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                "CORRUPT_MAILBOX",
                "Stored envelope corrupt",
            ),
        },
        Ok(None) => err_json(
            actix_web::http::StatusCode::NOT_FOUND,
            "TRANSFER_NOT_FOUND",
            "Transfer not found or already acknowledged",
        ),
        Err(err) => {
            error!("ScramDB get_pending_transfer failed: {err}");
            err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )
        }
    }
}

#[post("/transfers/{transfer_id}/ack")]
async fn ack_transfer(
    user: AuthenticatedUser,
    path: web::Path<String>,
    req: web::Json<DeliveryAck>,
    state: web::Data<AppState>,
) -> HttpResponse {
    let caller_device_id = match require_trusted_device(&user, &state.db).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };

    let transfer_id = path.into_inner();
    let ack = req.into_inner();
    if ack.transfer_id != transfer_id
        || ack.user_id != user.user_id
        || ack.recipient_device_id != caller_device_id
    {
        return err_json(
            actix_web::http::StatusCode::FORBIDDEN,
            "ACK_MISMATCH",
            "DeliveryAck does not match authenticated recipient device",
        );
    }

    let caller_rec = match state.db.get_device(&caller_device_id).await {
        Ok(Some(rec)) if rec.user_id == user.user_id && rec.status == DeviceStatus::Trusted => rec,
        Ok(_) => {
            return err_json(
                actix_web::http::StatusCode::UNAUTHORIZED,
                "DEVICE_UNTRUSTED",
                "Device record unavailable or revoked",
            );
        }
        Err(err) => {
            error!("ScramDB get caller device failed on ack: {err}");
            return err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };
    let Ok(caller_pub) =
        serde_json::from_str::<DevicePublicIdentity>(&caller_rec.public_identity_json)
    else {
        return err_json(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            "CORRUPT_DEVICE_RECORD",
            "Invalid device public identity",
        );
    };

    let now = chrono::Utc::now().timestamp();
    let mailbox_rec = match state
        .db
        .get_pending_transfer(&user.user_id, &caller_device_id, &transfer_id, now)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return err_json(
                actix_web::http::StatusCode::NOT_FOUND,
                "TRANSFER_NOT_FOUND",
                "Transfer not found",
            );
        }
        Err(err) => {
            error!("ScramDB get_pending_transfer failed: {err}");
            return err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

    if verify_delivery_ack(&ack, &caller_pub, &mailbox_rec.envelope_sha256).is_err() {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_ACK_SIGNATURE",
            "DeliveryAck Ed25519 signature or digest invalid",
        );
    }

    match state
        .db
        .purge_transfer_on_ack(&user.user_id, &caller_device_id, &transfer_id)
        .await
    {
        Ok(true) => {
            info!(transfer_id = %transfer_id, recipient_device_id = %caller_device_id, "Purged acknowledged transfer from mailbox");
            HttpResponse::Ok().json(serde_json::json!({
                "transfer_id": transfer_id,
                "status": "acknowledged_and_purged"
            }))
        }
        Ok(false) => err_json(
            actix_web::http::StatusCode::NOT_FOUND,
            "TRANSFER_NOT_FOUND",
            "Transfer already purged",
        ),
        Err(err) => {
            error!("ScramDB purge_transfer_on_ack failed: {err}");
            err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )
        }
    }
}

#[put("/vaults/{vault_id}")]
async fn upsert_vault(
    user: AuthenticatedUser,
    path: web::Path<String>,
    req: web::Json<UpsertVaultRequest>,
    state: web::Data<AppState>,
) -> HttpResponse {
    let caller_device_id = match require_trusted_device(&user, &state.db).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };

    let vault_id = path.into_inner();
    let payload = req.into_inner();
    let vault = payload.vault;

    if vault_id.trim().is_empty()
        || vault_id.len() > 128
        || vault.vault_id != vault_id
        || vault.version != VAULT_FORMAT_VERSION
        || vault.suite != VAULT_CRYPTO_SUITE
        || vault.key_slots.is_empty()
        || vault.key_slots.len() > MAX_KEY_SLOTS
        || vault.revision == 0
    {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_VAULT_BLOB",
            "VaultBlob header, key_slots, or revision invalid",
        );
    }

    let Ok(revision_i64) = i64::try_from(vault.revision) else {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_VAULT_BLOB",
            "Vault revision out of range",
        );
    };
    let Ok(vault_blob_json) = serde_json::to_string(&vault) else {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_VAULT_BLOB",
            "Failed to serialize VaultBlob",
        );
    };
    if vault_blob_json.len() > MAX_VAULT_BLOB_BYTES {
        return err_json(
            actix_web::http::StatusCode::PAYLOAD_TOO_LARGE,
            "VAULT_TOO_LARGE",
            "Encrypted VaultBlob exceeds size limit",
        );
    }

    if payload.expected_revision.is_none() {
        match state.db.count_user_vaults(&user.user_id).await {
            Ok(cnt) if cnt >= MAX_VAULTS_PER_USER => {
                return err_json(
                    actix_web::http::StatusCode::TOO_MANY_REQUESTS,
                    "VAULT_QUOTA_EXCEEDED",
                    "Maximum encrypted vaults per user reached",
                );
            }
            Ok(_) => {}
            Err(err) => {
                error!("ScramDB count_user_vaults failed: {err}");
                return err_json(
                    actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                    "DB_UNAVAILABLE",
                    "Database unavailable",
                );
            }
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

    let saved = match state
        .db
        .upsert_encrypted_vault(&rec, payload.expected_revision)
        .await
    {
        Ok(s) => s,
        Err(DbError::Conflict(msg)) => {
            return err_json(
                actix_web::http::StatusCode::CONFLICT,
                "REVISION_CONFLICT",
                &msg,
            );
        }
        Err(DbError::NotFound) => {
            return err_json(
                actix_web::http::StatusCode::NOT_FOUND,
                "VAULT_NOT_FOUND",
                "Vault not found",
            );
        }
        Err(err) => {
            error!("ScramDB upsert_encrypted_vault failed: {err}");
            return err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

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

    HttpResponse::Ok().json(serde_json::json!({
        "vault_id": saved.vault_id,
        "revision": saved.revision,
        "updated_at": saved.updated_at
    }))
}

#[get("/vaults")]
async fn list_vaults(
    user: AuthenticatedUser,
    query: web::Query<ListVaultsQuery>,
    state: web::Data<AppState>,
) -> HttpResponse {
    if let Err(resp) = require_trusted_device(&user, &state.db).await {
        return *resp;
    }

    let records = match state.db.list_encrypted_vaults(&user.user_id, query.since).await {
        Ok(r) => r,
        Err(err) => {
            error!("ScramDB list_encrypted_vaults failed: {err}");
            return err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    };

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

    HttpResponse::Ok().json(serde_json::json!({ "vaults": vaults }))
}

#[get("/vaults/{vault_id}")]
async fn get_vault(
    user: AuthenticatedUser,
    path: web::Path<String>,
    state: web::Data<AppState>,
) -> HttpResponse {
    if let Err(resp) = require_trusted_device(&user, &state.db).await {
        return *resp;
    }

    let vault_id = path.into_inner();
    match state.db.get_encrypted_vault(&user.user_id, &vault_id).await {
        Ok(Some(rec)) => match serde_json::from_str::<serde_json::Value>(&rec.vault_blob_json) {
            Ok(vault_val) => HttpResponse::Ok().json(VaultSyncEntry {
                vault_id: rec.vault_id,
                parent_vault_id: rec.parent_vault_id,
                revision: rec.revision,
                updated_by_device_id: rec.updated_by_device_id,
                created_at: rec.created_at,
                updated_at: rec.updated_at,
                deleted_at: rec.deleted_at,
                vault: vault_val,
            }),
            Err(_) => err_json(
                actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                "CORRUPT_VAULT",
                "Stored encrypted vault corrupt",
            ),
        },
        Ok(None) => err_json(
            actix_web::http::StatusCode::NOT_FOUND,
            "VAULT_NOT_FOUND",
            "Vault not found",
        ),
        Err(err) => {
            error!("ScramDB get_encrypted_vault failed: {err}");
            err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )
        }
    }
}

#[delete("/vaults/{vault_id}")]
async fn delete_vault(
    user: AuthenticatedUser,
    path: web::Path<String>,
    state: web::Data<AppState>,
) -> HttpResponse {
    let caller_device_id = match require_trusted_device(&user, &state.db).await {
        Ok(id) => id,
        Err(resp) => return *resp,
    };

    let vault_id = path.into_inner();
    let now = chrono::Utc::now().timestamp();
    match state
        .db
        .soft_delete_encrypted_vault(&user.user_id, &vault_id, &caller_device_id, now)
        .await
    {
        Ok(Some(new_rev)) => {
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
            HttpResponse::Ok().json(serde_json::json!({
                "vault_id": vault_id,
                "revision": new_rev,
                "deleted": true
            }))
        }
        Ok(None) => err_json(
            actix_web::http::StatusCode::NOT_FOUND,
            "VAULT_NOT_FOUND",
            "Vault not found",
        ),
        Err(err) => {
            error!("ScramDB soft_delete_encrypted_vault failed: {err}");
            err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )
        }
    }
}

#[put("/chunks/{blob_id}")]
async fn upload_chunk(
    user: AuthenticatedUser,
    path: web::Path<String>,
    req: web::Json<UploadChunkRequest>,
    state: web::Data<AppState>,
) -> HttpResponse {
    if let Err(resp) = require_trusted_device(&user, &state.db).await {
        return *resp;
    }

    let blob_id = path.into_inner();
    let payload = req.into_inner();
    if blob_id.trim().is_empty()
        || blob_id.len() != 64
        || payload.vault_id.trim().is_empty()
        || payload.vault_id.len() > 128
        || payload.chunk.file_id.trim().is_empty()
        || payload.chunk.file_id.len() > 128
    {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_CHUNK",
            "Invalid blob_id, vault_id, or file_id",
        );
    }
    let max_b64_len = (MAX_ENCRYPTED_CHUNK_BYTES / 3).saturating_mul(4) + 16;
    if payload.chunk.ciphertext_b64.len() > max_b64_len {
        return err_json(
            actix_web::http::StatusCode::PAYLOAD_TOO_LARGE,
            "CHUNK_TOO_LARGE",
            "Encrypted chunk ciphertext exceeds size limit",
        );
    }

    match state.db.count_user_chunks(&user.user_id).await {
        Ok(cnt) if cnt >= MAX_CHUNKS_PER_USER => {
            return err_json(
                actix_web::http::StatusCode::TOO_MANY_REQUESTS,
                "CHUNK_QUOTA_EXCEEDED",
                "Maximum encrypted chunks per user reached",
            );
        }
        Ok(_) => {}
        Err(err) => {
            error!("ScramDB count_user_chunks failed: {err}");
            return err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            );
        }
    }

    let Ok(ct_bytes) = BASE64.decode(&payload.chunk.ciphertext_b64) else {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_CHUNK",
            "Invalid chunk base64 ciphertext",
        );
    };
    if sha256_hex(&ct_bytes) != blob_id {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "BLOB_DIGEST_MISMATCH",
            "blob_id must match SHA-256 hex digest of chunk ciphertext",
        );
    }

    let Ok(chunk_json) = serde_json::to_string(&payload.chunk) else {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_CHUNK",
            "Failed to serialize encrypted chunk",
        );
    };
    if chunk_json.len() > MAX_ENCRYPTED_CHUNK_BYTES {
        return err_json(
            actix_web::http::StatusCode::PAYLOAD_TOO_LARGE,
            "CHUNK_TOO_LARGE",
            "Encrypted chunk exceeds size limit",
        );
    }

    let Ok(chunk_index) = i32::try_from(payload.chunk.index) else {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_CHUNK",
            "chunk.index out of range",
        );
    };
    let Ok(size_bytes) = i64::try_from(ct_bytes.len()) else {
        return err_json(
            actix_web::http::StatusCode::BAD_REQUEST,
            "INVALID_CHUNK",
            "chunk size out of range",
        );
    };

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

    match state.db.put_encrypted_chunk(&rec).await {
        Ok(()) => HttpResponse::Created().json(serde_json::json!({
            "blob_id": blob_id,
            "vault_id": payload.vault_id,
            "file_id": rec.file_id,
            "chunk_index": chunk_index
        })),
        Err(DbError::Conflict(msg)) => err_json(
            actix_web::http::StatusCode::CONFLICT,
            "CHUNK_CONFLICT",
            &msg,
        ),
        Err(err) => {
            error!("ScramDB put_encrypted_chunk failed: {err}");
            err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )
        }
    }
}

#[get("/chunks/{blob_id}")]
async fn get_chunk(
    user: AuthenticatedUser,
    path: web::Path<String>,
    state: web::Data<AppState>,
) -> HttpResponse {
    if let Err(resp) = require_trusted_device(&user, &state.db).await {
        return *resp;
    }

    let blob_id = path.into_inner();
    match state.db.get_encrypted_chunk(&user.user_id, &blob_id).await {
        Ok(Some(rec)) => match serde_json::from_str::<serde_json::Value>(&rec.chunk_json) {
            Ok(chunk_val) => HttpResponse::Ok().json(serde_json::json!({
                "blob_id": rec.blob_id,
                "vault_id": rec.vault_id,
                "file_id": rec.file_id,
                "chunk": chunk_val
            })),
            Err(_) => err_json(
                actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                "CORRUPT_CHUNK",
                "Stored encrypted chunk corrupt",
            ),
        },
        Ok(None) => err_json(
            actix_web::http::StatusCode::NOT_FOUND,
            "CHUNK_NOT_FOUND",
            "Encrypted chunk not found",
        ),
        Err(err) => {
            error!("ScramDB get_encrypted_chunk failed: {err}");
            err_json(
                actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
                "DB_UNAVAILABLE",
                "Database unavailable",
            )
        }
    }
}

#[get("/health")]
async fn health(state: web::Data<AppState>) -> HttpResponse {
    if let Err(err) = state.db.ping().await {
        error!("ScramDB health ping failed: {err}");
        return err_json(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "DB_UNAVAILABLE",
            "Database unavailable",
        );
    }
    HttpResponse::Ok().json(serde_json::json!({ "status": "ok" }))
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
    let ws_manager_data = web::Data::new(ws_manager.clone());
    let verifier_data = web::Data::new(verifier);
    let origins_data = web::Data::new(origins);
    let db_data = web::Data::new(db.clone());
    let app_state = web::Data::new(AppState {
        db: db.clone(),
        transfers_producer,
        sync_producer,
    });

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

    let server = HttpServer::new(move || {
        App::new()
            .app_data(web::JsonConfig::default().limit(8 * 1024 * 1024))
            .app_data(app_state.clone())
            .app_data(ws_manager_data.clone())
            .app_data(verifier_data.clone())
            .app_data(origins_data.clone())
            .app_data(db_data.clone())
            .service(submit_transfer)
            .service(list_pending_transfers)
            .service(get_transfer)
            .service(ack_transfer)
            .service(upsert_vault)
            .service(list_vaults)
            .service(get_vault)
            .service(delete_vault)
            .service(upload_chunk)
            .service(get_chunk)
            .service(websocket)
            .service(health)
    })
    .bind(&bind_addr)?
    .run();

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
