use std::env;
use std::time::Duration;

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use mobile_store::{
    FileKeystoreProvider, KeystoreProvider, MobileStore, OutboxKind, SyncState,
};
use reqwest::Client;
use serde_json::{Value, json};
use shared_protocol::VaultRelayEvent;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use uuid::Uuid;
use vault_core::{
    DEFAULT_CHUNK_SIZE, DeviceIdentity, KdfParams, PROD_MIN_M_COST_KIB, PROD_MIN_T_COST,
    PortableVaultBundle, RecoveryKey, TransferEnvelope, TransferMode, VaultBlob, VaultItem,
    VaultMetadata, VaultPayload, decrypt_file_chunks, encrypt_file_chunks, open_transfer,
    seal_transfer, sign_delivery_ack, sign_device_auth_challenge,
};

fn test_kdf() -> KdfParams {
    KdfParams {
        m_cost_kib: PROD_MIN_M_COST_KIB,
        t_cost: PROD_MIN_T_COST,
        p_cost: 1,
    }
}

fn make_payload(name: &str, depth: usize, items: Vec<VaultItem>) -> VaultPayload {
    let now = Utc::now().timestamp();
    VaultPayload {
        depth,
        metadata: VaultMetadata {
            name: name.to_string(),
            description: Some("Web-Mobile Live E2E".to_string()),
            tags: vec!["mobile".to_string(), "e2e".to_string()],
            created_at: now,
            updated_at: now,
        },
        items,
    }
}

async fn pop_login(
    client: &Client,
    key_gate_url: &str,
    username: &str,
    dev: &DeviceIdentity,
) -> String {
    let ch_resp = client
        .post(format!("{key_gate_url}/device-auth/challenge"))
        .json(&json!({ "username": username, "device_id": dev.device_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(ch_resp.status(), 200);
    let ch: Value = ch_resp.json().await.unwrap();
    let ch_id = ch["challenge_id"].as_str().unwrap();
    let nonce_b64 = ch["nonce_b64"].as_str().unwrap();
    let exp = ch["expires_at"].as_i64().unwrap();

    let sig = sign_device_auth_challenge(dev, username, ch_id, nonce_b64, exp).unwrap();
    let ver_resp = client
        .post(format!("{key_gate_url}/device-auth/verify"))
        .json(&json!({
            "username": username,
            "device_id": dev.device_id,
            "challenge_id": ch_id,
            "signature_b64": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ver_resp.status(), 200);
    let body: Value = ver_resp.json().await.unwrap();
    body["access_token"].as_str().unwrap().to_string()
}

#[tokio::test]
#[ignore = "Requires live ScramDB, Apache Iggy, key-gate, jwt-validator, and vault-relay"]
async fn live_web_and_mobile_offline_first_matryoshka_e2e() {
    let key_gate_url =
        env::var("KEY_GATE_URL").unwrap_or_else(|_| "http://127.0.0.1:18082".to_string());
    let relay_url =
        env::var("VAULT_RELAY_URL").unwrap_or_else(|_| "http://127.0.0.1:18085".to_string());
    let relay_ws_url =
        env::var("VAULT_RELAY_WS_URL").unwrap_or_else(|_| "ws://127.0.0.1:18085/ws".to_string());
    let username = env::var("E2E_USERNAME").unwrap_or_else(|_| "admin".to_string());
    let password =
        env::var("E2E_PASSWORD").expect("E2E_PASSWORD env var must be set for live test");

    let client = Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // 1. Web Client (Device A) password login + self-signed first trusted device + PoP login
    let pw_login = client
        .post(format!("{key_gate_url}/login"))
        .json(&json!({ "username": username, "password": password, "include_token": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(pw_login.status(), 200);
    let pw_token = pw_login.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let now = Utc::now().timestamp();
    let web_dev = DeviceIdentity::generate();
    let web_self_cert = web_dev
        .issue_trust_cert(&username, &web_dev.public_identity(), now, 86_400)
        .unwrap();
    let reg_web = client
        .post(format!("{key_gate_url}/devices/register"))
        .bearer_auth(&pw_token)
        .json(&json!({
            "device_name": "Web Browser Client",
            "platform": "web",
            "public_identity": web_dev.public_identity(),
            "self_trust_cert": web_self_cert,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_web.status(), 201);
    let web_token = pop_login(&client, &key_gate_url, &username, &web_dev).await;

    // 2. Mobile Client (Device B): persistent FileKeystoreProvider + SQLite MobileStore
    let mobile_dir = std::env::temp_dir().join(format!("crypt-app-live-mob-{}", Uuid::new_v4()));
    let keystore = FileKeystoreProvider::new(mobile_dir.join("keystore.key"));
    let master_key = keystore.load_or_create_master_key().unwrap();
    let mobile_store = MobileStore::connect_file(&mobile_dir.join("vault_mobile.db"), master_key)
        .await
        .unwrap();

    let mobile_dev = DeviceIdentity::generate();
    let mobile_secret = mobile_dev.export_secret_json().unwrap();
    mobile_store
        .save_device_identity(&username, &mobile_secret, &mobile_dev.public_identity(), now)
        .await
        .unwrap();

    let reg_mobile = client
        .post(format!("{key_gate_url}/devices/register"))
        .bearer_auth(&web_token)
        .json(&json!({
            "device_name": "Tauri Android Mobile",
            "platform": "android",
            "public_identity": mobile_dev.public_identity(),
            "self_trust_cert": null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_mobile.status(), 201);
    let reg_mob_body: Value = reg_mobile.json().await.unwrap();
    assert_eq!(reg_mob_body["status"], "pending");
    assert_eq!(
        reg_mob_body["sas_code"].as_str().unwrap(),
        mobile_dev.public_identity().sas_code(&username).unwrap()
    );

    // Web verifies SAS and signs DeviceTrustCert for Mobile
    let mobile_cert = web_dev
        .issue_trust_cert(&username, &mobile_dev.public_identity(), now + 1, 86_400)
        .unwrap();
    let app_mob = client
        .post(format!("{key_gate_url}/devices/approve"))
        .bearer_auth(&web_token)
        .json(&json!({ "trust_cert": mobile_cert }))
        .send()
        .await
        .unwrap();
    assert_eq!(app_mob.status(), 200);

    let mobile_token = pop_login(&client, &key_gate_url, &username, &mobile_dev).await;
    mobile_store
        .save_access_token(&username, Some(&mobile_token))
        .await
        .unwrap();
    let persisted_mobile_token = mobile_store
        .load_access_token(&username)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(persisted_mobile_token, mobile_token);
    println!("PASS 1: Web & Mobile devices paired via QR/SAS, DeviceTrustCert, PoP & SQLite keystore");

    // 3. Connect Mobile Bearer WebSocket (no Origin, no Cookie)
    let mut ws_req = relay_ws_url.as_str().into_client_request().unwrap();
    ws_req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {persisted_mobile_token}")).unwrap(),
    );
    let (ws_stream, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let (mut ws_sink, mut ws_read) = ws_stream.split();
    println!("PASS 2: Mobile native Bearer WebSocket connected cleanly without Cookie/Origin");

    // 4. Mobile Offline Creation: 2-level Matryoshka + Recovery Key + 300 KiB multi-chunk file
    let kdf = test_kdf();
    let (outer_v1, outer_rec_opt) = VaultBlob::create_root(
        make_payload("MobileOfflineRoot", 1, vec![]),
        "outer-mobile-pass",
        kdf,
        true,
    )
    .unwrap();
    let recovery_str = outer_rec_opt.unwrap().to_display_string();

    // Enqueue initial rev=1 vault creation into FIFO outbox before mutating offline to rev=2
    mobile_store
        .enqueue_outbox(
            &username,
            OutboxKind::UpsertVault,
            &outer_v1.vault_id,
            &json!({ "expected_revision": null, "vault": outer_v1 }).to_string(),
            now + 4,
        )
        .await
        .unwrap();

    let mut unlocked_outer = outer_v1
        .unlock_with_password("outer-mobile-pass", None)
        .unwrap();

    let (inner_stub, _) = unlocked_outer
        .create_nested_child(
            make_payload("MobileNestedSecret", 2, vec![]),
            "inner-mobile-pass",
            kdf,
            false,
        )
        .unwrap();
    let mut unlocked_inner = unlocked_outer
        .unlock_child_with_password(&inner_stub, "inner-mobile-pass")
        .unwrap();

    let plain_file = b"Mobile-Offline-256KiB-Streaming-AEAD-Chunk-".repeat(7500);
    assert!(plain_file.len() > DEFAULT_CHUNK_SIZE);
    let (file_manifest, file_chunks) = encrypt_file_chunks(
        &unlocked_inner.vault_id,
        "field-backup.bin",
        "application/octet-stream",
        &plain_file,
        DEFAULT_CHUNK_SIZE,
    )
    .unwrap();
    assert!(file_chunks.len() >= 2);

    unlocked_inner
        .payload
        .items
        .push(VaultItem::File(file_manifest.clone()));
    let sealed_inner = inner_stub.seal_update(&unlocked_inner).unwrap();
    unlocked_outer.payload.items[0] = VaultItem::NestedVault(sealed_inner);
    let sealed_outer = outer_v1.seal_update(&unlocked_outer).unwrap();
    assert_eq!(sealed_outer.revision, 2);

    // Persist offline state to embedded SQLite & queue chunks + rev=2 outbox operations
    mobile_store
        .upsert_local_vault(
            &username,
            &sealed_outer,
            &mobile_dev.device_id,
            now + 5,
            None,
            SyncState::Dirty,
        )
        .await
        .unwrap();

    for (cref, chunk) in file_manifest.chunks.iter().zip(file_chunks.iter()) {
        mobile_store
            .put_local_chunk(
                &username,
                &cref.blob_id,
                &unlocked_inner.vault_id,
                chunk,
                cref.ciphertext_len,
                false,
            )
            .await
            .unwrap();
        mobile_store
            .enqueue_outbox(
                &username,
                OutboxKind::UploadChunk,
                &cref.blob_id,
                &json!({ "vault_id": unlocked_inner.vault_id }).to_string(),
                now + 5,
            )
            .await
            .unwrap();
    }
    mobile_store
        .enqueue_outbox(
            &username,
            OutboxKind::UpsertVault,
            &sealed_outer.vault_id,
            &json!({ "expected_revision": 1, "vault": sealed_outer }).to_string(),
            now + 6,
        )
        .await
        .unwrap();
    assert_eq!(mobile_store.list_unsynced_chunks(&username).await.unwrap().len(), file_chunks.len());

    // 5. Online Outbox Flush from Mobile SQLite -> vault-relay (ScramDB + Apache Iggy)
    for op in mobile_store.list_outbox(&username).await.unwrap() {
        match op.kind {
            OutboxKind::UploadChunk => {
                let rec = mobile_store
                    .get_local_chunk(&username, &op.entity_id)
                    .await
                    .unwrap()
                    .unwrap();
                let resp = client
                    .put(format!("{relay_url}/chunks/{}", rec.blob_id))
                    .bearer_auth(&persisted_mobile_token)
                    .json(&json!({ "vault_id": rec.vault_id, "chunk": rec.chunk }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), 201);
                mobile_store
                    .mark_chunk_synced(&username, &rec.blob_id)
                    .await
                    .unwrap();
                mobile_store.complete_outbox(&username, &op.op_id).await.unwrap();
            }
            OutboxKind::UpsertVault => {
                let payload: Value = serde_json::from_str(&op.payload_json).unwrap();
                let rev = payload["vault"]["revision"].as_u64().unwrap();
                let resp = client
                    .put(format!("{relay_url}/vaults/{}", op.entity_id))
                    .bearer_auth(&persisted_mobile_token)
                    .json(&payload)
                    .send()
                    .await
                    .unwrap();
                let status = resp.status();
                let body_txt = resp.text().await.unwrap();
                assert_eq!(status, 200, "upsert rev {rev} failed: {body_txt}");
                mobile_store
                    .mark_vault_synced(&username, &op.entity_id, rev)
                    .await
                    .unwrap();
                mobile_store.complete_outbox(&username, &op.op_id).await.unwrap();
            }
            _ => {}
        }
    }
    assert!(mobile_store.list_outbox(&username).await.unwrap().is_empty());
    assert!(mobile_store.list_unsynced_chunks(&username).await.unwrap().is_empty());
    println!("PASS 3: Offline Matryoshka vault + multi-chunk file flushed from SQLite outbox to ScramDB");

    // 6. Web fetches synced vault, unlocks via Recovery Key + inner password, decrypts multi-chunk file,
    //    then seals a PushOnce TransferEnvelope back to Mobile
    let web_list = client
        .get(format!("{relay_url}/vaults"))
        .bearer_auth(&web_token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let web_vault_blob: VaultBlob =
        serde_json::from_value(web_list["vaults"][0]["vault"].clone()).unwrap();

    let rec_key = RecoveryKey::from_display_string(&recovery_str).unwrap();
    let web_outer = web_vault_blob
        .unlock_with_recovery_key(&rec_key, None)
        .unwrap();
    let web_child_blob = match &web_outer.payload.items[0] {
        VaultItem::NestedVault(b) => b,
        _ => panic!("Expected nested child vault"),
    };
    let web_child = web_outer
        .unlock_child_with_password(web_child_blob, "inner-mobile-pass")
        .unwrap();
    let web_manifest = match &web_child.payload.items[0] {
        VaultItem::File(m) => m,
        _ => panic!("Expected encrypted file manifest"),
    };

    let mut web_chunks = Vec::with_capacity(web_manifest.chunks.len());
    for cref in &web_manifest.chunks {
        let gc = client
            .get(format!("{relay_url}/chunks/{}", cref.blob_id))
            .bearer_auth(&web_token)
            .send()
            .await
            .unwrap();
        assert_eq!(gc.status(), 200);
        web_chunks.push(
            serde_json::from_value(gc.json::<Value>().await.unwrap()["chunk"].clone()).unwrap(),
        );
    }
    let web_decrypted =
        decrypt_file_chunks(&web_child.vault_id, web_manifest, &web_chunks).unwrap();
    assert_eq!(web_decrypted.as_slice(), plain_file.as_slice());

    // Web seals PushOnce reply back to Mobile
    let (reply_vault, _) = VaultBlob::create_root(
        make_payload(
            "WebReplyVault",
            1,
            vec![VaultItem::Note {
                id: "reply-1".to_string(),
                title: "Ack".to_string(),
                body: "Decrypted on Web OK".to_string(),
                created_at: now + 10,
                updated_at: now + 10,
            }],
        ),
        "web-reply-pw",
        kdf,
        false,
    )
    .unwrap();
    let reply_bundle = PortableVaultBundle::new(reply_vault, vec![])
        .to_bytes()
        .unwrap();
    let push_env = seal_transfer(
        &web_dev,
        &mobile_dev.public_identity(),
        &username,
        TransferMode::PushOnce,
        Utc::now().timestamp(),
        3600,
        &reply_bundle,
    )
    .unwrap();
    let push_res = client
        .post(format!("{relay_url}/transfers"))
        .bearer_auth(&web_token)
        .json(&push_env)
        .send()
        .await
        .unwrap();
    assert_eq!(push_res.status(), 202);
    println!("PASS 4: Web unlocked Mobile Matryoshka via Recovery Key, decrypted 2-chunk file & sent PushOnce transfer");

    // 7. Mobile receives WS notification, checks persistent SQLite replay guard, opens transfer, caches vault & sends signed DeliveryAck purge
    let incoming_transfer_id = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let msg = ws_read.next().await.unwrap().unwrap();
            match msg {
                Message::Text(txt) => {
                    if let Ok(VaultRelayEvent::TransferAvailable { transfer_id, .. }) =
                        serde_json::from_str::<VaultRelayEvent>(&txt)
                    {
                        break transfer_id;
                    }
                }
                Message::Ping(p) => {
                    let _ = ws_sink.send(Message::Pong(p)).await;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("Timed out waiting for transfer_available on Mobile WS");

    let env_resp = client
        .get(format!("{relay_url}/transfers/{incoming_transfer_id}"))
        .bearer_auth(&persisted_mobile_token)
        .send()
        .await
        .unwrap();
    assert_eq!(env_resp.status(), 200);
    let fetched_env: TransferEnvelope = serde_json::from_value(
        env_resp.json::<Value>().await.unwrap()["transfer"].clone(),
    )
    .unwrap();

    let rx_now = Utc::now().timestamp();
    // Persistent SQLite replay protection: accepts once, rejects duplicate
    assert!(
        mobile_store
            .record_seen_transfer(&username, &fetched_env.transfer_id, fetched_env.expires_at, rx_now)
            .await
            .unwrap()
    );
    assert!(
        !mobile_store
            .record_seen_transfer(&username, &fetched_env.transfer_id, fetched_env.expires_at, rx_now)
            .await
            .unwrap()
    );

    let opened_bytes = open_transfer(
        &mobile_dev,
        &web_dev.public_identity(),
        &username,
        &fetched_env,
        rx_now,
    )
    .unwrap();
    let opened_bundle = PortableVaultBundle::from_bytes(&opened_bytes).unwrap();
    mobile_store
        .upsert_local_vault(
            &username,
            &opened_bundle.vault,
            &fetched_env.sender_device_id,
            rx_now,
            None,
            SyncState::Synced,
        )
        .await
        .unwrap();

    let ack = sign_delivery_ack(&mobile_dev, &fetched_env, rx_now).unwrap();
    let ack_resp = client
        .post(format!("{relay_url}/transfers/{incoming_transfer_id}/ack"))
        .bearer_auth(&persisted_mobile_token)
        .json(&ack)
        .send()
        .await
        .unwrap();
    assert_eq!(ack_resp.status(), 200);

    // Ephemeral PushOnce mailbox entry must be purged (404)
    let after_ack = client
        .get(format!("{relay_url}/transfers/{incoming_transfer_id}"))
        .bearer_auth(&persisted_mobile_token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_ack.status(), 404);
    println!("PASS 5: Mobile received PushOnce over Bearer WS, enforced SQLite replay guard, & purged server mailbox via DeliveryAck");

    let _ = ws_sink.close().await;
    drop(mobile_store);
    let _ = std::fs::remove_dir_all(&mobile_dir);
}
