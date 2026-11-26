use std::collections::BTreeMap;
use std::env;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_json::{Value, json};
use shared_protocol::VaultRelayEvent;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vault_core::{
    DeviceIdentity, KdfParams, PROD_MIN_M_COST_KIB, PROD_MIN_T_COST, PortableVaultBundle,
    TransferEnvelope, TransferMode, VaultBlob, VaultItem, VaultMetadata, VaultPayload,
    decrypt_file_chunks, encrypt_file_chunks, open_transfer, seal_transfer, sign_delivery_ack,
    sign_device_auth_challenge,
};

struct RawHttpResp {
    status: u16,
    body: String,
}

impl RawHttpResp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| {
            panic!(
                "Invalid JSON response (status {}): {e}\nBody: {}",
                self.status, self.body
            )
        })
    }
}

async fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> RawHttpResp {
    let mut stream = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("Connect to {addr} failed: {e}"));

    let payload = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();

    let (head, body_part) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("Malformed HTTP response: {text}"));
    let status_line = head.split("\r\n").next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();

    RawHttpResp {
        status,
        body: body_part.to_string(),
    }
}

struct SimpleWsStream {
    stream: TcpStream,
    buffered: Vec<u8>,
}

impl SimpleWsStream {
    async fn connect(addr: &str, path: &str, bearer_auth: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Authorization: {bearer_auth}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "EOF before WebSocket handshake completed");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };

        let head = std::str::from_utf8(&buf[..header_end]).unwrap();
        assert!(
            head.starts_with("HTTP/1.1 101"),
            "Expected 101 Switching Protocols, got:\n{head}"
        );

        let leftover = buf[header_end + 4..].to_vec();
        Self {
            stream,
            buffered: leftover,
        }
    }

    async fn read_exact_bytes(&mut self, n: usize) -> Vec<u8> {
        while self.buffered.len() < n {
            let mut tmp = [0u8; 4096];
            let read_n = self.stream.read(&mut tmp).await.unwrap();
            assert!(read_n > 0, "Unexpected WebSocket EOF");
            self.buffered.extend_from_slice(&tmp[..read_n]);
        }
        self.buffered.drain(..n).collect()
    }

    async fn next_text_event(&mut self, timeout: Duration) -> VaultRelayEvent {
        tokio::time::timeout(timeout, async {
            loop {
                let hdr = self.read_exact_bytes(2).await;
                let opcode = hdr[0] & 0x0F;
                let masked = (hdr[1] & 0x80) != 0;
                let mut len = (hdr[1] & 0x7F) as usize;
                if len == 126 {
                    let ext = self.read_exact_bytes(2).await;
                    len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                } else if len == 127 {
                    let ext = self.read_exact_bytes(8).await;
                    len = u64::from_be_bytes(ext.try_into().unwrap()) as usize;
                }
                let mask = if masked {
                    Some(self.read_exact_bytes(4).await)
                } else {
                    None
                };
                let mut payload = self.read_exact_bytes(len).await;
                if let Some(m) = mask {
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= m[i % 4];
                    }
                }
                if opcode == 0x9 {
                    // Ping -> ignore or wait for text frame
                    continue;
                }
                if opcode == 0x1 {
                    return serde_json::from_slice::<VaultRelayEvent>(&payload).unwrap();
                }
                if opcode == 0x8 {
                    panic!("WebSocket closed unexpectedly while awaiting event");
                }
            }
        })
        .await
        .expect("Timed out waiting for WebSocket event")
    }
}

fn test_kdf() -> KdfParams {
    KdfParams {
        m_cost_kib: PROD_MIN_M_COST_KIB,
        t_cost: PROD_MIN_T_COST,
        p_cost: 1,
    }
}

fn make_payload(name: &str, items: Vec<VaultItem>) -> VaultPayload {
    VaultPayload {
        depth: 1,
        metadata: VaultMetadata {
            name: name.to_string(),
            description: None,
            tags: vec!["live".to_string()],
            created_at: 1_764_250_000,
            updated_at: 1_764_250_000,
        },
        items,
    }
}

async fn pop_login(key_gate_addr: &str, username: &str, dev: &DeviceIdentity) -> String {
    let ch_req = json!({ "username": username, "device_id": dev.device_id }).to_string();
    let ch_resp = http_call(key_gate_addr, "POST", "/device-auth/challenge", &[], Some(&ch_req)).await;
    assert_eq!(ch_resp.status, 200, "challenge failed: {}", ch_resp.body);
    let ch_json = ch_resp.json();
    let ch_id = ch_json["challenge_id"].as_str().unwrap();
    let nonce_b64 = ch_json["nonce_b64"].as_str().unwrap();
    let exp = ch_json["expires_at"].as_i64().unwrap();

    let sig_b64 = sign_device_auth_challenge(dev, username, ch_id, nonce_b64, exp).unwrap();
    let ver_req = json!({
        "username": username,
        "device_id": dev.device_id,
        "challenge_id": ch_id,
        "signature_b64": sig_b64,
    })
    .to_string();
    let ver_resp = http_call(key_gate_addr, "POST", "/device-auth/verify", &[], Some(&ver_req)).await;
    assert_eq!(ver_resp.status, 200, "verify failed: {}", ver_resp.body);
    format!("Bearer {}", ver_resp.json()["access_token"].as_str().unwrap())
}

#[tokio::test]
#[ignore = "Requires live ScramDB, Apache Iggy, key-gate, jwt-validator, and vault-relay instances"]
async fn live_vault_relay_hybrid_sync_and_transfer_e2e() {
    let key_gate_addr =
        env::var("LIVE_KEY_GATE_ADDR").unwrap_or_else(|_| "127.0.0.1:18082".to_string());
    let validator_addr =
        env::var("LIVE_JWT_VALIDATOR_ADDR").unwrap_or_else(|_| "127.0.0.1:18084".to_string());
    let relay_addr =
        env::var("LIVE_VAULT_RELAY_ADDR").unwrap_or_else(|_| "127.0.0.1:18085".to_string());
    let username = env::var("LIVE_ADMIN_USER").unwrap_or_else(|_| "admin".to_string());
    let password = env::var("LIVE_ADMIN_PASSWORD")
        .expect("LIVE_ADMIN_PASSWORD env var must be set for live test");

    // 1. Health checks across all 3 microservices (ScramDB + Iggy)
    assert_eq!(http_call(&key_gate_addr, "GET", "/health", &[], None).await.status, 200);
    assert_eq!(http_call(&validator_addr, "GET", "/health", &[], None).await.status, 200);
    assert_eq!(http_call(&relay_addr, "GET", "/health", &[], None).await.status, 200);
    println!("PASS 1: All 3 microservice health endpoints returned 200 OK");

    // 2. Register & approve Device A and Device B via Trust Chain + PoP login
    let pw_login_body = json!({ "username": username, "password": password, "include_token": true }).to_string();
    let pw_login = http_call(&key_gate_addr, "POST", "/login", &[], Some(&pw_login_body)).await;
    assert_eq!(pw_login.status, 200);
    let pw_auth = format!("Bearer {}", pw_login.json()["access_token"].as_str().unwrap());

    // Deviceless password JWT must be blocked (403) from vault-relay APIs
    let blocked_deviceless = http_call(&relay_addr, "GET", "/vaults", &[("Authorization", &pw_auth)], None).await;
    assert_eq!(blocked_deviceless.status, 403);

    let dev_a = DeviceIdentity::generate();
    let dev_b = DeviceIdentity::generate();
    let now = chrono::Utc::now().timestamp();

    let self_cert_a = dev_a
        .issue_trust_cert(&username, &dev_a.public_identity(), now, 86_400)
        .unwrap();
    let reg_a = http_call(
        &key_gate_addr,
        "POST",
        "/devices/register",
        &[("Authorization", &pw_auth)],
        Some(&json!({
            "device_name": "Web Browser",
            "platform": "web",
            "public_identity": dev_a.public_identity(),
            "self_trust_cert": self_cert_a,
        }).to_string()),
    )
    .await;
    assert_eq!(reg_a.status, 201);
    let auth_a = pop_login(&key_gate_addr, &username, &dev_a).await;

    let reg_b = http_call(
        &key_gate_addr,
        "POST",
        "/devices/register",
        &[("Authorization", &auth_a)],
        Some(&json!({
            "device_name": "Android Tauri",
            "platform": "android",
            "public_identity": dev_b.public_identity(),
            "self_trust_cert": null,
        }).to_string()),
    )
    .await;
    assert_eq!(reg_b.status, 201);
    let cert_b = dev_a
        .issue_trust_cert(&username, &dev_b.public_identity(), now + 1, 86_400)
        .unwrap();
    let app_b = http_call(
        &key_gate_addr,
        "POST",
        "/devices/approve",
        &[("Authorization", &auth_a)],
        Some(&json!({ "trust_cert": cert_b }).to_string()),
    )
    .await;
    assert_eq!(app_b.status, 200);
    let auth_b = pop_login(&key_gate_addr, &username, &dev_b).await;
    println!("PASS 2: Device A & B registered, trusted via DeviceTrustCert, and PoP-authenticated");

    // 3. CSWSH Origin guard & live native Bearer WS stream for Device B
    let evil_ws = http_call(
        &relay_addr,
        "GET",
        "/ws",
        &[
            ("Authorization", &auth_b),
            ("Origin", "http://evil.attacker"),
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("Sec-WebSocket-Version", "13"),
        ],
        None,
    )
    .await;
    assert_eq!(evil_ws.status, 403);

    let cookie_without_origin = http_call(
        &relay_addr,
        "GET",
        "/ws",
        &[
            ("Authorization", &auth_b),
            ("Cookie", "crypt_session=abc"),
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("Sec-WebSocket-Version", "13"),
        ],
        None,
    )
    .await;
    assert_eq!(cookie_without_origin.status, 403);

    let mut ws_b = SimpleWsStream::connect(&relay_addr, "/ws", &auth_b).await;
    println!("PASS 3: Origin/CSWSH checks enforced (403) and Device B live WebSocket connected");

    // 4. Multi-chunk file upload + 2-level Matryoshka persistent vault sync via ScramDB + Iggy vault-sync
    let kdf = test_kdf();
    let file_bytes = b"Matryoshka-Zero-Knowledge-Sync-File-".repeat(1200);
    let (sync_root_v1, _) = VaultBlob::create_root(
        make_payload(
            "SyncRoot",
            vec![VaultItem::Note {
                id: "n1".to_string(),
                title: "Initial".to_string(),
                body: "v1".to_string(),
                created_at: 10,
                updated_at: 10,
            }],
        ),
        "sync-pw-1",
        kdf,
        false,
    )
    .unwrap();
    let up1 = http_call(
        &relay_addr,
        "PUT",
        &format!("/vaults/{}", sync_root_v1.vault_id),
        &[("Authorization", &auth_a)],
        Some(&json!({ "expected_revision": null, "vault": sync_root_v1 }).to_string()),
    )
    .await;
    assert_eq!(up1.status, 200, "upsert rev 1 failed: {}", up1.body);
    let ev1 = ws_b.next_text_event(Duration::from_secs(10)).await;
    assert!(matches!(
        ev1,
        VaultRelayEvent::VaultUpdated {
            revision: 1,
            deleted: false,
            ..
        }
    ));

    // Attach Matryoshka child + chunked file in revision 2
    let mut unlocked_r1 = sync_root_v1.unlock_with_password("sync-pw-1", None).unwrap();
    let (child_stub, _) = unlocked_r1
        .create_nested_child(make_payload("ChildFiles", vec![]), "child-pw-2", kdf, false)
        .unwrap();
    let mut unlocked_child = unlocked_r1
        .unlock_child_with_password(&child_stub, "child-pw-2")
        .unwrap();
    let (c_manifest, c_chunks) = encrypt_file_chunks(
        &unlocked_child.vault_id,
        "report.bin",
        "application/octet-stream",
        &file_bytes,
        16 * 1024,
    )
    .unwrap();
    let mut fields = BTreeMap::new();
    fields.insert("k".to_string(), "v".to_string());
    unlocked_child.payload.items.push(VaultItem::File(c_manifest.clone()));
    unlocked_child.payload.items.push(VaultItem::Secret {
        id: "s1".to_string(),
        title: "Secret".to_string(),
        fields,
        notes: None,
        created_at: 20,
        updated_at: 20,
    });
    let sealed_child = child_stub.seal_update(&unlocked_child).unwrap();
    unlocked_r1.payload.items[1] = VaultItem::NestedVault(sealed_child);
    let sync_root_v2 = sync_root_v1.seal_update(&unlocked_r1).unwrap();

    // Tampered blob_id upload rejected (400)
    let bad_chunk_put = http_call(
        &relay_addr,
        "PUT",
        "/chunks/0000000000000000000000000000000000000000000000000000000000000000",
        &[("Authorization", &auth_a)],
        Some(&json!({ "vault_id": unlocked_child.vault_id, "chunk": c_chunks[0] }).to_string()),
    )
    .await;
    assert_eq!(bad_chunk_put.status, 400);

    // Upload real chunks
    for (cref, chunk) in c_manifest.chunks.iter().zip(c_chunks.iter()) {
        let put_c = http_call(
            &relay_addr,
            "PUT",
            &format!("/chunks/{}", cref.blob_id),
            &[("Authorization", &auth_a)],
            Some(&json!({ "vault_id": unlocked_child.vault_id, "chunk": chunk }).to_string()),
        )
        .await;
        assert_eq!(put_c.status, 201, "chunk upload failed: {}", put_c.body);
    }

    // Stale expected_revision=0 rejected (409)
    let stale_put = http_call(
        &relay_addr,
        "PUT",
        &format!("/vaults/{}", sync_root_v2.vault_id),
        &[("Authorization", &auth_a)],
        Some(&json!({ "expected_revision": 0, "vault": sync_root_v2 }).to_string()),
    )
    .await;
    assert_eq!(stale_put.status, 409);

    // Real revision=2 upsert
    let up2 = http_call(
        &relay_addr,
        "PUT",
        &format!("/vaults/{}", sync_root_v2.vault_id),
        &[("Authorization", &auth_a)],
        Some(&json!({ "expected_revision": 1, "vault": sync_root_v2 }).to_string()),
    )
    .await;
    assert_eq!(up2.status, 200);
    let ev2 = ws_b.next_text_event(Duration::from_secs(10)).await;
    assert!(matches!(
        ev2,
        VaultRelayEvent::VaultUpdated {
            revision: 2,
            deleted: false,
            ..
        }
    ));

    // Device B fetches encrypted vault & chunks from ScramDB and decrypts Matryoshka + file!
    let list_b = http_call(&relay_addr, "GET", "/vaults", &[("Authorization", &auth_b)], None).await;
    assert_eq!(list_b.status, 200);
    let fetched_blob: VaultBlob = serde_json::from_value(
        list_b.json()["vaults"][0]["vault"].clone(),
    )
    .unwrap();
    let dec_outer_b = fetched_blob.unlock_with_password("sync-pw-1", None).unwrap();
    let child_b = match &dec_outer_b.payload.items[1] {
        VaultItem::NestedVault(b) => b,
        _ => panic!("expected nested vault on B"),
    };
    let dec_child_b = dec_outer_b
        .unlock_child_with_password(child_b, "child-pw-2")
        .unwrap();
    let manifest_b = match &dec_child_b.payload.items[0] {
        VaultItem::File(m) => m,
        _ => panic!("expected file manifest on B"),
    };
    let mut fetched_chunks = Vec::with_capacity(manifest_b.chunks.len());
    for cref in &manifest_b.chunks {
        let gc = http_call(
            &relay_addr,
            "GET",
            &format!("/chunks/{}", cref.blob_id),
            &[("Authorization", &auth_b)],
            None,
        )
        .await;
        assert_eq!(gc.status, 200);
        fetched_chunks.push(serde_json::from_value(gc.json()["chunk"].clone()).unwrap());
    }
    let dec_file_b = decrypt_file_chunks(&dec_child_b.vault_id, manifest_b, &fetched_chunks).unwrap();
    assert_eq!(dec_file_b.as_slice(), file_bytes.as_slice());
    println!("PASS 4: Persistent Matryoshka vault + chunked file synced via ScramDB + Iggy vault-sync & decrypted on Device B");

    // 5. Ephemeral PushOnce .cvault transfer via Apache Iggy vault-transfers -> WS push -> DeliveryAck purge
    let portable_bundle = PortableVaultBundle::new(sync_root_v2.clone(), c_chunks.clone());
    let bundle_bytes = portable_bundle.to_bytes().unwrap();
    let transfer_now = chrono::Utc::now().timestamp();
    let env_push = seal_transfer(
        &dev_a,
        &dev_b.public_identity(),
        &username,
        TransferMode::PushOnce,
        transfer_now,
        3600,
        &bundle_bytes,
    )
    .unwrap();

    // Forged signature rejected (400)
    let mut forged_env = env_push.clone();
    let mut sig_bytes = BASE64.decode(&forged_env.sender_signature_b64).unwrap();
    sig_bytes[0] ^= 0xFF;
    forged_env.sender_signature_b64 = BASE64.encode(sig_bytes);
    assert_eq!(
        http_call(
            &relay_addr,
            "POST",
            "/transfers",
            &[("Authorization", &auth_a)],
            Some(&serde_json::to_string(&forged_env).unwrap()),
        )
        .await
        .status,
        400
    );

    // Valid PushOnce transfer accepted (202)
    let push_resp = http_call(
        &relay_addr,
        "POST",
        "/transfers",
        &[("Authorization", &auth_a)],
        Some(&serde_json::to_string(&env_push).unwrap()),
    )
    .await;
    assert_eq!(push_resp.status, 202, "push failed: {}", push_resp.body);

    // Duplicate replay rejected (409)
    assert_eq!(
        http_call(
            &relay_addr,
            "POST",
            "/transfers",
            &[("Authorization", &auth_a)],
            Some(&serde_json::to_string(&env_push).unwrap()),
        )
        .await
        .status,
        409
    );

    let ws_ev = ws_b.next_text_event(Duration::from_secs(10)).await;
    assert!(matches!(
        ws_ev,
        VaultRelayEvent::TransferAvailable { ref transfer_id, .. } if transfer_id == &env_push.transfer_id
    ));

    // Device B fetches & decrypts transfer, then submits signed DeliveryAck
    let get_tr = http_call(
        &relay_addr,
        "GET",
        &format!("/transfers/{}", env_push.transfer_id),
        &[("Authorization", &auth_b)],
        None,
    )
    .await;
    assert_eq!(get_tr.status, 200);
    let rec_env: TransferEnvelope = serde_json::from_value(get_tr.json()["transfer"].clone()).unwrap();
    let rec_bundle_bytes = open_transfer(
        &dev_b,
        &dev_a.public_identity(),
        &username,
        &rec_env,
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    let rec_bundle = PortableVaultBundle::from_bytes(&rec_bundle_bytes).unwrap();
    assert_eq!(rec_bundle.vault.vault_id, sync_root_v2.vault_id);

    let ack = sign_delivery_ack(&dev_b, &rec_env, chrono::Utc::now().timestamp()).unwrap();
    let ack_resp = http_call(
        &relay_addr,
        "POST",
        &format!("/transfers/{}/ack", env_push.transfer_id),
        &[("Authorization", &auth_b)],
        Some(&serde_json::to_string(&ack).unwrap()),
    )
    .await;
    assert_eq!(ack_resp.status, 200);

    // Purged from mailbox (404 + empty pending)
    assert_eq!(
        http_call(
            &relay_addr,
            "GET",
            &format!("/transfers/{}", env_push.transfer_id),
            &[("Authorization", &auth_b)],
            None,
        )
        .await
        .status,
        404
    );
    let pending_after = http_call(
        &relay_addr,
        "GET",
        "/transfers/pending",
        &[("Authorization", &auth_b)],
        None,
    )
    .await;
    assert_eq!(pending_after.json()["transfers"].as_array().unwrap().len(), 0);
    println!("PASS 5: PushOnce .cvault transfer -> Iggy vault-transfers WS -> DeliveryAck purge verified");

    // 6. Soft-delete propagates VaultUpdated(deleted=true) & revoking Device B blocks vault-relay (401)
    let del_resp = http_call(
        &relay_addr,
        "DELETE",
        &format!("/vaults/{}", sync_root_v2.vault_id),
        &[("Authorization", &auth_a)],
        None,
    )
    .await;
    assert_eq!(del_resp.status, 200);
    let del_ev = ws_b.next_text_event(Duration::from_secs(10)).await;
    assert!(matches!(
        del_ev,
        VaultRelayEvent::VaultUpdated {
            revision: 3,
            deleted: true,
            ..
        }
    ));

    let revoke_b = http_call(
        &key_gate_addr,
        "POST",
        &format!("/devices/{}/revoke", dev_b.device_id),
        &[("Authorization", &auth_a)],
        Some("{}"),
    )
    .await;
    assert_eq!(revoke_b.status, 200);

    // Concurrent optimistic lock race regression: create sibling vault & fire two rev=2 updates together
    let (conc_v1, _) = VaultBlob::create_root(make_payload("RaceRoot", vec![]), "race-pw", kdf, false).unwrap();
    assert_eq!(
        http_call(
            &relay_addr,
            "PUT",
            &format!("/vaults/{}", conc_v1.vault_id),
            &[("Authorization", &auth_a)],
            Some(&json!({ "expected_revision": null, "vault": conc_v1 }).to_string()),
        )
        .await
        .status,
        200
    );
    let u_conc = conc_v1.unlock_with_password("race-pw", None).unwrap();
    let conc_v2_a = conc_v1.seal_update(&u_conc).unwrap();
    let conc_v2_b = conc_v1.seal_update(&u_conc).unwrap();
    let conc_path = format!("/vaults/{}", conc_v1.vault_id);
    let conc_hdrs = [("Authorization", auth_a.as_str())];
    let conc_body_a = json!({ "expected_revision": 1, "vault": conc_v2_a }).to_string();
    let conc_body_b = json!({ "expected_revision": 1, "vault": conc_v2_b }).to_string();
    let (r_conc_1, r_conc_2) = tokio::join!(
        http_call(
            &relay_addr,
            "PUT",
            &conc_path,
            &conc_hdrs,
            Some(&conc_body_a),
        ),
        http_call(
            &relay_addr,
            "PUT",
            &conc_path,
            &conc_hdrs,
            Some(&conc_body_b),
        )
    );
    let mut statuses = [r_conc_1.status, r_conc_2.status];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 409], "concurrent upsert must allow 1 winner (200) and reject 1 loser (409)");

    // Post-upgrade WS revocation regression: Device B's already-open ws_b must NOT receive RaceRoot update (closes instead)
    let ws_after_revoke = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let hdr = ws_b.read_exact_bytes(2).await;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let mut len = (hdr[1] & 0x7F) as usize;
            if len == 126 {
                let ext = ws_b.read_exact_bytes(2).await;
                len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            } else if len == 127 {
                let ext = ws_b.read_exact_bytes(8).await;
                len = u64::from_be_bytes(ext.try_into().unwrap()) as usize;
            }
            let mask = if masked { Some(ws_b.read_exact_bytes(4).await) } else { None };
            let mut payload = ws_b.read_exact_bytes(len).await;
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() { *b ^= m[i % 4]; }
            }
            if opcode == 0x8 {
                break "closed";
            }
            if opcode == 0x1 {
                panic!("Revoked Device B received unexpected WS text event: {}", String::from_utf8_lossy(&payload));
            }
        }
    })
    .await
    .unwrap_or("closed");
    assert_eq!(ws_after_revoke, "closed");

    assert_eq!(
        http_call(&relay_addr, "GET", "/vaults", &[("Authorization", &auth_b)], None)
            .await
            .status,
        401
    );
    assert_eq!(
        http_call(&relay_addr, "GET", "/transfers/pending", &[("Authorization", &auth_b)], None)
            .await
            .status,
        401
    );
    println!("PASS 6: Soft-delete WS sync & immediate device revocation (401) verified");
    println!("ALL 6 FULL-STACK LIVE VAULT-RELAY + SCRAMDB + APACHE IGGY CHECKS PASSED!");
}
