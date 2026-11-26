use std::env;

use serde_json::{Value, json};
use shared_db::DbStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vault_core::{DeviceIdentity, sign_device_auth_challenge};

struct RawHttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl RawHttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| {
            panic!("Invalid JSON response (status {}): {e}\nBody: {}", self.status, self.body)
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
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n"
    );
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
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();

    let mut parsed_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            parsed_headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    RawHttpResp {
        status,
        headers: parsed_headers,
        body: body_part.to_string(),
    }
}

fn extract_cookie(resp: &RawHttpResp, name: &str) -> String {
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("set-cookie") {
            let prefix = format!("{name}=");
            if let Some(first) = v.split(';').next() {
                if let Some(val) = first.trim().strip_prefix(&prefix) {
                    return val.to_string();
                }
            }
        }
    }
    panic!("Missing cookie '{name}' in response headers: {:?}", resp.headers);
}

#[tokio::test]
#[ignore = "Requires live ScramDB, key-gate, and jwt-validator instances"]
async fn live_scramdb_device_trust_and_pop_e2e() {
    let database_url = env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://scramdb:scramdb-dev-password@127.0.0.1:5432/scramdb".to_string());
    let key_gate_addr =
        env::var("LIVE_KEY_GATE_ADDR").unwrap_or_else(|_| "127.0.0.1:18082".to_string());
    let validator_addr =
        env::var("LIVE_JWT_VALIDATOR_ADDR").unwrap_or_else(|_| "127.0.0.1:18084".to_string());
    let username = env::var("LIVE_ADMIN_USER").unwrap_or_else(|_| "admin".to_string());
    let password = env::var("LIVE_ADMIN_PASSWORD")
        .expect("LIVE_ADMIN_PASSWORD env var must be set for live test");

    // 1. ScramDB schema creation & ping
    let db = DbStore::connect(&database_url).await.expect("connect ScramDB");
    db.init_schema().await.expect("init schema");
    db.ping().await.expect("ping ScramDB");
    let health_kg = http_call(&key_gate_addr, "GET", "/health", &[], None).await;
    assert_eq!(health_kg.status, 200);
    let health_jv = http_call(&validator_addr, "GET", "/health", &[], None).await;
    assert_eq!(health_jv.status, 200);
    println!("PASS 1: ScramDB schema, ping, and service health verified");

    // 2. Password login against ScramDB users table
    let login_body = json!({
        "username": username,
        "password": password,
        "include_token": true
    })
    .to_string();
    let login_resp = http_call(&key_gate_addr, "POST", "/login", &[], Some(&login_body)).await;
    assert_eq!(login_resp.status, 200, "login failed: {}", login_resp.body);
    assert_eq!(login_resp.header("Cache-Control"), Some("no-store"));
    let pw_cookie = extract_cookie(&login_resp, "crypt_session");
    let pw_token = login_resp.json()["access_token"].as_str().unwrap().to_string();
    let pw_auth = format!("Bearer {pw_token}");

    let verify_pw = http_call(
        &validator_addr,
        "GET",
        "/verify",
        &[("Authorization", &pw_auth)],
        None,
    )
    .await;
    assert_eq!(verify_pw.status, 204);
    assert_eq!(verify_pw.header("X-Auth-Sub"), Some(username.as_str()));
    // Deviceless password JWT must be blocked (403) when targeting /api/vault/ or /ws/vault/
    let verify_pw_vault = http_call(
        &validator_addr,
        "GET",
        "/verify",
        &[("Authorization", &pw_auth), ("X-Original-URI", "/api/vault/vaults")],
        None,
    )
    .await;
    assert_eq!(verify_pw_vault.status, 403);
    assert!(!pw_cookie.is_empty());
    println!("PASS 2: Password login against ScramDB users and jwt-validator 204 verified");

    // 3. First device (Device A) self-signed bootstrap registration -> trusted
    let dev_a = DeviceIdentity::generate();
    let now = chrono::Utc::now().timestamp();
    let self_cert = dev_a
        .issue_trust_cert(&username, &dev_a.public_identity(), now, 86_400)
        .expect("issue self cert");
    let reg_a_body = json!({
        "device_name": "Desktop Browser",
        "platform": "web",
        "public_identity": dev_a.public_identity(),
        "self_trust_cert": self_cert,
    })
    .to_string();
    let reg_a = http_call(
        &key_gate_addr,
        "POST",
        "/devices/register",
        &[("Authorization", &pw_auth)],
        Some(&reg_a_body),
    )
    .await;
    assert_eq!(reg_a.status, 201, "register A failed: {}", reg_a.body);
    assert_eq!(reg_a.json()["status"].as_str(), Some("trusted"));
    assert_eq!(
        reg_a.json()["sas_code"].as_str(),
        Some(dev_a.public_identity().sas_code(&username).unwrap().as_str())
    );
    println!("PASS 3: First device (Device A) self-bootstrap registered as trusted");

    // 4. Device A Ed25519 PoP challenge/verify -> device-bound JWT + replay rejection
    let ch_a_req = json!({ "username": username, "device_id": dev_a.device_id }).to_string();
    let ch_a_resp = http_call(
        &key_gate_addr,
        "POST",
        "/device-auth/challenge",
        &[],
        Some(&ch_a_req),
    )
    .await;
    assert_eq!(ch_a_resp.status, 200, "challenge A failed: {}", ch_a_resp.body);
    let ch_a_json = ch_a_resp.json();
    let ch_a_id = ch_a_json["challenge_id"].as_str().unwrap().to_string();
    let ch_a_nonce = ch_a_json["nonce_b64"].as_str().unwrap().to_string();
    let ch_a_exp = ch_a_json["expires_at"].as_i64().unwrap();

    let sig_a = sign_device_auth_challenge(&dev_a, &username, &ch_a_id, &ch_a_nonce, ch_a_exp)
        .expect("sign challenge A");
    let ver_a_req = json!({
        "username": username,
        "device_id": dev_a.device_id,
        "challenge_id": ch_a_id,
        "signature_b64": sig_a,
    })
    .to_string();
    let ver_a_resp = http_call(
        &key_gate_addr,
        "POST",
        "/device-auth/verify",
        &[],
        Some(&ver_a_req),
    )
    .await;
    assert_eq!(ver_a_resp.status, 200, "verify A failed: {}", ver_a_resp.body);
    let dev_a_token = ver_a_resp.json()["access_token"].as_str().unwrap().to_string();
    let dev_a_auth = format!("Bearer {dev_a_token}");

    // Single-use replay rejection (401)
    let replay_a = http_call(
        &key_gate_addr,
        "POST",
        "/device-auth/verify",
        &[],
        Some(&ver_a_req),
    )
    .await;
    assert_eq!(replay_a.status, 401);
    println!("PASS 4: Device A Ed25519 PoP login + single-use replay rejection (401) verified");

    // 5. Second device (Device B) registration -> pending (blocked from PoP login)
    let dev_b = DeviceIdentity::generate();
    let reg_b_body = json!({
        "device_name": "Android Phone",
        "platform": "android",
        "public_identity": dev_b.public_identity(),
        "self_trust_cert": null,
    })
    .to_string();
    let reg_b = http_call(
        &key_gate_addr,
        "POST",
        "/devices/register",
        &[("Authorization", &dev_a_auth)],
        Some(&reg_b_body),
    )
    .await;
    assert_eq!(reg_b.status, 201, "register B failed: {}", reg_b.body);
    assert_eq!(reg_b.json()["status"].as_str(), Some("pending"));

    let ch_b_blocked_req =
        json!({ "username": username, "device_id": dev_b.device_id }).to_string();
    let ch_b_blocked = http_call(
        &key_gate_addr,
        "POST",
        "/device-auth/challenge",
        &[],
        Some(&ch_b_blocked_req),
    )
    .await;
    assert_eq!(ch_b_blocked.status, 401);
    println!("PASS 5: Second device (Device B) registered as pending & blocked from PoP (401)");

    // 6. Device A approves Device B via signed DeviceTrustCert -> trusted
    let cert_b = dev_a
        .issue_trust_cert(&username, &dev_b.public_identity(), now + 1, 86_400)
        .expect("issue trust cert B");
    let approve_body = json!({ "trust_cert": cert_b }).to_string();
    let approve_resp = http_call(
        &key_gate_addr,
        "POST",
        "/devices/approve",
        &[("Authorization", &dev_a_auth)],
        Some(&approve_body),
    )
    .await;
    assert_eq!(
        approve_resp.status, 200,
        "approve B failed: {}",
        approve_resp.body
    );
    assert_eq!(approve_resp.json()["status"].as_str(), Some("trusted"));
    println!("PASS 6: Device A approved Device B via Ed25519 DeviceTrustCert -> trusted");

    // 7. Device B Ed25519 PoP login -> jwt-validator /verify returns 204 + X-Auth-Device
    let ch_b_resp = http_call(
        &key_gate_addr,
        "POST",
        "/device-auth/challenge",
        &[],
        Some(&ch_b_blocked_req),
    )
    .await;
    assert_eq!(ch_b_resp.status, 200);
    let ch_b_json = ch_b_resp.json();
    let ch_b_id = ch_b_json["challenge_id"].as_str().unwrap().to_string();
    let ch_b_nonce = ch_b_json["nonce_b64"].as_str().unwrap().to_string();
    let ch_b_exp = ch_b_json["expires_at"].as_i64().unwrap();
    let sig_b = sign_device_auth_challenge(&dev_b, &username, &ch_b_id, &ch_b_nonce, ch_b_exp)
        .expect("sign challenge B");
    let ver_b_req = json!({
        "username": username,
        "device_id": dev_b.device_id,
        "challenge_id": ch_b_id,
        "signature_b64": sig_b,
    })
    .to_string();
    let ver_b_resp = http_call(
        &key_gate_addr,
        "POST",
        "/device-auth/verify",
        &[],
        Some(&ver_b_req),
    )
    .await;
    assert_eq!(ver_b_resp.status, 200);
    assert_eq!(ver_b_resp.header("Cache-Control"), Some("no-store"));
    let dev_b_token = ver_b_resp.json()["access_token"].as_str().unwrap().to_string();
    let dev_b_auth = format!("Bearer {dev_b_token}");

    // Security regression (CRITICAL #2): password-only /login with victim device_id must NOT bind device_id
    let spoof_login_body = json!({
        "username": username,
        "password": password,
        "device_id": dev_b.device_id,
        "include_token": true,
    })
    .to_string();
    let spoof_login = http_call(&key_gate_addr, "POST", "/login", &[], Some(&spoof_login_body)).await;
    assert_eq!(spoof_login.status, 200);
    assert!(spoof_login.json()["device_id"].is_null());

    // Security regression (CRITICAL #1a): deviceless password session cannot revoke a device (403)
    let pw_revoke = http_call(
        &key_gate_addr,
        "POST",
        &format!("/devices/{}/revoke", dev_b.device_id),
        &[("Authorization", &pw_auth)],
        Some("{}"),
    )
    .await;
    assert_eq!(pw_revoke.status, 403);

    let jv_b = http_call(
        &validator_addr,
        "GET",
        "/verify",
        &[("Authorization", &dev_b_auth)],
        None,
    )
    .await;
    assert_eq!(jv_b.status, 204);
    assert_eq!(jv_b.header("X-Auth-Device"), Some(dev_b.device_id.as_str()));
    println!("PASS 7: Device B Ed25519 PoP login verified via jwt-validator (204 + X-Auth-Device)");

    // 8. Device A revokes Device B -> Device B's active JWT immediately returns 401 on jwt-validator
    let revoke_path = format!("/devices/{}/revoke", dev_b.device_id);
    let revoke_resp = http_call(
        &key_gate_addr,
        "POST",
        &revoke_path,
        &[("Authorization", &dev_a_auth)],
        Some("{}"),
    )
    .await;
    assert_eq!(revoke_resp.status, 200);
    assert_eq!(revoke_resp.json()["status"].as_str(), Some("revoked"));

    let jv_b_revoked = http_call(
        &validator_addr,
        "GET",
        "/verify",
        &[("Authorization", &dev_b_auth)],
        None,
    )
    .await;
    assert_eq!(jv_b_revoked.status, 401);
    println!("PASS 8: Revoked Device B active JWT immediately rejected (401) by jwt-validator");

    // 9. Logout revokes Device A jti in ScramDB -> immediately returns 401 on jwt-validator & /me
    let logout_resp = http_call(
        &key_gate_addr,
        "POST",
        "/logout",
        &[("Authorization", &dev_a_auth)],
        Some("{}"),
    )
    .await;
    assert_eq!(logout_resp.status, 200);

    let jv_a_after_logout = http_call(
        &validator_addr,
        "GET",
        "/verify",
        &[("Authorization", &dev_a_auth)],
        None,
    )
    .await;
    assert_eq!(jv_a_after_logout.status, 401);
    let me_a_after_logout = http_call(
        &key_gate_addr,
        "GET",
        "/me",
        &[("Authorization", &dev_a_auth)],
        None,
    )
    .await;
    assert_eq!(me_a_after_logout.status, 401);

    // Security regression (CRITICAL #1b): re-TOFU after revoking devices stays Pending, never Trusted
    let pw_relogin = http_call(
        &key_gate_addr,
        "POST",
        "/login",
        &[],
        Some(&json!({ "username": username, "password": password, "include_token": true }).to_string()),
    )
    .await;
    let pw_reauth = format!("Bearer {}", pw_relogin.json()["access_token"].as_str().unwrap());
    let dev_c = DeviceIdentity::generate();
    let self_cert_c = dev_c
        .issue_trust_cert(&username, &dev_c.public_identity(), now + 2, 86_400)
        .unwrap();
    let reg_c = http_call(
        &key_gate_addr,
        "POST",
        "/devices/register",
        &[("Authorization", &pw_reauth)],
        Some(&json!({
            "device_name": "Rogue Self-TOFU",
            "platform": "web",
            "public_identity": dev_c.public_identity(),
            "self_trust_cert": self_cert_c,
        }).to_string()),
    )
    .await;
    assert_eq!(reg_c.status, 201);
    assert_eq!(reg_c.json()["status"].as_str(), Some("pending"));

    println!("PASS 9: ScramDB jti revocation & re-TOFU lockout verified");
    println!("ALL 9 LIVE SCRAMDB + DEVICE TRUST + POP AUTH CHECKS PASSED!");
}
