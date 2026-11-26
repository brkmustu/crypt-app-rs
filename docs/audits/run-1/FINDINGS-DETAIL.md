# Confirmed Findings Detail — `crypt-app-rs` (`run-1`)

All confirmed medium, high, and critical findings below were verified from repository source (`b642209`) by independent verifiers (`verifier-auth`, `verifier-ws-msg`, `verifier-crypto-avail`, `verifier-client-nv`). Because this run executed on a Windows host without the OS-enforced sandbox, live execution was not performed; bounded instructions and observed source behavior are documented strictly within the source/local boundary.

---

## 1. `[CRITICAL]` `crypt-processor/ws-unauthenticated-broadcast-and-pending-replay`
**Title:** Unauthenticated WebSocket endpoint broadcasts all cryptographic results and replays pending responses to any client

- **Ordered Trace:**
  1. `entrypoint` — [nginx/nginx.conf:42](../../../nginx/nginx.conf#L42) (`location /ws/crypt/`): Proxies unauthenticated WebSocket upgrade requests on port 80 directly to `http://crypt_processor/ws` without `auth_request` or identity headers.
  2. `propagation` — [services/crypt-processor/src/main.rs:163](../../../services/crypt-processor/src/main.rs#L163) (`websocket` / `WebSocketManager::add_connection`): Accepts any WebSocket handshake (`actix_ws::handle` at line 170) without authentication and immediately replays all buffered `pending_messages` (lines 101–107) to the new unauthenticated client.
  3. `propagation` — [services/crypt-processor/src/main.rs:272](../../../services/crypt-processor/src/main.rs#L272) (`handle_decrypt_messages` / `handle_encrypt_messages`): Invokes `manager.broadcast_message(response_json.clone())` (lines 240, 272) with decrypted plaintexts or ciphertexts.
  4. `sink` — [services/crypt-processor/src/main.rs:126](../../../services/crypt-processor/src/main.rs#L126) (`WebSocketManager::broadcast_message`): Iterates over all entries in `connections` and sends every `WebSocketResponse` JSON frame to every connected client, or pushes to `pending_messages` (lines 149–150) for later replay.
- **Dummy Principal & Resource:** Unauthenticated remote client reading decrypted plaintext `WebSocketResponse` payloads belonging to dummy user sessions.
- **Target-Neutral Bounded Verification:**
  - *Input:* `GET /ws/crypt/ HTTP/1.1` WebSocket Upgrade handshake with no `Authorization` header or token.
  - *Source-Verified Behavior:* `GET /ws` upgrades without auth, `add_connection` replays all `pending_messages`, and `broadcast_message` pushes every user's `WebSocketResponse` (including `data` plaintext) to every active socket; [frontend/src/composables/useWebSocket.js:36-45](../../../frontend/src/composables/useWebSocket.js#L36-L45) only ignores unmatched `message_id` values client-side.
- **Conditions:** Caller can reach Nginx `/ws/crypt/` (`:80`) or `crypt-processor` (`/ws` `:8083`); another client submits encrypt/decrypt jobs before or during connection.
- **Remediation & Regression Case:** Authenticate WebSocket handshakes with a validated JWT before upgrade, map connections and pending queues by authenticated `owner_id`/`session_id`, and remove global broadcast. Add an integration test verifying Client B cannot receive Client A's `WebSocketResponse`.

---

## 2. `[HIGH]` `avail-nonce-slice-panic-kills-decrypt-consumer`
**Title:** Unvalidated nonce slice length in `CryptService::decrypt_data` panics `Nonce::from_slice` and permanently terminates the decrypt consumer task

- **Ordered Trace:**
  1. `entrypoint` — [services/crypt-gate/src/main.rs:61](../../../services/crypt-gate/src/main.rs#L61) (`decrypt`): Unauthenticated `POST /decrypt` accepts `web::Json<EncryptedData>` with an arbitrary base64 `nonce` string and publishes it to `DECRYPT_QUEUE`.
  2. `propagation` — [services/crypt-processor/src/main.rs:256](../../../services/crypt-processor/src/main.rs#L256) (`handle_decrypt_messages`): Sole unsupervised `tokio::spawn` consumer task (line 341) pops delivery and invokes `process_message` → `decrypt_data` (line 70).
  3. `sink` — [backend/src/crypt.rs:109](../../../backend/src/crypt.rs#L109) (`CryptService::decrypt_data`): After RSA decryption of a valid `encrypted_key` produces a 32-byte AES key, `Nonce::from_slice(&nonce)` (`GenericArray::from_slice`) panics when `nonce.len() != 12`, terminating `handle_decrypt_messages` permanently.
- **Dummy Principal & Resource:** Unauthenticated client terminating shared `crypt-processor` decryption for all users.
- **Target-Neutral Bounded Verification:**
  - *Inputs:* (1) `POST /api/crypt/encrypt` with `"sample"` to obtain a valid `encrypted_key` from `/ws/crypt/`; (2) `POST /api/crypt/decrypt` with `{"encrypted_key":"<valid_base64_key>","nonce":"","data":""}`.
  - *Source-Verified Behavior:* `BASE64.decode("")` yields 0 bytes; RSA unwrap and `Aes256Gcm::new_from_slice` succeed; `Nonce::from_slice(&[])` at line 109 panics inside the unmonitored `decrypt_handle` task.
- **Conditions:** `/api/crypt/*` and `/ws/crypt/` are unauthenticated; `encrypted_key` decrypts to 32 bytes under `crypt-processor`'s active keypair.
- **Remediation & Regression Case:** Enforce `nonce.len() == 12` (using `[u8; 12]::try_from`) before `Nonce::from(...)` and supervise/restart consumer tasks. Add a unit test in `backend/src/crypt.rs` asserting `decrypt_data` returns `Err(CryptError::CryptFailed(_))` for 0-byte and 16-byte nonces.

---

## 3. `[HIGH]` `avail-unbounded-ws-queues-oom`
**Title:** Unbounded per-connection WebSocket `mpsc` channels and `pending_messages` buffer allow unauthenticated OOM exhaustion of `crypt-processor`

- **Ordered Trace:**
  1. `entrypoint` — [services/crypt-processor/src/main.rs:164](../../../services/crypt-processor/src/main.rs#L164) (`websocket`): Unauthenticated `GET /ws` allocates `mpsc::unbounded_channel()` (line 172) per connection in `WebSocketManager.connections` (line 84).
  2. `propagation` — [services/crypt-processor/src/main.rs:110](../../../services/crypt-processor/src/main.rs#L110) (`WebSocketManager::broadcast_message`): Clones every response into every active `UnboundedSender` (line 127).
  3. `sink` — [services/crypt-processor/src/main.rs:150](../../../services/crypt-processor/src/main.rs#L150) (`WebSocketManager::broadcast_message`): Buffers unread payloads in unbounded per-client channels or appends without limit to `pending_messages: Vec<String>` (line 85) when no clients are connected.
- **Dummy Principal & Resource:** Unauthenticated client exhausting shared `crypt-processor` heap memory.
- **Target-Neutral Bounded Verification:**
  - *Inputs:* `N` idle WebSocket connections + `M` large `POST /api/crypt/encrypt` payloads.
  - *Source-Verified Behavior:* No connection cap, rate limit (`nginx/nginx.conf`), bounded channel, or `pending_messages` capacity/TTL exists, resulting in `O(N * M * payload_size)` heap growth.
- **Remediation & Regression Case:** Use bounded `mpsc::channel(N)` with `try_send` slow-client eviction, enforce connection limits, and replace `pending_messages` with a bounded TTL ring buffer scoped per user.

---

## 4. `[HIGH]` `crypt-gate.api.unauthenticated-encrypt-decrypt`
**Title:** Unauthenticated Access to `/encrypt` and `/decrypt` Endpoints in `crypt-gate`

- **Ordered Trace:**
  1. `entrypoint` — [nginx/nginx.conf:75](../../../nginx/nginx.conf#L75) (`location /api/crypt/`): Proxies requests directly to `http://crypt_gate/` without `auth_request`.
  2. `propagation` — [services/crypt-gate/src/main.rs:119](../../../services/crypt-gate/src/main.rs#L119) (`main` / `encrypt` at line 29, `decrypt` at line 61): Actix `App` registers no auth middleware (`middleware.rs` only defines `ServiceError`; `jwt-validator` is a `Hello, world!` stub).
  3. `sink` — [services/crypt-gate/src/main.rs:44](../../../services/crypt-gate/src/main.rs#L44) (`encrypt` / `decrypt` at line 77): Publishes unauthenticated `QueueMessage` to RabbitMQ `ENCRYPT_QUEUE` / `DECRYPT_QUEUE` and returns `202 Accepted`.
- **Dummy Principal & Resource:** Unauthenticated caller invoking server-side RSA/AES encryption and decryption operations.
- **Target-Neutral Bounded Verification:**
  - *Input:* `POST /api/crypt/encrypt` or `POST /api/crypt/decrypt` without an `Authorization` header.
  - *Source-Verified Behavior:* Zero authentication checks execute before `basic_publish`.
- **Remediation & Regression Case:** Add Actix JWT verification middleware/extractor in `crypt-gate` (and optionally `auth_request` in Nginx) validating signature, `exp`, `iss`, and `aud`. Add a test asserting `POST /encrypt` and `POST /decrypt` without a valid Bearer token return `401 Unauthorized`.

---

## 5. `[HIGH]` `key-gate.login.hardcoded-credentials`
**Title:** Hardcoded Credentials Accepted by `key-gate` `/login` Endpoint

- **Ordered Trace:**
  1. `entrypoint` — [services/key-gate/src/main.rs:34](../../../services/key-gate/src/main.rs#L34) (`login`, proxied via [nginx/nginx.conf:95](../../../nginx/nginx.conf#L95)): Accepts `LoginRequest` JSON.
  2. `propagation` — [services/key-gate/src/main.rs:38](../../../services/key-gate/src/main.rs#L38): Checks `req.username == "admin" && req.password == "password123"`.
  3. `sink` — [services/key-gate/src/main.rs:46](../../../services/key-gate/src/main.rs#L46): Issues a signed 24-hour JWT (`sub: "admin"`) and `public_key`.
- **Dummy Principal & Resource:** Unauthenticated caller authenticating as `"admin"`.
- **Target-Neutral Bounded Verification:**
  - *Input:* `POST /api/auth/login` with `{"username":"admin","password":"password123"}`.
  - *Source-Verified Behavior:* Hardcoded string equality succeeds unconditionally (`key-gate/Cargo.toml` contains no DB or password-hashing dependency).
- **Remediation & Regression Case:** Remove static literals and verify credentials against an external identity store using Argon2id hashes and constant-time comparison with rate limiting.

---

## 6. `[MEDIUM]` `avail-rabbitmq-hol-retry-sleep-and-missing-nack`
**Title:** Sequential RabbitMQ consumers suffer 11-second head-of-line retry blocking when no WebSocket client is connected and leak unacked deliveries on malformed JSON

- **Ordered Trace:**
  1. `entrypoint` — [services/crypt-gate/src/main.rs:29](../../../services/crypt-gate/src/main.rs#L29): Publishes `QueueMessage` payloads sequentially into `ENCRYPT_QUEUE` / `DECRYPT_QUEUE`.
  2. `propagation` — [services/crypt-processor/src/main.rs:223](../../../services/crypt-processor/src/main.rs#L223) (`handle_encrypt_messages` / `handle_decrypt_messages` at line 256): Loops sequentially over `consumer.next().await`; skips `ack`/`nack` when `serde_json::from_slice` fails (lines 230, 263) and runs a 3-attempt outer retry loop around `broadcast_message`.
  3. `sink` — [services/crypt-processor/src/main.rs:110](../../../services/crypt-processor/src/main.rs#L110) (`WebSocketManager::broadcast_message`): Sleeps 3×1s per call and appends to `pending_messages`, totaling 11 seconds (`3+1+3+1+3`) and 3 duplicate `pending_messages` entries per message.
- **Dummy Principal & Resource:** Unauthenticated client queuing jobs while no WS listener is connected, stalling shared consumer throughput.
- **Remediation & Regression Case:** Remove blocking retry sleeps from consumer loops, set `basic_qos`, and explicitly call `delivery.nack(BasicNackOptions { requeue: false, ..Default::default() })` on malformed JSON.

---

## 7. `[MEDIUM]` `crypt-processor/stdout-plaintext-logging`
**Title:** Unconditional `stdout` logging of plaintext inputs and decrypted outputs in `crypt-processor`

- **Ordered Trace:**
  1. `entrypoint` — [services/crypt-processor/src/main.rs:261](../../../services/crypt-processor/src/main.rs#L261) (`handle_decrypt_messages` / `handle_encrypt_messages`): Deserializes `CryptMessage`.
  2. `propagation` — [services/crypt-processor/src/main.rs:35](../../../services/crypt-processor/src/main.rs#L35) (`process_message`): Executes `println!("İşlenen mesaj: {:?}", message)` (printing plaintext on `encrypt`).
  3. `sink` — [services/crypt-processor/src/main.rs:58](../../../services/crypt-processor/src/main.rs#L58) (`process_message` / lines 233, 266): Executes `println!("Dönüş mesajı: {:?}", response)` and `println!("WebSocket üzerinden gönderiliyor: {}", response_json)` (printing decrypted plaintext on `decrypt`).
- **Dummy Principal & Resource:** Log readers / operators with `stdout` or log-sink read access reading user plaintexts.
- **Remediation & Regression Case:** Remove `println!` statements outputting `CryptMessage`, `WebSocketResponse`, or `response_json` payloads; log only `message_id`, `operation`, and `success`.

---

## 8. `[MEDIUM]` `crypto-ephemeral-mismatched-rsa-keys`
**Title:** `key-gate` and `crypt-processor` generate separate ephemeral in-memory RSA keypairs, breaking cross-service key usage and causing permanent ciphertext loss on restart

- **Ordered Trace:**
  1. `entrypoint` — [services/key-gate/src/main.rs:74](../../../services/key-gate/src/main.rs#L74): Instantiates its own ephemeral `CryptService::new()`.
  2. `propagation` — [services/key-gate/src/main.rs:53](../../../services/key-gate/src/main.rs#L53): Returns `key-gate`'s `public_key` in `POST /login`.
  3. `sink` — [services/crypt-processor/src/main.rs:314](../../../services/crypt-processor/src/main.rs#L314): Instantiates a second unrelated ephemeral `CryptService::new()` keypair, discarding it on every restart.
- **Remediation & Regression Case:** Provision shared/persisted key material via KMS/keystore with versioned `key_id` support rather than calling `RsaPrivateKey::new` at process startup.

---

## 9. `[MEDIUM]` `crypto-pkcs1v15-error-oracle`
**Title:** RSAES-PKCS1-v1_5 decryption combined with distinct per-stage error messages forwarded over unauthenticated WebSockets creates a decryption padding and key-length oracle

- **Ordered Trace:**
  1. `entrypoint` — [services/crypt-gate/src/main.rs:61](../../../services/crypt-gate/src/main.rs#L61): Accepts arbitrary `EncryptedData.encrypted_key` values.
  2. `propagation` — [services/crypt-processor/src/main.rs:70](../../../services/crypt-processor/src/main.rs#L70) → [backend/src/crypt.rs:100](../../../backend/src/crypt.rs#L100): Calls `Pkcs1v15Encrypt` decryption and emits distinct errors (`"RSA decryption error: ..."`, `"AES key error: ..."`, `"AES decryption error: ..."`, `"Invalid UTF-8..."`).
  3. `sink` — [services/crypt-processor/src/main.rs:265](../../../services/crypt-processor/src/main.rs#L265): Broadcasts `WebSocketResponse.error` verbatim over `/ws/crypt/`.
- **Remediation & Regression Case:** Replace RSA PKCS#1 v1.5 with hybrid KEM (ML-KEM-1024 + X25519) or RSA-OAEP-SHA-512, and return a single generic decryption error message externally.

---

## 10. `[MEDIUM]` `services/crypt-processor/src/main.rs::websocket/missing-origin-check`
**Title:** Missing `Origin` validation on WebSocket endpoint with permissive credentialed CORS

- **Ordered Trace:**
  1. `entrypoint` — [nginx/nginx.conf:42](../../../nginx/nginx.conf#L42): Proxies `/ws/crypt/` to `http://crypt_processor/ws` without checking `$http_origin`.
  2. `propagation` — [services/crypt-processor/src/main.rs:295](../../../services/crypt-processor/src/main.rs#L295): Configures `Cors::default().allow_any_origin().allow_any_method().allow_any_header().supports_credentials()`.
  3. `sink` — [services/crypt-processor/src/main.rs:170](../../../services/crypt-processor/src/main.rs#L170): Calls `actix_ws::handle(&req, body)?` without inspecting `Origin` and registers the socket for broadcasts.
- **Remediation & Regression Case:** Enforce explicit `Origin` allowlisting on `/ws` (both in `crypt-processor` and Nginx) and remove `allow_any_origin()` / `Cors::permissive()`. Add a test asserting `/ws` rejects untrusted `Origin` headers with `403 Forbidden`.
