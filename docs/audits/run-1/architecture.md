# Architecture Summary — crypt-app-rs (`b642209`)

## 1. Product, Principals, Authority, and Protected Resources
`crypt-app-rs` is a microservice web application for hybrid RSA-2048 + AES-256-GCM encryption and decryption of user-submitted strings, fronted by a Vue 3 SPA and an Nginx reverse proxy.
- **Unauthenticated network actor**: Can reach Nginx (`:80`) and send HTTP/WebSocket requests to `/api/auth/`, `/api/crypt/`, and `/ws/crypt/`. By design, should only invoke `POST /api/auth/login`.
- **Authenticated user**: Obtains a JWT (`admin`) and an RSA public key from `key-gate`, submits plaintext or `EncryptedData` payloads to `crypt-gate`, and receives asynchronous results over `crypt-processor` WebSocket.
- **Broker / local operator principal**: Has access to RabbitMQ (`localhost:5672`) or service `stdout` logs.
- **Protected resources**: Plaintext user inputs, decrypted plaintexts, the `crypt-processor` RSA-2048 private key, per-message AES-256 keys, JWT signing secret, and service availability.

## 2. Stack, Deployment Paths, and Offline Build/Test Limits
- **Backend**: Rust 2021 Cargo workspace (`Cargo.toml`) with `backend` (crypto library using `rsa 0.9.7`, `aes-gcm 0.10.3`, `rand 0.8.5`) and four service crates: `services/key-gate` (Actix-web `:8082`), `services/crypt-gate` (Actix-web `:8081`, `lapin 2.5.0`), `services/crypt-processor` (Actix-web + `actix-ws` `:8083`, `lapin 2.3`, Tokio), and `services/jwt-validator` (unimplemented stub).
- **Frontend**: Vue 3 + Vite + Pinia + PrimeVue (`frontend/`), communicating via `fetch` and browser `WebSocket` (`:5173` dev).
- **Edge & orchestration**: `nginx/nginx.conf` proxies `:80` to local `127.0.0.1` ports; `dev-start.sh` launches services locally.
- **Execution & validation limits**: On this Windows host, OS-enforced empty-environment, read-only-target, resource-limit sandboxing and POSIX `O_NOFOLLOW`/`O_NONBLOCK` descriptors are unavailable. Target builds/tests are not executed; all checks use source review (`method: "source"`, `artifact: null`). Skill validators are invoked programmatically via exported `validateDocument()` APIs.

## 3. Entry Surfaces and Source-to-Sink Paths
- **Auth (`POST /api/auth/login`)**: `nginx/nginx.conf:95-116` -> `services/key-gate/src/main.rs:33-70`. Compares hardcoded credentials, signs HS256 JWT using `JWT_SECRET` or fallback `"your-secret-key"`, and returns `key-gate`'s own ephemeral RSA public key.
- **Crypto API (`POST /api/crypt/encrypt`, `POST /api/crypt/decrypt`)**: `nginx/nginx.conf:75-92` -> `services/crypt-gate/src/main.rs:28-91`. Wraps input into `QueueMessage` JSON with `Uuid::new_v4()` and publishes to RabbitMQ `encrypt_queue` / `decrypt_queue`.
- **Queue Processing & Crypto Sinks**: `services/crypt-processor/src/main.rs:223-286,310-346` consumes both queues, logs `CryptMessage` and `WebSocketResponse` to `stdout`, calls `backend/src/crypt.rs:56-114` (`Pkcs1v15Encrypt`, `Aes256Gcm`, `Nonce::from_slice`), and broadcasts responses via `WebSocketManager::broadcast_message`.
- **WebSocket (`GET /ws/crypt/`)**: `nginx/nginx.conf:42-73` -> `services/crypt-processor/src/main.rs:163-221`. Accepts unauthenticated upgrades, replays global `pending_messages` to new connections, and pushes all results to all connected clients.

## 4. Trust Boundaries and Strongest Source-Visible Controls
- **Edge -> Services (`nginx/nginx.conf`)**: Proxy routes `/api/auth/`, `/api/crypt/`, `/ws/crypt/`. Strongest visible control: upstream services bind `127.0.0.1`. No TLS termination, rate limiting, or `auth_request` is configured in source.
- **Auth Boundary (`services/key-gate/src/main.rs`)**: Hardcoded equality check (`admin`/`password123`) and `JWT_SECRET` env var with hardcoded fallback.
- **API Authorization (`services/crypt-gate`, `services/jwt-validator`)**: No JWT validation middleware exists; `jwt-validator` is a `Hello, world!` stub.
- **WebSocket & Session Isolation (`services/crypt-processor`)**: No authentication, no `Origin` check, `allow_any_origin().supports_credentials()`, and global broadcast/pending queue across all clients.
- **Crypto & Availability (`backend/src/crypt.rs`, `services/crypt-processor`)**: `Pkcs1v15Encrypt` with distinct error strings; `Nonce::from_slice(&nonce)` panics if decoded length != 12 inside an unmonitored `tokio::spawn` task.
- **Supply Chain (`Cargo.toml`, `.gitignore`, `frontend/package.json`)**: `/Cargo.lock` is gitignored and absent; `rsa 0.9.7` is declared without a lockfile.

## 5. Repository-Relative Starting Paths
- `backend/src/crypt.rs`, `backend/Cargo.toml`, `Cargo.toml`, `.gitignore`
- `services/key-gate/src/main.rs`, `services/crypt-gate/src/main.rs`, `services/crypt-gate/src/middleware.rs`
- `services/crypt-processor/src/main.rs`, `services/crypt-processor/src/error.rs`, `services/jwt-validator/src/main.rs`
- `nginx/nginx.conf`, `dev-start.sh`
- `frontend/package.json`, `frontend/src/stores/auth.js`, `frontend/src/services/cryptService.js`, `frontend/src/composables/useWebSocket.js`, `frontend/src/pages/LoginPage.vue`, `frontend/src/pages/HomePage.vue`

## 6. Prior Coverage Gaps
No compatible prior `coverage-ledger.json` or `findings.json` exists for `crypt-app-rs`. This is the initial baseline `quick` run (`prior_status: "none"`).

## 7. Companion Selection Summary
- `ATTACK-CLASSES.md`: Unauthenticated API access control, cryptography/secrets, error leakage, and hardcoded credentials.
- `WEB-PROTOCOL-AND-AUTH.md`: HS256 JWT signing/missing verification, CORS/cookie boundaries.
- `PROTOCOLS-RPC-AND-MESSAGING.md`: RabbitMQ credential/control-plane trust, reply-correlation confusion, ack/retry semantics.
- `CLIENT-SIDE.md`: Credentialed wildcard CORS, CSWSH on `/ws/crypt/`, browser token/key storage.
- `DATA-ISOLATION-AND-LIFECYCLE.md`: Cross-user plaintext broadcast and `stdout` logging as alternate reader.
- `RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`: Reachable `panic!` on `decrypt_handle`, unbounded `pending_messages`/`mpsc`, HoL blocking.
- `SUPPLY-CHAIN-AND-RELEASE.md`: Missing `Cargo.lock` and unpinned dependency exposure.
