# Architecture & Trust Boundaries — `crypt-app-rs` (`run-2` @ `228f1d7`)

## 1. System Overview & Components
- **Frontend (`frontend/`)**: SvelteKit 2 + Svelte 5 + Tailwind CSS v4 (`@sveltejs/adapter-static`). Uses `credentials: 'include'` HTTP fetches and same-origin WebSocket upgrades (`/ws/crypt/`) with zero client-side key/token storage (`js-cookie` and `JSEncrypt` removed).
- **Nginx Reverse Proxy (`nginx/nginx.conf`)**: Exposes `:80` (with commented `:443` TLS/HSTS template). Enforces `server_tokens off`, `client_max_body_size 512k`, `limit_req` / `limit_conn`, strict `Origin` maps (`$cors_origin`, `$ws_origin_ok`), and `auth_request /_auth_verify` for `/api/crypt/` and `/ws/crypt/`.
- **`jwt-validator` (`services/jwt-validator`, `127.0.0.1:8084`)**: Verifies Ed25519 (`EdDSA`) JWTs from `Authorization: Bearer` or `crypt_session` cookie for Nginx `auth_request` subrequests (`/verify` → `204` + `X-Auth-Sub`, `X-Auth-Session`).
- **`key-gate` (`services/key-gate`, `127.0.0.1:8082`)**: Verifies `AUTH_USERS_FILE` Argon2id hashes via `spawn_blocking`, issues `EdDSA` JWTs in `HttpOnly; SameSite=Strict` `crypt_session` cookies, and serves non-secret `PublicKeyMetadata` (`/login`, `/logout`, `/me`, `/health`).
- **`crypt-gate` (`services/crypt-gate`, `127.0.0.1:8081`)**: Requires `AuthenticatedUser`, enforces payload size bounds (`MAX_PLAINTEXT_BYTES = 256 KiB`, `MAX_ENVELOPE_JSON_BYTES = 512 KiB`), binds `user_id`/`session_id` from JWT claims, and publishes `CryptJobMessage` to Apache Iggy (`crypt-stream` / `encrypt-jobs`, `decrypt-jobs`).
- **Apache Iggy (`docker-compose.yml`, `127.0.0.1:8090`)**: Persistent stream broker (`Durability::Persisted`) decoupling `crypt-gate` producers from `crypt-processor` consumers.
- **`crypt-processor` (`services/crypt-processor`, `127.0.0.1:8083`)**: Loads persistent `KeyStore`, supervises two topic consumers (`spawn_blocking` crypto offload using `backend`), enforces `OriginAllowlist` + `AuthenticatedUser` on `GET /ws`, and delivers `WebSocketResponse` strictly to `(user_id, session_id)` bounded channels (`mpsc::channel(64)`).
- **Cryptographic Core (`backend/`)**: `ML-KEM-1024` + `X25519` hybrid KEM + `HKDF-SHA-512` + cascaded `AES-256-GCM-SIV` → `XChaCha20-Poly1305` with canonical length-prefixed AAD, `Zeroizing` memory wiping, `getrandom` OS CSPRNG, and uniform `CryptError::DecryptionFailed`.

## 2. Trust Boundaries
1. **Browser ↔ Nginx (`:80` / `:443`)**: Untrusted internet/local origin boundary; protected by `Origin` maps, rate limits, `auth_request`, and `HttpOnly; SameSite=Strict` cookies.
2. **Nginx ↔ Upstream Services (`127.0.0.1:8081–8084`)**: Loopback boundary; every upstream endpoint (`/me`, `/verify`, `/encrypt`, `/decrypt`, `/ws`) independently re-validates Ed25519 JWTs via `AuthenticatedUser`.
3. **Services ↔ Apache Iggy (`127.0.0.1:8090`)**: Broker boundary; `IggyConfig::from_env()` fails closed if unset, though default dev credentials/plaintext `iggy+tcp://` and unsigned `CryptJobMessage` payloads remain an environment-dependent trust boundary (`NEEDS-VALIDATION`).
4. **Disk Key Material (`.dev-secrets/` / `CRYPT_KEYSTORE_PATH` / `AUTH_USERS_FILE`)**: Host filesystem boundary; `0700` dir / `0600` file permissions on Unix.
