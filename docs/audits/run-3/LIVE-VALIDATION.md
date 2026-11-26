# Live Multi-Client E2E & Edge Validation — `crypt-app-rs` (`run-3` / Faz 6)

After applying all `run-3` remediations, rebuilding `vault-wasm` (`wasm32-unknown-unknown --release`), and bundling `frontend/build`, full live verification was executed against **ScramDB (`scramdb/scramdb:latest`)**, **Apache Iggy (`apache/iggy:latest`)**, `key-gate`, `jwt-validator`, `vault-relay`, embedded SQLite `mobile-store`, `vault-wasm`, and **`nginx:alpine` HTTPS/WSS proxy**.

> Note: Host `:5432` was left untouched; ScramDB ran on `127.0.0.1:15432` (`SCRAMDB_PORT=15432`) and all ephemeral containers/volumes (`crypt-app-scramdb`, `crypt-app-iggy`, `crypt-app-nginx-faz6`) and `.dev-secrets-faz6` were cleanly removed after verification.

---

## 1. Live `key-gate` + `jwt-validator` + ScramDB (`live_scramdb_e2e`) — **9 / 9 PASSED (`1.59s`)**

Command: `cargo test -p key-gate --test live_scramdb_e2e -- --ignored --nocapture`

| # | Verified Scenario | Result |
|---|---|---|
| 1 | ScramDB schema creation (`tofu_bootstrap`, composite PKs), DB ping, `key-gate` & `jwt-validator` `/health` | **PASS** |
| 2 | Password login against ScramDB `users`, `Cache-Control: no-store`, `jwt-validator` `204` (`X-Original-URI` auth check) | **PASS** |
| 3 | First device (Device A) atomic self-bootstrap TOFU (`DeviceTrustCert`) -> `trusted` | **PASS** |
| 4 | Device A Ed25519 PoP login & single-use challenge replay rejection (`401`) | **PASS** |
| 5 | Second device (Device B) registered `pending` & blocked from PoP (`401`) | **PASS** |
| 6 | Device A approves Device B via signed `DeviceTrustCert` -> `trusted` | **PASS** |
| 7 | Device B Ed25519 PoP login & `jwt-validator` `204` + `X-Auth-Device` | **PASS** |
| 8 | Revoked Device B active JWT immediately rejected (`401`) by `jwt-validator` | **PASS** |
| 9 | ScramDB `jti` revocation & permanent `tofu_bootstrap` re-TOFU lockout verified | **PASS** |

---

## 2. Live `vault-relay` + ScramDB + Apache Iggy (`live_vault_relay_e2e`) — **6 / 6 PASSED (`5.76s`)**

Command: `cargo test -p vault-relay --test live_vault_relay_e2e -- --ignored --nocapture`

| # | Verified Scenario | Result |
|---|---|---|
| 1 | All 3 microservice `/health` endpoints (`key-gate`, `jwt-validator`, `vault-relay`) return `200 OK` | **PASS** |
| 2 | Device A & Device B trust pairing via `DeviceTrustCert` and PoP authentication | **PASS** |
| 3 | Origin / CSWSH rejection (`403`) on invalid origins and authenticated Device B WebSocket connection | **PASS** |
| 4 | Persistent Matryoshka vault + multi-chunk encrypted file synced via ScramDB & Apache Iggy `vault-sync`, decrypted on Device B, plus concurrent `PUT /vaults/{id}` optimistic lock race (`tokio::join!`) | **PASS** |
| 5 | `PushOnce` `.cvault` / `TransferEnvelope` relay via Iggy `vault-transfers` -> WS delivery -> signed `DeliveryAck` mailbox purge | **PASS** |
| 6 | Soft-delete sync over WebSocket and immediate post-upgrade WebSocket disconnect/rejection (`401`) on device revocation | **PASS** |

---

## 3. Live Web ↔ Mobile Offline-First SQLite (`live_web_mobile_e2e`) — **5 / 5 PASSED (`3.24s`)**

Command: `cargo test -p mobile-store --test live_web_mobile_e2e -- --ignored --nocapture`

| # | Verified Scenario | Result |
|---|---|---|
| 1 | Web & Mobile pairing via QR/SAS verification, `DeviceTrustCert`, PoP login & local SQLite `FileKeystoreProvider` + `MobileStore` | **PASS** |
| 2 | Mobile native `Authorization: Bearer` WebSocket connected cleanly without browser `Cookie`/`Origin` | **PASS** |
| 3 | Offline Matryoshka vault + 2-chunk encrypted file persisted in SQLite (`SyncState::Dirty`) and flushed via outbox to ScramDB | **PASS** |
| 4 | Web unlocks Mobile Matryoshka vault via Recovery Key, decrypts multi-chunk file, and sends `PushOnce` `TransferEnvelope` | **PASS** |
| 5 | Mobile receives `PushOnce` over Bearer WS, enforces persistent SQLite `seen_transfer_ids` replay guard, and purges server mailbox via signed `DeliveryAck` | **PASS** |

---

## 4. Nginx Edge (`nginx -t`) & Live HTTPS/WSS + `vault-wasm` Validation — **7 / 7 PASSED**

Executed via ephemeral `nginx:alpine` container (self-signed TLS cert on `:443`, mapped to host `:18443`) + Node `vault-wasm` (`frontend/src/lib/wasm-pkg/vault_wasm.js` / `.wasm`) + `curl.exe`:

| # | Verified Edge Check | Result |
|---|---|---|
| `nginx -t` | Repository `nginx/nginx.conf` + `nginx/security_headers.conf` syntax & config check | **PASS** |
| `Nginx-1` | `HTTPS /` serves compiled SPA with `200 OK` and `Strict-Transport-Security` | **PASS** |
| `Nginx-2` | `/_app/immutable/workers/assets/vault_wasm_bg-Bjz5Bt6G.wasm` served with `Content-Type: application/wasm` | **PASS** |
| `Nginx-3` | Disallowed `Origin: https://evil.test` rejected with `HTTP 403` on `/api/auth/login` | **PASS** |
| `Nginx-4` | Allowlisted `Origin: tauri://localhost` returns matching `Access-Control-Allow-Origin` and `Cache-Control: no-store` | **PASS** |
| `Nginx-5` | Password-only JWT rejected with `HTTP 403` on `/api/vault/vaults` (`jwt-validator` `X-Original-URI` gate) | **PASS** |
| `Nginx-6` | Live `vault-wasm` device registration + Ed25519 PoP JWT accepted with `HTTP 200` on `/api/vault/vaults` via Nginx `auth_request` | **PASS** |
| `Nginx-7` | WebSocket upgrade rejected with `HTTP 403` for disallowed `Origin: https://evil.test` and for browser `Cookie` without `Origin` | **PASS** |

---

## 5. Offline Workspace & Artifact Checks (Re-verified After Final Code Edit)

- `cargo test --workspace --locked --offline`: **24 / 24** offline unit & protocol tests passed (`backend` 5, `crypt-app-mobile` 1, `mobile-store` 3, `shared-auth` 4, `vault-core` 7, `vault-relay` 3, `vault-wasm` 1; `3` ignored live tests).
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: **0 warnings / 0 errors**.
- `cargo build -p vault-wasm --target wasm32-unknown-unknown --release --locked --offline` + `wasm-bindgen --target web`: clean.
- `pnpm --dir frontend run build`: static SvelteKit build generated cleanly (`frontend/build`, `.wasm` `799.88 kB`).
