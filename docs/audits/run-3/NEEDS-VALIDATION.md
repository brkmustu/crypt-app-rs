# Production Deployment & Environment Controls (`NEEDS VALIDATION`) — `crypt-app-rs` (`run-3`)

All Critical and High code-level security findings identified during `run-3` have been remediated and verified in offline tests and local live E2E runs. The items below represent **production environment & platform-integration boundaries** that cannot be satisfied purely inside local repository unit tests and must be verified before production rollout.

---

## 1. `mobile-store::android-ios-hardware-keystore-binding`
- **Location:** [crates/mobile-store/src/lib.rs](../../../crates/mobile-store/src/lib.rs), [src-tauri/src/lib.rs](../../../src-tauri/src/lib.rs), [docs/MOBILE-BUILD.md](../../MOBILE-BUILD.md)
- **Context:** `FileKeystoreProvider` stores the SQLite wrapping key (`MasterWrapKey`) in app-private storage (`0o600`/`0o700` on Unix) as a desktop/integration fallback, with an atomic `create_new` fallback when restricted OS tokens deny `hard_link`.
- **Production Validation Required:** On production Android and iOS builds, bind `KeystoreProvider` to hardware-backed **Android Keystore (StrongBox/TEE `AES/GCM`)** and **iOS Keychain / Secure Enclave (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`)** via Tauri mobile plugins so an extracted app-data backup cannot expose the SQLite key.

---

## 2. `infra::scramdb-and-apache-iggy-tls-and-least-privilege`
- **Locations:** [docker-compose.yml](../../../docker-compose.yml), [.env.example](../../../.env.example), [dev-start.sh](../../../dev-start.sh)
- **Context:** Local development uses loopback-bound ScramDB (`postgres://scramdb:...`) and Apache Iggy (`iggy+tcp://iggy:iggy@127.0.0.1:8090`) without inter-service TLS/mTLS.
- **Production Validation Required:** Enable TLS/mTLS on ScramDB PostgreSQL wire connections (`sslmode=verify-full`) and Apache Iggy, replace dev root/default credentials with secret-manager-injected high-entropy secrets, and configure dedicated least-privilege Iggy ACLs (`key-gate`/`vault-relay` scoped strictly to `vault-stream`).

---

## 3. `nginx::production-tls-origin-allowlist-and-cookie-secure`
- **Locations:** [nginx/nginx.conf](../../../nginx/nginx.conf), [nginx/security_headers.conf](../../../nginx/security_headers.conf), [frontend/src/lib/config.js](../../../frontend/src/lib/config.js)
- **Context:** The default `nginx.conf` server block binds `:80` for local HTTP ergonomics alongside a production `:443` TLS + HSTS template, and allows `localhost` / Tauri development origins in `$cors_origin` and `ALLOWED_ORIGINS`.
- **Production Validation Required:**
  - Switch the live ingress listener exclusively to HTTPS/WSS `:443` with trusted CA certificates (`HTTP -> HTTPS 301`), `HSTS` enabled inside server/child header scopes, and `COOKIE_SECURE=true`.
  - Remove `http://localhost*` origins from `$cors_origin` / `$ws_origin_ok` and `ALLOWED_ORIGINS`, retaining only the production origin and vetted Tauri scheme(s).
  - Restrict `src-tauri/tauri.conf.json` `connect-src` from dev `localhost` hosts to the production `https://` / `wss://` domain before building signed `.aab`/`.ipa` artifacts.

---

## 4. `ops::external-rate-limiting-and-backup-drill`
- **Context:** In-process Argon2id `Semaphore` caps, WebSocket per-user connection limits (`16`), and Nginx `limit_req` protect a single node, while ScramDB stores encrypted vault state and `tofu_bootstrap` flags.
- **Production Validation Required:** Confirm multi-replica rate-limiting / WAF protections at the edge, verify automated ScramDB PITR/backup & restore integrity without resetting `tofu_bootstrap`, and test client `.cvault` + Recovery Key offline disaster recovery end to end.
