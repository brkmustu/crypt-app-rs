# Confirmed Findings & Remediations Detail — `crypt-app-rs` (`run-3` @ `508c7df` → Faz 6)

This document records the confirmed `run-3` security audit findings from baseline commit `508c7df` across all four system domains, together with the implemented fixes and regression coverage.

---

## 1. `[CRITICAL]` `key-gate::device-trust-bypass-revoke-re-tofu` (with TOFU Registration Race)
- **Locations:** [services/key-gate/src/main.rs](../../../services/key-gate/src/main.rs), [crates/shared-db/src/lib.rs](../../../crates/shared-db/src/lib.rs)
- **Root Cause:** Device bootstrap trusted the first device whenever active device count reached zero, enabling an attacker who compromised credentials (or raced concurrent registrations) to revoke existing devices or race bootstrap TOFU with a rogue self-signed `DeviceTrustCert`.
- **Remediation:**
  - Added permanent `tofu_bootstrap` table + atomic `claim_tofu_bootstrap` + `count_all_devices` in `shared-db` so first-device TOFU can only succeed once atomically per user.
  - Required an active trusted `device_id` claim on `POST /devices/{id}/revoke`.
  - Bounded `MAX_DEVICES_PER_USER = 32` and `MAX_TRUST_CERT_TTL_SECS` (365 days).
- **Regression Check:** Verified in [live_scramdb_e2e.rs](../../../services/key-gate/tests/live_scramdb_e2e.rs) (PASS 9: `ScramDB jti revocation & re-TOFU lockout verified`).

---

## 2. `[CRITICAL]` `key-gate::login-device-impersonation-no-pop`
- **Locations:** [services/key-gate/src/main.rs](../../../services/key-gate/src/main.rs), [services/jwt-validator/src/main.rs](../../../services/jwt-validator/src/main.rs)
- **Root Cause:** `POST /login` accepted an optional `device_id` claim directly in the username/password login payload without Ed25519 challenge-response proof-of-possession, allowing a password holder to mint a `device_id`-bound JWT impersonating any trusted device.
- **Remediation:**
  - Removed `device_id` binding from `POST /login` (`device_id: None` for password login); device-bound tokens require Ed25519 PoP via `/device-auth/challenge` + `/device-auth/verify`.
  - Enforced `device_id` presence in `jwt-validator` via `X-Original-URI` inspection for `/api/vault/` and `/ws/vault/` (`403 DEVICE_TOKEN_REQUIRED` on password-only JWTs).
  - Replaced active per-device challenges deterministically in `create_challenge`, added input bounds in `device_auth_verify`, and emitted `Cache-Control: no-store` / `Pragma: no-cache` on auth token responses.
- **Regression Check:** Verified in `live_scramdb_e2e` and Nginx Check 5 (`Password-only JWT rejected (403) on /api/vault/vaults`).

---

## 3. `[HIGH]` `vault-core::unauthenticated-key-slots-and-recovery-resurrection`
- **Locations:** [crates/vault-core/src/vault.rs](../../../crates/vault-core/src/vault.rs), [crates/vault-wasm/src/lib.rs](../../../crates/vault-wasm/src/lib.rs), [src-tauri/src/commands.rs](../../../src-tauri/src/commands.rs)
- **Root Cause:** `VaultBlob.key_slots` was unauthenticated outside AEAD ciphertext, allowing server/storage tampering to resurrect previously revoked recovery slots, strip/alter KEK metadata, or inject unbounded slots. Furthermore, `create_nested_vault` / `unlock_child_with_password` needed strict parent-depth consistency checks and overflow-safe revision increments in `rebind_parent`.
- **Remediation:**
  - Added `VaultBlob.key_slots_mac_b64` computed via `compute_key_slots_mac` (HKDF-SHA-512 keyed by `dek` + canonical `AadBuilder`) and verified in constant time (`verify_key_slots_mac`) in unlock, seal, rotate, add, and revoke paths.
  - Updated `revoke_recovery_keys(&mut self, dek: &[u8; 32])` and `revoke_vault_recovery_keys(vault_json, dek_b64)` so slot changes are authenticated under `dek`.
  - Enforced `MAX_KEY_SLOTS = 8`, `MAX_PASSWORD_SLOTS = 2`, Matryoshka depth invariants (`parent=None => depth==1`, `Some(_) => 2..=16`), and `checked_add(1)` revision updates in `rebind_parent`.
- **Regression Check:** Verified in [vault_protocol.rs](../../../crates/vault-core/tests/vault_protocol.rs) slot-resurrection negative tests.

---

## 4. `[HIGH]` `vault-core::chunk-oom-argon2-dos-and-transfer-canonicalization`
- **Locations:** [crates/vault-core/src/files.rs](../../../crates/vault-core/src/files.rs), [crates/vault-core/src/kdf.rs](../../../crates/vault-core/src/kdf.rs), [crates/vault-core/src/transfer.rs](../../../crates/vault-core/src/transfer.rs), [crates/vault-core/src/device.rs](../../../crates/vault-core/src/device.rs)
- **Root Cause:** Adversarial chunk sizes/counts (`u64::MAX / 2`) could cause panicking `Vec::with_capacity` OOMs in `decrypt_file_chunks`, untrusted `KdfParams` could request excessive Argon2id CPU/RAM product, recovery-key parsing didn't bound raw input length before decoding, `PortableVaultBundle::from_bytes` lacked size/chunk bounds, `envelope_sha256` lacked length-prefixed framing across all fields, and `DeviceIdentity::verify_self_consistency` skipped ML-KEM/X25519 key structural validation.
- **Remediation:**
  - Enforced `MAX_IN_MEMORY_FILE_BYTES` (64 MiB), pre-decode chunk/total & expected base64 length validation, and `try_reserve_exact` in `files.rs`.
  - Added `PROD_MAX_WORK_PRODUCT = 524_288` (`m_cost_kib * t_cost <= 524_288`) and bounded `RecoveryKey::from_display_string` (`input.len() <= 256`, `Zeroizing` nibbles) in `kdf.rs`.
  - Upgraded `envelope_sha256` to length-prefixed `AadBuilder` over all fields and bounded `PortableVaultBundle::from_bytes` (`MAX_PORTABLE_BUNDLE_BYTES` 16 MiB, `MAX_PORTABLE_INLINE_CHUNKS` 256, `MAX_KEY_SLOTS`).
  - Validated `EncapsulationKey::new` and non-zero X25519 public/secret material in `device.rs`.
- **Regression Check:** Verified in [vault_protocol.rs](../../../crates/vault-core/tests/vault_protocol.rs) (`u64::MAX / 2` OOM & negative bounds assertions).

---

## 5. `[HIGH]` `shared-db & vault-relay::optimistic-lock-drop-quotas-and-iggy-split-brain`
- **Locations:** [crates/shared-db/src/lib.rs](../../../crates/shared-db/src/lib.rs), [services/vault-relay/src/main.rs](../../../services/vault-relay/src/main.rs)
- **Root Cause:** `upsert_encrypted_vault` did not fail on `rows_affected() != 1` / unique violations (letting stale-revision races emit false relay events), single-column PKs on vault/transfer tables allowed cross-user primary-key interference, vault/chunk/mailbox endpoints lacked per-user quotas & expired-transfer cleanup, `ack_transfer` omitted `Trusted` status & `503` mapping on Iggy errors, and post-commit Iggy publish failures errored requests after ScramDB had already committed.
- **Remediation:**
  - Migrated to composite PKs `(user_id, vault_id)` on `encrypted_vaults` and `(user_id, transfer_id)` on `transfer_mailbox` / `seen_transfers`.
  - Verified `rows_affected() == 1` + `is_unique_violation` `409 Conflict` handling in `upsert_encrypted_vault`.
  - Enforced `MAX_CHUNKS_PER_USER`, `MAX_VAULTS_PER_USER`, `MAX_PENDING_TRANSFERS_PER_USER`, early Base64 length bounds, and bounded SQL listing `LIMIT`s.
  - Added `Trusted` validation + `503` propagation in `ack_transfer`, downgraded post-commit Iggy publish failures to `warn!` (preserving ScramDB consistency), and added a 60s `prune_expired_transfers` background sweeper.
- **Regression Check:** Verified in [live_vault_relay_e2e.rs](../../../services/vault-relay/tests/live_vault_relay_e2e.rs) (`tokio::join!` concurrent optimistic lock race).

---

## 6. `[HIGH]` `shared-auth, jwt-validator & vault-relay::revocation-leeway-and-post-upgrade-ws-gap`
- **Locations:** [crates/shared-auth/src/lib.rs](../../../crates/shared-auth/src/lib.rs), [services/key-gate/src/main.rs](../../../services/key-gate/src/main.rs), [services/vault-relay/src/ws.rs](../../../services/vault-relay/src/ws.rs)
- **Root Cause:** JWT revocation entries expired before accounting for `JWT_LEEWAY_SECS`, `load_revocations_file` could mask I/O failures, `key-gate` used a separate revocation cache rather than sharing `verifier.revocations()`, and established WebSocket connections in `vault-relay` stayed open after device revocation or JWT `jti` logout/expiry. Moreover, WS upgrade header parsing lacked strict multi-header/non-UTF8 fail-closed checks and per-user connection caps.
- **Remediation:**
  - Extended revocation TTLs by `JWT_LEEWAY_SECS = 5` (`expires_at + 5`), failed closed on `load_revocations_file` I/O errors, exposed `JwtVerifier::revocations()`, and unified revocation checks in `key-gate`.
  - Enforced `MAX_CONNS_PER_USER = 16`, `MAX_WS_FRAME_BYTES` (16 KiB), `single_utf8_header` fail-closed validation on `Origin` and `Cookie`, and continuous `is_ws_session_valid` enforcement on every ping tick and outbound event in `vault-relay/src/ws.rs`.
- **Regression Check:** Verified in [live_vault_relay_e2e.rs](../../../services/vault-relay/tests/live_vault_relay_e2e.rs) (PASS 3 & PASS 6: immediate device revocation on live WS).

---

## 7. `[HIGH]` `mobile-store::cross-user-sqlite-pk-collisions-and-local-keystore-races`
- **Locations:** [crates/mobile-store/src/lib.rs](../../../crates/mobile-store/src/lib.rs)
- **Root Cause:** `local_vaults`, `trusted_devices`, and `seen_transfer_ids` used single-column primary keys without `user_id`, allowing local multi-account collisions or cross-user replay/cache bleed. `device-secret` AEAD AAD did not bind `public_identity_json`, `StoredDeviceRecord` lacked `ZeroizeOnDrop`, SQLite lacked `secure_delete = ON`, and `FileKeystoreProvider` lacked `0o700` dir restriction + atomic key-file creation.
- **Remediation:**
  - Migrated schema PKs to `(user_id, vault_id)`, `(user_id, device_id)`, `(user_id, transfer_id)` with user-scoped pruning.
  - Enabled `.pragma("secure_delete", "ON")` on `SqliteConnectOptions`, bound `public_identity_json` into `"device-secret"` AAD, and derived `Zeroize, ZeroizeOnDrop` on `StoredDeviceRecord`.
  - Updated `FileKeystoreProvider` to restrict parent directory mode (`0o700` on Unix) and create keys via `0o600` temp file + `sync_all` + `hard_link` (falling back safely to `create_new` where restricted tokens or non-hardlink filesystems return `PermissionDenied`/`Unsupported`).
- **Regression Check:** Verified in `mobile-store` unit tests (`3/3` passing, including cross-user isolation and Windows fallback `FileKeystoreProvider`).

---

## 8. `[HIGH]` `src-tauri, frontend & nginx::ws-ssrf-ipc-bounds-and-edge-cors`
- **Locations:** [src-tauri/src/ws_bridge.rs](../../../src-tauri/src/ws_bridge.rs), [src-tauri/src/lib.rs](../../../src-tauri/src/lib.rs), [src-tauri/src/commands.rs](../../../src-tauri/src/commands.rs), [src-tauri/tauri.conf.json](../../../src-tauri/tauri.conf.json), `frontend/src/...`, [nginx/nginx.conf](../../../nginx/nginx.conf)
- **Root Cause:** Native Tauri `ws_bridge_connect` accepted arbitrary `ws_url` targets (cleartext/arbitrary host SSRF risk) and lacked frame/concurrency serialization; Tauri commands lacked IPC payload bounds, Argon2id concurrency limiting, and `ZeroizeOnDrop` DTOs; `tauri.conf.json` permitted broad `http:`/`ws:` CSP targets; Nginx lacked Tauri origins in `$cors_origin`, tight `/api/auth/` body sizing, and `/ws/vault/` Cookie-without-Origin protection.
- **Remediation:**
  - Added `validate_relay_ws_url` (`wss://` or loopback `ws://`, no userinfo/fragment/whitespace, path `/ws/vault/` or `/ws`), `WebSocketConfig` 64 KiB cap, `Zeroizing` Bearer token, and `connect_lock` in `ws_bridge.rs`.
  - Added `argon2_permits: Arc<Semaphore>::new(2)`, `MAX_IPC_JSON_BYTES`, `MAX_IPC_FILE_BYTES`, `ZeroizeOnDrop` DTOs, `parent_depth >= 1` validation, and tightened CSP (`object-src 'none'; base-uri 'self'; form-action 'self'`).
  - Updated SvelteKit bridges/UI (`config.js`, `api.js`, `crypto-bridge.js`, `device-store.js`, `TransfersPanel.svelte`, `VaultExplorer.svelte`, `DevicesPanel.svelte`, `+page.svelte`, `login/+page.svelte`) and hardened `nginx/nginx.conf`.
- **Regression Check:** Verified via `src-tauri` unit test (`1/1`), `pnpm --dir frontend run build`, `nginx -t`, and live Nginx HTTPS/WSS edge checks (`7/7`).

---

## 9. `[MEDIUM/LOW]` `backend::keystore-and-utf8-hygiene` & Service Hardening
- **Locations:** [backend/src/keystore.rs](../../../backend/src/keystore.rs), [backend/src/crypt.rs](../../../backend/src/crypt.rs), [crates/vault-wasm/src/lib.rs](../../../crates/vault-wasm/src/lib.rs), [services/key-gate/src/main.rs](../../../services/key-gate/src/main.rs)
- **Summary of Hardening:**
  - `backend/src/keystore.rs`: Wrapped `fs::read` bytes in `Zeroizing` and deserialized `KeyStoreMetadataFile.keys` via `HashMap<String, serde::de::IgnoredAny>` so metadata inspection skips unnecessary key payload allocations.
  - `backend/src/crypt.rs`: Validated UTF-8 cleanly via `std::str::from_utf8` prior to allocating `String` in `decrypt_utf8`.
  - `crates/vault-wasm/src/lib.rs`: Derived `Zeroize, ZeroizeOnDrop` on secret DTOs and enforced safe JS integer timestamp & `parent_depth >= 1` bounds.
  - `services/key-gate/src/main.rs`: Added `?username` safe logging and strict request validation on device-auth challenge/verify flows.
