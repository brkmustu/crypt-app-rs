# Security Audit Report — `crypt-app-rs` (`run-3` / Faz 6)

- **Baseline Audited Commit:** `508c7df` (post-Faz 5 full architecture: Web + Tauri v2 Mobile + `vault-relay` + `key-gate` + `jwt-validator` + ScramDB + Apache Iggy + `vault-core`/`vault-wasm` + Nginx)
- **Audit Scope:** 4 parallel specialist review domains covering vault cryptography & Matryoshka protocol, authentication/ScramDB/device trust chain, `vault-relay`/WebSocket/Apache Iggy state & quotas, and Nginx edge/SvelteKit frontend/Tauri mobile + SQLite `mobile-store`.
- **Execution Profile:** Full system static security audit + targeted remediation + offline workspace & WASM verification + multi-client live E2E + Nginx HTTPS/WSS proxy validation.

---

## Executive Summary

During the `run-3` audit of `508c7df`, **2 Critical** and **8 High** architectural/implementation security findings (alongside supporting Medium/Low hardening items) were confirmed across the expanded multi-client ecosystem. All confirmed Critical, High, and scoped Medium/Low findings were **remediated and regression-tested** during Faz 6, followed by full offline workspace tests (`24/24` passing, `clippy -D warnings` clean), release `vault-wasm` + SvelteKit production build, and live multi-client E2E + TLS Nginx verification.

### Severity Matrix (`508c7df` Baseline → Faz 6 Remediation Status)

| Severity | Confirmed in `run-3` | Remediated in Faz 6 | Residual / Environment |
|---|---|---|---|
| **Critical** | 2 | **2 / 2** | 0 |
| **High** | 8 | **8 / 8** | 0 |
| **Medium / Low (Scoped Hardening)** | Implemented across `backend`, `shared-auth`, `key-gate`, `vault-relay`, `src-tauri`, `frontend`, `nginx` | **All Scoped Fixed** | Environment / Prod deployment controls tracked in [NEEDS-VALIDATION.md](NEEDS-VALIDATION.md) |

---

## Key Remediated Risks

1. **CRITICAL-1 — Revoke + Re-TOFU Device Trust Bypass (`key-gate` / `shared-db`):** Added permanent `tofu_bootstrap` table with atomic `claim_tofu_bootstrap`, required active trusted `device_id` for `POST /devices/{id}/revoke`, and enforced `MAX_DEVICES_PER_USER = 32` + `MAX_TRUST_CERT_TTL_SECS`.
2. **CRITICAL-2 — Password-Only Device Impersonation in `POST /login` (`key-gate`):** Removed client-supplied `device_id` binding from `POST /login`; device-bound JWTs are issued exclusively after Ed25519 PoP verification (`/device-auth/challenge` + `/device-auth/verify`), and `jwt-validator` rejects `device_id: None` tokens (`403 DEVICE_TOKEN_REQUIRED`) on `/api/vault/` & `/ws/vault/`.
3. **HIGH — Unauthenticated `key_slots` & Slot Resurrection (`vault-core` / `vault-wasm`):** Added DEK-keyed HKDF-SHA-512 `key_slots_mac_b64` verified in constant time across unlock/seal/rotate/add/revoke flows, required `&dek` in `revoke_recovery_keys`, and enforced `MAX_KEY_SLOTS = 8` / `MAX_PASSWORD_SLOTS = 2` + strict Matryoshka depth invariants.
4. **HIGH — Unbounded Chunk/Argon2id/Bundle DoS & Envelope Canonicalization (`vault-core`):** Added `MAX_IN_MEMORY_FILE_BYTES` (64 MiB), `PROD_MAX_WORK_PRODUCT = 524_288`, `try_reserve_exact`, bounded recovery string parsing, length-prefixed `AadBuilder` `envelope_sha256`, `MAX_PORTABLE_BUNDLE_BYTES` (16 MiB) / `MAX_PORTABLE_INLINE_CHUNKS` (256), and non-zero/valid key self-consistency checks.
5. **HIGH — Optimistic Lock Silent Drop & Relay Quotas (`shared-db` / `vault-relay`):** Enforced `rows_affected() == 1`, ScramDB unique-violation conflict mapping, `MAX_CHUNKS_PER_USER` / `MAX_VAULTS_PER_USER` / `MAX_PENDING_TRANSFERS_PER_USER`, composite `(user_id, ...)` PKs, `ack_transfer` `Trusted` + `503` checks, post-commit Iggy fault tolerance (`warn!`), and 60s expired-transfer sweeper.
6. **HIGH — Revocation Window & Post-Upgrade WebSocket Lifetime (`shared-auth` / `vault-relay` / `jwt-validator`):** Extended `jti` revocation TTL by `JWT_LEEWAY_SECS = 5`, failed closed on revocation file errors, added `MAX_CONNS_PER_USER = 16`, `MAX_WS_FRAME_BYTES` (16 KiB), strict `single_utf8_header` Origin/Cookie checks, and periodic + pre-delivery `is_ws_session_valid` enforcement.
7. **HIGH — Mobile SQLite Cross-User Collisions & Local Keystore Hygiene (`mobile-store`):** Scoped `local_vaults`, `trusted_devices`, and `seen_transfer_ids` PKs by `user_id`, enabled SQLite `secure_delete = ON`, bound `public_identity_json` into `"device-secret"` AAD, zeroized `StoredDeviceRecord`, and added `0o700` dir + atomic key creation (`hard_link` with restricted-token `create_new` fallback) in `FileKeystoreProvider`.
8. **HIGH — Tauri WS SSRF / IPC Bounds & Edge Controls (`src-tauri` / `frontend` / `nginx`):** Added `validate_relay_ws_url`, 64 KiB WS frame cap, `argon2_permits` (`Semaphore(2)`), IPC payload caps, strict Tauri CSP, updated SvelteKit clients, and hardened `nginx/nginx.conf` (`/api/auth/` `64k` cap, Tauri origins in `$cors_origin`, `/ws/vault/` Cookie-without-Origin block).

---

## Verification Matrix Summary

- **Offline Rust Suite & Strict Lint:** `24/24` offline unit/protocol tests passed (`cargo test --workspace --locked --offline`, `3` ignored live suites) and `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` passed with `0` warnings.
- **WASM & Frontend Production Build:** `vault-wasm` (`wasm32-unknown-unknown --release`), `wasm-bindgen --target web`, and `pnpm --dir frontend run build` (`@sveltejs/adapter-static`) completed cleanly.
- **Live Multi-Client & Edge Validation:** Documented in [LIVE-VALIDATION.md](LIVE-VALIDATION.md) — `live_scramdb_e2e` (`9/9`, `1.59s`), `live_vault_relay_e2e` (`6/6`, `5.76s`), `live_web_mobile_e2e` (`5/5`, `3.24s`), `nginx -t`, and `7/7` live Nginx HTTPS/WSS + `vault-wasm` edge assertions passed against live ScramDB and Apache Iggy.
- **Pending Production Controls:** See [NEEDS-VALIDATION.md](NEEDS-VALIDATION.md).
- **Detailed Findings & Fixes:** See [FINDINGS-DETAIL.md](FINDINGS-DETAIL.md).
