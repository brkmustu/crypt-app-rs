# Security Audit Report — `crypt-app-rs` (`run-2`)

## 1. Run Scope, Methodology, and Execution Disclosure
- **Target & Source Ref:** `.` at clean commit `228f1d7` (post Steps 2–6 modernization).
- **Prior Run:** [`run-1`](../run-1/REPORT.md) (baseline commit `b642209`).
- **Scope Paths:** `backend`, `crates`, `services`, `nginx`, `frontend`, `dev-start.sh`, `docker-compose.yml`, `.env.example`, `Cargo.toml`, `Cargo.lock`, `.gitignore`.
- **Methodology & Disclosure:** External `security-audit-skill/` is not cloned on this machine (per `.gitignore`). `run-2` replicated `run-1`'s 4-domain parallel auditor structure (`Crypto & Availability`, `Auth & API`, `WebSocket & Messaging`, `Edge, Frontend & Supply-Chain`) with parent source cross-verification, combined with local Rust test/Clippy and Vite production build execution. Live Apache Iggy and Nginx runtime probing were not executed.
- **Local Verification Observed at `228f1d7`:**
  - `cargo test --workspace --locked --offline`: **10/10 passed** (`backend`: 4, `crypt-processor`: 3, `shared-auth`: 3).
  - `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: **0 errors, 0 warnings**.
  - `pnpm --dir frontend run build`: **Succeeded** (`@sveltejs/adapter-static`).

---

## 2. `run-1` → `run-2` Remediation Matrix

Every **confirmed** finding (10/10) and **deferred** unit (2/2) from `run-1` has been remediated; 2 of 4 `needs_validation` items are fully closed and 2 are partially remediated / carried forward under the new architecture:

| `run-1` ID / Fingerprint | `run-1` Status | `run-2` Status | Summary of Fix at `228f1d7` |
|---|---|---|---|
| `crypt-processor/ws-unauthenticated-broadcast-and-pending-replay` | Confirmed (CRITICAL) | **REMEDIATED** | `GET /ws` enforces `AuthenticatedUser` + Nginx `auth_request`; `broadcast_message` & `pending_messages` removed; delivery scoped to `SessionKey { user_id, session_id }`. |
| `avail-nonce-slice-panic-kills-decrypt-consumer` | Confirmed (HIGH) | **REMEDIATED** | `TryInto` fixed-length checks replace `Nonce::from_slice`; crypto offloaded to `spawn_blocking`; tasks supervised in `tokio::select!`. |
| `avail-unbounded-ws-queues-oom` | Confirmed (HIGH) | **REMEDIATED** | `mpsc::channel(64)`, `MAX_CONNS_PER_SESSION=8`, `MAX_TOTAL_CONNS=1024`, `try_send` slow-consumer drop. *(See new `run-2` slot-leak edge case below.)* |
| `crypt-gate.api.unauthenticated-encrypt-decrypt` | Confirmed (HIGH) | **REMEDIATED** | `AuthenticatedUser` required on `/encrypt` & `/decrypt` plus Nginx `auth_request /_auth_verify` via `jwt-validator`. |
| `key-gate.login.hardcoded-credentials` | Confirmed (HIGH) | **REMEDIATED** | Replaced by `AUTH_USERS_FILE` Argon2id hashes (`load_users_file`) + fail-closed startup + `--init-dev-secrets` CSPRNG bootstrap. |
| `avail-rabbitmq-hol-retry-sleep-and-missing-nack` | Confirmed (MEDIUM) | **REMEDIATED** | RabbitMQ replaced with Apache Iggy (`iggy 0.12`); 11s sleeps removed; malformed JSON logged & skipped cleanly. |
| `crypt-processor/stdout-plaintext-logging` | Confirmed (MEDIUM) | **REMEDIATED** | `println!` dumps removed; custom `Debug` redaction on `CryptJobMessage` & `WebSocketResponse`; metadata-only `tracing`. |
| `crypto-ephemeral-mismatched-rsa-keys` | Confirmed (MEDIUM) | **REMEDIATED** | Persistent versioned `KeyStore` (`key_id` rotation) shared via `CRYPT_KEYSTORE_PATH`; `key-gate` reads metadata only. |
| `crypto-pkcs1v15-error-oracle` | Confirmed (MEDIUM) | **REMEDIATED** | Replaced RSA with `ML-KEM-1024` + `X25519` + `HKDF-SHA-512` + `AES-256-GCM-SIV` → `XChaCha20-Poly1305` + AAD; uniform `DecryptionFailed` error. |
| `services/crypt-processor/src/main.rs::websocket/missing-origin-check` | Confirmed (MEDIUM) | **REMEDIATED** | Fail-closed `OriginAllowlist` in `crypt-processor`, `$ws_origin_ok` in Nginx, permissive CORS removed. |
| `Cargo.toml::missing-cargo-lock-unpinned-resolution` | Needs Validation | **REMEDIATED** | `Cargo.lock` and `pnpm-lock.yaml` committed; `--locked` and `--frozen-lockfile` enforced. |
| `key-gate.login.jwt-secret-fallback` | Needs Validation | **REMEDIATED** | Replaced HS256 fallback with fail-closed Ed25519 (`EdDSA`) PEM keys. |
| `crypt-gate-processor/rabbitmq-hardcoded-creds-unauthenticated-producer` | Needs Validation | **PARTIAL / REPLACED** | Hardcoded AMQP URI removed (`IggyConfig::from_env()` fails closed), but dev defaults (`iggy:iggy`, `iggy+tcp://`) and unsigned `CryptJobMessage` remain `needs_validation`. |
| `nginx/nginx.conf::cleartext-http-ws-transport` | Needs Validation | **PARTIAL** | Prod `:443` TLS/HSTS template added & `key-gate` defaults `COOKIE_SECURE=true`, but `:80` remains active and `COOKIE_SECURE=false` in dev templates. |
| `dev-start.sh#PID_FILE_CLEANUP_AND_WRITE` | Deferred | **REMEDIATED** | Replaced `/tmp/dev-*.pid` with `0700` `.dev-secrets/pids/` directory. |
| `frontend/src/stores/auth.js#useAuthStore` | Deferred | **REMEDIATED** | Removed Vue/JS cookies/`JSEncrypt`; SvelteKit uses `HttpOnly; SameSite=Strict` cookies via `credentials: 'include'`. |

---

## 3. `run-2` Security Posture Summary & Confirmed Findings

The `228f1d7` architecture eliminates all **CRITICAL** and **HIGH** vulnerabilities from `run-1`. The `run-2` audit identified **0 Critical**, **0 High**, **3 Medium**, **7 Low**, and **1 Informational** confirmed findings, plus **4 `needs_validation`** deployment/broker leads:

| Severity | Fingerprint | Title | Affected Boundary |
|---|---|---|---|
| **MEDIUM** | `nginx/nginx.conf::add-header-inheritance-drops-security-headers` | Location-level `add_header` in `/api/auth/` and `/api/crypt/` drops all server-level security headers | `nginx/nginx.conf:60-64, 87-98, 119-130` |
| **MEDIUM** | `crypt-processor/ws-failed-upgrade-slot-leak` | `WebSocketManager::register` runs before `actix_ws::handle`, leaking connection slots on failed upgrades | `services/crypt-processor/src/ws.rs:167-184` |
| **MEDIUM** | `key-gate.login.unbounded-argon2-spawn-blocking-dos` | Unbounded `spawn_blocking` Argon2id verification allows CPU/memory exhaustion under `/login` flood | `services/key-gate/src/main.rs:58-87` |
| **LOW** | `shared-auth.jwt.no-server-side-revocation-on-logout` | Stateless EdDSA JWT remains valid after `POST /logout` until `exp` | `services/key-gate/src/main.rs:124-137`, `crates/shared-auth/src/lib.rs:176-190` |
| **LOW** | `crypt-processor/ws-missing-pong-and-send-timeouts` | WebSocket loop omits `Pong` liveness verification, outbound send timeout, and `claims.exp` cutoff | `services/crypt-processor/src/ws.rs:184-217` |
| **LOW** | `nginx/nginx.conf::csp-unsafe-inline-scripts` | `Content-Security-Policy` allows `'unsafe-inline'` in `script-src` and `style-src` | `nginx/nginx.conf:64` |
| **LOW** | `backend/keystore-metadata-reads-private-keys` | `KeyStore::load_metadata_from_file` reads and decodes secret keys inside `key-gate` | `backend/src/keystore.rs:327-330`, `services/key-gate/src/main.rs:297` |
| **LOW** | `backend/keystore-predictable-tmp-and-windows-acl` | Predictable `.json.tmp` with `truncate(true)` and missing Windows DACLs on secret files | `backend/src/keystore.rs:217-229`, `services/key-gate/src/main.rs:173-189` |
| **LOW** | `key-gate.logout.cross-site-forced-logout-csrf` | `POST /logout` clears `crypt_session` without `Origin`/`Sec-Fetch-Site` or CSRF validation | `services/key-gate/src/main.rs:124-137` |
| **LOW** | `shared-auth.headers.utf8-slice-panic` | `extract_token_from_headers` panics on non-ASCII UTF-8 multi-byte chars at byte index 7 (non-HTTP callers only) | `crates/shared-auth/src/lib.rs:215-216` |
| **INFO** | `frontend/ws-1006-auth-retry-and-dev-script-hygiene` | WS retries code `1006` on HTTP 401/403; `dev-start.sh` `sudo nginx` cleanup & numeric PID check; `.gitignore` missing `frontend/.env*` | `frontend/src/lib/ws.js:53`, `dev-start.sh:19,129`, `.gitignore:5` |

See [FINDINGS-DETAIL.md](FINDINGS-DETAIL.md) for full traces and remediation steps, and [NEEDS-VALIDATION.md](NEEDS-VALIDATION.md) for the 4 environment/broker leads.

---

## 4. `NEEDS VALIDATION` Leads

| Fingerprint | Title | Repository Trace | Summary |
|---|---|---|---|
| `iggy-messaging/plaintext-tcp-default-creds-and-unsigned-jobs` | Plaintext `iggy+tcp://`, default `iggy:iggy`, shared root user & unsigned `CryptJobMessage` | `docker-compose.yml:10-13`, `.env.example:13`, `crypt-processor/src/main.rs:151` | Requires deployment verification of non-root Iggy ACLs, TLS, and/or message authentication. |
| `nginx-and-cookies/cleartext-http-dev-defaults` | Active HTTP `:80` listener & `COOKIE_SECURE=false` in dev templates | `nginx/nginx.conf:56,186`, `.env.example:20`, `dev-start.sh:66` | Requires verification that production enables TLS `:443`, `COOKIE_SECURE=true`, and non-localhost origins. |
| `crypt-processor/iggy-consumer-err-spin-and-offset-semantics` | Unbacked-off `Err` loop & `AutoCommit` behavior on skipped malformed payloads | `services/crypt-processor/src/main.rs:122-161` | Requires live Apache Iggy broker testing and/or `iggy 0.12` stream backoff inspection. |
| `iggy-messaging/multi-partition-producer-consumer-mismatch` | `Partitioning::balanced()` producer vs `.partitions([0])` consumer | `crypt-gate/src/main.rs:130-133`, `crypt-processor/src/main.rs:121` | Safe at default 1 partition; requires verifying production partition count matches consumer config. |

---

## 5. Positive Security Patterns & Hardening Notes
- **Zero `unsafe` Rust** across `backend`, `crates/*`, and `services/*`.
- **Strong Hybrid Post-Quantum & Cascaded AEAD Suite** (`ML-KEM-1024` + `X25519` + `HKDF-SHA-512` + `AES-256-GCM-SIV` → `XChaCha20-Poly1305`) with canonical length-prefixed AAD binding `user_id` and `context`, `Zeroizing` memory wiping, and `getrandom` OS CSPRNG.
- **Defense-in-Depth Auth:** Nginx `auth_request` + independent `AuthenticatedUser` Ed25519 JWT validation across every backend service (`key-gate`, `jwt-validator`, `crypt-gate`, `crypt-processor`).
- **Additional Hardening Notes:** Use `u32::try_from` in `build_aad` (`backend/src/crypt.rs:373`), bind `mlkem_ek` in HKDF transcript salt, add `checked_add` + TTL cap in `JwtIssuer`, and serve `frontend/build/` directly from Nginx in production rather than proxying to Vite `:5173`.
