# Security Audit Report — `crypt-app-rs` (`run-1`)

## 1. Run Scope, Profile, and Execution Disclosure
- **Profile & Partial Coverage Notice:** `quick` profile (bounded single-wave pass; this is a **partial pass**, not exhaustive coverage).
- **Target & Source Ref:** `.` at commit `b642209` (dirty only due to untracked `security-audit-skill/`).
- **Scope Paths:** `backend`, `services`, `nginx`, `frontend`, `dev-start.sh`, `Cargo.toml`, `.gitignore`.
- **Budget & Agent Spend:** `budget: null` (unbounded); launched **4** Wave 1 hunters, **1** final coverage critic (`critic-final`), and **4** merged Phase 3/5 independent verifiers (9 total subagents).
- **Prior Runs:** No compatible prior `coverage-ledger.json` or `findings.json` existed; all units seeded with `prior_status: "none"`.
- **Sandboxed Source-and-Local-Only Execution Statement:** Windows host lacks the required OS-enforced empty-environment, read-only-target, resource-limit sandbox and POSIX `O_NOFOLLOW`/`O_NONBLOCK` descriptors. No target builds, binaries, or live endpoints were executed; all findings and checks use deterministic source inspection (`method: "source"`, `artifact: null`). Skill validators (`validate-findings.cjs` and `validate-coverage-ledger.cjs`) were executed via their exported `validateDocument()` and `preflightJsonText()` APIs because CLI execution fails on Windows where `O_NOFOLLOW`/`O_NONBLOCK` are `undefined`.
- **Deferred / Partial Coverage:** Under `quick` profile rules, `critic-final` identified 2 unmapped coverage units (`dev-start.sh#PID_FILE_CLEANUP_AND_WRITE` and `frontend/src/stores/auth.js#useAuthStore`), which were added as `deferred` (`quick_profile_final_critic`) without launching a second hunter wave.

## 2. Security Posture Summary
The baseline `crypt-app-rs` implementation (`b642209`) has severe authentication, isolation, cryptographic, and availability gaps across all core service boundaries:
- **Authentication & Access Control:** `key-gate` accepts hardcoded `admin`/`password123` credentials, `crypt-gate` exposes `/encrypt` and `/decrypt` with zero authentication (`jwt-validator` is an empty stub), and `crypt-processor` exposes `/ws` without authentication.
- **Data Isolation & Confidentiality:** `crypt-processor` broadcasts every encryption/decryption result (and buffered `pending_messages`) globally to all connected WebSocket clients, logs unredacted plaintexts to `stdout`, and relies on RSA PKCS#1 v1.5 with stage-differentiated error messages and mismatched ephemeral keys across services.
- **Availability:** An unauthenticated `/api/crypt/decrypt` request with a non-12-byte base64 `nonce` triggers a `panic!` in `Nonce::from_slice(&nonce)` inside an unsupervised Tokio task, permanently halting decryption; unbounded WebSocket buffers and 11-second nested retry loops further expose the worker to OOM and head-of-line stalls.

## 3. Confirmed Findings Summary

| Severity | Fingerprint | Title | Affected Boundary | Observed Result (Source-Verified) |
|---|---|---|---|---|
| **CRITICAL** | `crypt-processor/ws-unauthenticated-broadcast-and-pending-replay` | Unauthenticated WebSocket endpoint broadcasts all cryptographic results and replays pending responses to any client | `nginx/nginx.conf` (`/ws/crypt/`) → `services/crypt-processor/src/main.rs` (`GET /ws`, `WebSocketManager`) | Unauthenticated `/ws` upgrades receive all users' live `WebSocketResponse` broadcasts (including decrypted plaintext) and all buffered `pending_messages`. |
| **HIGH** | `avail-nonce-slice-panic-kills-decrypt-consumer` | Unvalidated nonce slice length in `CryptService::decrypt_data` panics `Nonce::from_slice` and permanently terminates the decrypt consumer task | `services/crypt-gate/src/main.rs` (`/decrypt`) → `backend/src/crypt.rs` (`Nonce::from_slice`) | A non-12-byte base64 `nonce` paired with a valid `encrypted_key` panics at `backend/src/crypt.rs:109`, permanently killing the unsupervised `handle_decrypt_messages` task. |
| **HIGH** | `avail-unbounded-ws-queues-oom` | Unbounded per-connection WebSocket `mpsc` channels and `pending_messages` buffer allow unauthenticated OOM exhaustion | `services/crypt-processor/src/main.rs` (`GET /ws`, `WebSocketManager`) | `mpsc::unbounded_channel()` and uncapped `Vec<String>` `pending_messages` retain `O(N * M)` payloads without bounds or backpressure. |
| **HIGH** | `crypt-gate.api.unauthenticated-encrypt-decrypt` | Unauthenticated access to `/encrypt` and `/decrypt` endpoints in `crypt-gate` | `nginx/nginx.conf` (`/api/crypt/`) → `services/crypt-gate/src/main.rs` | Requests without an `Authorization` header are accepted and published directly to RabbitMQ `encrypt_queue` / `decrypt_queue` (`202 Accepted`). |
| **HIGH** | `key-gate.login.hardcoded-credentials` | Hardcoded credentials accepted by `key-gate` `/login` endpoint | `services/key-gate/src/main.rs` (`POST /login`) | Submitting `"admin"` / `"password123"` unconditionally issues a signed 24h `admin` JWT and `public_key`. |
| **MEDIUM** | `avail-rabbitmq-hol-retry-sleep-and-missing-nack` | Sequential RabbitMQ consumers suffer 11-second head-of-line retry blocking and leak unacked deliveries on malformed JSON | `services/crypt-processor/src/main.rs` (`handle_encrypt_messages`, `handle_decrypt_messages`) | Missing WS clients trigger 11s sequential blocking and 3x `pending_messages` duplication per message; malformed JSON is never `nack`ed. |
| **MEDIUM** | `crypt-processor/stdout-plaintext-logging` | Unconditional `stdout` logging of plaintext inputs and decrypted outputs in `crypt-processor` | `services/crypt-processor/src/main.rs` (`process_message`, consumer loops) | `println!` unconditionally prints full `CryptMessage` and `WebSocketResponse` payloads (including plaintexts) to `stdout`. |
| **MEDIUM** | `crypto-ephemeral-mismatched-rsa-keys` | `key-gate` and `crypt-processor` generate separate ephemeral in-memory RSA keypairs | `backend/src/crypt.rs` (`CryptService::new`) ↔ `key-gate` & `crypt-processor` | `key-gate`'s advertised `public_key` cannot be decrypted by `crypt-processor`, and restarts permanently lose all decryption keys. |
| **MEDIUM** | `crypto-pkcs1v15-error-oracle` | RSAES-PKCS1-v1_5 decryption combined with distinct per-stage error messages creates a padding and key-length oracle | `backend/src/crypt.rs` (`decrypt_data`) → `services/crypt-processor/src/main.rs` | `Pkcs1v15Encrypt` errors (`RSA decryption error`, `AES key error`, `AES decryption error`) are forwarded verbatim over unauthenticated WS. |
| **MEDIUM** | `services/crypt-processor/src/main.rs::websocket/missing-origin-check` | Missing `Origin` validation on WebSocket endpoint with permissive credentialed CORS | `nginx/nginx.conf` (`/ws/crypt/`) → `services/crypt-processor/src/main.rs` (`websocket`, `Cors`) | `allow_any_origin().supports_credentials()` and missing `Origin` checks allow any origin to upgrade `/ws` and read broadcasts. |

See [FINDINGS-DETAIL.md](FINDINGS-DETAIL.md) for full traces, dummy-principal reproduction steps, conditions, and source-level fixes for all 10 confirmed findings.

## 4. `NEEDS VALIDATION` Leads (No Severity Assigned)

| Fingerprint | Title | Repository Trace | Exact Blocker | Safe Local / Owner-Observed Resolution Plan |
|---|---|---|---|---|
| `Cargo.toml::missing-cargo-lock-unpinned-resolution` | Gitignored `Cargo.lock` and unpinned workspace dependency resolution | `.gitignore:3` → `Cargo.toml:1` → `dev-start.sh:79` | No `Cargo.lock` in repo; offline audit rules block crates.io/advisory DB access; CI pipeline config outside repo. | **Local:** Generate lockfile and run `cargo tree` / `cargo audit` in a connected sandbox. **Deployment:** Verify whether CI/CD enforces an out-of-band `Cargo.lock` or `--locked`. |
| `crypt-gate-processor/rabbitmq-hardcoded-creds-unauthenticated-producer` | Hardcoded RabbitMQ credentials and unauthenticated queue producer trust | `services/crypt-gate/src/main.rs:26` → `services/crypt-processor/src/main.rs:80,37` | Broker config (`rabbitmq.conf`, listeners, user ACLs, TLS) is absent from repo; live broker execution omitted. | **Local:** Test unsigned message injection in an isolated local RabbitMQ fixture with `cryptuser:cryptpass`. **Deployment:** Owner inspects `rabbitmq-diagnostics listeners` and `rabbitmqctl list_permissions`. |
| `key-gate.login.jwt-secret-fallback` | JWT signing falls back to hardcoded secret when `JWT_SECRET` is unset | `services/key-gate/src/main.rs:34` → `dev-start.sh:82` → `services/key-gate/src/main.rs:49` | Production `JWT_SECRET` env injection and any deployed JWT verifier are absent from repo. | **Local:** Run `key-gate` locally without `JWT_SECRET` and check signature against `"your-secret-key"`. **Deployment:** Owner inspects deployed `key-gate` env and gateway/verifier secret config. |
| `nginx/nginx.conf::cleartext-http-ws-transport` | Cleartext HTTP and WebSocket transport configured in Nginx and frontend clients | `frontend/src/stores/auth.js:19` → `useWebSocket.js:15` → `nginx/nginx.conf:31` | External TLS terminator / ingress controller configuration and production frontend bundle rewrites are outside repo. | **Deployment:** Owner inspects ingress/TLS terminator in front of Nginx port 80 and verifies whether production replaces `http://localhost` and `ws://localhost` with `https://` / `wss://`. |

See [NEEDS-VALIDATION.md](NEEDS-VALIDATION.md) for complete traces and evidence.

## 5. Coverage Triage Note (`rejected` Record)
- `crypto-missing-zeroize-secret-buffers` was adjudicated **`rejected`** by independent verifier `verifier-crypto-avail`: all workspace crates use safe Rust with zero `unsafe` blocks and no memory-disclosure primitive capable of reading freed stack/heap bytes over an application boundary. Retained below as defense-in-depth hardening.

## 6. Hardening Notes and Positive Source Patterns
### Positive Source Patterns
- **Zero `unsafe` Rust:** No `unsafe` blocks exist across `backend` or any `services/*` crate.
- **Loopback Service Binding:** `crypt-gate` (`127.0.0.1:8081`), `key-gate` (`127.0.0.1:8082`), and `crypt-processor` (`127.0.0.1:8083`) bind only loopback interfaces.
- **No Frontend DOM XSS Sinks:** Vue 3 components avoid `v-html`, `innerHTML`, `eval`, and untrusted dynamic redirect targets.
- **Fresh Per-Message AES Key/Nonce:** `CryptService::encrypt_data` generates a fresh random 256-bit key and 96-bit nonce per message (no static IV or ECB mode).

### Defense-in-Depth Hardening Notes
- **Zeroization & CSPRNG (`backend/src/crypt.rs`):** Wrap AES keys and decrypted plaintext buffers in `zeroize::Zeroizing`, and use `rand::rngs::OsRng` directly instead of `thread_rng()`.
- **Task Supervision (`services/crypt-processor/src/main.rs:334-348`):** Await/supervise `encrypt_handle` and `decrypt_handle` and enforce queue-specific operation validation (`encrypt_queue` only allows `"encrypt"`, `decrypt_queue` only `"decrypt"`).
- **JWT Claims & Panic Hygiene (`services/key-gate/src/main.rs:27-31,50,52`):** Add `iss`, `aud`, `jti` claims and replace `.unwrap()` on `encode` and `Mutex::lock()` with proper error handling.
- **Nginx Hardening (`nginx/nginx.conf`):** Add `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Strict-Transport-Security`, `limit_req_zone` rate limiting, and `proxy_hide_header` on `/ws/crypt/`.
- **Frontend & Script Hygiene:** Replace JS-readable `js-cookie` token storage with `HttpOnly` server-set cookies, bundle `public/login-wp.jpg` locally instead of external Unsplash URLs, fix `dev-start.sh:134` (`pnpm run watch` blocking `pnpm dev`) and `/tmp/dev-*.pid` handling, and commit `Cargo.lock` with `--locked` / `--frozen-lockfile`.

## 7. Coverage Summary (`coverage-ledger.json`)
- **Total Units:** 11 (`9` `candidate`, `2` `deferred`, `0` `covered`, `0` `blocked`, `0` `out_of_scope`)
- **Validator Status:** `PASS: 15 findings valid`, `PASS: 11 coverage units valid`.
- **Final Critic (`critic-final`) Outcome:** `stop: false` due to 2 newly identified gaps (`dev-start.sh#PID_FILE_CLEANUP_AND_WRITE` and `frontend/src/stores/auth.js#useAuthStore`), both recorded as `deferred` (`quick_profile_final_critic`) per `quick` profile rules. No `reassign_ids` were returned.
