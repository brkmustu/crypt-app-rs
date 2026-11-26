# Confirmed Findings Detail — `crypt-app-rs` (`run-2` @ `228f1d7`)

This document provides source-verified traces and concrete fixes for all **11 confirmed findings** (`3` Medium, `7` Low, `1` Informational; `0` Critical, `0` High) identified during `run-2`.

---

## 1. `[MEDIUM]` `nginx/nginx.conf::add-header-inheritance-drops-security-headers`
- **Location:** [nginx/nginx.conf:60-64, 87-98, 119-130](../../../nginx/nginx.conf#L60-L130)
- **Root Cause:** Nginx drops outer `server`-block `add_header` directives whenever a child `location` or `if` block specifies its own `add_header`. Because `/api/auth/` and `/api/crypt/` declare `Access-Control-Allow-*` and `Vary` headers, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Content-Security-Policy` are omitted from those API responses.
- **Remediation:** Extract the five security headers into an included snippet (`nginx/security_headers.conf`) and `include` it inside `server`, `/api/auth/`, `/api/crypt/`, and both `OPTIONS` `if` blocks. Also reject disallowed `Origin`s cleanly rather than emitting `Access-Control-Allow-Credentials: true` alongside an empty `Access-Control-Allow-Origin`.

---

## 2. `[MEDIUM]` `crypt-processor/ws-failed-upgrade-slot-leak`
- **Location:** [services/crypt-processor/src/ws.rs:51-71, 167-184, 219](../../../services/crypt-processor/src/ws.rs#L167-L184)
- **Root Cause:** `websocket()` calls `manager.register(&user.user_id, &user.session_id).await` (`line 167`) before `actix_ws::handle(&req, body)?` (`line 177`). When `actix_ws::handle` returns `Err` (e.g., plain `GET /ws` without WebSocket upgrade headers), early `?` return skips `actix_web::rt::spawn` (`line 184`) and `manager.remove` (`line 219`). `register()` counts map entries without pruning `tx.is_closed()`, enabling authenticated slot exhaustion (`MAX_CONNS_PER_SESSION = 8`, `MAX_TOTAL_CONNS = 1024`).
- **Remediation:** Call `actix_ws::handle(&req, body)?` before `manager.register(...)` (or use an RAII drop guard) and prune `tx.is_closed()` entries inside `register()`.

---

## 3. `[MEDIUM]` `key-gate.login.unbounded-argon2-spawn-blocking-dos`
- **Location:** [services/key-gate/src/main.rs:58-87, 331](../../../services/key-gate/src/main.rs#L58-L87)
- **Root Cause:** Every non-empty `POST /login` request (up to `JsonConfig::limit(16 * 1024)`) spawns `Argon2::default().verify_password` on `tokio::task::spawn_blocking` without a concurrency `Semaphore` or per-account throttling.
- **Remediation:** Guard `spawn_blocking` with a `tokio::sync::Semaphore` (returning `429`/`503` when full), cap password length (e.g. `<= 1024` bytes), and add per-account backoff on repeated failures.

---

## 4. `[LOW]` `shared-auth.jwt.no-server-side-revocation-on-logout`
- **Location:** [services/key-gate/src/main.rs:124-137](../../../services/key-gate/src/main.rs#L124-L137), [crates/shared-auth/src/lib.rs:115, 176-190](../../../crates/shared-auth/src/lib.rs#L176-L190)
- **Root Cause:** `POST /logout` clears the `crypt_session` cookie (`Max-Age=0`), while `JwtVerifier::verify` checks signature/claims statelessly without consulting a `jti` denylist. Previously captured tokens remain valid until `claims.exp` (default 3600s).
- **Remediation:** Track revoked `jti` entries (with TTL = remaining `exp - now`) in a shared store checked by `jwt-validator`/`JwtVerifier`, and disconnect matching WS sessions on logout.

---

## 5. `[LOW]` `crypt-processor/ws-missing-pong-and-send-timeouts`
- **Location:** [services/crypt-processor/src/ws.rs:184-217](../../../services/crypt-processor/src/ws.rs#L184-L217)
- **Root Cause:** Server emits a 20s `Ping` (resetting Nginx `proxy_read_timeout 3600s`) while ignoring `WsMessage::Pong` (`_ => {}` at `line 198`), omitting a pong-timeout, omitting a `session.text` timeout, and never closing connections past `claims.exp`.
- **Remediation:** Track `last_pong` (close if > 60s stale), wrap `session.text`/`ping` in `tokio::time::timeout`, and enforce `claims.exp` via `tokio::time::sleep_until`.

---

## 6. `[LOW]` `nginx/nginx.conf::csp-unsafe-inline-scripts`
- **Location:** [nginx/nginx.conf:64](../../../nginx/nginx.conf#L64)
- **Root Cause:** `Content-Security-Policy` specifies `script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'`.
- **Remediation:** Enable SvelteKit `kit.csp` (`mode: 'hash'`) in [frontend/svelte.config.js](../../../frontend/svelte.config.js) or pin the static bootstrap script hash in Nginx and drop `'unsafe-inline'` from `script-src`.

---

## 7. `[LOW]` `backend/keystore-metadata-reads-private-keys`
- **Location:** [backend/src/keystore.rs:327-330](../../../backend/src/keystore.rs#L327-L330), [services/key-gate/src/main.rs:297](../../../services/key-gate/src/main.rs#L297)
- **Root Cause:** `KeyStore::load_metadata_from_file` calls `Self::load_from_file(path)?`, requiring `key-gate` to have read access to private keys and transiently decoding ML-KEM-1024/X25519 secrets into unzeroized stack arrays (`lines 270, 292`) before dropping `store`.
- **Remediation:** Emit a separate public metadata JSON file for `key-gate`, or deserialize only `version`, `suite`, `active_key_id`, and key IDs in `load_metadata_from_file`.

---

## 8. `[LOW]` `backend/keystore-predictable-tmp-and-windows-acl`
- **Location:** [backend/src/keystore.rs:217-229](../../../backend/src/keystore.rs#L217-L229), [services/key-gate/src/main.rs:173-189](../../../services/key-gate/src/main.rs#L173-L189)
- **Root Cause:** `save_to_file` writes to deterministic `path.with_extension("json.tmp")` via `create(true).truncate(true)` (which keeps pre-existing permissions and follows symlinks on Unix), and neither helper restricts Windows DACLs.
- **Remediation:** Use CSPRNG-suffixed temp files with `create_new(true)` (`O_EXCL`), clean up on failure before `rename`, and tighten Windows DACLs or encrypt keystore material at rest.

---

## 9. `[LOW]` `key-gate.logout.cross-site-forced-logout-csrf`
- **Location:** [services/key-gate/src/main.rs:124-137](../../../services/key-gate/src/main.rs#L124-L137)
- **Root Cause:** `POST /logout` requires no `AuthenticatedUser`, JSON body, or `Origin`/`Sec-Fetch-Site` check, allowing a cross-site form POST to trigger `Max-Age=0` cookie deletion.
- **Remediation:** Enforce `Origin`/`Sec-Fetch-Site` same-origin validation or require `AuthenticatedUser`/custom header on `POST /logout`.

---

## 10. `[LOW]` `shared-auth.headers.utf8-slice-panic`
- **Location:** [crates/shared-auth/src/lib.rs:215-216](../../../crates/shared-auth/src/lib.rs#L215-L216)
- **Root Cause:** `extract_token_from_headers` checks `trimmed.len() > 7` and slices `trimmed[..7]` / `trimmed[7..]`. HTTP callers are shielded by `HeaderValue::to_str()` ASCII checks (`line 270`), but direct Rust callers passing multi-byte UTF-8 across byte 7 panic.
- **Remediation:** Use `trimmed.get(..7)` and `trimmed.get(7..)`.

---

## 11. `[INFO]` `frontend/ws-1006-auth-retry-and-dev-script-hygiene`
- **Locations:** [frontend/src/lib/ws.js:53-65](../../../frontend/src/lib/ws.js#L53-L65), [dev-start.sh:19-45, 124-131](../../../dev-start.sh#L19-L131), [.gitignore:5](../../../.gitignore#L5)
- **Root Cause & Remediation:**
  - `ws.js`: Check `fetchMe()` on close code `1006` before scheduling reconnects so HTTP 401/403 rejections redirect to `/login` instead of retrying 5 times.
  - `dev-start.sh`: Validate numeric PIDs (`^[0-9]+$`) before `kill`, pass `-c "$PROJECT_ROOT/nginx/nginx.conf"` to `nginx -s reload` and stop Nginx in `cleanup()`, and track/terminate the `pnpm dev` process group.
  - `.gitignore`: Add `frontend/.env*` (`!frontend/.env.example`).
