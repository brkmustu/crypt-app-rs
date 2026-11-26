# Leads Requiring Validation (`NEEDS VALIDATION`) — `crypt-app-rs` (`run-1`)

These leads are source-grounded boundary hypotheses whose decisive verification depends on deployment facts, external broker/proxy configurations, or sandboxed network/runtime observations unavailable in this Windows source-only pass. No severity is assigned to `needs_validation` records.

---

## 1. `Cargo.toml::missing-cargo-lock-unpinned-resolution`
**Title:** Gitignored `Cargo.lock` and unpinned workspace dependency resolution

- **Claimed Root Cause:** `.gitignore:3` excludes `/Cargo.lock` from version control while workspace `Cargo.toml` manifests specify floating SemVer caret dependency ranges (including `rsa = "0.9.7"` and mismatched `lapin` `"2.5.0"` vs `"2.3"`), and `dev-start.sh` executes `cargo run` without `--locked`.
- **Source Trace & Evidence:**
  - `entrypoint` — [.gitignore:3](../../../.gitignore#L3): Ignores `/Cargo.lock`; no `Cargo.lock` exists in the repository.
  - `propagation` — [Cargo.toml:1-3](../../../Cargo.toml#L1-L3), [backend/Cargo.toml:6-17](../../../backend/Cargo.toml#L6-L17), [services/crypt-gate/Cargo.toml:7-16](../../../services/crypt-gate/Cargo.toml#L7-L16), [services/crypt-processor/Cargo.toml:7-18](../../../services/crypt-processor/Cargo.toml#L7-L18), [services/key-gate/Cargo.toml:6-13](../../../services/key-gate/Cargo.toml#L6-L13).
  - `sink` — [dev-start.sh:79,82,85](../../../dev-start.sh#L79-L85): Runs `cargo run` without `--locked`.
- **Blockers:**
  - No `Cargo.lock` exists in the repository, so exact transitive versions and checksums are not observable from source.
  - Offline/no-network audit boundaries prevent running `cargo generate-lockfile` / `cargo audit` against RustSec advisories.
  - CI/release build pipeline lockfile or registry mirror policies are outside the repository.
- **Validation Plan:**
  - *Local:* In a sandboxed environment with network access to crates.io and RustSec advisories, run `cargo generate-lockfile`, `cargo tree`, and `cargo audit`.
  - *Deployment:* Owner inspects CI/CD and release build definitions to verify whether an out-of-band `Cargo.lock`, `--locked`, or vetted crate mirror is enforced.

---

## 2. `crypt-gate-processor/rabbitmq-hardcoded-creds-unauthenticated-producer`
**Title:** Hardcoded RabbitMQ credentials and unauthenticated queue producer trust between `crypt-gate` and `crypt-processor`

- **Claimed Root Cause:** Both `crypt-gate` and `crypt-processor` embed `const RABBITMQ_URL: &str = "amqp://cryptuser:cryptpass@localhost:5672";`, and `crypt-processor` processes any deserializable `CryptMessage` from `encrypt_queue` / `decrypt_queue` without producer authentication or message signing.
- **Source Trace & Evidence:**
  - `entrypoint` — [services/crypt-gate/src/main.rs:26,44,77,95](../../../services/crypt-gate/src/main.rs#L26)
  - `propagation` — [services/crypt-processor/src/main.rs:80,310,316-328](../../../services/crypt-processor/src/main.rs#L80)
  - `sink` — [services/crypt-processor/src/main.rs:37-41,230,263](../../../services/crypt-processor/src/main.rs#L37-L41)
- **Blockers:**
  - No RabbitMQ configuration (`rabbitmq.conf`, `definitions.json`, or container manifests) exists in the repository to verify whether port `5672` is loopback-only or network-exposed.
  - Whether `cryptuser:cryptpass` is active in deployment and what vhost/queue ACLs or AMQP TLS rules apply cannot be determined from source.
- **Validation Plan:**
  - *Local:* In an isolated local RabbitMQ fixture with `cryptuser:cryptpass`, start `crypt-processor` and publish a dummy unsigned `CryptMessage` directly to `decrypt_queue` to confirm acceptance without producer auth.
  - *Deployment:* Owner inspects `rabbitmq-diagnostics listeners`, `rabbitmqctl list_users`, `rabbitmqctl list_permissions`, and host firewall rules for port `5672`.

---

## 3. `key-gate.login.jwt-secret-fallback`
**Title:** JWT Signing Falls Back to Hardcoded Secret When `JWT_SECRET` Is Unset

- **Claimed Root Cause:** [services/key-gate/src/main.rs:49](../../../services/key-gate/src/main.rs#L49) uses `env::var("JWT_SECRET").unwrap_or("your-secret-key".to_string())` instead of failing closed, and [dev-start.sh:82](../../../dev-start.sh#L82) starts `key-gate` without setting `JWT_SECRET`.
- **Source Trace & Evidence:**
  - `entrypoint` — [services/key-gate/src/main.rs:34](../../../services/key-gate/src/main.rs#L34)
  - `propagation` — [dev-start.sh:82](../../../dev-start.sh#L82)
  - `sink` — [services/key-gate/src/main.rs:46-49](../../../services/key-gate/src/main.rs#L46-L49)
- **Blockers:**
  - Production `key-gate` runtime environment / secret injection manifests are outside the repository.
  - No active JWT verifier exists in-repo (`services/jwt-validator/src/main.rs` is a stub), so deployed verifier secret acceptance cannot be observed from source.
- **Validation Plan:**
  - *Local:* Start `key-gate` locally without `JWT_SECRET` and verify a returned HS256 JWT validates under `"your-secret-key"`.
  - *Deployment:* Owner inspects production `key-gate` environment variables/secrets and any deployed API gateway or verifier configuration.

---

## 4. `nginx/nginx.conf::cleartext-http-ws-transport`
**Title:** Cleartext HTTP and WebSocket transport configured in Nginx and frontend clients

- **Claimed Root Cause:** [nginx/nginx.conf:31](../../../nginx/nginx.conf#L31) listens only on port 80 without TLS, while frontend clients hardcode `http://localhost` and `ws://localhost` URLs alongside `secure: true` cookies.
- **Source Trace & Evidence:**
  - `entrypoint` — [frontend/src/stores/auth.js:19,49-54,82-87](../../../frontend/src/stores/auth.js#L19)
  - `propagation` — [frontend/src/composables/useWebSocket.js:15](../../../frontend/src/composables/useWebSocket.js#L15), [frontend/src/services/cryptService.js:6,24](../../../frontend/src/services/cryptService.js#L6), [frontend/src/utils/axios.js:5](../../../frontend/src/utils/axios.js#L5)
  - `sink` — [nginx/nginx.conf:31](../../../nginx/nginx.conf#L31)
- **Blockers:**
  - External TLS termination, load balancer, or ingress controller configuration in front of Nginx port 80 is outside the repository.
  - Production build-time environment or URL rewriting configuration is not observable from repository source alone.
- **Validation Plan:**
  - *Deployment:* Owner inspects external ingress/TLS-terminator configuration in front of Nginx port 80 and verifies whether production bundles replace `http://localhost` and `ws://localhost` with `https://` and `wss://`.
