# Leads Requiring Validation (`NEEDS VALIDATION`) — `crypt-app-rs` (`run-2` @ `228f1d7`)

> **Live Runtime Update:** 12-check E2E runtime verification (Apache Iggy `v0.10.0`, all 4 Rust services, and Nginx HTTPS/WSS proxy) has been executed and documented in [LIVE-VALIDATION.md](LIVE-VALIDATION.md). Items 2 and 4 below are verified under local live TLS/broker conditions; Items 1 and 3 production/fault-injection aspects remain environment-level deployment checks.

---

## 1. `iggy-messaging/plaintext-tcp-default-creds-and-unsigned-jobs`
- **Locations:** [docker-compose.yml:10-13](../../../docker-compose.yml#L10-L13), [.env.example:13](../../../.env.example#L13), [dev-start.sh:64](../../../dev-start.sh#L64), [crates/shared-protocol/src/lib.rs:106-155](../../../crates/shared-protocol/src/lib.rs#L106-L155), [services/crypt-gate/src/main.rs:44-53](../../../services/crypt-gate/src/main.rs#L44-L53), [services/crypt-processor/src/main.rs:151-173](../../../services/crypt-processor/src/main.rs#L151-L173)
- **Summary:** `IggyConfig::from_env()` fails closed when `IGGY_CONNECTION_STRING` is unset, and `docker-compose.yml` binds Iggy to `127.0.0.1:8090`. However, dev templates default to `iggy:iggy` root credentials over plaintext `iggy+tcp://` (carrying raw plaintext in `CryptJobMessage.payload` for `Encrypt`), both services share root privileges without topic ACLs, and `CryptJobMessage` is unsigned JSON.
- **Validation Plan:** In production, verify non-root least-privilege Iggy accounts (produce-only for `crypt-gate`, consume-only for `crypt-processor`), enable Iggy TLS/mTLS (`IGGY_REQUIRE_TLS`), and optionally authenticate `CryptJobMessage` payloads.

---

## 2. `nginx-and-cookies/cleartext-http-dev-defaults`
- **Locations:** [nginx/nginx.conf:55-65, 185-194](../../../nginx/nginx.conf#L55-L65), [.env.example:20](../../../.env.example#L20), [dev-start.sh:66](../../../dev-start.sh#L66), [services/key-gate/src/main.rs:309-311](../../../services/key-gate/src/main.rs#L309-L311)
- **Summary:** `key-gate` defaults `cookie_secure` to `true` when `COOKIE_SECURE` is unset, and `nginx.conf` includes a commented HTTPS `:443` + HSTS template. However, the active listener is `:80` and `.env.example` / `dev-start.sh` set `COOKIE_SECURE=false` for local HTTP development.
- **Validation Plan:** Verify production ingress/Nginx enables TLS/WSS on `:443` with HTTP→HTTPS redirect, omits `COOKIE_SECURE=false`, and replaces `localhost` entries in `nginx.conf` and `ALLOWED_ORIGINS`.

---

## 3. `crypt-processor/iggy-consumer-err-spin-and-offset-semantics`
- **Locations:** [services/crypt-processor/src/main.rs:122-161](../../../services/crypt-processor/src/main.rs#L122-L161)
- **Summary:** `run_topic_consumer` logs a warning and continues immediately when `consumer.next().await` yields `Err(err)`, and skips malformed JSON under `CommitPolicy::Auto(CommitAfter::Processing)`.
- **Validation Plan:** Verify against a live Apache Iggy broker whether `iggy 0.12` backs off internally on stream errors and persists offsets on skipped malformed records; add bounded exponential backoff + consecutive error exit threshold in `run_topic_consumer`.

---

## 4. `iggy-messaging/multi-partition-producer-consumer-mismatch`
- **Locations:** [services/crypt-gate/src/main.rs:130-133](../../../services/crypt-gate/src/main.rs#L130-L133), [services/crypt-processor/src/main.rs:121](../../../services/crypt-processor/src/main.rs#L121)
- **Summary:** `crypt-gate` configures `Partitioning::balanced()` with `create_topic_if_not_exists(1, ...)` while `crypt-processor` reads `.partitions([0])`. Safe with 1 partition, but messages on partitions `>= 1` would stall if topics are provisioned externally with multiple partitions.
- **Validation Plan:** Confirm production topics remain single-partition or switch `crypt-processor` to a consumer group / full partition range.
