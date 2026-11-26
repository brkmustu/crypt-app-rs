# Crypt-App Sistem Mimarisi (Dönüşüm 2.0)

Crypt-App; birden fazla istemci (**Web WASM** + **Tauri v2 Mobile/Desktop**) arasında aynı kullanıcı hesabına ait iç içe (**Matruşka**, maks. derinlik `16`) ve yan yana kasaların, `256 KiB` parçalı dosyaların ve `.cvault` demetlerinin **Zero-Knowledge E2EE** ile senkronize edilmesini ve aktarılmasını sağlayan mikroservis mimarisidir.

---

## Sistem Topolojisi

```mermaid
flowchart LR
    WEB["Web İstemcisi\n(SvelteKit 2 + Tailwind CSS v4 + vault-wasm)"] -->|"HTTP/WS :80 veya HTTPS/WSS :443"| NGX["Nginx Kenar Proxy\n(crypt-app-web)"]
    MOB["Tauri v2 Mobile/Desktop\n(Native vault-core + SQLite)"] -->|"HTTP/HTTPS & Bearer WSS"| NGX
    NGX -->|"auth_request /_auth_verify"| JV["jwt-validator (:8084)"]
    NGX -->|"/api/auth/*"| KG["key-gate (:8082)"]
    NGX -->|"/api/vault/* & /ws/vault/"| VR["vault-relay (:8085)"]
    KG --> DB[("ScramDB\n(PostgreSQL v3 :5432 / host :15432)")]
    JV --> DB
    VR --> DB
    VR <-->|"vault-stream (vault-sync / vault-transfers)"| IGGY["Apache Iggy (:8090)"]
```

---

## Workspace ve Servis Envanteri

### Çekirdek Kripto & Ortak Kütüphaneler
- **`crates/vault-core`**:
  - **Özyinelemeli Matruşka `VaultBlob` (`MAX_VAULT_DEPTH = 16`) & Yan Yana Kasalar:** KEK/DEK ayrımı, Argon2id (`PROD_MAX_WORK_PRODUCT = 524_288`), isteğe bağlı 256-bit **Recovery Key**, soy-bağlı (`parent_id`, `depth`) uzunluk-önekli kanonik `AadBuilder` ve DEK anahtarlı HKDF-SHA-512 `key_slots_mac_b64` koruması (`MAX_KEY_SLOTS = 8`, `MAX_PASSWORD_SLOTS = 2`).
  - **Simetrik Kaskad AEAD:** `AES-256-GCM-SIV` (iç) → `XChaCha20-Poly1305` (dış).
  - **Parçalı Dosya & Taşınabilir Demet:** `256 KiB` parça başına HKDF-SHA-512 türetimli `EncryptedFileManifest` + `EncryptedFileChunk` (`MAX_IN_MEMORY_FILE_BYTES = 64 MiB`), hibrit **`ML-KEM-1024 + X25519`** + **Ed25519** `TransferEnvelope` ve taşınabilir `.cvault` (`PortableVaultBundle`).
- **`crates/vault-wasm`**:
  - Tarayıcı Web Worker içinde çalışan `wasm32-unknown-unknown` WASM bağlayıcısı (`frontend/src/lib/wasm-pkg/`).
- **`crates/mobile-store`**:
  - Gömülü **SQLite** (`WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA secure_delete = ON`), `user_id` kapsamlı bileşik PK'lar (`local_vaults`, `trusted_devices`, `seen_transfer_ids`), `AES-256-GCM-SIV` sır sarmalama ve `FileKeystoreProvider` (Unix `0o700`/`0o600` + atomik `hard_link` / kısıtlı ortam `create_new` fallback).
- **`backend`**:
  - Paylaşımlı `ML-KEM-1024 + X25519` + kaskad AEAD çekirdeği ve `zeroize::Zeroizing` destekli `KeyStore`.
- **`crates/shared-protocol`**:
  - `VaultRelayEvent` (`vault_updated`, `transfer_available`), Apache Iggy stream/topic sabitleri (`vault-stream`, `vault-sync`, `vault-transfers`) ve boyut/şema DTO'ları.
- **`crates/shared-auth`**:
  - Ed25519 (EdDSA) JWT üretim/doğrulama (`JwtIssuer`, `JwtVerifier`), `JWT_REVOCATION_FILE` + `JWT_LEEWAY_SECS = 5` kalıcı `jti` iptal deposu ve `AuthenticatedUser` extractor.
- **`crates/shared-db`**:
  - **ScramDB** (`sqlx` Postgres) kalıcı şeması: `users`, `devices`, kalıcı `tofu_bootstrap` (atomik `claim_tofu_bootstrap`), `auth_challenges`, `jwt_revocations`, `encrypted_vaults` (bileşik `(user_id, vault_id)` PK + iyimser revizyon kilidi), `encrypted_chunks`, `transfer_mailbox` ve `seen_transfers`.

### Mikroservisler (`services/`)
- **`key-gate` (`:8082`)**:
  - Argon2id parola doğrulama (`POST /login` yalnızca `device_id: None` parola oturumu verir), tek seferlik atomik TOFU cihaz kaydı (`POST /devices/register`), **QR/SAS + `DeviceTrustCert`** cihaz onayı (`POST /devices/approve`), **Ed25519 PoP** meydan okuma/doğrulama (`/device-auth/challenge`, `/device-auth/verify`), cihaz iptali (`POST /devices/{id}/revoke`) ve `Cache-Control: no-store` çıkış/iptal uç noktaları.
  - `--init-dev-secrets <dir>` komutu ile başlangıç JWT Ed25519 anahtarlarını, `keystore.json` dosyasını ve `users.json` (varsayılan `admin`) dosyasını oluşturur.
- **`jwt-validator` (`:8084`)**:
  - Nginx `auth_request /_auth_verify` doğrulayıcısı; `X-Original-URI` üzerinden `/api/vault/` ve `/ws/vault/` isteklerinde `device_id` zorunluluğunu (`403 DEVICE_TOKEN_REQUIRED`), cihaz durumunu ve ScramDB/dosya `jti` iptalini denetler.
- **`vault-relay` (`:8085`)**:
  - Zero-Knowledge kasa, içerik-adresli parça blob ve `PushOnce` aktarım uç noktaları (`MAX_VAULTS_PER_USER`, `MAX_CHUNKS_PER_USER`, `MAX_PENDING_TRANSFERS_PER_USER`, imzalı `DeliveryAck` ile silme, 60sn süreli süresi dolmuş aktarım temizleyici).
  - `(user_id, device_id)` izole WebSocket teslimatı (`MAX_CONNS_PER_USER = 16`, `MAX_WS_FRAME_BYTES`, fail-closed `Origin`/`Cookie` ayrıştırması ve canlı bağlantı üzerinde periyodik `is_ws_session_valid` iptal kontrolü).

### İstemciler & Kenar Proxy
- **`frontend/`**: SvelteKit 2 + Svelte 5 (Runes) + Tailwind CSS v4 (`@sveltejs/adapter-static`, minimalist **Obsidian Crypt** koyu arayüz, strict `CSP`, `vault.worker.js` + `vault-wasm`, Tauri/Web çalışma zamanı algılama).
- **`src-tauri/`**: Tauri v2 Mobile (Android/iOS) & Desktop kabuğu, `ws_bridge.rs` (sıkı `wss://` veya loopback `ws://` doğrulaması), Argon2id `Semaphore(2)` sınırı ve native `vault-core` IPC komutları.
- **`nginx/`**:
  - `nginx/nginx.docker.conf` (tam yığın Docker Compose static + reverse proxy) ve `nginx/nginx.conf` (yerel host geliştirme şablonu) + `nginx/security_headers.conf`.

---

## Tam Yığın Docker Compose Kurulumu

```bash
docker compose up -d --build
```

- **Web Arayüzü:** `http://localhost`
- **Varsayılan Geliştirme Kullanıcısı (`secrets-init`):**
  - **Kullanıcı adı:** `admin` (`DEV_ADMIN_USERNAME`)
  - **Parola:** `CryptApp-Dev-2026!` (`DEV_ADMIN_PASSWORD`)
- **Kalıcı Hacimler:** `scramdb_data`, `iggy_data`, `app_secrets` (Ed25519 JWT anahtarları, `users.json`, `keystore.json`, `revoked_jti.txt`).

Alternatif olarak yalnızca `scramdb` + `iggy` konteynerlerini çalıştırıp servisleri host üzerinde derlemek için `./dev-start.sh` kullanılabilir; ortam değişkeni referansı [`.env.example`](../.env.example) içindedir.
