# Crypt-App Dönüşüm ve Güvenlik Yol Haritası

Bu doküman, `crypt-app-rs` projesinin mimari modernizasyon, kriptografik güçlendirme, güvenlik sertleştirme ve çoklu istemcili Zero-Knowledge kasa fazlarını kayıt altına alır.

---

## 1. Dönüşüm 1.0 Tarihsel Durumu (Tamamlanan İlk Modernizasyon)

- [x] **Adım 0:** Genel mimari inceleme, kriptografi analizi ve `security-audit-skill` Guidance modu taraması tamamlandı.
- [x] **Adım 1:** Taban kod (`b642209`) üzerinde `security-audit-skill` Full Audit Mode (`quick` profili, `run-1`) çalıştırıldı ([`docs/audits/run-1/REPORT.md`](audits/run-1/REPORT.md)).
- [x] **Adım 2:** Kriptografik çekirdek (`backend`) yenilemesi tamamlandı (`ML-KEM-1024` + `X25519` + `HKDF-SHA-512` + kaskad `AES-256-GCM-SIV` → `XChaCha20-Poly1305`, zorunlu kanonik AAD, `zeroize::Zeroizing`, `getrandom` OS CSPRNG, sabit `DecryptionFailed`, `key_id` destekli kalıcı `KeyStore`).
- [x] **Adım 3:** Ortak workspace crate'leri (`crates/shared-protocol`, `crates/shared-auth`) ve kimlik doğrulama katmanı (`key-gate` Ed25519/EdDSA + Argon2id + fail-closed env + `HttpOnly` çerez; `jwt-validator` Nginx `auth_request` doğrulayıcısı) tamamlandı.
- [x] **Adım 4:** Mesajlaşma altyapısı **RabbitMQ → Apache Iggy (`iggy` 0.12)** geçişi tamamlandı.
- [x] **Adım 5:** Frontend (**SvelteKit 2 + Svelte 5 + Tailwind CSS v4**), `nginx/nginx.conf` ve `.env.example` modernizasyonu tamamlandı.
- [x] **Adım 6:** `Cargo.toml` workspace merkezileştirmesi (`[workspace.package]`, `[workspace.dependencies]`, `[profile.release]`) ve deterministik `Cargo.lock` / `pnpm-lock.yaml` takibi tamamlandı.
- [x] **Adım 7 (`run-2`):** Dönüşüm sonrası `run-2` doğrulama denetimi (`228f1d7`, [`docs/audits/run-2/REPORT.md`](audits/run-2/REPORT.md)) — `10/10 confirmed` ve `2/2 deferred` bulgu kapatıldı.
- [x] **Adım 8–9:** `run-2` sertleştirme bulgularının giderilmesi ve Apache Iggy + Nginx TLS/WSS canlı E2E doğrulaması ([`docs/audits/run-2/LIVE-VALIDATION.md`](audits/run-2/LIVE-VALIDATION.md)) tamamlandı.

---

## 2. Dönüşüm 2.0: Matruşka Kasa, Çoklu İstemci E2EE, `vault-relay`, ScramDB & Tauri v2 Mobile

| Bileşen | Kararlaştırılan Teknoloji / Yaklaşım |
|---|---|
| **Güvenlik Modeli** | Çift katmanlı Zero-Knowledge E2EE ([`docs/VAULT-SPEC.md`](VAULT-SPEC.md)): İstemci-içi özyinelemeli `VaultBlob` + Cihazlar arası `TransferEnvelope` (`ML-KEM-1024 + X25519 + Ed25519`) |
| **Kasa Yapısı** | N-katmanlı Matruşka (`NestedVault`, maks. derinlik 16) + Yan yana kasalar; KEK/DEK ayrımı, Argon2id parola + isteğe bağlı **Recovery Key**, DEK anahtarlı `key_slots_mac_b64`, zorunlu soy-bağlı AAD |
| **Dosya Desteği** | Parçalı Akış AEAD (`EncryptedFileManifest` + `EncryptedFileChunk`, 256 KiB parçalar, per-chunk HKDF-SHA-512) ve taşınabilir `.cvault` demeti |
| **Aktarım Modu** | **Hibrit:** `PushOnce` (imzalı `DeliveryAck` / TTL sonrası sunucudan silme) + `SyncUpdate` (kalıcı şifreli senkronizasyon) |
| **Sunucu Veritabanı** | **ScramDB** (`scramdb/scramdb`, PostgreSQL wire v3, Rust `sqlx` Postgres sürücüsü) |
| **Web & Mobil İstemci** | **SvelteKit 2 + Svelte 5 + Tailwind CSS v4** (`Obsidian Crypt` minimalist arayüz, `vault-wasm`) + **Tauri v2 Mobile/Desktop** + Gömülü **SQLite** (offline-first şifreli önbellek) |
| **Konteynerleştirme** | Tam yığın `docker-compose.yml`: `scramdb`, `iggy`, `secrets-init`, `key-gate`, `jwt-validator`, `vault-relay` ve `web` (`Nginx + SPA`) |

### Faz Planı & Son Durum

- [x] **Faz 1:** Protokol spesifikasyonu ([`docs/VAULT-SPEC.md`](VAULT-SPEC.md)) ve `crates/vault-core` (`19/19` test).
- [x] **Faz 2:** **ScramDB** entegrasyonu, `crates/shared-db`, `DeviceTrustCert` (QR/SAS) ve Ed25519 PoP kimlik doğrulama (`9/9` canlı ScramDB testi).
- [x] **Faz 3:** **`vault-relay` + Apache Iggy + ScramDB** sıfır-bilgi hibrit aktarım & senkronizasyon (`6/6` canlı tam-yığın E2E testi).
- [x] **Faz 4:** `crates/vault-wasm` Web Worker kripto motoru ve SvelteKit 2 web istemcisi.
- [x] **Faz 5:** **Tauri v2 Mobile/Desktop** kabuğu (`src-tauri/`), gömülü SQLite (`crates/mobile-store`) ve [`docs/MOBILE-BUILD.md`](MOBILE-BUILD.md).
- [x] **Faz 6:** Tam sistem güvenlik denetimi (`run-3` @ `508c7df` → `da8382f`: **2 Critical / 8 High** + kapsam içi Medium/Low bulguların giderilmesi; [`docs/audits/run-3/REPORT.md`](audits/run-3/REPORT.md)), `24/24` çevrimdışı test, sıkı `clippy -D warnings`, canlı ScramDB (`9/9`), `vault-relay` (`6/6`), Web ↔ Mobil SQLite (`5/5`), `nginx -t` ve `7/7` canlı Nginx HTTPS/WSS + `vault-wasm` doğrulaması ([`docs/audits/run-3/LIVE-VALIDATION.md`](audits/run-3/LIVE-VALIDATION.md)).
- [x] **Faz 6+ (Arayüz & Tam Docker Dağıtımı):**
  - Eski Vue.js kalıntıları tamamen kaldırılarak CSP uyumlu minimalist **Obsidian Crypt** SvelteKit 2 + Tailwind CSS v4 arayüzüne geçildi.
  - Tüm servisler ve web ağ geçidi [`docker-compose.yml`](../docker-compose.yml), [`docker/Dockerfile.services`](../docker/Dockerfile.services), [`docker/Dockerfile.web`](../docker/Dockerfile.web) ve [`nginx/nginx.docker.conf`](../nginx/nginx.docker.conf) ile `http://localhost` üzerinde tam konteynerleştirildi.

---

## 3. Hızlı Operasyon & Doğrulama Komutları

### Docker Compose (Önerilen)
```bash
docker compose up -d --build
# Erişim: http://localhost  |  Varsayılan admin: admin / CryptApp-Dev-2026!
```

### Çevrimdışı Çekirdek & İstemci Doğrulaması
```bash
cargo test --workspace --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
pnpm --dir frontend run build
```

---

## 4. Tarihsel Referans — Dönüşüm 1.0 Taban Karşılaştırması (`b642209` → Adım 9)

| Alan | İlk Taban Durum (`b642209`) | Dönüşüm 1.0 → 2.0 Güncel Durum |
|---|---|---|
| **Asimetrik KEM** | RSA-2048 (`Pkcs1v15Encrypt`) | **Hibrit ML-KEM-1024 + X25519** + `HKDF-SHA-512` |
| **Simetrik AEAD** | Tek katman AES-256-GCM (AAD yok) | **Kaskad: `AES-256-GCM-SIV` → `XChaCha20-Poly1305`** + kanonik AAD |
| **Kimlik & JWT** | Sabit HS256 fallback, korumasız WS | **Argon2id** + **Ed25519 (EdDSA)** + `jti` iptali + **QR/SAS & Ed25519 PoP** |
| **Mesaj Kuyruğu & DB** | RabbitMQ (durable değil), DB yok | **Apache Iggy (`vault-stream`)** + **ScramDB (PostgreSQL v3)** + mobil **SQLite** |
| **Frontend & Mobil** | Vue 3 + Vite + PrimeVue | **SvelteKit 2 + Svelte 5 + Tailwind CSS v4** (`vault-wasm`) + **Tauri v2** |
