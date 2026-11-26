# Crypt-App: Kuantum-Sonrası Hibrit Şifreleme Servisi

Crypt-App, ML-KEM-1024 + X25519 hibrit anahtar kapsülleme, kaskad AEAD şifreleme, Ed25519 (EdDSA) kimlik doğrulama ve Apache Iggy kalıcı mesaj akışı kullanan mikroservis tabanlı bir şifreleme uygulamasıdır.

## Sistem Mimarisi

```mermaid
flowchart LR
    FE["Frontend (SvelteKit + Tailwind CSS v4)"] -->|"HTTPS/WSS veya HTTP/WS"| NGX["Nginx Reverse Proxy"]
    NGX -->|"auth_request /_auth_verify"| JV["jwt-validator (:8084)"]
    NGX -->|"/api/auth/*"| KG["key-gate (:8082)"]
    NGX -->|"/api/crypt/*"| CG["crypt-gate (:8081)"]
    NGX -->|"/ws/crypt/"| CP["crypt-processor (:8083)"]
    CG -->|"crypt-stream (encrypt-jobs / decrypt-jobs)"| IGGY["Apache Iggy (:8090)"]
    IGGY --> CP
    CP -->|"Oturum-izole WS (user_id, session_id)"| NGX
```

## Workspace ve Servis Yapısı

### Ortak Kütüphaneler
- **`backend`** (`backend/`):
  - **Hibrit KEM:** `ML-KEM-1024` (FIPS 203) + `X25519` + `HKDF-SHA-512` (ayrık iç/dış anahtar türetme)
  - **Kaskad AEAD:** `AES-256-GCM-SIV` (iç) → `XChaCha20-Poly1305` (dış)
  - **Zorunlu AAD:** Uzunluk-önekli kanonik kodlama ile `version`, `suite`, `key_id`, `user_id`, `context`, `kem_ciphertext` ve `ephemeral_pub` bağlama
  - **Anahtar Yönetimi:** `key_id` ve rotasyon destekli kalıcı `KeyStore`, `zeroize::Zeroizing` ile bellek temizliği, `getrandom` OS CSPRNG, sabit `DecryptionFailed` hata yanıtı
- **`crates/shared-protocol`**: Ortak Apache Iggy stream/topic sabitleri, DTO'lar, boyut sınırları ve payload gizleyen `Debug` uygulamaları
- **`crates/shared-auth`**: Ed25519 (EdDSA) JWT üretimi (`JwtIssuer`) ve doğrulaması (`JwtVerifier`), `Authorization: Bearer` / `crypt_session` çerez ayıklama ve Actix `AuthenticatedUser` extractor

### Mikroservisler
- **`key-gate` (`127.0.0.1:8082`)**:
  - Argon2id parola doğrulama (`AUTH_USERS_FILE`), Ed25519 JWT imzalama ve `HttpOnly; SameSite=Strict` çerez yönetimi (`/login`, `/logout`, `/me`, `/health`)
  - `--init-dev-secrets <dir>` ile geliştirme ortamı anahtar/kullanıcı başlangıç kurulumu
- **`jwt-validator` (`127.0.0.1:8084`)**:
  - Nginx `auth_request /_auth_verify` alt-isteği için Ed25519 JWT doğrulama (`/verify`, `/health`)
- **`crypt-gate` (`127.0.0.1:8081`)**:
  - Kimlik doğrulamalı `/encrypt` ve `/decrypt` uç noktaları; istekleri `user_id` ve `session_id` ile bağlayarak Apache Iggy `encrypt-jobs` / `decrypt-jobs` topic'lerine yayınlar
- **`crypt-processor` (`127.0.0.1:8083`)**:
  - Apache Iggy consumer görevleri (`tokio::task::spawn_blocking` ile CPU-yoğun kriptografi ayrımı)
  - `OriginAllowlist` ve JWT doğrulamalı `/ws` uç noktası; sonuçları yalnızca eşleşen `(user_id, session_id)` sınırlı `mpsc::channel(64)` kanallarına iletir

### Frontend (`frontend/`, Port `5173`)
- SvelteKit 2 + Svelte 5 + Tailwind CSS v4 (`@sveltejs/adapter-static`)
- `credentials: 'include'` ile `HttpOnly` çerez tabanlı API ve WebSocket iletişimi
- Yerel statik varlıklar (`static/login-wp.jpg`), bağlamsal AAD desteği

### Proxy ve Altyapı
- **`nginx/nginx.conf`**: Tek katmanlı `Origin` allowlist CORS, `auth_request`, `limit_req_zone`/`limit_conn_zone`, güvenlik başlıkları (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`) ve TLS/WSS şablonu
- **`docker-compose.yml`**: Apache Iggy sunucusu (`127.0.0.1:8090` TCP, `127.0.0.1:3000` HTTP)
- **`.env.example`**: Tüm zorunlu fail-closed ortam değişkenlerinin referansı
- **`dev-start.sh`**: Yerel `.dev-secrets/` kurulumu, Iggy hazırlık kontrolü, servis `/health` kontrolleri ve SvelteKit geliştirme sunucusunu başlatır

## Geliştirme Ortamını Başlatma

```bash
./dev-start.sh
```
