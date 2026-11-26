# Crypt-App Dönüşüm ve Güvenlik Yol Haritası

Bu doküman, `crypt-app-rs` projesinin mimari modernizasyon, kriptografik güçlendirme, güvenlik sertleştirme ve `Cargo.toml` optimizasyon planını ve çalışmanın mevcut aşamasını kayıt altına alır (farklı bir bilgisayardan kesintisiz devam edebilmek için).

---

## 1. Proje Dönüşüm Durumu (Hangi Aşamadayız?)

- [x] **Adım 0:** Genel mimari inceleme, kriptografi analizi ve `security-audit-skill` Guidance modu taraması tamamlandı.
- [x] **Adım 1:** Taban kod (`b642209`) üzerinde `security-audit-skill` Full Audit Mode (`quick` profili, `run-1`) çalıştırıldı, şema/ledger doğrulandı ve taşınabilir kopyası [`docs/audits/run-1/`](audits/run-1/REPORT.md) dizinine eklendi.
- [ ] **Adım 2 (Sıradaki):** Kriptografik çekirdek (`backend`) yenilemesi
  - `ML-KEM-1024` (FIPS 203) + `X25519` hibrit KEM + `HKDF-SHA-512`
  - Kaskad AEAD (`AES-256-GCM-SIV` → `XChaCha20-Poly1305`)
  - Zorunlu AAD (`version || suite || kid || user_id || context`)
  - `zeroize::Zeroizing` / `secrecy` ile anahtar ve plaintext bellek sıfırlama
  - Doğrudan `OsRng` kullanımı, sabit/genel hata yanıtları (oracle önleme)
  - Kalıcı anahtar yönetimi (`key_id` destekli keystore / rotation zarfı)
- [ ] **Adım 3:** Ortak workspace crate'leri ve kimlik doğrulama katmanı
  - `crates/shared-auth` ve `crates/shared-protocol` ortak tipler & JWT doğrulama
  - `key-gate`: Ed25519 (EdDSA) JWT imzalama + Argon2id parola doğrulama, fail-closed env yapılandırması (sabit `admin`/`password123` ve `"your-secret-key"` fallback temizliği)
  - `crypt-gate`: Actix JWT doğrulama middleware'i ve kullanıcı kimliğinin (`sub`) mesaj zarfına bağlanması
  - `jwt-validator`: Ya ortak kütüphaneyle değiştirilecek ya da Nginx `auth_request` için aktif servis olarak tamamlanacak
- [ ] **Adım 4:** Mesajlaşma altyapısının **RabbitMQ (`lapin`) → Apache Iggy** geçişi ve `crypt-processor` sertleştirmesi
  - Rust tabanlı Apache Iggy (`iggy` SDK) ile stream/topic tabanlı kalıcı mesajlaşma
  - `crypt-processor`: Oturum/kullanıcı-bazlı hedefli WebSocket teslimatı (global `broadcast_message` ve paylaşılan `pending_messages` kaldırılacak)
  - `tokio::task::spawn_blocking` ile CPU-yoğun kriptografinin async runtime'dan ayrılması
  - Sınırlı `mpsc::channel`, paniksiz uzunluk doğrulama, consumer task süpervizyonu ve sıfır-plaintext `tracing` loglaması
- [ ] **Adım 5:** Frontend ve Edge Katmanı Modernizasyonu
  - Frontend: **Vue.js → SvelteKit + Tailwind CSS** geçişi (`$env/dynamic` veya `$env/static` tabanlı API/WS URL'leri, ölü kodların temizlenmesi, yerel varlıklar)
  - `nginx/nginx.conf`: Sıkı `Origin`/CORS politikası, `limit_req_zone` hız sınırlama, güvenlik başlıkları (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `HSTS`), `/ws/crypt/` için `Origin` doğrulaması ve TLS hazırlığı
  - `dev-start.sh`: Güvenli başlatma ve servis sağlık kontrolleri
- [ ] **Adım 6:** `Cargo.toml` Workspace Optimizasyonu
  - Kök [Cargo.toml](../Cargo.toml) altında `[workspace.package]` ve `[workspace.dependencies]` merkezileştirmesi
  - Kullanılmayan bağımlılıkların temizlenmesi (örn. önceki `backend`: `aes`, `ctr`, `generic-array`, `hex`, `sha2`; `crypt-gate`: `actix-cors`, `hex`, `base64`, `derive_more`; `crypt-processor`: `tokio-tungstenite`, `hex`, gereksiz `tokio` `full` feature'ları)
  - `[profile.release]` (`lto`, `codegen-units = 1`, `strip`, `opt-level = 3`) optimizasyonu
  - `.gitignore` içinden `/Cargo.lock` çıkarılarak deterministik `Cargo.lock` + `--locked` + `cargo audit` / `cargo deny` uyumu
- [ ] **Adım 7:** Dönüşüm sonrası `security-audit-skill` (`run-2`) doğrulama denetimi

---

## 2. Kesinleşen Mimari ve Teknoloji Kararları

| Alan | Mevcut Durum (`b642209`) | Hedef Tasarım |
|---|---|---|
| **Asimetrik KEM** | RSA-2048 (`Pkcs1v15Encrypt`), her serviste ayrı ephemeral key | **Hibrit ML-KEM-1024 + X25519** + `HKDF-SHA-512` + kalıcı `key_id` |
| **Simetrik AEAD** | Tek katman AES-256-GCM (AAD yok, `zeroize` yok) | **Kaskad: `AES-256-GCM-SIV` → `XChaCha20-Poly1305`** + zorunlu AAD + `zeroize` |
| **Kimlik & JWT** | Sabit `admin`/`password123`, HS256 fallback `"your-secret-key"`, `crypt-gate` & WS korumasız | **Argon2id** + **Ed25519 (EdDSA)** JWT (`iss`, `aud`, `exp`, `nbf`, `sub`, `jti`), fail-closed env, tüm uç noktalarda doğrulama |
| **Mesaj Kuyruğu** | RabbitMQ (`lapin`), sabit `cryptuser:cryptpass`, durable değil, HoL 11s uyku | **Apache Iggy** (Rust SDK), kullanıcı/oturum izole stream/topic veya correlation, `spawn_blocking` |
| **WebSocket** | Kimliksiz `/ws`, global broadcast + `pending_messages` sızıntısı | JWT + `Origin` doğrulamalı upgrade, kullanıcı/oturum hedefli sınırlı kanal |
| **Frontend** | Vue 3 + Vite + PrimeVue + ölü `axios.js`/`JSEncrypt` | **SvelteKit + Tailwind CSS** |
| **Proxy / Güvenlik** | Nginx `:80`, `allow_any_origin().supports_credentials()`, rate limit yok | Sıkı tek-katman CORS, `limit_req`, güvenlik başlıkları, TLS/WSS hazır yapılandırma |

### Hedef Kriptografik Zarf (Envelope) Taslağı
```json
{
  "version": 1,
  "suite": "MLKEM1024-X25519-HKDFSHA512-AES256GCMSIV-XCHACHA20POLY1305",
  "key_id": "kek-2026-11-v1",
  "kem_ciphertext": "<base64>",
  "ephemeral_pub": "<base64>",
  "nonce_inner": "<base64>",
  "nonce_outer": "<base64>",
  "ciphertext": "<base64>"
}
```
> `version`, `suite`, `key_id` ve oturuma bağlı `user_id` alanları **AAD** olarak her iki AEAD katmanına dahil edilecektir.

---

## 3. Taban Güvenlik Denetimi (`run-1`) Özeti

`b642209` taban kodu üzerinde `security-audit-skill` (`quick` profili) ile doğrulanmış özet sonuçlar:

- **Doğrulanmış Bulgular (`confirmed`: 10):**
  - `CRITICAL`: `crypt-processor/ws-unauthenticated-broadcast-and-pending-replay` (Kimliksiz WebSocket üzerinden tüm kullanıcıların verilerinin yayını ve `pending_messages` tekrarı)
  - `HIGH`: `avail-nonce-slice-panic-kills-decrypt-consumer` (Geçersiz `nonce` uzunluğuyla uzaktan `panic!` ve decrypt tüketicisinin kalıcı durması)
  - `HIGH`: `avail-unbounded-ws-queues-oom` (Sınırsız `mpsc` kanalları ve `pending_messages` ile OOM)
  - `HIGH`: `crypt-gate.api.unauthenticated-encrypt-decrypt` (`/encrypt` ve `/decrypt` uç noktalarında kimlik doğrulama yokluğu)
  - `HIGH`: `key-gate.login.hardcoded-credentials` (Sabit `admin`/`password123` kimlik bilgileri)
  - `MEDIUM`: `avail-rabbitmq-hol-retry-sleep-and-missing-nack` (11 sn HoL beklemesi & eksik `nack`)
  - `MEDIUM`: `crypt-processor/stdout-plaintext-logging` (`stdout`'a açık metin loglama)
  - `MEDIUM`: `crypto-ephemeral-mismatched-rsa-keys` (`key-gate` ve `crypt-processor` arasında uyumsuz geçici RSA anahtarları)
  - `MEDIUM`: `crypto-pkcs1v15-error-oracle` (PKCS#1 v1.5 + aşamalı hata mesajlarıyla padding/key-length oracle)
  - `MEDIUM`: `services/crypt-processor/src/main.rs::websocket/missing-origin-check` (WS `Origin` kontrolü eksikliği & credentialed wildcard CORS)
- **Doğrulama Gerektiren İzler (`needs_validation`: 4):** Eksik `Cargo.lock`, RabbitMQ broker dinleme/ACL durumu, üretim `JWT_SECRET` enjeksiyonu, harici TLS sonlandırma durumu.
- **Reddedilen İz (`rejected`: 1):** `crypto-missing-zeroize-secret-buffers` (savunma derinliği sertleştirme notuna taşındı).
- **Ertelenen Kapsam (`deferred`: 2):** `dev-start.sh` `/tmp/dev-*.pid` ve Vue SPA istemci depolama birimleri (`quick` profili final critic).

Detaylar için:
- [run-1 Özet Raporu](audits/run-1/REPORT.md)
- [Doğrulanmış Bulgu Detayları](audits/run-1/FINDINGS-DETAIL.md)
- [Doğrulama Gerektiren İzler](audits/run-1/NEEDS-VALIDATION.md)

---

## 4. Başka Bilgisayarda Çalışmaya Devam Etme Rehberi

### Repoyu Alma / Güncelleme
> Not: `security-audit-skill/` harici bir araç klasörü olup `.gitignore` ile repo kapsamı dışında tutulmuştur. İleride Adım 7 (`run-2`) denetimi yapılacağında yeni bilgisayara ayrıca klonlanabilir.

```bash
# İlk kez klonlanıyorsa:
git clone git@github.com:brkmustu/crypt-app-rs.git

# Mevcut klonda güncelleme yapılıyorsa:
git pull origin master
```

### Bir Sonraki Oturumda Başlangıç Komutu / İstemi
Yeni bilgisayarda çalışmaya başlarken doğrudan şu istemle devam edilebilir:
> `docs/ROADMAP.md dosyasını oku. Adım 2'den (ML-KEM-1024 + X25519 + HKDF-SHA-512 + kaskad AES-256-GCM-SIV -> XChaCha20-Poly1305 kripto çekirdeği ve kalıcı key_id anahtar yönetimi) başlayarak planı adım adım uygula; ardından Apache Iggy, SvelteKit + Tailwind ve en son Cargo.toml optimizasyonunu gerçekleştir.`
