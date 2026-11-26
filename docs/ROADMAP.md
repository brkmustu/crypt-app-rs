# Crypt-App Dönüşüm ve Güvenlik Yol Haritası

Bu doküman, `crypt-app-rs` projesinin mimari modernizasyon, kriptografik güçlendirme, güvenlik sertleştirme ve `Cargo.toml` optimizasyon planını ve çalışmanın mevcut aşamasını kayıt altına alır (farklı bir bilgisayardan kesintisiz devam edebilmek için).

---

## 1. Proje Dönüşüm Durumu (Hangi Aşamadayız?)

- [x] **Adım 0:** Genel mimari inceleme, kriptografi analizi ve `security-audit-skill` Guidance modu taraması tamamlandı.
- [x] **Adım 1:** Taban kod (`b642209`) üzerinde `security-audit-skill` Full Audit Mode (`quick` profili, `run-1`) çalıştırıldı, şema/ledger doğrulandı ve taşınabilir kopyası [`docs/audits/run-1/`](audits/run-1/REPORT.md) dizinine eklendi.
- [x] **Adım 2:** Kriptografik çekirdek (`backend`) yenilemesi tamamlandı (`ML-KEM-1024` + `X25519` + `HKDF-SHA-512` + kaskad `AES-256-GCM-SIV` → `XChaCha20-Poly1305`, zorunlu kanonik AAD, `zeroize::Zeroizing`, `getrandom` OS CSPRNG, oracle önleyen sabit `DecryptionFailed`, `key_id` destekli kalıcı `KeyStore`).
- [x] **Adım 3:** Ortak workspace crate'leri (`crates/shared-protocol`, `crates/shared-auth`) ve kimlik doğrulama katmanı (`key-gate` Ed25519/EdDSA + Argon2id + fail-closed env + `HttpOnly` çerez; `jwt-validator` Nginx `auth_request` doğrulayıcısı; `crypt-gate` JWT doğrulaması) tamamlandı.
- [x] **Adım 4:** Mesajlaşma altyapısı **RabbitMQ (`lapin`) → Apache Iggy (`iggy` 0.12)** geçişi ve `crypt-processor` sertleştirmesi tamamlandı (oturum/kullanıcı-bazlı hedefli WebSocket teslimatı, sınırlı `mpsc::channel(64)`, `spawn_blocking` kripto ayrımı, paniksiz uzunluk doğrulama, consumer task süpervizyonu, sıfır-plaintext `tracing` loglaması).
- [x] **Adım 5:** Frontend (**SvelteKit 2 + Svelte 5 + Tailwind CSS v4**), `nginx/nginx.conf` (sıkı `Origin`/CORS politikası, `auth_request`, `limit_req`/`limit_conn`, güvenlik başlıkları, TLS/WSS şablonu), `docker-compose.yml` (Apache Iggy), `.env.example` ve `dev-start.sh` modernizasyonu tamamlandı.
- [x] **Adım 6:** `Cargo.toml` workspace merkezileştirmesi (`[workspace.package]`, `[workspace.dependencies]`, `[profile.release]`), kullanılmayan bağımlılıkların temizlenmesi ve deterministik `Cargo.lock` / `pnpm-lock.yaml` takibi (`.gitignore` güncellemesi) tamamlandı.
- [x] **Adım 7 (Tamamlandı):** Dönüşüm sonrası `run-2` doğrulama denetimi (`228f1d7` üzerinde 4 paralel denetçi ile tamamlandı; [`docs/audits/run-2/REPORT.md`](audits/run-2/REPORT.md)).
  - `run-1` içindeki **10/10 confirmed** bulgu ve **2/2 deferred** birim tamamen kapatıldı.
  - `run-2` ile **0 Critical / 0 High / 3 Medium / 7 Low / 1 Info** yeni sertleştirme bulgusu ve **4 `needs_validation`** dağıtım izi raporlandı.
- [x] **Adım 8 (Tamamlandı):** `run-2` sertleştirme bulgularının giderilmesi tamamlandı:
  - `nginx/security_headers.conf` ve `nginx/nginx.conf`: `/api/auth/` ve `/api/crypt/` üzerinde düşen güvenlik başlıkları giderildi, `Origin` doğrulaması sertleştirildi ve WS upgrade kontrolü eklendi.
  - `frontend/svelte.config.js`, `api.js`, `ws.js`: `kit.csp` (`mode: 'hash'`) ile `script-src 'unsafe-inline'` kaldırıldı; erken WS mesaj tamponu, kod `1006` oturum kontrolü ve `logout()` hata kontrolü eklendi.
  - `services/crypt-processor`: `actix_ws::handle` başarısız upgrade slot sızıntısı kapatıldı, `register()` kapalı göndericileri temizleyecek şekilde güncellendi, `Pong`/send/JWT `exp` zaman aşımları ve Iggy consumer `Err` üstel beklemesi eklendi.
  - `services/key-gate` & `crates/shared-auth`: `POST /login` Argon2id `Semaphore` eşzamanlılık sınırı, `POST /logout` `AuthenticatedUser` + `JWT_REVOCATION_FILE` (`jti` iptal deposu), `getrandom`+`create_new` atomik dosya yazımı ve UTF-8 güvenli header ayrıştırması eklendi.
  - `backend`: `KeyStore::load_metadata_from_file` gizli anahtarları okumadan yalnızca genel metadata ayrıştıracak şekilde yenilendi; `build_aad` `u32::try_from` kontrolü ve `create_new` geçici dosya güvenliği eklendi.
  - `dev-start.sh`, `.env.example`, `.gitignore`: Numerik PID doğrulaması, Nginx temiz kapatma, `JWT_REVOCATION_FILE` ve `/frontend/.env*` dışlaması eklendi.
- [x] **Adım 9 (Canlı Çalışma Zamanı & E2E Doğrulama):** `apache/iggy:latest` (`Apache Iggy v0.10.0`), 4 Rust mikroservisi ve `nginx:alpine` (HTTPS/WSS `:443` + HSTS + `COOKIE_SECURE=true`) ile **12/12 canlı E2E kontrolü** geçti ([`docs/audits/run-2/LIVE-VALIDATION.md`](audits/run-2/LIVE-VALIDATION.md)). `docker-compose.yml` içine `seccomp:unconfined` ve `IGGY_NODE_ADVERTISED_ADDRESS` uyumluluk düzeltmeleri eklendi.

---

## 2. Kesinleşen Mimari ve Teknoloji Kararları

| Alan | Taban Durum (`b642209`) | Uygulanan Mimari |
|---|---|---|
| **Asimetrik KEM** | RSA-2048 (`Pkcs1v15Encrypt`), her serviste ayrı ephemeral key | **Hibrit ML-KEM-1024 + X25519** + `HKDF-SHA-512` + kalıcı `key_id` (`KeyStore`) |
| **Simetrik AEAD** | Tek katman AES-256-GCM (AAD yok, `zeroize` yok) | **Kaskad: `AES-256-GCM-SIV` → `XChaCha20-Poly1305`** + zorunlu AAD + `zeroize` |
| **Kimlik & JWT** | Sabit `admin`/`password123`, HS256 fallback `"your-secret-key"`, `crypt-gate` & WS korumasız | **Argon2id** + **Ed25519 (EdDSA)** JWT (`iss`, `aud`, `exp`, `nbf`, `sub`, `jti`), fail-closed env, `HttpOnly` çerez, tüm uç noktalarda doğrulama |
| **Mesaj Kuyruğu** | RabbitMQ (`lapin`), sabit `cryptuser:cryptpass`, durable değil, HoL 11s uyku | **Apache Iggy** (`iggy` 0.12 SDK, `crypt-stream` / `encrypt-jobs` & `decrypt-jobs`), `Durability::Persisted`, `spawn_blocking` |
| **WebSocket** | Kimliksiz `/ws`, global broadcast + `pending_messages` sızıntısı | JWT + `Origin` doğrulamalı upgrade, `(user_id, session_id)` izole sınırlı kanal |
| **Frontend** | Vue 3 + Vite + PrimeVue + ölü `axios.js`/`JSEncrypt` | **SvelteKit + Tailwind CSS v4** (`credentials: 'include'`, yerel varlıklar) |
| **Proxy / Güvenlik** | Nginx `:80`, `allow_any_origin().supports_credentials()`, rate limit yok | Sıkı tek-katman CORS, `auth_request /_auth_verify`, `limit_req`/`limit_conn`, güvenlik başlıkları, TLS/WSS hazır şablon |

### Uygulanan Kriptografik Zarf (Envelope) Formatı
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
> `version`, `suite`, `key_id`, `user_id`, `context`, `kem_ciphertext` ve `ephemeral_pub` alanları uzunluk-önekli kanonik **AAD** olarak her iki AEAD katmanına dahil edilir.

---

## 3. Taban Güvenlik Denetimi (`run-1`) Özeti

`b642209` taban kodu üzerinde `security-audit-skill` (`quick` profili) ile doğrulanmış tüm `confirmed` (10) bulgular Adım 2–6 kapsamında adreslenmiştir; doğrulama için Adım 7 (`run-2`) çalıştırılacaktır.

Detaylar için:
- [run-1 Özet Raporu](audits/run-1/REPORT.md)
- [Doğrulanmış Bulgu Detayları](audits/run-1/FINDINGS-DETAIL.md)
- [Doğrulama Gerektiren İzler](audits/run-1/NEEDS-VALIDATION.md)

---

## 4. Bir Sonraki Oturumda Çalışmaya Devam Etme Rehberi

### Repoyu Alma / Güncelleme
```bash
git pull origin master
```

### Bir Sonraki Oturumda Başlangıç İstemi
> `Canlı ortamda Apache Iggy TLS/ACL ve Nginx HTTPS/WSS yapılandırmalarını (docs/audits/run-2/NEEDS-VALIDATION.md) doğrulayarak üretime hazırlığı tamamla.`
