# Canlı Çalışma Zamanı ve Uçtan Uca (E2E) Doğrulama Raporu (`run-2` / Adım 8)

Bu rapor, `df96d49` (Adım 8 sertleştirme yamaları) ve `docker-compose.yml` düzeltmeleri üzerinde **Apache Iggy (`apache/iggy:latest`) + 4 Rust mikroservisi + Nginx (`nginx:alpine`)** ile gerçekleştirilen gerçek zamanlı HTTP/HTTPS/WSS ve mesajlaşma doğrulama sonuçlarını kaydeder.

---

## 1. Statik Derleme, Test ve Yapılandırma Kontrolleri

| Kontrol | Komut | Sonuç |
|---|---|---|
| Rust Unit & Entegrasyon Testleri | `cargo test --workspace --locked --offline` | **12/12 geçti** (`backend` 5/5, `crypt-processor` 3/3, `shared-auth` 4/4) |
| Rust Linter | `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | **0 uyarı, 0 hata** |
| Workspace Derlemesi | `cargo build --workspace --locked --offline` | Başarılı (çıkış kodu `0`) |
| Frontend Build & CSP Hash | `pnpm --dir frontend run build` | Başarılı (`@sveltejs/adapter-static`, `'sha256-IgnRzcOaosc+apVDNM4JQ82Ftu7Nf34UOurFB3G4Pds='`) |
| Nginx Yapılandırma Testi | `docker run --rm -v "${PWD}\nginx:/etc/nginx:ro" nginx:alpine nginx -t -c /etc/nginx/nginx.conf` | `syntax is ok` / `test is successful` |

---

## 2. Canlı Docker / Apache Iggy Bulguları ve `docker-compose.yml` Düzeltmeleri

Canlı konteyner başlatma sırasında `apache/iggy:latest` (`Apache Iggy v0.10.0`) üzerinde iki çalışma zamanı uyumluluk gereksinimi tespit edilip [docker-compose.yml](../../../docker-compose.yml) içine kalıcı olarak işlendi:

1. **Seccomp / `io_uring` İzni (`security_opt: seccomp:unconfined`):**
   - **Gözlem:** Varsayılan Docker seccomp profili Iggy'nin `io_uring` sistem çağrılarını `Operation not permitted (os error 1)` ile engelledi.
   - **Düzeltme:** `seccomp:unconfined` eklendi.
2. **Duyurulan Düğüm Adresi (`IGGY_NODE_ADVERTISED_ADDRESS`):**
   - **Gözlem:** `IGGY_TCP_ADDRESS: 0.0.0.0:8090` bağlaması `IGGY_NODE_ADVERTISED_ADDRESS` tanımlı olmadığında Iggy başlangıcında doğrulama hatası verdi.
   - **Düzeltme:** `IGGY_NODE_ADVERTISED_ADDRESS: ${IGGY_NODE_ADVERTISED_ADDRESS:-127.0.0.1}` eklendi.
3. **Doğrulanan Broker Başlangıç Dinleyicileri:**
   - Iggy v0.10.0 başlangıç logu: `tcp=0.0.0.0:8090 tcp_tls=None ws=Some(127.0.0.1:8092) quic=Some(127.0.0.1:8080)`.

---

## 3. Canlı E2E Güvenlik ve İşlevsellik Doğrulama Matrisi (`12/12 PASS`)

**Test Ortamı:**
- `apache/iggy:latest` (`127.0.0.1:8090` TCP, `127.0.0.1:3000` HTTP)
- `--init-dev-secrets` ile geçici Ed25519 anahtar çifti, Argon2id `admin` kullanıcısı ve `ML-KEM-1024 + X25519` `KeyStore` (`key_id=kek-2026-11-v1`)
- 4 yerel Rust servisi (`key-gate` `:8001`, `jwt-validator` `:8002`, `crypt-gate` `:8003`, `crypt-processor` `:8004`) — `COOKIE_SECURE=true`
- `nginx:alpine` reverse proxy: `:18080` (HTTP `:80` eşlemesi) ve `:18443` (HTTPS/WSS `:443` self-signed TLS + HSTS `Strict-Transport-Security`)

| # | Doğrulanan Kontrol | Gözlenen Canlı Sonuç |
|---|---|---|
| 1 | Servis Sağlık Kontrolleri | 4 Rust mikroservisinin `/health` uç noktası `200 OK` döndü |
| 2 | Kimliksiz Erişim Engeli | `/api/auth/me`, `/api/crypt/*` ve `Upgrade: websocket` içeren `/ws/crypt/` istekleri `401` ile reddedildi |
| 3 | Sıkı `Origin` Politikası | İzinli listede olmayan `Origin` başlıkları HTTP ve WebSocket üzerinde `403` döndürdü |
| 4 | Hatalı Giriş ve Nginx Güvenlik Başlıkları | Yanlış parolada `401`; HSTS dahil 6 güvenlik başlığının tamamı `/api/auth/` yanıtında doğrulandı |
| 5 | Argon2id Girişi ve Çerez Öznitelikleri | `HttpOnly; SameSite=Strict; Secure` çerez öznitelikleri ve `key_id=kek-2026-11-v1` doğrulandı |
| 6 | Hatalı WS Upgrade Slot Sızıntısı Regresyonu | 12 doğrudan + 12 proxy üzerinden upgrade-olmayan `GET` isteği `MAX_CONNS_PER_SESSION=8` sınırını tüketmedi |
| 7 | Canlı WSS + Apache Iggy PQ Şifreleme/Çözme | `MLKEM1024-X25519-HKDFSHA512-AES256GCMSIV-XCHACHA20POLY1305` zarfı üretildi ve Unicode düz metin birebir geri çözüldü |
| 8 | Zorunlu AAD & Oracle Direnci | Farklı `aad_context` ile çözme isteği tekdüze `"Decryption failed"` döndürdü |
| 9 | Oturum-İzole WebSocket Teslimatı | Oturum A şifreli/çözülmüş yanıtı aldı; aynı anda bağlı Oturum B `0` frame aldı |
| 10 | Çıkış (Logout) CSRF & `jti` İptali | Kimliksiz `POST /api/auth/logout` `401` ile reddedildi; çıkış sonrası iptal edilen JWT anında `401` döndü |
| 11 | Apache Iggy Canlı Stream İncelemesi | `crypt-stream` altında `encrypt-jobs (partitions=1, messages=2)` ve `decrypt-jobs (partitions=1, messages=2)` doğrulandı |
| 12 | Nginx HTTP Dinleyici Kontrolü | HTTP `:8080` yönlendirme ve kimlik doğrulama zorlaması doğrulandı |

Test sonrasında geçici `.dev-secrets-live/` dizini, test konteynerleri ve yerel servis süreçleri tamamen temizlendi.

---

## 4. `NEEDS-VALIDATION` İzleri ile İlişkilendirme

- **`nginx-and-cookies/cleartext-http-dev-defaults`:** HTTPS/WSS + `COOKIE_SECURE=true` + HSTS + sıkı `Origin` canlı ortamda doğrulandı. Üretim dağıtımında yalnızca self-signed sertifikanın geçerli CA sertifikasıyla değiştirilmesi ve `localhost` tanımlarının alan adına güncellenmesi gerekir.
- **`iggy-messaging/multi-partition-producer-consumer-mismatch`:** Canlı brokerda `crypt-stream` altındaki `encrypt-jobs` ve `decrypt-jobs` başlıklarının `partitions=1` olarak açıldığı (`partitions([0])` ile uyumlu) doğrudan doğrulandı. Üretimde konular harici olarak çoklu bölümle (`partitions > 1`) oluşturulacaksa tüketici grubu kullanılmalıdır.
- **`iggy-messaging/plaintext-tcp-default-creds-and-unsigned-jobs`:** Canlı `apache/iggy:latest` logları varsayılan yapılandırmada `tcp_tls=None` ve kök `iggy` kullanıcısı kullandığını doğruladı. En az ayrıcalıklı (produce-only / consume-only) Iggy ACL kullanıcıları ve Iggy TCP TLS yapılandırması üretim altyapısı gereksinimi olarak bırakıldı.
- **`crypt-processor/iggy-consumer-err-spin-and-offset-semantics`:** Adım 8'de eklenen üstel geri çekilme (`backoff`) derlendi ve normal 1-partition tüketimi canlıda doğrulandı; bozuk JSON kayıtlarında Iggy broker offset kalıcılığı ve ağ kopması hata enjeksiyonu ayrı bir kaos testi kapsamındadır.
