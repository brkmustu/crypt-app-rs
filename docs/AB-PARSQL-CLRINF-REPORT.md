# Adil A/B Deneyi Raporu (Axum 0.7): `sqlx` (`master`) vs. `parsql 0.6.0` + `clrinf 0.1.1` (`exp/parsql-clrinf-ab`)

**Tarih:** 2026-11-28  
**Tarihsel Baz (Actix + `sqlx`):** `backup/sqlx-baseline` (`2ce11e7`), etiket `backup/pre-parsql-clrinf-ab` (`2ce11e7`)  
**Adil Kontrol Dalı (Axum 0.7 + `sqlx`):** `master` (`dce81ed`)  
**Deney Dalı (Axum 0.7 + `parsql 0.6.0` + `clrinf-core 0.1.1` + `clrinf-adapters 0.1.1`):** `exp/parsql-clrinf-ab`  

---

## 1. Deney Kapsamı ve Adil Karşılaştırma Kuralları

İlk turda deney dalı `actix-web` üzerinde `clrinf-core` + `parsql` ile, `master` ise `actix-web` + `sqlx` ile karşılaştırılmıştı. Ancak `clrinf-adapters = "0.1.1"` yalnızca **`axum 0.7`** hedeflediği için o karşılaştırmada adaptör katmanı devreye girememişti. Karşılaştırmanın tamamen adil olması için:

1. `backup/sqlx-baseline` (`2ce11e7`, Actix + `sqlx`) ve etiket `backup/pre-parsql-clrinf-ab` olduğu gibi korundu.
2. `master` dalı tamamen **`axum 0.7`** üzerine taşındı (`dce81ed`) ve tüm çevrimdışı + canlı Docker E2E testlerinden geçirildi.
3. `exp/parsql-clrinf-ab` dalı da **`axum 0.7`** + **`clrinf-adapters = "0.1.1"`** üzerine taşındı (`crates/shared-auth`, `services/jwt-validator`, `services/key-gate`, `services/vault-relay`), veri katmanı ise **`parsql = "0.6.0"`** (`scramdb-pool`, `deadpool-postgres`, `sqlite`) olarak tutuldu.
4. Projenin hiçbir HTTP endpoint'ine, JSON wire kontratına, WebSocket/CSWSH davranışına, kriptografik invariant'ına (Matryoshka AEAD, Ed25519 PoP, TOFU bootstrap, `DeviceTrustCert`, SQLite AAD wrap) veya güvenlik kontrolüne dokunulmadı.

---

## 2. Doğrulama Matrisi (Her İki Axum Dalında Çevrimdışı + Canlı E2E Tam Geçiş)

| Kontrol | `master` (`dce81ed` — Axum + `sqlx`) | `exp/parsql-clrinf-ab` (Axum + `parsql` + `clrinf`) |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | **GEÇTİ** (0 uyarı, 0 hata) | **GEÇTİ** (0 uyarı, 0 hata) |
| `cargo test --workspace --locked --offline` | **GEÇTİ** (**24 geçti, 0 başarısız**, 3 `#[ignore]`) | **GEÇTİ** (**24 geçti, 0 başarısız**, 3 `#[ignore]`) |
| `cargo build --bins --locked --offline` | **GEÇTİ** (`jwt-validator`, `key-gate`, `vault-relay`) | **GEÇTİ** (`jwt-validator`, `key-gate`, `vault-relay`) |
| `live_scramdb_e2e` (ScramDB üzerinde 9 canlı kontrol) | **GEÇTİ — 9/9 (1,65 sn)** | **GEÇTİ — 9/9 (1,65 sn)** |
| `live_vault_relay_e2e` (ScramDB + Apache Iggy + WS + CSWSH 6 canlı kontrol) | **GEÇTİ — 6/6 (4,42 sn)** | **GEÇTİ — 6/6 (4,31 sn)** |
| `live_web_mobile_e2e` (Web + Mobile + SQLite + Iggy 5 canlı kontrol) | **GEÇTİ — 5/5 (3,66 sn)** | **GEÇTİ — 5/5 (3,65 sn)** |

> **Çevrimdışı birim testi dağılımı (her iki dalda bire bir aynı 24 test):** `backend`: 5, `crypt-app-mobile`: 1, `mobile-store`: 3, `shared-auth`: 4, `vault-core`: 7, `vault-relay`: 3, `vault-wasm`: 1.  
> **Axum 0.7 geçişinde çözülen kritik davranış farkı:** `live_vault_relay_e2e`, CSWSH testinde aynı istekte hem `Connection: close` hem `Connection: Upgrade` gönderdiğinden `WebSocketUpgrade` extractor olarak handler imzasına konulduğunda Axum Origin kontrolünden önce `400 Bad Request` döndürüyordu. Her iki dalda da `/ws` handler'ı `Request` alarak `Origin`/Cookie/Auth/DB/kapasite kontrollerini `WebSocketUpgrade::from_request_parts` öncesinde çalıştıracak şekilde düzenlenip `403 ORIGIN_FORBIDDEN` semantiği bire bir korundu. Ayrıca Axum 0.7 yönlendiricisinde `:device_id`, `:transfer_id`, `:vault_id`, `:blob_id` sözdizimi kullanıldı.

---

## 3. Üç Yönlü Kantitatif A/B Sonuçları

Ölçümler 29 takip edilen `.rs` dosyası üzerinde `git show <ref>:<file>` / `(Get-Content ...).Count` ve `Cargo.lock` `[[package]]` sayımı ile bire bir aynı yöntemle alınmıştır.

| Katman / Dosya | `backup/sqlx-baseline` (`2ce11e7`, Actix) | `master` (`dce81ed`, Axum + `sqlx`) | `exp/parsql-clrinf-ab` (Axum + `parsql` + `clrinf`) | Adil Fark (`exp` − `master`) | Adil Değişim |
|---|---:|---:|---:|---:|---:|
| `services/vault-relay/src/main.rs` | 1.285 | 1.318 | 1.046 | **-272** | -20,6% |
| `services/key-gate/src/main.rs` | 1.318 | 1.346 | 1.101 | **-245** | -18,2% |
| `services/vault-relay/src/ws.rs` | 491 | 493 | 456 | **-37** | -7,5% |
| `services/jwt-validator/src/main.rs` | 143 | 179 | 147 | **-32** | -17,9% |
| **HTTP Mikroservisleri Ara Toplam (4 dosya)** | **3.237** | **3.336** | **2.750** | **-586** | **-17,6%** |
| `crates/shared-auth/src/lib.rs` | 684 | 683 | 840 | **+157** | +23,0% |
| **Servisler + Auth Köprüsü Net** | **3.921** | **4.019** | **3.590** | **-429** | **-10,7%** |
| `crates/shared-db/src/lib.rs` | 1.130 | 1.130 | 1.273 | **+143** | +12,7% |
| `crates/mobile-store/src/lib.rs` | 1.379 | 1.379 | 1.630 | **+251** | +18,2% |
| **Veri Erişimi (`sqlx` → `parsql`) Ara Toplam** | **2.509** | **2.509** | **2.903** | **+394** | **+15,7%** |
| **Doğrudan Etkilenen 7 Dosya Toplamı** | **6.430** | **6.528** | **6.493** | **-35** | **-0,54%** |
| **Tüm Çalışma Alanı (29 `.rs` Dosyası)** | **15.181** | **15.279** | **15.244** | **-35** | **-0,23%** |
| **`Cargo.lock` Paket Sayısı** | **730** | **711** | **710** | **-1** | -0,14% |

---

## 4. Adil Karşılaştırma Bulguları: `parsql 0.6.0` + `clrinf 0.1.1` Projeye Gerçekten Ne Kattı?

### Öne Çıkan Olumlu Sonuçlar
1. **Axum Eşitliğinde Net LoC İbreleri Tersine Döndü (`+41` → `-35` satır):** Actix döneminde toplam çalışma alanı `+41` satır büyümüşken, her iki dal `axum 0.7` üzerine alınınca `exp/parsql-clrinf-ab` çalışma alanı genelinde **net `-35` LoC** (ve HTTP katmanında **`-586` LoC / -%17,6**) daha kompakt hale geldi.
2. **Mikroservis Handler ve Güvenlik Akışlarında Yüksek Okunabilirlik:** `services/key-gate/src/main.rs`, `services/vault-relay/src/main.rs`, `services/vault-relay/src/ws.rs` ve `services/jwt-validator/src/main.rs` içindeki el yazısı `error_json`/`err_json` kalıpları kalktı; doğrulamalar öncelik sırasına sahip `RulePipeline` / `BusinessRule` birimlerine (`DeviceMetadataRule`, `DeviceCryptoConsistencyRule`, `PopFieldsRule`, `TransferFieldsRule`, `TransferTtlRule`, `VaultHeaderRule`, `ChunkMetadataRule`) ayrıldı.
3. **`clrinf-adapters 0.1.1` Doğrudan Entegrasyonu:** `shared-auth` içinde `clrinf_adapters::propagate_context` ile tüm hata cevaplarına `RequestContext` başlık yayılımı (`x-correlation-id`, `x-tenant-id`, `x-actor-id`, `x-request-id`), `jwt-validator` içinde 204/401 yanıtlarında context header propagation ve `From<clrinf_adapters::AppError> for ApiError` dönüşümü eklendi.
4. **Veri Katmanında Tip Güvenliği ve Daha Hafif Bağımlılık Ağacı (`parsql 0.6.0`):** Pozisyonel `$1/$2` / `?1/?2` bağlama hataları `:named_param`, `FromRow` ve `Filterable` türetmeleriyle ortadan kaldırıldı; `Cargo.lock` paketi sayısı **710** ile en düşük seviyeye indi (`sqlx` tamamen çıkarıldı).

### Açık Sürtünmeler ve Kütüphane Eksikleri (Doğrudan Gözlenenler)
1. **`clrinf-adapters 0.1.1` Kapsam Boşlukları Nedeniyle `shared-auth` Köprüsü (`+157` LoC) Hâlâ Gerekli:**
   - `clrinf_adapters::AppError` içinde **`PayloadTooLarge` (HTTP `413`)** ve **`TooManyRequests` (HTTP `429`)** varyantları bulunmuyor (`vault-relay` boyut/kota sınırları ve `key-gate` Argon2/cihaz hız sınırları için zorunlu).
   - `clrinf_adapters::AppError` yanıt gövdesi `"message"` anahtarını kullanırken bu projenin frontend ve test kontratı `"error"` (`+ code + correlation_id + retryable`) bekliyor.
   - `clrinf_adapters::context_middleware` katmanı `x-tenant-id` header'ı taşımayan istekleri `400 Bad Request` (`CONTEXT_INVALID`) ile reddettiği için `/login`, `/health` veya tarayıcı tabanlı dış isteklere doğrudan katman olarak bağlanamadı.
2. **`parsql 0.6.0` Sorgu Struct Yükü (`+394` LoC):**
   - `SqlParams`, `UpdateParams` ve `Filterable` türetmelerinin `'static` zorunluluğu nedeniyle ödünç alınan `&'a str` yerine `String` + `.to_string()`/`.clone()` ve her varyant sorgu için ayrı struct yazımı `crates/shared-db` (`+143`) ve `crates/mobile-store` (`+251`) satır sayılarını artırdı.
   - `parsql-sqlite` senkron olduğundan async `MobileStore` içinde `Arc<Mutex<Connection>>` + `spawn_blocking` sarmalayıcısı korundu; `COUNT(*)` ve `retry_count + 1` gibi ifadeler ham SQL ile bırakıldı.
3. **Dağıtım Notu:** `parsql = "0.6.0"`, `clrinf-core = "0.1.1"` ve `clrinf-adapters = "0.1.1"` şu anda yerel Cargo registry (`registry = "local"`) üzerinde yer aldığından, `docker/Dockerfile.services` üzerinden üretim imajı alınmadan önce crates.io yayını veya vendor/local registry bağlaması gerekir.

---

## 5. Kütüphaneler İçin En Yüksek Kaldıraçlı İyileştirme Önerileri

1. **`clrinf-adapters`**: `AppError` enum'una `PayloadTooLarge` (413) ve `TooManyRequests` (429) eklenmesi, opsiyonel serileştirme profili ve `x-tenant-id` içermeyen public route'lar için esnek `context_middleware` modu eklenirse `crates/shared-auth` içindeki **+157 satırlık köprünün büyük bölümü silinebilir** ve net kazanç doğrudan **-430 ila -550 satır** bandına iner.
2. **`parsql-macros` / `parsql-sqlite`**: `<'a>` yaşam ömrü desteği ve opsiyonel `async` + `count_by` yardımcıları eklenirse veri katmanındaki **+394 satırlık struct/clone yükü** büyük oranda eritilerek workspace genelinde **~ -800 LoC** düzeyinde net sadeleşme sağlanabilir.
