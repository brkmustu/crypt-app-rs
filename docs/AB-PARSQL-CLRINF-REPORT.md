# A/B Deneyi Raporu: `sqlx` vs. `parsql 0.6.0` + `clrinf-core 0.1.1`

**Tarih:** 2026-11-28  
**Baz (Kontrol) Dalı & Yedekler:** `master` (`2ce11e7`), `backup/sqlx-baseline` (`2ce11e7`), etiket `backup/pre-parsql-clrinf-ab` (`2ce11e7`)  
**Deney Dalı:** `exp/parsql-clrinf-ab`  

---

## 1. Deney Kapsamı ve Değişmezlik Kuralları

Bu çalışma, `crypt-app-rs` projesinin hiçbir özelliğine, HTTP endpoint'ine, JSON wire kontratına, kriptografik invariant'ına (Matryoshka AEAD, Ed25519 PoP, TOFU bootstrap, `DeviceTrustCert`, SQLite AAD wrap) veya Faz 6 güvenlik sertleştirmesine dokunmadan; yalnızca:

1. Veri erişim katmanının (`crates/shared-db`, `crates/mobile-store`) `sqlx` yerine yerel Cargo registry'deki **`parsql = "0.6.0"`** (`scramdb-pool`, `deadpool-postgres`, `sqlite`) üzerine geçirilmesi,
2. HTTP mikroservislerinin (`services/jwt-validator`, `services/key-gate`, `services/vault-relay`) ve `crates/shared-auth` köprüsünün hata zarflama ve iş kuralı doğrulama katmanlarının yerel registry'deki **`clrinf-core = "0.1.1"`** (`ErrorEnvelope`, `RequestContext`, `RulePipeline`, `BusinessRule`) + `clrinf.rules.toml` üzerine taşınması

durumunda kod tabanının, bağımlılıkların, çalışma zamanı kararlılığının ve geliştirici deneyiminin nasıl değiştiğini nesnel olarak ölçmek için yapılmıştır.

---

## 2. Doğrulama Matrisi (Çevrimdışı + Canlı Docker E2E Tam Geçiş)

| Kontrol | Durum | Gözlenen Sonuç |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | **GEÇTİ** | 0 uyarı, 0 hata |
| `cargo test --workspace --locked --offline` | **GEÇTİ** | **24 geçti, 0 başarısız** (`backend`: 5, `crypt-app-mobile`: 1, `mobile-store`: 3, `shared-auth`: 4, `vault-core`: 7, `vault-relay`: 3, `vault-wasm`: 1) |
| `cargo build --bins --locked --offline` | **GEÇTİ** | `key-gate`, `jwt-validator`, `vault-relay`, `crypt-app-mobile` temiz derlendi |
| `cargo test -p key-gate --test live_scramdb_e2e -- --ignored` | **GEÇTİ** | **9/9 canlı kontrol geçti (1,58 sn)** — ScramDB (`scramdb/scramdb:latest`) üzerinde TOFU, Ed25519 PoP, tek kullanımlık challenge replay koruması, `DeviceTrustCert`, `jwt-validator` 204/401, JTI iptali |
| `cargo test -p vault-relay --test live_vault_relay_e2e -- --ignored` | **GEÇTİ** | **6/6 canlı kontrol geçti (6,86 sn)** — ScramDB + Apache Iggy (`apache/iggy:latest`) + CSWSH 403 doğrulaması + 2 seviyeli Matryoshka vault + parçalı dosya senkronizasyonu + `PushOnce` WS → `DeliveryAck` imha + cihaz iptali |
| `cargo test -p mobile-store --test live_web_mobile_e2e -- --ignored` | **GEÇTİ** | **5/5 canlı kontrol geçti (3,49 sn)** — QR/SAS eşleşme + native Bearer WS + `parsql-sqlite` çevrimdışı outbox → ScramDB senkronizasyonu + Recovery Key açma + SQLite replay guard |

> **Önemli çalışma zamanı gözlemi:** İlk canlı denemede izole ScramDB konteyneri sıfırlandıktan hemen sonra `key-gate` ve `jwt-validator` eşzamanlı başlatıldığında geçici `Database error: database error: db error` hatası gözlendi; konteyner sağlık beklemesi (`2 sn` yerleşme payı) + sıralı servis başlatması ile 3 E2E testinin tamamı sıfır hatayla geçti. Ek olarak Windows'ta çalışan ikili dosyalar üzerinde `cargo test` yeniden bağlama kilidine takılmamak için servis ikililerinin geçici kopyadan çalıştırılması gerekir.

---

## 3. Kantitatif A/B Sonuçları (`backup/sqlx-baseline` vs. `exp/parsql-clrinf-ab`)

Tüm satır ölçümleri PowerShell `(Get-Content ...).Count` ile 29 takip edilen `.rs` dosyası üzerinde bire bir aynı metodolojiyle alınmıştır.

| Katman / Dosya | `sqlx` Baz (LoC) | `parsql + clrinf-core` (LoC) | Fark (LoC) | Değişim |
|---|---:|---:|---:|---:|
| `services/vault-relay/src/main.rs` | 1.285 | 1.031 | **-254** | -19,8% |
| `services/key-gate/src/main.rs` | 1.318 | 1.081 | **-237** | -18,0% |
| `services/jwt-validator/src/main.rs` | 143 | 129 | **-14** | -9,8% |
| **HTTP Mikroservisleri Ara Toplam** | **2.746** | **2.241** | **-505** | **-18,4%** |
| `crates/shared-auth/src/lib.rs` | 684 | 836 | **+152** | +22,2% |
| **Servisler + Auth Köprüsü Net** | **3.430** | **3.077** | **-353** | **-10,3%** |
| `crates/shared-db/src/lib.rs` | 1.130 | 1.273 | **+143** | +12,7% |
| `crates/mobile-store/src/lib.rs` | 1.379 | 1.630 | **+251** | +18,2% |
| **Veri Erişimi (`sqlx` → `parsql`) Ara Toplam** | **2.509** | **2.903** | **+394** | **+15,7%** |
| **Doğrudan Refaktör Edilen 6 Dosya Toplamı** | **5.939** | **5.980** | **+41** | **+0,7%** |
| **Tüm Çalışma Alanı (29 `.rs` Dosyası)** | **15.181** | **15.222** | **+41** | **+0,27%** |

### Bağımlılık ve Yapılandırma Deltası
- `Cargo.lock` toplam paket sayısı: **`730` → `728`** (**`-2` paket**), `sqlx` bağımlılık ağacı tamamen kaldırıldı.
- Yeni mimari sınır dosyası: `clrinf.rules.toml` (`vault-core-no-infra`, `services-no-direct-sql`, `[events.services]`).
- `clrinf` CLI ikilisi sistem `PATH` içinde kurulu olmadığı için statik CLI kural taraması çalıştırılamadı; kütüphane (`clrinf-core 0.1.1`) doğrudan derleme ve çalışma zamanında doğrulandı.

---

## 4. Gerçekten `parsql` ve `clrinf` Bu Projeye Ne Kattı?

### Somut Katkılar (Değer Üreten Taraflar)
1. **Canlı Doğrulanmış Tam Fonksiyonel Parite:** İki kütüphane de gerçek `scramdb/scramdb:latest` + `apache/iggy:latest` + SQLite üzerinde tüm auth, PoP, `DeviceTrustCert`, Matryoshka şifreleme/senkronizasyon, WebSocket CSWSH ve offline outbox akışlarını eksiksiz çalıştırdı (24 birim + 20 canlı E2E senaryosu).
2. **HTTP Mikroservislerinde Temizlik ve Gözlemlenebilirlik (`clrinf-core`):**
   - `vault-relay`, `key-gate` ve `jwt-validator` dosyalarından **505 satır (-%18,4)** tekrarlayan `error_json`/`err_json` ve `match` kalabalığı silindi; handler gövdeleri `ApiResult<HttpResponse>` + `?` ile okunaklı hale geldi.
   - Tüm hata cevaplarına mevcut `{ "error", "code" }` wire kontratını bozmadan otomatik `correlation_id` ve `retryable` alanları (`ErrorEnvelope` + `RequestContext`) eklendi.
   - Doğrulamalar önceliklendirilmiş, test edilebilir `RulePipeline` / `BusinessRule` birimlerine ayrıldı.
3. **Veri Katmanında Derleme Zamanı Güvenliği ve Daha Hafif Bağımlılık Ağacı (`parsql 0.6.0`):**
   - Pozisyonel `$1/$2` / `?1/?2` `.bind(...)` sırası kaymaları ve el ile yazılan `row.try_get(...)` eşlemeleri `:named_param` tokenizer'ı, `FromRow` ve `Filterable` (`VaultListFilter`, `LocalVaultFilter`) ile elimine edildi.
   - ScramDB bağlantı kurulumu `ScramDbConfig::from_url` ile yerelleşti ve ağır `sqlx` ağacı çıkarılarak `Cargo.lock` **730 → 728** pakete indi.

### Açık Sürtünmeler ve Maliyetler (Neden Toplam LoC `+41` Oldu?)
1. **`clrinf-adapters 0.1.1` Yalnızca `axum` 0.7 Destekliyor:** Bu proje `actix-web` kullandığı için `shared-auth` içinde `+152` satırlık `ApiError` köprüsü yazıldı. Kütüphane `actix` desteği sunsaydı servisler + auth net kazancı **-505 satır** olacaktı.
2. **`parsql` Sorgu Struct Yükü ve `'static` Kısıtı (`+394` LoC):**
   - Her farklı `WHERE` sorgusu / kısmi güncelleme için ayrı struct tanımlanması ve `SqlParams`/`UpdateParams`/`Filterable` türetmelerinin `'static` zorunluluğu nedeniyle `&'a str` yerine `String` + `.to_string()`/`.clone()` kullanılması DAO dosyalarını uzattı.
   - `parsql-sqlite` senkron olduğu için async `MobileStore` katmanında `Arc<Mutex<Connection>>` + `tokio::task::spawn_blocking` köprüsü gerekti; `COUNT(*)` ve `retry_count + 1` / `MAX(...)` gibi ifadeler ham SQL dilimleriyle kaldı.
   - `parsql::scramdb::prelude::*` içindeki `Result<T>` alias'ı `std::result::Result`'ı gölgeliyor (`use std::result::Result;` gerekti) ve `scramdb-pool` özelliği `Pool` üzerinde `CrudOps` trait'ini prelude ile dışa aktarmadığı için `deadpool-postgres` özelliğini de açmak gerekti.
3. **Dağıtım Notu:** `parsql 0.6.0` ve `clrinf-core 0.1.1` yalnızca yerel Cargo registry'de bulunduğundan `docker/Dockerfile.services` üzerinden imaj üretilmeden önce crates.io yayını veya Docker build içine yerel registry/vendor bağlaması yapılmalıdır.

---

## 5. Kütüphaneler İçin Kısa İyileştirme Özeti

`parsql` + `clrinf` ikilisinin bu projede yalnızca mimari/tip güvenliği değil, toplam kod boyutunda da **-500 ile -900 satır** arası net küçülme sağlaması için 4 adım yeterlidir:
1. `parsql-macros`: `SqlParams` / `UpdateParams` / `Filterable` üzerinde `<'a>` yaşam ömrü desteği.
2. `parsql-scramdb`: `pool` açıldığında `Pool` `CrudOps` trait'ini prelude ile dışa aktarmak ve `Result` gölgelemesini (`ParsqlResult`) kaldırmak.
3. `parsql-sqlite`: Opsiyonel `async` (`tokio`) sarmalayıcısı ve `count_by` / ifade güncelleme (`col = col + 1`) yardımcıları.
4. `clrinf-adapters`: `axum` yanında `actix` adaptörü ekleyerek `shared-auth` içindeki 152 satırlık köprüyü ortadan kaldırmak.
