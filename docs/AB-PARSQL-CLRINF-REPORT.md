# A/B Deneyi Raporu: `sqlx` vs. `parsql 0.6.0` + `clrinf-core 0.1.1`

**Tarih:** 2026-11-28  
**Baz (Kontrol) Dalı & Yedekler:** `master` (`2ce11e7`), `backup/sqlx-baseline` (`2ce11e7`), etiket `backup/pre-parsql-clrinf-ab` (`2ce11e7`)  
**Deney Dalı:** `exp/parsql-clrinf-ab`  

---

## 1. Deney Kapsamı ve Değişmezlik Kuralları

Bu çalışma, `crypt-app-rs` projesinin hiçbir özelliğine, HTTP endpoint'ine, JSON wire kontratına, kriptografik invariant'ına (Matryoshka AEAD, Ed25519 PoP, TOFU bootstrap, `DeviceTrustCert`, SQLite AAD wrap) veya Faz 6 güvenlik sertleştirmesine dokunmadan; yalnızca:

1. Veri erişim katmanının (`crates/shared-db`, `crates/mobile-store`) `sqlx` yerine yerel Cargo registry'deki **`parsql = "0.6.0"`** (`scramdb-pool`, `deadpool-postgres`, `sqlite`) üzerine geçirilmesi,
2. HTTP mikroservislerinin (`services/jwt-validator`, `services/key-gate`, `services/vault-relay`) ve `crates/shared-auth` köprüsünün hata zarflama ve iş kuralı doğrulama katmanlarının yerel registry'deki **`clrinf-core = "0.1.1"`** (`ErrorEnvelope`, `RequestContext`, `RulePipeline`, `BusinessRule`) + `clrinf.rules.toml` üzerine taşınması

durumunda kod tabanının, bağımlılıkların ve geliştirici deneyiminin nasıl değiştiğini nesnel olarak ölçmek için yapılmıştır.

---

## 2. Kantitatif A/B Sonuçları (`backup/sqlx-baseline` vs. `exp/parsql-clrinf-ab`)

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
- Yeni kural dosyası eklendi: `clrinf.rules.toml` (`vault-core-no-infra`, `services-no-direct-sql`, `[events.services]`).
- `clrinf` CLI ikilisi sistem `PATH` içinde kurulu olmadığı için statik CLI kural taraması çalıştırılamadı; kütüphane (`clrinf-core 0.1.1`) doğrudan derleme ve çalışma zamanında kullanıldı.

---

## 3. Nesnel Mühendislik Analizi

### A. Neden Servis Katmanı `-%18,4` (`-505` LoC) Küçüldü?
- `key-gate`, `vault-relay` ve `jwt-validator` içerisindeki tekrarlayan `error_json(StatusCode::..., code, msg)` / `err_json(...)` ve manuel `match` dalları **`ApiResult<HttpResponse>` + `?` operatörü** ile ortadan kaldırıldı.
- `clrinf_core::ErrorEnvelope` ve `RequestContext`, her hata cevabına `correlation_id` ve `retryable` metadata'sı kazandırırken mevcut `error` ve `code` wire JSON alanlarını bozmadı.
- Doğrulama blokları `clrinf_core::rules::{BusinessRule, RulePipeline, RuleResult}` pipeline'ları (`DeviceMetadataRule`, `DeviceCryptoConsistencyRule`, `PopFieldsRule`, `TransferFieldsRule`, `TransferTtlRule`, `VaultHeaderRule`, `ChunkMetadataRule`) altına taşındı.
- **Not:** `clrinf-adapters 0.1.1` yalnızca `axum` 0.7 desteğine sahip olup `actix-web` adaptörü içermediği için `crates/shared-auth/src/lib.rs` içerisine `+152` satırlık tek seferlik `ApiError` / `ResponseError` köprüsü yazıldı. `clrinf-adapters` doğrudan `actix` desteği sunsaydı, servis + auth kazancı net **`-505` LoC** seviyesine ulaşacaktı.

### B. Neden `parsql 0.6.0` Katmanı `+%15,7` (`+394` LoC) Büyüdü?
**Kazanımlar (Tip Güvenliği ve Mimari):**
- Pozisyonel `$1, $2` / `?1, ?2` `.bind(...)` sıralama hataları ve elle yazılan `row.try_get(...)` eşlemeleri **`FromRow`**, **`Insertable`**, **`Queryable`**, **`Updateable`**, **`Deletable`** ve derleme zamanı **`:named_param`** tokenizer'ı ile tamamen elimine edildi.
- ScramDB bağlantı yapılandırması `parsql::scramdb::{ScramDbConfig, create_pool}` ile yerel hale geldi.
- Dinamik liste filtreleri (`VaultListFilter`, `LocalVaultFilter`) `Filterable` türetmesi ile bildirimsel oldu; toplu cihaz kaydı `tx.insert_many` kullandı.

**LoC Artışının Somut Nedenleri (Doğrudan Gözlenen Kütüphane Sürtünmeleri):**
1. **Sorgu Başına Ayrı Struct Gereksinimi:** Her farklı `WHERE` projeksiyonu veya kısmi `UPDATE`/`DELETE` için ayrı Rust struct (`#[derive(Queryable/Updateable/Deletable, SqlParams)]`) tanımlamak gerekti; `sqlx` satır içi `.bind()` çağrılarına kıyasla DAO dosyalarında yapı bildirim yükü oluşturdu.
2. **`'static` Yaşam Ömrü Zorunluluğu:** `parsql-macros` içindeki `SqlParams`, `UpdateParams` ve `Filterable` makroları `'static` sınırı dayattığı için `&'a str` ödünç alan hafif sorgu struct'ları kullanılamadı; struct alanları `String` yapılmak ve çağrı noktalarında `.to_string()`/`.clone()` eklemek zorunda kalındı.
3. **Senkron `parsql-sqlite` vs. Asenkron `MobileStore`:** `parsql-sqlite` senkron `rusqlite::Connection` kullandığından asenkron `MobileStore` içinde `Arc<Mutex<Connection>>` + `tokio::task::spawn_blocking` (`run_db`) köprüsü gerekti.
4. **Karma İfade ve Toplam Sorguları:** `COUNT(*)` sayımları ve `MAX(local_chunks.synced, excluded.synced)` / `retry_count = retry_count + 1` gibi SQL ifadeleri ham sorgu katmanında (`SqliteToSql` / `PgToSql` dilimleri) bırakıldı.
5. **Prelude Çakışması ve `CrudOps` Dışa Aktarımı:** `parsql::scramdb::prelude::*` ve `parsql::sqlite::prelude::*` içindeki `pub type Result<T>` tanımı `std::result::Result<T, E>` tipini gölgeledi (`use std::result::Result;` ile aşıldı). Ayrıca `scramdb-pool` özelliği `Pool` tipini dışa aktarsa da `Pool`'un `CrudOps` trait'ini (`parsql_deadpool_postgres::traits::CrudOps`) prelude içine dahil etmediği için `shared-db/Cargo.toml` içine ek `"deadpool-postgres"` özelliği eklendi.

---

## 4. `parsql` ve `clrinf` İçin Somut İyileştirme Önerileri

Bu iki kütüphanede aşağıdaki iyileştirmeler yapılırsa, bu büyüklükteki bir projede net **-500 ile -900 satır** arası küçülme ve sıfır adaptör kodu elde edilebilir:

1. **`parsql-macros`:** `SqlParams`, `UpdateParams` ve `Filterable` makrolarının `<'a>` yaşam ömürlerini desteklemesi (`&'a str` alanlarla sıfır kopyalama).
2. **`parsql-scramdb`:** `pool` özelliği aktifken `parsql::scramdb::prelude` içinde `parsql_deadpool_postgres::traits::CrudOps`'un doğrudan dışa aktarılması ve `Result` tip takma adının `ParsqlResult` olarak adlandırılıp `std::result::Result` gölgelemesinin önlenmesi.
3. **`parsql-sqlite` / `parsql-core`:** `count_by`, `#[update_expr("col = col + 1")]` yardımcıları ile isteğe bağlı `async` (`tokio` sarmalayıcılı) SQLite adaptörü sunulması.
4. **`clrinf-adapters`:** `axum` yanında `actix` özelliğinin eklenmesi; böylece `shared-auth` içinde yazılan 152 satırlık `ApiError` / `ResponseError` adaptörünün uygulamadan tamamen kaldırılması.

---

## 5. Doğrulama Matrisi

| Kontrol | Durum | Gözlenen Sonuç |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | **GEÇTİ** | 0 uyarı, 0 hata |
| `cargo test --workspace --locked --offline` | **GEÇTİ** | **24 geçti, 0 başarısız** (`backend`: 5, `crypt-app-mobile`: 1, `mobile-store`: 3, `shared-auth`: 4, `vault-core`: 7, `vault-relay`: 3, `vault-wasm`: 1); 3 `#[ignore]` canlı E2E testi |
| `cargo build --bins --locked --offline` | **GEÇTİ** | `key-gate`, `jwt-validator`, `vault-relay`, `crypt-app-mobile` temiz derlendi |
| Canlı E2E (`live_scramdb_e2e`, `live_vault_relay_e2e`, `live_web_mobile_e2e`) | **ÇALIŞTIRILMADI** | Docker Desktop daemon'ı çalışmadığı (`npipe:////./pipe/dockerDesktopLinuxEngine` yok, aktif `*docker*` süreci yok) için atlandı |

Docker Desktop başlatıldıktan sonra canlı E2E doğrulamasını çalıştırmak için:

```powershell
docker compose up -d scramdb iggy
cargo test -p key-gate --test live_scramdb_e2e -- --ignored --nocapture
cargo test -p vault-relay --test live_vault_relay_e2e -- --ignored --nocapture
cargo test -p mobile-store --test live_web_mobile_e2e -- --ignored --nocapture
```
