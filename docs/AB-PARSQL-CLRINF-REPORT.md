# Adil ve Güncel A/B Raporu: `sqlx` (`master`) vs. `parsql 0.6.3` + `clrinf 0.2.0` / `clrinf-parsql 0.2.0` (`exp/parsql-clrinf-ab`)

**Tarih:** 2026-11-29  
**Tarihsel Baz (Actix + `sqlx`):** `backup/sqlx-baseline` (`2ce11e7`), etiket `backup/pre-parsql-clrinf-ab` (`2ce11e7`)  
**Adil Kontrol Dalı (Axum 0.7 + `sqlx`):** `master` (`dce81ed`)  
**Deney Dalı (Axum 0.8 + `parsql 0.6.3` + `clrinf 0.2.0` / `clrinf-parsql 0.2.0`):** `exp/parsql-clrinf-ab` *(çalışma ağacı; tüm çevrimdışı + derleme zamanı şema v2 + DDL/drift + canlı Docker E2E testleri geçti)*  

---

## 1. Yedi Aşamalı Deney Evrimi

Projenin hiçbir iş kuralına, kriptografik invariant'ına, HTTP statü/hata kontratına veya WebSocket/CSWSH güvenlik sınırına dokunulmadan yedi aşamada ulaşılan net kod boyutu, bağımlılık disiplini ve mimari kalite evrimi:

1. **Aşama 1 (`actix-web`, ilk `parsql 0.6.0` + `clrinf-core 0.1.1` — `21e1159`):** `clrinf-adapters` yalnızca `axum 0.7` hedeflediği için devreye giremedi; çalışma alanı **`+41 LoC`** büyüdü (`15.181 → 15.222`).
2. **Aşama 2 (`axum 0.7` eşitlemesi, ilk `parsql 0.6.0` + `clrinf-adapters 0.1.1` — `61dec04`):** Her iki dal `axum 0.7`'ye alındı; çalışma alanı net **`-35 LoC`**'a döndü (`15.279 → 15.244`).
3. **Aşama 3 (`parsql 0.6.0` içi `Filterable` / `select_all` optimizasyonu — `89f529e`):** Ek optimizasyonla net kazanç **`-170 LoC`**'a çıktı (`15.279 → 15.109`), ancak `Filterable` nedeniyle `SELECT *` ve önbelleksiz dinamik SQL ödünleşimi taşındı.
4. **Aşama 4 (Revize `parsql 0.6.0` + ilk `clrinf 0.1.3`):** `sql_query!`/`sql_exec!`, `<'a>` ömürleri, `#[column(json / try_from / parse / into)]`, `do_update_expr`, `AsyncSqlitePool`, `PoolCrudOps`, `AppError::custom`, `context_middleware_with` ve `RulePipeline::check` ile net kazanç **`-938 LoC` (`-6,14%`)** düzeyine çıktı (`15.279 → 14.341`).
5. **Aşama 5 (`parsql 0.6.1` + Revize `clrinf 0.1.3` + `clrinf-parsql 0.1.3`):** `:cols(Entity)`, `fetch_scalar_opt`, `#[column(bool_int)]`, `SqlitePragmas::hardened()`, `PARSQL_SCHEMA_CHECK=snapshot`, `ErrorFieldWithContext`, `AppError::*_code`, UTF-8 güvenli `extract_bearer_or_cookie`, `OriginAllowlist` middleware, `health_router` + `ScramDbProbe` ve `ParsqlResultExt` ile net kazanç **`-1.133 LoC` (`-7,42%`)** (`15.279 → 14.146`) seviyesine ulaştı.
6. **Aşama 6 (`parsql 0.6.2` + `clrinf 0.1.4` + `clrinf-parsql 0.1.4`):** Tip çıkarımlı `fetch_scalar`/`fetch_scalar_opt`, `Filterable #[select_columns]`, `sql_query!(owned ...)`, `AsyncMigrationRunner::add_sql`, `--from-migrations` offline DDL snapshot, `ParsqlErrorExt::into_app_error_builder`, `ReplaySchema::unscoped`, `AppError::{payload_too_large_code, too_many_requests_code, internal_code}` ve [clrinf.rules.toml](file:///c:/Users/dsi/source/repos/crypt-app-rs/clrinf.rules.toml) ile net boyut **`13.938 LoC`** (`-1.341 LoC` / `-8,78%`) düzeyine indi (`Cargo.lock` `713` paket).
7. **Aşama 7 (`parsql 0.6.3` + `clrinf 0.2.0` / `clrinf-parsql 0.2.0` + `axum 0.8.9` — güncel durum):**
   - **`parsql 0.6.3`:**
     - `#[derive(SqlEnum)]` + `#[column(sql_enum)]` ile `DeviceStatus`, `SyncState` ve `OutboxKind` elle yazılan `as_str`/`parse` fonksiyonları kaldırıldı; `OutboxOpRecord.kind` ve `UpsertLocalVault.sync_state` doğrudan enum taşıdı.
     - `#[version]` + `update_optimistic` (`UpdateEncryptedVault<'a>`) ve tek RTT atomik `UPDATE ... RETURNING` (`consume_challenge`, `soft_delete_encrypted_vault`) devreye alındı.
     - `AsyncMigrationRunner::run_sqlite_pool` (`migrations-sqlite-async`) ile [crates/mobile-store/src/lib.rs](file:///c:/Users/dsi/source/repos/crypt-app-rs/crates/mobile-store/src/lib.rs) şeması da versiyonlu migration takibine geçirildi.
     - `parsql-migrations 0.6.3` feature-gate düzeltmesi ile `migrations-postgres` gereksinimi (ve `sha2` / `postgres 0.19` bağımlılığı) kaldırıldı; `PARSQL_SCHEMA_CHECK=snapshot` v2 (`ORDER BY`, `RETURNING`, tip/nullability doğrulaması) tam geçti (`ListOutboxQuery` `#[derive(Queryable)]` ile).
   - **`clrinf 0.2.0` / `clrinf-parsql 0.2.0` + `axum 0.8.9`:**
     - `clrinf-adapters/jwt-ed25519-rust-crypto` (`PureEd25519TokenService<Claims>`) kullanılarak `jsonwebtoken 12` (ve dolaylı `rsa`, `p256`, `p384`, `ecdsa`, `hmac` vb. bağımlılıkları) tamamen kaldırıldı (`Cargo.lock` **`713 → 694`** pakete düştü).
     - `key-gate` ve `vault-relay` servislerinde tüm oturum doğrulaması `TypedAuthConfig::with_session_validator` (`KeyGateSessionValidator`, `VaultDeviceSessionValidator`) + fail-closed `VerifiedSession<Claims>` extractor'ına taşındı; handler başına elle `ensure_active_session`/`require_trusted_device` çağırma unutma riski **derleme zamanında kapatıldı**.
     - `ConcurrencyGuard`, `SessionCookieBuilder`, `with_no_store`, `ServiceBuilder` + `graceful_shutdown_signal`, Axum `0.8` `{param}` rotaları ve `ReplayResultExt` (kayıpsız SQLSTATE + `retryable` köprüsü) entegre edildi.

---

## 2. Doğrulama Matrisi

| Kontrol | `master` (`dce81ed` — Axum 0.7 + `sqlx`) | `exp/parsql-clrinf-ab` (Aşama 7 — `parsql 0.6.3` + `clrinf 0.2.0` + Axum 0.8) |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | **GEÇTİ** (0 uyarı, 0 hata) | **GEÇTİ** (0 uyarı, 0 hata — `3.49s`) |
| `cargo test --workspace --locked --offline` | **GEÇTİ** (**24 geçti, 0 başarısız**, 3 `#[ignore]`) | **GEÇTİ** (**24 geçti, 0 başarısız**, 3 `#[ignore]`) |
| `cargo build --bins --locked --offline` | **GEÇTİ** (`jwt-validator`, `key-gate`, `vault-relay`) | **GEÇTİ** (`jwt-validator`, `key-gate`, `vault-relay`, `crypt-app-mobile`) |
| `PARSQL_SCHEMA_CHECK=snapshot cargo check --workspace --locked --offline` | *(geçerli değil — `sqlx` makrosu)* | **GEÇTİ** (`v2` kontrolü: `shared-db` 9 tablo + `mobile-store` 6 tablo — `10.94s`) |
| `parsql schema check --from-migrations ...` (ScramDB + SQLite) | *(geçerli değil)* | **GEÇTİ** (9 + 6 tablo snapshot ile bire bir eşleşti) |
| `parsql migrate lint --strict --dir ... --dialect scramdb/sqlite` | *(geçerli değil)* | **GEÇTİ** (`0` hata, `0` uyarı; yalnızca info `DDL008`: down SQL yok) |
| `live_scramdb_e2e` (ScramDB + `AsyncMigrationRunner` + TOFU + PoP — 9 kontrol) | **GEÇTİ — 9/9 (1,65 sn)** | **GEÇTİ — 9/9 (1,63 sn)** |
| `live_vault_relay_e2e` (ScramDB + Apache Iggy + WS + CSWSH — 6 kontrol) | **GEÇTİ — 6/6 (4,42 sn)** | **GEÇTİ — 6/6 (4,07 sn)** |
| `live_web_mobile_e2e` (Web + Mobile + SQLite + Iggy — 5 kontrol) | **GEÇTİ — 5/5 (3,66 sn)** | **GEÇTİ — 5/5 (3,22 sn)** |

> **Canlı `/health` örnek çıktısı (`clrinf_adapters::health::health_router` + `clrinf_parsql::ScramDbProbe`):**  
> `{"status":"healthy","checks":[{"name":"scramdb","state":"healthy","latency_ms":2}]}`

---

## 3. Üç Yönlü Kantitatif A/B Sonuçları (Aşama 7 — `parsql 0.6.3` + `clrinf 0.2.0` + Axum 0.8)

Ölçümler 29 takip edilen `.rs` dosyası üzerinde satır sayımı ve `Cargo.lock` `[[package]]` sayımı ile bire bir aynı yöntemle alınmıştır. *(Declarative SQL migration ve snapshot meta verileri — [crates/shared-db/migrations/001_initial_schema.sql](file:///c:/Users/dsi/source/repos/crypt-app-rs/crates/shared-db/migrations/001_initial_schema.sql), [crates/mobile-store/migrations/001_initial_schema.sql](file:///c:/Users/dsi/source/repos/crypt-app-rs/crates/mobile-store/migrations/001_initial_schema.sql), [crates/shared-db/parsql-schema.json](file:///c:/Users/dsi/source/repos/crypt-app-rs/crates/shared-db/parsql-schema.json), [crates/mobile-store/parsql-schema.json](file:///c:/Users/dsi/source/repos/crypt-app-rs/crates/mobile-store/parsql-schema.json) ve [clrinf.rules.toml](file:///c:/Users/dsi/source/repos/crypt-app-rs/clrinf.rules.toml) — `.rs` kod tabanı dışında tutulur.)*

| Katman / Dosya | `backup/sqlx-baseline` (`2ce11e7`, Actix) | `master` (`dce81ed`, Axum 0.7 + `sqlx`) | `exp/parsql-clrinf-ab` (Aşama 7, Axum 0.8) | Adil Fark (`exp − master`) | Adil Değişim |
|---|---:|---:|---:|---:|---:|
| `services/vault-relay/src/main.rs` | 1.285 | 1.318 | 978 | **-340** | -25,8% |
| `services/key-gate/src/main.rs` | 1.318 | 1.346 | 1.001 | **-345** | -25,6% |
| `services/vault-relay/src/ws.rs` | 491 | 493 | 418 | **-75** | -15,2% |
| `services/jwt-validator/src/main.rs` | 143 | 179 | 125 | **-54** | -30,2% |
| **HTTP Mikroservisleri Ara Toplam (4 dosya)** | **3.237** | **3.336** | **2.522** | **-814** | **-24,4%** |
| `crates/shared-auth/src/lib.rs` | 684 | 683 | 691 | **+8** | +1,2% |
| **Servisler + Auth Köprüsü Net** | **3.921** | **4.019** | **3.213** | **-806** | **-20,1%** |
| `crates/shared-db/src/lib.rs` | 1.130 | 1.130 | 799 | **-331** | -29,3% |
| `crates/mobile-store/src/lib.rs` | 1.379 | 1.379 | 1.185 | **-194** | -14,1% |
| **Veri Erişimi (`sqlx` → `parsql` + `clrinf-parsql`) Ara Toplam** | **2.509** | **2.509** | **1.984** | **-525** | **-20,9%** |
| **Doğrudan Etkilenen 7 Dosya Toplamı** | **6.430** | **6.528** | **5.197** | **-1.331** | **-20,4%** |
| **Tüm Çalışma Alanı (29 `.rs` Dosyası)** | **15.181** | **15.279** | **13.948** | **-1.331** | **-8,71%** |
| **`Cargo.lock` Paket Sayısı** | **730** | **711** | **694** | **-17** | -2,39% |

- **Tarihsel Actix + `sqlx` bazına göre net fark (`exp` − `backup/sqlx-baseline`):** **`-1.233 LoC` (`-8,12%`)** ve **`-36` `Cargo.lock` paketi** (`730 → 694`).
- **Aşama 6 → Aşama 7 değişiminin yorumu:** Veri erişim katmanı **`-56 LoC`** daha küçülerek (`2.040 → 1.984`) `sqlx` bazına göre **`-%20,9`** tasarrufa ulaştı; `Cargo.lock` ise `jsonwebtoken` + `migrations-postgres` çıkışıyla **`713 → 694`** (`-19` paket) düştü. Buna karşın güvenlik/yaşam döngüsü katmanında fail-closed `SessionValidator<Claims>`, `TypedTokenService<Claims>` ve `ClaimsContext` uyarlamaları bilinçli olarak **`+66 LoC`** eklediği için toplam dosya boyutu `13.938 → 13.948` (`+10 LoC`) ile dengelendi; yani **%8,7'lik toplam satır kazancı korunurken derleme zamanı oturum güvenliği ve bağımlılık diyeti belirgin biçimde güçlendirildi**.

---

## 4. Dürüst Teknik Değerlendirme ve Gözlenen Kısıtlar

1. **Axum Sürüm Farkı (`exp` `0.8.9` vs. `master` `0.7.9`):** `clrinf-adapters 0.2.0` ile hizalanmak için `exp/parsql-clrinf-ab` dalı `axum 0.8.9` (`/{param}`, native `async fn from_request_parts`, `Bytes`/`Utf8Bytes` WS mesajları) üzerine taşındı; kontrol dalı `master` (`dce81ed`) `axum 0.7` üzerinde bırakılmıştır.
2. **Saf Rust Ed25519 JWT ve Çift `ed25519-dalek` Sürümü:** `clrinf-adapters/jwt-ed25519-rust-crypto` ile `jsonwebtoken 12` ve dolaylı RSA/ECDSA kripto ağacı kaldırıldı (`-19` crate); ancak `clrinf-adapters 0.2.0` şu an `ed25519-dalek 2.2`, `vault-core`/`shared-auth` ise `ed25519-dalek 3.0` kullandığı için `Cargo.lock`'ta bu iki sürüm yan yana yer alır (`ring` hâlâ `0` — yalnızca `rustls` normal zinciri kendi içinde taşır).
3. **`parsql-migrations 0.6.3` ve `AsyncMigrationRunner::run_sqlite_pool`:** [crates/shared-db/Cargo.toml](file:///c:/Users/dsi/source/repos/crypt-app-rs/crates/shared-db/Cargo.toml) içinden `migrations-postgres` kaldırıldı; hem ScramDB ([crates/shared-db/src/lib.rs](file:///c:/Users/dsi/source/repos/crypt-app-rs/crates/shared-db/src/lib.rs)) hem SQLite ([crates/mobile-store/src/lib.rs](file:///c:/Users/dsi/source/repos/crypt-app-rs/crates/mobile-store/src/lib.rs)) artık aynı versiyonlu `AsyncMigrationRunner` motorunu kullanmaktadır.
4. **Yukarı Akış Bulgu — SQLite Örtük `rowid` Sütunu (`parsql-macros 0.6.3`):** `PARSQL_SCHEMA_CHECK=snapshot` v2 kontrolü satır içi `sql_query!` içindeki `ORDER BY created_at ASC, rowid ASC` ifadesini, `rowid` `pending_outbox` snapshot tablosunda açık sütun olarak yer almadığı için reddetti. Aynı saniyede sıraya alınan outbox kalemlerinde FIFO sırasını korumak adına [crates/mobile-store/src/lib.rs](file:///c:/Users/dsi/source/repos/crypt-app-rs/crates/mobile-store/src/lib.rs) içinde `#[derive(Queryable, SqlParams)] struct ListOutboxQuery` kullanıldı; böylece hem `rowid` sıralaması hem tam snapshot doğrulaması korundu.
5. **Çoklu Veritabanı ve [clrinf.rules.toml](file:///c:/Users/dsi/source/repos/crypt-app-rs/clrinf.rules.toml):** Proje kökü tek `[parsql]` bloğuna sahip olduğu ve hem ScramDB (`crates/shared-db`) hem SQLite (`crates/mobile-store`) barındırdığı için `clrinf.rules.toml` içinde `dialect = "scramdb"` + her iki `schema_snapshots` tanımlandı; tek komutlu lint/drift kapısı iki ayrı veritabanı dizinine sahip monorepolar desteklenene kadar `parsql migrate lint --strict --dir ...` ve `parsql schema check --from-migrations ...` ayrı ayrı doğrulandı.
6. **Deterministik Mobil Replay Testi:** `mobile-store::record_seen_transfer` çağrıcıdan gelen açık `now: i64` parametresine dayandığı için (`tx.exec`) deterministik SQL korundu.
