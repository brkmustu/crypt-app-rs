# Adil ve Güncel A/B Raporu: `sqlx` (`master`) vs. `parsql 0.6.6` + `clrinf 0.2.3` / `clrinf-parsql 0.2.3` (`exp/parsql-clrinf-ab`)

**Tarih:** 2026-11-29  
**Tarihsel Baz (Actix + `sqlx`):** `backup/sqlx-baseline` (`2ce11e7`), etiket `backup/pre-parsql-clrinf-ab` (`2ce11e7`)  
**Adil Kontrol Dalı (Axum 0.7 + `sqlx`):** `master` (`dce81ed`)  
**Deney Dalı (Axum 0.8 + `parsql 0.6.6` + `clrinf 0.2.3` / `clrinf-parsql 0.2.3`):** `exp/parsql-clrinf-ab` *(çalışma ağacı; tüm çevrimdışı `clippy`, `parsql` şema v2 / lint / validate, çoklu DB `clrinf verify` `10/10` / `doctor` (`0` hata, `2` uyarı) ve `crypt-app-mobile` dahil tam workspace testleri `24/24` + `3 #[ignore]` geçti; canlı Docker E2E Aşama 7 `63de434` üzerinden devralındı)*  

---

## 1. On Aşamalı Deney Evrimi

Projenin hiçbir iş kuralına, kriptografik invariant'ına, HTTP statü/hata kontratına veya WebSocket/CSWSH güvenlik sınırına dokunulmadan on aşamada ulaşılan net kod boyutu, bağımlılık disiplini ve mimari kalite evrimi:

1. **Aşama 1 (`actix-web`, ilk `parsql 0.6.0` + `clrinf-core 0.1.1` — `21e1159`):** `clrinf-adapters` yalnızca `axum 0.7` hedeflediği için devreye giremedi; çalışma alanı **`+41 LoC`** büyüdü (`15.181 → 15.222`).
2. **Aşama 2 (`axum 0.7` eşitlemesi, ilk `parsql 0.6.0` + `clrinf-adapters 0.1.1` — `61dec04`):** Her iki dal `axum 0.7`'ye alındı; çalışma alanı net **`-35 LoC`**'a döndü (`15.279 → 15.244`).
3. **Aşama 3 (`parsql 0.6.0` içi `Filterable` / `select_all` optimizasyonu — `89f529e`):** Ek optimizasyonla net kazanç **`-170 LoC`**'a çıktı (`15.279 → 15.109`), ancak `Filterable` nedeniyle `SELECT *` ve önbelleksiz dinamik SQL ödünleşimi taşındı.
4. **Aşama 4 (Revize `parsql 0.6.0` + ilk `clrinf 0.1.3`):** `sql_query!`/`sql_exec!`, `<'a>` ömürleri, `#[column(json / try_from / parse / into)]`, `do_update_expr`, `AsyncSqlitePool`, `PoolCrudOps`, `AppError::custom`, `context_middleware_with` ve `RulePipeline::check` ile net kazanç **`-938 LoC` (`-6,14%`)** düzeyine çıktı (`15.279 → 14.341`).
5. **Aşama 5 (`parsql 0.6.1` + Revize `clrinf 0.1.3` + `clrinf-parsql 0.1.3`):** `:cols(Entity)`, `fetch_scalar_opt`, `#[column(bool_int)]`, `SqlitePragmas::hardened()`, `PARSQL_SCHEMA_CHECK=snapshot`, `ErrorFieldWithContext`, `AppError::*_code`, UTF-8 güvenli `extract_bearer_or_cookie`, `OriginAllowlist` middleware, `health_router` + `ScramDbProbe` ve `ParsqlResultExt` ile net kazanç **`-1.133 LoC` (`-7,42%`)** (`15.279 → 14.146`) seviyesine ulaştı.
6. **Aşama 6 (`parsql 0.6.2` + `clrinf 0.1.4` + `clrinf-parsql 0.1.4`):** Tip çıkarımlı `fetch_scalar`/`fetch_scalar_opt`, `Filterable #[select_columns]`, `sql_query!(owned ...)`, `AsyncMigrationRunner::add_sql`, `--from-migrations` offline DDL snapshot, `ParsqlErrorExt::into_app_error_builder`, `ReplaySchema::unscoped`, `AppError::{payload_too_large_code, too_many_requests_code, internal_code}` ve [clrinf.rules.toml](../clrinf.rules.toml) ile net boyut **`13.938 LoC`** (`-1.341 LoC` / `-8,78%`) düzeyine indi (`Cargo.lock` `713` paket).
7. **Aşama 7 (`parsql 0.6.3` + `clrinf 0.2.0` / `clrinf-parsql 0.2.0` + `axum 0.8.9`):**
   - **`parsql 0.6.3`:**
     - `#[derive(SqlEnum)]` + `#[column(sql_enum)]` ile `DeviceStatus`, `SyncState` ve `OutboxKind` elle yazılan `as_str`/`parse` fonksiyonları kaldırıldı; `OutboxOpRecord.kind` ve `UpsertLocalVault.sync_state` doğrudan enum taşıdı.
     - `#[version]` + `update_optimistic` (`UpdateEncryptedVault<'a>`) ve tek RTT atomik `UPDATE ... RETURNING` (`consume_challenge`, `soft_delete_encrypted_vault`) devreye alındı.
     - `AsyncMigrationRunner::run_sqlite_pool` (`migrations-sqlite-async`) ile [crates/mobile-store/src/lib.rs](../crates/mobile-store/src/lib.rs) şeması da versiyonlu migration takibine geçirildi.
     - `parsql-migrations 0.6.3` feature-gate düzeltmesi ile `migrations-postgres` gereksinimi (ve `sha2` / `postgres 0.19` bağımlılığı) kaldırıldı; `PARSQL_SCHEMA_CHECK=snapshot` v2 (`ORDER BY`, `RETURNING`, tip/nullability doğrulaması) tam geçti (`ListOutboxQuery` `#[derive(Queryable)]` ile).
   - **`clrinf 0.2.0` / `clrinf-parsql 0.2.0` + `axum 0.8.9`:**
     - `clrinf-adapters/jwt-ed25519-rust-crypto` (`PureEd25519TokenService<Claims>`) kullanılarak `jsonwebtoken 12` (ve dolaylı `rsa`, `p256`, `p384`, `ecdsa`, `hmac` vb. bağımlılıkları) tamamen kaldırıldı (`Cargo.lock` **`713 → 694`** pakete düştü).
     - `key-gate` ve `vault-relay` servislerinde tüm oturum doğrulaması `TypedAuthConfig::with_session_validator` (`KeyGateSessionValidator`, `VaultDeviceSessionValidator`) + fail-closed `VerifiedSession<Claims>` extractor'ına taşındı; handler başına elle `ensure_active_session`/`require_trusted_device` çağırma unutma riski **derleme zamanında kapatıldı**.
     - `ConcurrencyGuard`, `SessionCookieBuilder`, `with_no_store`, `ServiceBuilder` + `graceful_shutdown_signal`, Axum `0.8` `{param}` rotaları ve `ReplayResultExt` (kayıpsız SQLSTATE + `retryable` köprüsü) entegre edildi.
8. **Aşama 8 (`parsql 0.6.4` + `clrinf 0.2.1` / `clrinf-parsql 0.2.1` + `axum 0.8.9`):**
   - **`parsql 0.6.4`:**
     - `parsql-macros 0.6.4` tam proc-macro kapsam hijyeni (`crate_path.rs` ve `parsql::__private` üzerinden `parsql_core`, `PgRow`/`SqliteRow`, `ToSql` çözümlemesi) ve `parsql::scramdb::*` kök yeniden dışa aktarımları doğrulandı; mevcut kod tabanında fazladan `PgRow`/`SqliteRow`/`parsql_core` sızması olmadığı için tüm `PoolCrudOps`/`AsyncCrudOps`/`FromRow` sınırları korundu.
     - Kök `parsql` crate'inde feature temizliği ile doğrudan `rusqlite` bağımlılığı `parsql` facade'ından ayrıldı (`parsql-sqlite`/`parsql-migrations` içinde tutulmaya devam eder); `Cargo.lock` **`694`** pakette sabit kaldı.
   - **`clrinf 0.2.1` / `clrinf-parsql 0.2.1`:**
     - Birleşik `clrinf` CLI ikilisi (`0.2.1`) ve `parsql 0.6.4` CLI doğrulama bayrakları entegre edildi.
     - [clrinf.rules.toml](../clrinf.rules.toml) içinde `migrate_lint_strict = true` ve `migrate_validate = true` (`crates/shared-db/migrations`, `dialect = "scramdb"`) etkinleştirildi; böylece `clrinf verify` tek komutta `forbid`, `parsql:snapshots`, `parsql:migrate-lint`, `parsql:migrate-validate` ve `parsql:schema-check` olmak üzere **5/5** kontrolü hatasız çalıştırır duruma geldi (`clrinf doctor` da `0` hata ile geçti).
     - `schema_drift_check = true` davranışı 2 snapshot ile test edildi ve tek `[parsql]` bloğu kısıtı (ScramDB + SQLite çoklu veritabanı) belgelendi; bu nedenle `schema_drift_check = false` korunup per-DB şema/lint/validate doğrulaması ayrı `parsql` komutlarıyla sürdürüldü.
     - Bu rapordaki eski `file:///c:/Users/dsi/...` bağlantıları göreli Markdown bağlantılarına normalize edildi.
9. **Aşama 9 (`parsql 0.6.5` + `clrinf 0.2.2` / `clrinf-parsql 0.2.2` + `axum 0.8.9`):**
   - **`parsql 0.6.5`:**
     - `parsql-macros 0.6.5` SQLite örtük `rowid` desteği ile [crates/mobile-store/src/lib.rs](../crates/mobile-store/src/lib.rs) içindeki `ListOutboxQuery` (`#[derive(Queryable, SqlParams)]`) geçici çözümü tamamen kaldırıldı; satır içi `sql_query!(owned "SELECT :cols(OutboxOpRecord) FROM pending_outbox WHERE user_id = :user_id ORDER BY created_at ASC, rowid ASC" => OutboxOpRecord, user_id)` doğrudan `PARSQL_SCHEMA_CHECK=snapshot` v2 kapısından geçti (**`-9 LoC`**: `1.185 → 1.176`).
   - **`clrinf 0.2.2` / `clrinf-parsql 0.2.2` + Workspace Hijyeni:**
     - `clrinf-codegen 0.2.2` çoklu `[[parsql]]` desteği devreye alındı: [clrinf.rules.toml](../clrinf.rules.toml) `shared-db` (`scramdb`, `run_cargo_check = true`) ve `mobile-store` (`sqlite`) adlı iki blok olarak yapılandırıldı; her iki veritabanı için `schema_drift_check = true`, `migrate_lint_strict = true` ve `migrate_validate = true` açıldı. Böylece `clrinf verify` çıktısı **`5/5` → `10/10` kontrole (`0` hata, `0` uyarı)** çıktı (`parsql[shared-db]:*` ve `parsql[mobile-store]:*`).
     - [crates/vault-wasm/src/lib.rs](../crates/vault-wasm/src/lib.rs#L584-L586) içindeki `clippy::manual_range_contains` uyarısı `!(0.0..=9_007_199_254_740_991.0).contains(&expires_at)` biçiminde düzeltildi (**`-1 LoC`**: `772 → 771`).
     - `Cargo.lock` Linux lokal Cargo registry indeksine güncellendi (`694` paket; Windows `C:/Users/Esra` yolları temizlendi) ve `crypt-app-mobile` (Tauri) dahil tam workspace testleri Linux üzerinde geçirildi.
10. **Aşama 10 (`parsql 0.6.6` + `clrinf 0.2.3` / `clrinf-parsql 0.2.3` + `axum 0.8.9` — güncel durum):**
    - **`parsql 0.6.6`:**
      - `parsql-core 0.6.6` ve `parsql-macros 0.6.6` konumsal tuple `FromRow` desteği (`PARSQL_SCHEMA_CHECK=snapshot` v2 sütun-tip doğrulaması dahil) ile [crates/shared-db/src/lib.rs](../crates/shared-db/src/lib.rs) içindeki tek kullanımlık `VaultStateRow` (`(i64, i64)`) ve `ChunkOwnerRow` (`(String, String)`) struct'ları (**`-12 LoC`**: `799 → 787`) ile [crates/mobile-store/src/lib.rs](../crates/mobile-store/src/lib.rs) içindeki tek kullanımlık `DeviceIdentityRow` (`(String, String, Vec<u8>, i64)`) ve iki ara `let row` bağlaması (**`-8 LoC`**: `1.176 → 1.168`) kaldırıldı.
      - `consume_challenge` ve `soft_delete_encrypted_vault` metodları `#[derive(Updateable)]` + `#[returning]` için incelendi; `:cols(AuthChallengeRecord)` yeniden kullanımı, paylaşılan `:used_at` / `:now_ts` parametreleri ve `fetch_scalar_opt` nedeniyle mevcut satır içi `sql_query! ... RETURNING` biçimi daha kısa ve açık bulunarak korundu.
    - **`clrinf 0.2.3` / `clrinf-parsql 0.2.3` + RustCrypto Tekilleştirmesi + Hijyen:**
      - `clrinf-adapters 0.2.3` paketi `ed25519-dalek 3.0` + `sha2 0.11` + `hmac 0.13` + `getrandom 0.4` sürümlerine hizalanarak eski `ed25519-dalek 2.2.0`, `curve25519-dalek 4.1.3`, `ed25519 2.2.3`, `signature 2.2.0`, `pkcs8 0.10.2` ve `fiat-crypto 0.2.9` paketleri `Cargo.lock`'tan tamamen kaldırıldı (`Cargo.lock` **`694 → 688`** paket; `sha2 0.10.9` Linux hedef grafiğinden çıktı, yalnızca `wry` platform bağımlılığında kaldı; sıfır `Users/Esra` yolu).
      - `clrinf agents sync --path .` ile yönetilen [AGENTS.md](../AGENTS.md) ve [.cursor/rules/clrinf.mdc](../.cursor/rules/clrinf.mdc) blokları eklendi; `clrinf doctor` uyarı sayısı **`3 → 2`**'ye indi (`agents_sync` geçti, `clrinf verify` **10/10** kontrol `0` hata).

---

## 2. Doğrulama Matrisi

| Kontrol | `master` (`dce81ed` — Axum 0.7 + `sqlx`) | `exp/parsql-clrinf-ab` (Aşama 10 — `parsql 0.6.6` + `clrinf 0.2.3` + Axum 0.8) |
|---|---|---|
| `cargo clippy --workspace --all-targets --offline -- -D warnings` | **GEÇTİ** (0 uyarı, 0 hata) | **GEÇTİ** (0 uyarı, 0 hata — Linux tam workspace) |
| `cargo test --workspace --offline` | **GEÇTİ** (**24 geçti, 0 başarısız**, 3 `#[ignore]`) *(tam workspace)* | **GEÇTİ** (**24 geçti, 0 başarısız**, 3 `#[ignore]` — Linux tam workspace: `backend` 5, `crypt-app-mobile` 1, `mobile-store` 3, `shared-auth` 4, `vault-core/vault_protocol` 7, `vault-relay` 3, `vault-wasm` 1) |
| `PARSQL_SCHEMA_CHECK=snapshot cargo check --workspace --offline` | *(geçerli değil — `sqlx` makrosu)* | **GEÇTİ** (`v2` kontrolü: `shared-db` 9 tablo + `mobile-store` 6 tablo, `rowid` ve tuple `FromRow` tipleri dahil) |
| `clrinf verify` (`parsql[shared-db]` + `parsql[mobile-store]`) | *(geçerli değil)* | **GEÇTİ** (**10/10 kontrol, 0 hata, 0 uyarı**: `forbid`, `parsql[shared-db]:{snapshots,migrate-lint,migrate-validate,schema-drift,schema-check}`, `parsql[mobile-store]:{snapshots,migrate-lint,migrate-validate,schema-drift}`) |
| `clrinf doctor` | *(geçerli değil)* | **GEÇTİ** (`6` kontrol, `0` hata, `2` opsiyonel depo uyarısı: `hooks`, `schemas`; `agents_sync` geçti) |
| `live_scramdb_e2e` (ScramDB + `AsyncMigrationRunner` + TOFU + PoP — 9 kontrol) | **GEÇTİ — 9/9 (1,65 sn)** | *Bu çevrimdışı oturumda yeniden çalıştırılmadı (canlı ScramDB erişimi yok); Aşama 7 (`63de434`) sonucu **9/9 (1,63 sn)** devralındı* |
| `live_vault_relay_e2e` (ScramDB + Apache Iggy + WS + CSWSH — 6 kontrol) | **GEÇTİ — 6/6 (4,42 sn)** | *Bu çevrimdışı oturumda yeniden çalıştırılmadı (canlı Iggy/ScramDB erişimi yok); Aşama 7 (`63de434`) sonucu **6/6 (4,07 sn)** devralındı* |
| `live_web_mobile_e2e` (Web + Mobile + SQLite + Iggy — 5 kontrol) | **GEÇTİ — 5/5 (3,66 sn)** | *Bu çevrimdışı oturumda yeniden çalıştırılmadı (canlı Iggy/ScramDB erişimi yok); Aşama 7 (`63de434`) sonucu **5/5 (3,22 sn)** devralındı* |

> **Canlı `/health` örnek çıktısı (Aşama 7 `63de434` üzerinden — `clrinf_adapters::health::health_router` + `clrinf_parsql::ScramDbProbe`):**  
> `{"status":"healthy","checks":[{"name":"scramdb","state":"healthy","latency_ms":2}]}`

---

## 3. Üç Yönlü Kantitatif A/B Sonuçları (Aşama 10 — `parsql 0.6.6` + `clrinf 0.2.3` + Axum 0.8)

Ölçümler 29 takip edilen `.rs` dosyası üzerinde satır sayımı ve `Cargo.lock` `[[package]]` sayımı ile bire bir aynı yöntemle alınmıştır. *(Declarative SQL migration ve snapshot meta verileri — [crates/shared-db/migrations/001_initial_schema.sql](../crates/shared-db/migrations/001_initial_schema.sql), [crates/mobile-store/migrations/001_initial_schema.sql](../crates/mobile-store/migrations/001_initial_schema.sql), [crates/shared-db/parsql-schema.json](../crates/shared-db/parsql-schema.json), [crates/mobile-store/parsql-schema.json](../crates/mobile-store/parsql-schema.json) ve [clrinf.rules.toml](../clrinf.rules.toml) — `.rs` kod tabanı dışında tutulur.)*

| Katman / Dosya | `backup/sqlx-baseline` (`2ce11e7`, Actix) | `master` (`dce81ed`, Axum 0.7 + `sqlx`) | `exp/parsql-clrinf-ab` (Aşama 10, Axum 0.8) | Adil Fark (`exp − master`) | Adil Değişim |
|---|---:|---:|---:|---:|---:|
| `services/vault-relay/src/main.rs` | 1.285 | 1.318 | 978 | **-340** | -25,8% |
| `services/key-gate/src/main.rs` | 1.318 | 1.346 | 1.001 | **-345** | -25,6% |
| `services/vault-relay/src/ws.rs` | 491 | 493 | 418 | **-75** | -15,2% |
| `services/jwt-validator/src/main.rs` | 143 | 179 | 125 | **-54** | -30,2% |
| **HTTP Mikroservisleri Ara Toplam (4 dosya)** | **3.237** | **3.336** | **2.522** | **-814** | **-24,4%** |
| `crates/shared-auth/src/lib.rs` | 684 | 683 | 691 | **+8** | +1,2% |
| **Servisler + Auth Köprüsü Net** | **3.921** | **4.019** | **3.213** | **-806** | **-20,1%** |
| `crates/shared-db/src/lib.rs` | 1.130 | 1.130 | 787 | **-343** | -30,4% |
| `crates/mobile-store/src/lib.rs` | 1.379 | 1.379 | 1.168 | **-211** | -15,3% |
| **Veri Erişimi (`sqlx` → `parsql` + `clrinf-parsql`) Ara Toplam** | **2.509** | **2.509** | **1.955** | **-554** | **-22,1%** |
| **Doğrudan Etkilenen 7 Dosya Toplamı** | **6.430** | **6.528** | **5.168** | **-1.360** | **-20,8%** |
| **Tüm Çalışma Alanı (29 `.rs` Dosyası)** | **15.181** | **15.279** | **13.918** | **-1.361** | **-8,91%** |
| **`Cargo.lock` Paket Sayısı** | **730** | **711** | **688** | **-23** | -3,23% |

- **Tarihsel Actix + `sqlx` bazına göre net fark (`exp` − `backup/sqlx-baseline`):** **`-1.263 LoC` (`-8,32%`)** ve **`-42` `Cargo.lock` paketi** (`730 → 688`).
- **Aşama 6 → Aşama 7 değişiminin yorumu:** Veri erişim katmanı **`-56 LoC`** daha küçülerek (`2.040 → 1.984`) `sqlx` bazına göre **`-%20,9`** tasarrufa ulaştı; `Cargo.lock` ise `jsonwebtoken` + `migrations-postgres` çıkışıyla **`713 → 694`** (`-19` paket) düştü. Buna karşın güvenlik/yaşam döngüsü katmanında fail-closed `SessionValidator<Claims>`, `TypedTokenService<Claims>` ve `ClaimsContext` uyarlamaları bilinçli olarak **`+66 LoC`** eklediği için toplam dosya boyutu `13.938 → 13.948` (`+10 LoC`) ile dengelendi; yani **%8,7'lik toplam satır kazancı korunurken derleme zamanı oturum güvenliği ve bağımlılık diyeti belirgin biçimde güçlendirildi**.
- **Aşama 7 → Aşama 8 değişiminin yorumu:** `parsql 0.6.4` ve `clrinf 0.2.1` geçişi çalışma alanı `.rs` satır sayısını (`13.948 LoC`) ve `Cargo.lock` paket sayısını (`694` paket) değiştirmeden iki somut kalite/otomasyon kazanımı getirdi: (1) `parsql-macros 0.6.4` tam kapsam hijyeni ve `parsql` facade'ından doğrudan `rusqlite` ayrımı, (2) `clrinf 0.2.1` ile [clrinf.rules.toml](../clrinf.rules.toml) üzerinden `migrate_lint_strict = true` ve `migrate_validate = true` adımlarının `clrinf verify` (`5/5` kontrol) kapısına doğrudan bağlanması.
- **Aşama 8 → Aşama 9 değişiminin yorumu:** `parsql 0.6.5` içindeki SQLite örtük `rowid` desteği `ListOutboxQuery` geçici struct'ını kaldırarak [crates/mobile-store/src/lib.rs](../crates/mobile-store/src/lib.rs) dosyasını **`-9 LoC`** (`1.185 → 1.176`), `clippy::manual_range_contains` düzeltmesi de [crates/vault-wasm/src/lib.rs](../crates/vault-wasm/src/lib.rs) dosyasını **`-1 LoC`** (`772 → 771`) küçülttü; böylece tüm çalışma alanı **`13.938 LoC`** (`-1.341 LoC` / **`-8,78%`**) düzeyine indi ve `clrinf 0.2.2` çoklu `[[parsql]]` desteğiyle `clrinf verify` **`5/5` → `10/10`** kontrole çıkarıldı.
- **Aşama 9 → Aşama 10 değişiminin yorumu:** `parsql 0.6.6` konumsal tuple `FromRow` desteğiyle [crates/shared-db/src/lib.rs](../crates/shared-db/src/lib.rs) (`VaultStateRow`, `ChunkOwnerRow`: **`-12 LoC`**) ve [crates/mobile-store/src/lib.rs](../crates/mobile-store/src/lib.rs) (`DeviceIdentityRow` + iki tek kullanımlık `let row` bağlaması: **`-8 LoC`**) sadeleşti; böylece veri erişim katmanı **`1.975 → 1.955 LoC`** (`-%22,1`), tüm çalışma alanı **`13.918 LoC`** (`-1.361 LoC` / **`-8,91%`**) düzeyine indi. Aynı anda `clrinf-adapters 0.2.3` yükseltmesi eski `ed25519-dalek 2.2` / `curve25519-dalek 4.1` / `signature 2.2` / `pkcs8 0.10` / `fiat-crypto 0.2.9` zincirini tamamen silerek `Cargo.lock`'u **`694 → 688`** pakete düşürdü.

---

## 4. Dürüst Teknik Değerlendirme ve Gözlenen Kısıtlar

1. **Axum Sürüm Farkı (`exp` `0.8.9` vs. `master` `0.7.9`):** `clrinf-adapters 0.2.3` ile hizalanmak için `exp/parsql-clrinf-ab` dalı `axum 0.8.9` (`/{param}`, native `async fn from_request_parts`, `Bytes`/`Utf8Bytes` WS mesajları) üzerine taşındı; kontrol dalı `master` (`dce81ed`) `axum 0.7` üzerinde bırakılmıştır.
2. **Çözüldü (`clrinf-adapters 0.2.3`) — Saf Rust Ed25519 JWT ve RustCrypto Tekilleştirmesi:** Aşama 7'de `clrinf-adapters/jwt-ed25519-rust-crypto` ile `jsonwebtoken 12` ve dolaylı RSA/ECDSA kripto ağacı kaldırıldıktan sonra (`713 → 694`), Aşama 10'da `clrinf-adapters 0.2.3` paketi `ed25519-dalek 3.0`, `sha2 0.11`, `hmac 0.13` ve `getrandom 0.4` sürümlerine hizalandı; böylece eski `ed25519-dalek 2.2.0`, `curve25519-dalek 4.1.3`, `ed25519 2.2.3`, `signature 2.2.0`, `pkcs8 0.10.2` ve `fiat-crypto 0.2.9` ikilemeleri `Cargo.lock`'tan tamamen temizlendi (`694 → 688`). `sha2 0.10.9` Linux çalışma zamanı grafiğinden çıkmış olup yalnızca `tauri`'nin hedef-özel `wry 0.57.4` bağımlılığı için lock dosyasında yer alır; `ring` yalnızca `rustls`/`iggy`/`quinn` normal zinciri içinde bulunur.
3. **`parsql-migrations 0.6.6` ve `parsql 0.6.6` Hijyeni:** [crates/shared-db/Cargo.toml](../crates/shared-db/Cargo.toml) içinden `migrations-postgres` kaldırılmıştı; hem ScramDB ([crates/shared-db/src/lib.rs](../crates/shared-db/src/lib.rs)) hem SQLite ([crates/mobile-store/src/lib.rs](../crates/mobile-store/src/lib.rs)) aynı `AsyncMigrationRunner` motorunu kullanır. `parsql 0.6.6` proc-macro kapsam hijyeni sayesinde derive/inline SQL makroları `prelude` sızıntısına dayanmadan çalışır (`PoolCrudOps`, `AsyncCrudOps`, `FromRow` yalnızca trait çağrıları için açık tutulur) ve `parsql` kök paketi doğrudan `rusqlite` taşımaz.
4. **Çözüldü (`parsql 0.6.5`) — SQLite Örtük `rowid` Sütunu:** Aşama 8'de `PARSQL_SCHEMA_CHECK=snapshot` v2 tarafından reddedildiği için `ListOutboxQuery` struct'ına ihtiyaç duyan `ORDER BY created_at ASC, rowid ASC` ifadesi, `parsql-macros 0.6.5` içindeki SQLite örtük `rowid` desteğiyle doğrudan satır içi `sql_query!` içinde doğrulanır duruma geldi (`ListOutboxQuery` kaldırıldı).
5. **Çözüldü (`clrinf 0.2.2`) — Çoklu Veritabanı `[[parsql]]` Blokları:** Aşama 8'de tek `[parsql]` bloğu kısıtı yüzünden kapalı tutulan `schema_drift_check = true`, `clrinf-codegen 0.2.2`'deki adlandırılmış çoklu `[[parsql]]` (`shared-db` + `mobile-store`) desteğiyle her iki veritabanı için etkinleştirildi; `clrinf verify` toplam **10/10** kontrolden `0` hata ile geçer.
6. **Platform ve Araç Zinciri Doğrulaması (Linux + Windows GNU Notu):** Linux ortamında `crypt-app-mobile` (Tauri) dahil tam workspace `--all-targets` clippy ve `cargo test --workspace --offline` (**24 geçti, 0 başarısız, 3 `#[ignore]`**) eksiksiz çalışır. Önceki Windows (`x86_64-pc-windows-gnu`, `C:\msys64\mingw64\bin`) koşularında ise `cargo clippy --all-targets` ve `cargo build --bins` geçmesine karşın `crypt-app-mobile` `--lib` test ikilisi `tauri_build` Common Controls v6 manifesti nedeniyle `0xc0000139` (`comctl32.dll!TaskDialogIndirect`) ile başlangıçta sonlanabildiği için yalnızca Windows GNU'da `--exclude crypt-app-mobile` ayrımı not edilmiştir.
7. **Deterministik Mobil Replay Testi:** `mobile-store::record_seen_transfer` çağrıcıdan gelen açık `now: i64` parametresine dayandığı için (`tx.exec`) deterministik SQL korundu.
