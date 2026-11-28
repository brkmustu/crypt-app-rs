# Adil ve Optimize Edilmiş A/B Raporu (Axum 0.7): `sqlx` (`master`) vs. `parsql 0.6.0` + `clrinf 0.1.1` (`exp/parsql-clrinf-ab`)

**Tarih:** 2026-11-28  
**Tarihsel Baz (Actix + `sqlx`):** `backup/sqlx-baseline` (`2ce11e7`), etiket `backup/pre-parsql-clrinf-ab` (`2ce11e7`)  
**Adil Kontrol Dalı (Axum 0.7 + `sqlx`):** `master` (`dce81ed`)  
**Deney Dalı (Axum 0.7 + Optimize `parsql 0.6.0` + `clrinf-core 0.1.1` + `clrinf-adapters 0.1.1`):** `exp/parsql-clrinf-ab`  

---

## 1. Deney Evrimi ve Adil Karşılaştırma Kuralları

Bu deney üç aşamada yürütülerek kütüphanelere (`parsql`, `clrinf`) tek satır dokunulmadan, projenin hiçbir endpoint, JSON wire kontratı, WebSocket/CSWSH davranışı veya kriptografik güvenlik invariant'ı değiştirilmeden ulaşılabilecek en yüksek net kod kazancı ölçüldü:

1. **Aşama 1 (`actix-web` dönemi — önceki `21e1159`):** `master` henüz `actix-web` üzerindeyken `parsql + clrinf-core` geçişi yapıldı; `clrinf-adapters 0.1.1` yalnızca `axum 0.7` hedeflediği için adaptör devreye giremedi ve workspace `+41 LoC` büyüdü (`15.181 → 15.222`).
2. **Aşama 2 (`axum 0.7` eşitlemesi — `61dec04`):** Her iki dal (`master` `dce81ed` ve `exp/parsql-clrinf-ab`) `axum 0.7` üzerine alındı ve `clrinf-adapters 0.1.1` (`propagate_context` + `From<clrinf_adapters::AppError>`) bağlandı; net delta `-35 LoC`'a (`15.279 → 15.244`) döndü.
3. **Aşama 3 (`parsql` idiyomatik optimizasyon — güncel durum):** `crates/shared-db` ve `crates/mobile-store` içinde gereksiz ara `*Row`/`TryFrom` ve tek-kolon projeksiyon struct'ları `FromRow` + `select_all` + tablo bazlı `#[derive(Filterable)]` birleştirmesi ve `insert_many` ile sadeleştirilerek **-135 LoC** daha kazanıldı.

---

## 2. Doğrulama Matrisi (Güncel Optimize Kod Üzerinde Tam Geçiş)

| Kontrol | `master` (`dce81ed` — Axum + `sqlx`) | `exp/parsql-clrinf-ab` (Güncel Optimize Durum) |
|---|---|---|
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | **GEÇTİ** (0 uyarı, 0 hata) | **GEÇTİ** (0 uyarı, 0 hata) |
| `cargo test --workspace --locked --offline` | **GEÇTİ** (**24 geçti, 0 başarısız**, 3 `#[ignore]`) | **GEÇTİ** (**24 geçti, 0 başarısız**, 3 `#[ignore]`) |
| `cargo build --bins --locked --offline` | **GEÇTİ** (`jwt-validator`, `key-gate`, `vault-relay`) | **GEÇTİ** (`jwt-validator`, `key-gate`, `vault-relay`) |
| `live_scramdb_e2e` (ScramDB + TOFU + PoP — 9 canlı kontrol) | **GEÇTİ — 9/9 (1,65 sn)** | **GEÇTİ — 9/9 (2,03 sn)** |
| `live_vault_relay_e2e` (ScramDB + Apache Iggy + WS + CSWSH — 6 kontrol) | **GEÇTİ — 6/6 (4,42 sn)** | **GEÇTİ — 6/6 (4,58 sn)** |
| `live_web_mobile_e2e` (Web + Mobile + SQLite + Iggy — 5 kontrol) | **GEÇTİ — 5/5 (3,66 sn)** | **GEÇTİ — 5/5 (3,70 sn)** |

> **Çevrimdışı birim testi dağılımı (24 geçti / 0 başarısız):** `backend`: 5, `crypt-app-mobile`: 1, `mobile-store`: 3, `shared-auth`: 4, `vault-core`: 7, `vault-relay`: 3, `vault-wasm`: 1 (`3 #[ignore]` canlı E2E testi ayrıca çalıştırılıp 20/20 geçirildi).

---

## 3. Üç Yönlü Kantitatif A/B Sonuçları (Son Durum)

Ölçümler 29 takip edilen `.rs` dosyası üzerinde `git show <ref>:<file>` / `(Get-Content ...).Count` ve `Cargo.lock` `[[package]]` sayımı ile bire bir aynı yöntemle alınmıştır.

| Katman / Dosya | `backup/sqlx-baseline` (`2ce11e7`, Actix) | `master` (`dce81ed`, Axum + `sqlx`) | `exp/parsql-clrinf-ab` (Güncel Optimize) | Adil Fark (`exp − master`) | Adil Değişim |
|---|---:|---:|---:|---:|---:|
| `services/vault-relay/src/main.rs` | 1.285 | 1.318 | 1.046 | **-272** | -20,6% |
| `services/key-gate/src/main.rs` | 1.318 | 1.346 | 1.101 | **-245** | -18,2% |
| `services/vault-relay/src/ws.rs` | 491 | 493 | 456 | **-37** | -7,5% |
| `services/jwt-validator/src/main.rs` | 143 | 179 | 147 | **-32** | -17,9% |
| **HTTP Mikroservisleri Ara Toplam (4 dosya)** | **3.237** | **3.336** | **2.750** | **-586** | **-17,6%** |
| `crates/shared-auth/src/lib.rs` | 684 | 683 | 840 | **+157** | +23,0% |
| **Servisler + Auth Köprüsü Net** | **3.921** | **4.019** | **3.590** | **-429** | **-10,7%** |
| `crates/shared-db/src/lib.rs` | 1.130 | 1.130 | 1.203 *(ilk parsql: 1.273)* | **+73** | +6,5% |
| `crates/mobile-store/src/lib.rs` | 1.379 | 1.379 | 1.565 *(ilk parsql: 1.630)* | **+186** | +13,5% |
| **Veri Erişimi (`sqlx` → `parsql`) Ara Toplam** | **2.509** | **2.509** | **2.768** *(ilk: 2.903)* | **+259** | **+10,3%** |
| **Doğrudan Etkilenen 7 Dosya Toplamı** | **6.430** | **6.528** | **6.358** | **-170** | **-2,60%** |
| **Tüm Çalışma Alanı (29 `.rs` Dosyası)** | **15.181** | **15.279** | **15.109** | **-170** | **-1,11%** |
| **`Cargo.lock` Paket Sayısı** | **730** | **711** | **710** | **-1** | -0,14% |

- **Tarihsel Actix + `sqlx` bazına göre net fark (`exp` − `backup/sqlx-baseline`):** **`-72 LoC` (`-0,47%`)** ve **`-20` `Cargo.lock` paketi** (`730 → 710`).
- **Aşama 3 optimizasyonunun tek başına katkısı:** `shared-db`'de **`-70 LoC`** (`1.273 → 1.203`) ve `mobile-store`'da **`-65 LoC`** (`1.630 → 1.565`) olmak üzere toplam **`-135 LoC`** ek tasarruf (`-35 → -170 LoC`).

---

## 4. Dürüst Teknik Değerlendirme: Kazanımlar, Ödünleşimler ve Sınırlar

### Neler Gerçekten Kazanıldı?
1. **HTTP Katmanında Belirgin ve Sağlıklı Kısalma (`-586 LoC` / `-%17,6`):**
   - `services/key-gate`, `services/vault-relay` (`main.rs` + `ws.rs`) ve `services/jwt-validator` içinde tekrarlayan hata yanıt kalıpları `ApiResult<Response>` + `clrinf_core::ErrorEnvelope` ile kaldırıldı; doğrulamalar önceliklendirilmiş `RulePipeline` kurallarına bölündü ve `clrinf_adapters::propagate_context` ile tüm hata/doğrulama yanıtlarına `RequestContext` başlıkları taşındı.
2. **İdiyomatik `parsql` Kullanımı Veri Katmanı Maliyetini Yarıya Yakın Azalttı (`+394 → +259 LoC`):**
   - `shared-db` içinde `DeviceRow`/`TryFrom` yerine doğrudan `FromRow<PgRow>` for `DeviceRecord`; `DeviceFilter`, `VaultFilter`, `TransferMailboxFilter` ile `Filterable` birleştirmesi; `PasswordHashRow`/`ExpiresAtRow`/`TransferIdRow` yerine `select_all` ve `seed_users_if_missing` içinde `insert_many` kullanıldı.
   - `mobile-store` içinde `CachedVaultRow`/`CachedChunkRow` yerine doğrudan `FromRow<SqliteRow<'a>>`; `LocalVaultFilter` + `LocalChunkFilter` birleştirmesi; `AccessTokenRow` yerine `select_all` ve satır içi struct oluşturma uygulandı.
   - Ayrıca `Cargo.lock` paketi sayısı **710** ile her iki baz daldan da daha hafif kaldı.

### Dürüst Ödünleşimler (Ne Kazandık, Karşılığında Ne Verdik?)
1. **`Filterable` Birleştirmesinin Runtime Bedeli (`shared-db` & `mobile-store`):**
   - Tek tablo için birden çok `#[derive(Queryable)]` struct'ı silip `#[derive(Filterable)]` çatısında toplamak 100+ satır kazandırdı, ancak bu sorgular `const SQL` + `client.prepare_cached(...)` + dar kolon seçimi yerine çalışma zamanında dinamik SQL üretip (`SqlBuffer`) önbelleksiz `client.query(...)` ve `SELECT *` çalıştırıyor. Yalnızca `COUNT(*)`/`UserByNameQuery`/`JtiRevokedQuery`/`SeenTransferQuery`/`ChunkLookupQuery` gibi sorgular statik ve dar kolonlu kaldı.
2. **`FromRow` İçine Gömülen Parse Hataları:**
   - Ara `*Row` + `TryFrom` kaldırılınca `DeviceStatus::parse`, `SyncState::parse`, `serde_json::from_str` ve `u64::try_from` hataları `DbError::InvalidState` / `MobileStoreError::InvalidInput` / `Serialization` yerine `ParsqlError::ColumnDecode` (`Db` varyantı) olarak dönüyor.

### Kütüphanelere Dokunmadan Neden `-170 LoC` Tavanına Dayandık?
1. **Veri katmanı hâlâ `+259 LoC` (`+10,3%`) ek yük taşıyor:**
   - `parsql-macros/src/ident.rs` içinde `dyn SqliteToSql + 'static` ve `dyn PgToSql + Sync + 'static` sabit kodlandığı için `&'a str` ödünç alan sıfır-tahsis sorgu struct'ları derlenemiyor; her sorgu `String` tahsisi ve ayrı parametre struct'ı gerektiriyor.
   - `parsql-sqlite` senkron olduğu için async `MobileStore` içinde `Arc<Mutex<Connection>>` + `spawn_blocking` sarmalayıcısı ve ham SQL `COUNT(*)` / `retry_count + 1` / `MAX(...)` ifadeleri kalıyor.
2. **`clrinf-adapters 0.1.1` köprüsü hâlâ `+157 LoC` (`+23,0%`) tutuyor:**
   - `clrinf_adapters::AppError` içinde **`413 PayloadTooLarge`** ve **`429 TooManyRequests`** varyantları yok.
   - Yanıt JSON şeması `"message"` üretirken bu projenin wire kontratı `"error"` (`+ code + correlation_id + retryable`) bekliyor.
   - `clrinf_adapters::context_middleware`, `x-tenant-id` header'ı taşımayan public `/login`, `/health` veya tarayıcı isteklerini `400 CONTEXT_INVALID` ile reddettiği için middleware katmanı doğrudan takılamadı.
3. **Kullanılmayan diğer `clrinf` özellikleri satır düşürmüyor:**
   - `#[derive(ClrinfCrud)]` + `crud_router` + `SqliteCrudStore`, standart HTTP CRUD/plaintext JSON tablo varsaydığı için Ed25519 PoP, TOFU, kolon bazlı AES-256-GCM-SIV AAD şifreleme ve Apache Iggy/WebSocket akışlarına uymuyor; `OutboxStore`, `IdempotencyStore`, `TokenService` ve `PipelinedHandler` ise somut implementasyon değil soyut trait olduğundan eklemek LoC'yi artırıyor.

---

## 5. Kütüphane Tarafı Yapılırsa Ne Kadar İlerlenebilir?

| Kademe | Workspace Net Fark (`exp − master`) | Koşul |
|---|---:|---|
| İlk `actix-web` geçişi (`21e1159`) | *+41* *(Actix bazına göre)* | `clrinf-adapters` devre dışıydı |
| Adil `axum 0.7` eşitlemesi (`61dec04`) | **-35 LoC** | `clrinf-adapters::propagate_context` + ilk `parsql` DAO |
| **Kütüphanesiz ulaşılan tavan (güncel)** | **-170 LoC (-1,11%)** | **`Filterable` birleştirme + `FromRow` + `select_all` + `insert_many`** |
| Teorik sonraki adım (`clrinf-adapters` + `parsql` v0.6.1+) | *~ -450 ila -800 LoC (tahmini)* | `413/429` + esnek middleware + `'a` lifetime desteği eklenirse |
