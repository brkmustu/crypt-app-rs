# Crypt-App Zero-Knowledge Matruşka Kasa ve Çoklu İstemci Aktarım Protokolü (`VAULT-SPEC v1`)

Bu doküman, `crypt-app-rs` platformunun istemciler arası (Web + Tauri v2 Mobil) sıfır-bilgi (Zero-Knowledge E2EE), iç içe (**Matruşka**) ve yan yana kasaları, akış tabanlı parçalara ayrılmış (**chunked**) dosya şifrelemeyi ve **hibrit (anlık + kalıcı)** cihazlar arası aktarımı tanımlayan teknik spesifikasyonudur.

---

## 1. İki Katmanlı Zero-Knowledge Güvenlik Mimarisi

```text
+-------------------------------------------------------------------------+
| İstemci A (Web WASM Worker / Mobil Native Rust vault-core)              |
|  1. İç Katman (VaultBlob v1):                                           |
|     - Parola -> Argon2id -> KEK  (veya RecoveryKey -> HKDF-SHA-512)     |
|     - Rastgele 256-bit DEK kasa anahtarı KeySlot içinde sarılır         |
|     - İçerik (Not / Sır / EncryptedFileManifest / NestedVault)          |
|       kaskad AEAD ile şifrelenir (AES-256-GCM-SIV -> XChaCha20-Poly1305)|
|  2. Dış Katman (TransferEnvelope v1):                                   |
|     - Hedef cihazın doğrulanmış (ML-KEM-1024 + X25519) açık anahtarına  |
|       kapsüllenmiş aktarım zarfı + Gönderen Ed25519 imzası              |
+-------------------------------------------------------------------------+
                                   |
                          TLS / WSS + JWT + PoP
                                   v
+-------------------------------------------------------------------------+
| Sunucu (vault-relay + Apache Iggy + ScramDB)                            |
|  - Düz metni, kasa parolasını, DEK'i ve matruşka derinliğini ASLA bilmez |
|  - Ed25519 cihaz güven zinciri ve kota/replay kontrolü uygular           |
|  - PushOnce modunda imzalı DeliveryAck veya TTL sonunda zarfı siler     |
|  - SyncUpdate modunda şifreli kasa revizyonlarını ScramDB'de saklar     |
+-------------------------------------------------------------------------+
                                   |
                                   v
+-------------------------------------------------------------------------+
| İstemci B (Alıcı Cihaz — Offline-first SQLite + Native vault-core)      |
|  1. Ed25519 gönderici imzasını, TTL ve ciphertext SHA-256'yı doğrular   |
|  2. ML-KEM-1024 + X25519 ile dış aktarım zarfını çözer                  |
|  3. İmzalı DeliveryAck üretir                                           |
|  4. Kullanıcı açmak istediğinde kasa katmanlarını parolayla çözer       |
+-------------------------------------------------------------------------+
```

---

## 2. Özyinelemeli Matruşka ve Yan Yana Kasa Modeli (`VaultBlob v1`)

- **Paket Kimliği:** `version = 1`, `suite = "VAULT-V1-ARGON2ID-HKDFSHA512-AES256GCMSIV-XCHACHA20POLY1305"`
- **Maksimum Derinlik (`MAX_VAULT_DEPTH`):** `16`
- **KEK / DEK Anahtar Ayrımı:**
  - Her kasa üretildiğinde OS CSPRNG ile bağımsız bir **256-bit DEK** alır.
  - Kullanıcı parolası değiştirildiğinde yalnızca `Password` türündeki `KeySlot` yeniden sarılır; kasa gövdesi ve alt matruşka kasaları yeniden şifrelenmez.
  - **KeySlot Türleri:**
    1. `password`: `Argon2id` (`m_cost_kib`, `t_cost`, `p_cost`) + 32 bayt CSPRNG salt → 256-bit `KEK` → `HKDF-SHA-512` → kaskad AEAD ile `DEK` sarma.
       - Üretim sınırları: `19_456 KiB <= m_cost_kib <= 262_144 KiB`, `2 <= t_cost <= 16`, `1 <= p_cost <= 8`.
       - Varsayılan profiller: `standard` (`65_536 KiB`, `t=3`, `p=1`), `mobile` (`32_768 KiB`, `t=3`, `p=1`).
    2. `recovery_key` (İsteğe Bağlı): 256-bit OS CSPRNG anahtar (`XXXX-XXXX-...` 64 hex karakter), 32 bayt salt ile `HKDF-SHA-512` → `KEK`. Yalnızca açık-anahtarlı olmayan gizli-olmayan 8 hex karakterlik `key_hint` (`SHA-256`) saklanır.
- **Soy Bağlamı (Lineage) ve Transplant Koruması:**
  - `Slot AAD`: `layer_tag || version || suite || vault_id || parent_vault_id || slot_id || canonical_kind_bytes`
  - `Body AAD`: `layer_tag || version || suite || vault_id || parent_vault_id || revision`
  - Bir alt kasa başka bir üst kasanın içine veya farklı bir `slot_id`'ye taşınırsa AEAD doğrulaması reddeder (`UnlockFailed`).
- **Kova Dolgusu (Bucketed Padding):**
  - Düz metin JSON çıktısı `[u32_be(len) || payload || 0x00...]` şeklinde en az `4096` bayta, `64 KiB`'a kadar `4096` bayt katlarına, daha büyük yüklerde sonraki 2'nin kuvvetine (veya taşma durumunda `64 KiB` katına) doldurulur.
- **Desteklenen Öğeler (`VaultItem`):**
  - `note`: Başlık ve metin notu.
  - `secret`: Yapılandırılmış anahtar/değer sırları (`BTreeMap<String, String>`) + notlar.
  - `file`: Parçalanmış akış şifreleme manifesti (`EncryptedFileManifest`).
  - `nested_vault`: Kendi bağımsız parolası/tuzu/`DEK`'i olan gömülü `VaultBlob`.

---

## 3. Parçalı Akış Dosya Şifreleme Protokolü (`FILECHUNK-V1`)

Büyük dosyalar (fotoğraf, PDF, anahtar dosyası vb.) taşınırken bellek baskısını önlemek ve kesintisiz senkronizasyon sağlamak için dosyalar bağımsız şifrelenmiş parçalara bölünür:

- **Algoritma Kimliği:** `FILECHUNK-V1-HKDFSHA512-AES256GCMSIV-XCHACHA20POLY1305`
- **Varsayılan Parça Boyutu:** `256 KiB` (izinli aralık `1..=4 MiB`). Boş (`0` bayt) dosyalar tek bir `is_final = true` parçası üretir.
- **Parça Anahtarı Türetimi:**
  - Dosya başına rastgele 256-bit `file_key` üretilir ve üst kasa `VaultPayload` içindeki `EncryptedFileManifest` içinde gizli olarak saklanır (düz JSON'da sunucu tarafından hiç görülmez).
  - Parça `i` için alt anahtarlar: `HKDF-SHA-512(ikm = file_key, salt = file_id, info = "crypt-app:file-chunk:v1" || index_u32_be || is_final_u8)`.
- **Parça AAD:**
  - `layer_tag || suite || vault_id || file_id || index || chunk_count || is_final`
- **Bütünlük:** Her `ChunkRef`, içerik-adresli `blob_id = ciphertext_sha256` içerir; manifest ayrıca tam dosyanın `plaintext_sha256` özetini taşır. Eksik, yeniden sıralanmış, kopyalanmış veya başka kasaya ait parçalarda `FileDecryptFailed` döner.

---

## 4. Cihaz Kimliği, Güven Zinciri ve Hibrit Aktarım Zarfı

### 4.1 Cihaz Kimliği (`DeviceIdentity`)
- Her istemci kurulumda 3 anahtar üretir:
  1. `Ed25519`: İmzalar (trust cert, transfer envelope, delivery ack, PoP auth).
  2. `ML-KEM-1024`: Post-kuantum KEM alıcı anahtarı.
  3. `X25519`: Klasik ECDH alıcı anahtarı.
- **Deterministik `device_id`:** `dev-<hex_16_bytes(SHA-256("crypt-app:device-id:v1" || ed25519_pub || mlkem_ek || x25519_pub))>`
- **SAS (Short Authentication String):** QR/ekran doğrulaması için `SHA-256("crypt-app:sas:v1" || user_id || device_id || ...)` özetinden türetilen `NNN-NNN / XXXXXXXX` doğrulama kodu.
- **Güven Sertifikası (`DeviceTrustCert`):** Mevcut güvenilir cihaz, yeni cihazın `DevicePublicIdentity` kaydını kullanıcı kimliği, başlangıç ve bitiş zaman damgalarıyla `Ed25519` (`verify_strict`) ile imzalar. Sunucu tek başına sahte cihaz ekleyemez.

### 4.2 Aktarım Zarfı (`TransferEnvelope v1`) & Taşınabilir Paket (`.cvault`)
- **Algoritma Kimliği:** `TRANSFER-V1-MLKEM1024-X25519-ED25519-HKDFSHA512-AES256GCMSIV-XCHACHA20POLY1305`
- **Modlar (`TransferMode`):**
  - `push_once`: Anlık veya çevrimdışı posta kutusu teslimatı; alıcı imzalı `DeliveryAck` döndüğünde (veya `expires_at` geçtiğinde) sunucudan silinir.
  - `sync_update`: Kalıcı şifreli senkronizasyon akışı; şifreli `VaultBlob` revizyonları ScramDB'de tutulur ve diğer güvenilir cihazlara dağıtılır.
- **Doğrulama Sırası (Oracle & DoS Direnci):** Alıcı önce sürüm/suite, `user_id`, cihaz eşleşmesi, TTL (`now <= expires_at`), `ciphertext_sha256` ve gönderici `Ed25519` `verify_strict` imzasını kontrol eder; **ancak imza geçerse** `ML-KEM-1024 + X25519` decapsulation ve kaskad AEAD çözme adımlarına geçer.
- **Taşınabilir `.cvault` Demeti (`PortableVaultBundle`):** `magic = "CVAULT01"`, `version = 1`, `vault: VaultBlob`, `inline_chunks: BTreeMap<String, EncryptedFileChunk>`. Hem aktarım zarfı yükü hem de dosya tabanlı yedekleme formatıdır.

---

## 5. Sunucu (ScramDB) ve Mobil (SQLite) Şema Tasarımı (Faz 2–5 Hedefi)

- **Sunucu Veritabanı — ScramDB (PostgreSQL wire v3, Rust `sqlx` Postgres sürücüsü):**
  - Compose/üretimde `--pg-address 0.0.0.0:5432` (`--pg-no-auth` olmadan) + `ALTER ROLE ... WITH PASSWORD ...`.
  - Ana tablolar: `users`, `devices` (`device_id`, `user_id`, `public_identity_json`, `trust_cert_json`, `revoked_at`), `jwt_revocations`, `encrypted_vaults` (`vault_id`, `user_id`, `parent_vault_id`, `revision`, `vault_blob_json`, `updated_at`), `encrypted_chunks` (`blob_id`, `user_id`, `vault_id`, `ciphertext`, `size_bytes`), `transfer_mailbox` (`transfer_id`, `user_id`, `sender_device_id`, `recipient_device_id`, `mode`, `envelope_json`, `expires_at`, `acked_at`).
- **Mobil Yerel Veritabanı — Gömülü SQLite (`sqlx` / Tauri v2):**
  - Çevrimdışı çalışma (offline-first) için yerel şifreli `local_vaults`, `local_chunks`, `trusted_devices`, `pending_outbox` ve `seen_transfer_ids` (replay koruması) tabloları; cihaz anahtarları Android Keystore / iOS Secure Enclave koruması altında saklanır.
