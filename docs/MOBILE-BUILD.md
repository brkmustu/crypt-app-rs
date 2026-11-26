# Crypt-App Tauri v2 Mobile (Android & iOS) & Desktop Derleme Rehberi

Bu doküman, `src-tauri/` + `crates/mobile-store/` + SvelteKit 2 arayüzünün Android, iOS ve masaüstü hedeflerinde nasıl derleneceğini ve güvenlik sınırlarını özetler.

---

## 1. Mimari Özet

- **Kripto Çekirdeği (`vault-core`):** Tarayıcıda WASM Web Worker olarak çalışan tüm Matruşka (`MAX_VAULT_DEPTH = 16`), yan yana kasa, `256 KiB` parçalı dosya AEAD (`encrypt_file_chunks`), `ML-KEM-1024 + X25519`, `Ed25519` PoP ve `.cvault` paketleme işlemleri Tauri içinde **doğrudan yerel Rust (`tokio::task::spawn_blocking`)** üzerinde çalışır.
- **Gömülü Çevrimdışı Depo (`crates/mobile-store`):** SQLite (`WAL` + `PRAGMA foreign_keys = ON` + `PRAGMA secure_delete = ON`) üzerinde `local_device_identities`, `user_id` kapsamlı bileşik PK'lı `local_vaults`, `local_chunks`, `trusted_devices`, `pending_outbox` ve kalıcı replay koruması (`seen_transfer_ids`) tablolarını yönetir.
- **Anahtar Koruma Sınırı (`KeystoreProvider`):** Gizli cihaz kimliği (`encrypted_secret_blob`) ve Bearer JWT (`encrypted_access_token`) SQLite içinde `AES-256-GCM-SIV` (`crypt-app:mobile-store:v1:<purpose>:<user_id>`) ile şifrelenir. Varsayılan masaüstü/test sağlayıcısı `FileKeystoreProvider`'dır (Unix `0o700`/`0o600` + atomik `hard_link`/`create_new`); üretim Android/iOS dağıtımlarında `KeystoreProvider` trait'i Android Keystore (`AES/GCM`) / iOS Keychain & Secure Enclave köprüsü ile değiştirilebilir.
- **Kimlik Doğrulama & WebSocket (`Authorization: Bearer`):** Mobil/Tauri istemcisi `login(..., include_token: true)` ve `verifyDeviceChallenge` uç noktalarından dönen Ed25519 JWT'yi şifreli SQLite'da saklar ve `vault-relay` `/ws/vault/` bağlantısını çerezsiz/origin'siz `Authorization: Bearer <token>` başlığıyla `src-tauri/src/ws_bridge.rs` (sıkı `wss://` veya loopback `ws://` doğrulaması, 64 KiB çerçeve sınırı) üzerinden kurar.

---

## 2. Ortak Ön Koşullar

1. Frontend statik çıktısını (`frontend/build/`) oluşturun:
   ```bash
   pnpm --dir frontend install
   pnpm --dir frontend run build
   ```
2. Tauri v2 CLI kurun:
   ```bash
   cargo install tauri-cli --version "^2"
   ```

---

## 3. Android APK / AAB Derleme (Windows / Linux / macOS)

### Ön Koşullar
- **JDK 17** (`JAVA_HOME`)
- **Android Studio / Command-line Tools (`ANDROID_HOME`)** + **Android NDK (`NDK_HOME`)**
- Rust çapraz derleme hedefleri:
  ```bash
  rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
  ```

### Başlatma & Derleme Komutları
```bash
# İlk kurulumda Android Gradle projesini oluşturur (src-tauri/gen/android):
cargo tauri android init

# Geliştirme / emülatör üzerinde çalıştırma:
cargo tauri android dev

# İmzalı / APK veya Play Store AAB üretimi:
cargo tauri android build --apk
# veya
cargo tauri android build --aab
```

> [!IMPORTANT]
> Yerel geliştirme sırasında telefon/emülatörden Docker Compose sunucusuna (`http://localhost`) erişmek için giriş ekranındaki **Relay Sunucu** alanına HTTPS/WSS veya yerel ağ IP'nizi (örn. `https://192.168.1.50`, Android emülatör için `http://10.0.2.2`, masaüstü için `http://localhost`) girebilirsiniz. Üretim dağıtımında yalnızca TLS (`https://` / `wss://`) kullanın.

---

## 4. iOS IPA Derleme (Yalnızca macOS + Xcode)

### Ön Koşullar
- **macOS** ve güncel **Xcode** + Xcode Command Line Tools
- `xcode-select --install` ve Apple Developer Signing kimliği
- Rust iOS hedefleri:
  ```bash
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
  ```

### Başlatma & Derleme Komutları
```bash
# İlk kurulumda Xcode projesini oluşturur (src-tauri/gen/apple):
cargo tauri ios init

# Simülatör veya fiziksel cihazda çalıştırma:
cargo tauri ios dev

# App Store / TestFlight IPA paketi:
cargo tauri ios build
```

---

## 5. Masaüstü & Çevrimdışı Çekirdek Doğrulaması (Mevcut Makine)

Android SDK / Xcode kurulu olmayan ortamlarda da tüm Tauri v2 Rust çekirdeği, native `vault-core` IPC komutları ve gömülü SQLite çevrimdışı deposu doğrudan doğrulanabilir:

```bash
pnpm --dir frontend run build
cargo test --workspace --locked --offline
cargo build --workspace --locked --offline
```
