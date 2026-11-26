# crypt-app-rs

İstemci tarafında **Zero-Knowledge** uçtan uca şifreli (**Matruşka N-katmanlı** ve yan yana) kasalar, `256 KiB` parçalı akış dosya şifreleme ve çoklu istemci (Web + Tauri v2 Mobile/Desktop) güvenli veri aktarımı sunan mikroservis ve istemci mimarisi.

---

## Docker ile Hızlı Başlangıç

Tüm yığın (`ScramDB`, `Apache Iggy`, `secrets-init`, `key-gate`, `jwt-validator`, `vault-relay` ve Nginx + SvelteKit 2/Tailwind CSS v4/WASM `web` ağ geçidi) tek komutla ayağa kalkar:

```bash
docker compose up -d --build
```

Tarayıcıdan açın:
- **Uygulama:** `http://localhost` (Giriş sayfası: `http://localhost/login`)

### Varsayılan Geliştirme Giriş Bilgileri (`admin`)

| Alan | Varsayılan Değer | Ortam Değişkeni |
|---|---|---|
| **Kullanıcı Adı** | `admin` | `DEV_ADMIN_USERNAME` |
| **Parola** | `CryptApp-Dev-2026!` | `DEV_ADMIN_PASSWORD` |

> [!IMPORTANT]
> `CryptApp-Dev-2026!` yalnızca ilk yerel geliştirme kurulumunda (`secrets-init`) `app_secrets` hacmine Argon2id özeti olarak yazılır (`--init-dev-secrets`). Üretim ortamında mutlaka `DEV_ADMIN_PASSWORD` ve `SCRAMDB_PASSWORD` değerlerini güçlü gizli anahtarlarla değiştirin. Mevcut `app_secrets` hacmini sıfırlayıp parolayı yenilemek için `docker compose down -v` sonrası yeniden başlatabilirsiniz.

### İlk Giriş Akışı (2 Adımlı Zero-Knowledge Kurulum)

1. `http://localhost/login` adresinden `admin` / `CryptApp-Dev-2026!` bilgileriyle parola girişi yapın.
2. **Cihazlar** sekmesinden tarayıcınızı **ilk güvenilir cihaz** olarak kaydedin (atomik `tofu_bootstrap` + otomatik **Ed25519 PoP** oturum yükseltmesi).
3. Sonraki girişlerde aynı cihaz için **Şifresiz Ed25519 PoP Girişi** doğrudan görünür; eklediğiniz ikinci Web/Mobil cihazlar mevcut güvenilir cihazdaki **QR / SAS** koduyla Ed25519 `DeviceTrustCert` imzalanarak onaylanır.

### Docker Servisleri ve Port Eşlemesi

| Servis | Konteyner | Görev | Host Bağlantısı |
|---|---|---|---|
| `web` | `crypt-app-web` | Nginx kenar proxy + SvelteKit 2 / Tailwind CSS v4 / WASM SPA | `http://127.0.0.1:80` (`APP_HTTP_PORT`) |
| `key-gate` | `crypt-app-key-gate` | Argon2id giriş, Ed25519 JWT, cihaz güven zinciri & PoP | dahili `:8082` |
| `jwt-validator` | `crypt-app-jwt-validator` | Nginx `auth_request /_auth_verify` (`jti` & `device_id` kapısı) | dahili `:8084` |
| `vault-relay` | `crypt-app-vault-relay` | Zero-Knowledge kasa/parça/aktarım REST + WebSocket | dahili `:8085` |
| `scramdb` | `crypt-app-scramdb` | PostgreSQL wire v3 kalıcı şifreli veri & cihaz deposu | `127.0.0.1:15432` (`SCRAMDB_PORT`) |
| `iggy` | `crypt-app-iggy` | Apache Iggy kalıcı `vault-sync` / `vault-transfers` akışı | `127.0.0.1:8090` (TCP), `3000` (HTTP) |
| `secrets-init` | `crypt-app-secrets-init` | İlk çalıştırmada JWT/KEK anahtarları ve `admin` kullanıcısını üretir | tek seferlik (`Exited (0)`) |

### Yararlı Docker Komutları

```bash
docker compose ps                  # Servis ve sağlık durumlarını gör
docker compose logs -f             # Tüm servis loglarını canlı izle
docker compose down                # Konteynerleri durdur (hacimleri koru)
docker compose down -v             # Konteynerleri ve kalıcı veriyi tamamen temizle
```

---

## Mimari Bileşenler

- **İstemci Arayüzü ([`frontend/`](frontend/README.md)):** **SvelteKit 2 + Svelte 5 + Tailwind CSS v4** (`@sveltejs/adapter-static`, minimalist **Obsidian Crypt** koyu tema), WebAssembly kripto Worker (`crates/vault-wasm`) ve çift modlu Web / Tauri v2 runtime.
- **Mobil & Masaüstü Kabuğu (`src-tauri/`, `crates/mobile-store/`):** **Tauri v2**, native Rust `vault-core`, SSRF korumalı `Authorization: Bearer` WebSocket köprüsü ve **SQLite** (`WAL` + `secure_delete = ON` + `user_id` bileşik PK) offline-first şifreli önbellek.
- **Çekirdek Kripto (`crates/vault-core/`):** `ML-KEM-1024 + X25519` + `HKDF-SHA-512` + kaskad `AES-256-GCM-SIV → XChaCha20-Poly1305`, Argon2id KDF, DEK anahtarlı `key_slots_mac_b64`, isteğe bağlı 256-bit Kurtarma Anahtarı, `256 KiB` parçalı akış AEAD ve `.cvault` paketleme.
- **Kimlik & Aktarım (`services/key-gate/`, `services/jwt-validator/`, `services/vault-relay/`, `crates/shared-auth/`, `crates/shared-db/`):** Ed25519 (EdDSA) JWT + `jti` iptali, kalıcı `tofu_bootstrap` koruması, `PushOnce` (imzalı `DeliveryAck` ile silinen) ve `SyncUpdate` canlı WebSocket akışı.

---

## Doğrudan Host Üzerinden Geliştirme (Opsiyonel)

Docker yalnızca `scramdb` ve `iggy` için kullanılıp Rust servisleri + SvelteKit host üzerinde çalıştırılmak istenirse:

```bash
./dev-start.sh
```

> Örnek ortam değişkenleri için [`.env.example`](.env.example) dosyasına bakın.

---

## Dokümantasyon

- Sistem Mimarisi: [ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Protokol Spesifikasyonu: [VAULT-SPEC.md](docs/VAULT-SPEC.md)
- Mobil & Masaüstü Derleme Rehberi: [MOBILE-BUILD.md](docs/MOBILE-BUILD.md)
- Yol Haritası: [ROADMAP.md](docs/ROADMAP.md)
- Tam Sistem Güvenlik Denetimi (`run-3`): [REPORT.md](docs/audits/run-3/REPORT.md) | [LIVE-VALIDATION.md](docs/audits/run-3/LIVE-VALIDATION.md)

## Lisans

MIT
