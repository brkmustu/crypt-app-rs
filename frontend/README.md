# Crypt-App — SvelteKit 2 + Tailwind CSS v4 + WebAssembly UI

Bu dizin, `crypt-app-rs` Zero-Knowledge Matruşka Kasa mimarisinin **SvelteKit 2 + Svelte 5 (Runes) + Tailwind CSS v4** tabanlı istemci arayüzünü içerir (`Web WASM Worker` ve `Tauri v2 Mobile/Desktop` çift çalışma zamanı desteğiyle).

## Teknoloji Yığını

- **Framework:** SvelteKit 2 (`@sveltejs/adapter-static`) + Svelte 5 (`$state`, `$derived`, `$effect`)
- **Stil:** Tailwind CSS v4 (`@tailwindcss/vite`) — strict `CSP` uyumlu, harici CDN/font bağımlılığı olmadan minimalist koyu (**Obsidian Crypt**) tasarım
- **İstemci Kriptosu:** WebAssembly Worker (`src/lib/vault.worker.js` + `src/lib/wasm-pkg/`) ve Tauri Native IPC köprüsü

## Docker ile Çalıştırma (Önerilen)

Depo kökünden tüm arka uç servisleri ve statik Web UI birlikte başlatılır:

```bash
docker compose up -d --build
```

- **Adres:** `http://localhost`
- **Varsayılan Geliştirme Kullanıcısı:** `admin` / `CryptApp-Dev-2026!` (`DEV_ADMIN_PASSWORD`)

## Yerel Geliştirme & Üretim Derlemesi

```bash
pnpm install
pnpm run dev
pnpm run build
pnpm run preview
```
