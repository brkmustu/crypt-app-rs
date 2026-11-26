<script>
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import {
    login,
    requestDeviceChallenge,
    verifyDeviceChallenge
  } from '$lib/api.js';
  import { getServerUrlOverride, setServerUrlOverride } from '$lib/config.js';
  import { loadDeviceIdentity } from '$lib/device-store.js';
  import { vaultCrypto } from '$lib/crypto-bridge.js';
  import { isTauriRuntime } from '$lib/runtime.js';
  import { pushToast } from '$lib/toast.svelte.js';
  import Icon from '$lib/components/Icon.svelte';

  let username = $state('');
  let password = $state('');
  let serverUrl = $state('');
  let tauriMode = $state(false);
  let loading = $state(false);
  let popLoading = $state(false);
  let errorMsg = $state('');
  let savedDevice = $state(null);

  onMount(() => {
    tauriMode = isTauriRuntime();
    if (tauriMode) {
      serverUrl = getServerUrlOverride();
    }
  });

  $effect(() => {
    const u = username.trim();
    if (!u) {
      savedDevice = null;
      return;
    }
    let cancelled = false;
    loadDeviceIdentity(u).then((rec) => {
      if (!cancelled) {
        savedDevice = rec;
      }
    });
    return () => {
      cancelled = true;
    };
  });

  async function handleSubmit(event) {
    event.preventDefault();
    errorMsg = '';

    if (!username.trim() || !password) {
      errorMsg = 'Lütfen kullanıcı adı ve parola girin.';
      return;
    }

    loading = true;
    try {
      if (tauriMode) {
        setServerUrlOverride(serverUrl);
      }
      const pw = password;
      password = '';
      await login(username.trim(), pw);
      pushToast('success', 'Giriş Başarılı', 'Güvenli oturum başlatıldı.');
      await goto('/');
    } catch (err) {
      errorMsg = err?.message || 'Kullanıcı adı veya parola hatalı.';
      pushToast('error', 'Giriş Başarısız', errorMsg);
    } finally {
      loading = false;
    }
  }

  async function handleDevicePopLogin() {
    errorMsg = '';
    const u = username.trim();
    if (!u || !savedDevice) return;

    popLoading = true;
    try {
      if (tauriMode) {
        setServerUrlOverride(serverUrl);
      }
      const ch = await requestDeviceChallenge(u, savedDevice.publicIdentity.device_id);
      const signatureB64 = await vaultCrypto.signAuthChallenge(
        savedDevice.secretJson,
        u,
        ch.challenge_id,
        ch.nonce_b64,
        ch.expires_at
      );
      await verifyDeviceChallenge({
        username: u,
        deviceId: savedDevice.publicIdentity.device_id,
        challengeId: ch.challenge_id,
        signatureB64
      });
      pushToast('success', 'Cihaz PoP Girişi', 'Ed25519 cihaz imzası ile güvenli oturum açıldı.');
      await goto('/');
    } catch (err) {
      errorMsg =
        err?.message ||
        'Cihaz PoP doğrulaması başarısız. Cihaz henüz onaylanmamış veya iptal edilmiş olabilir.';
      pushToast('error', 'PoP Girişi Başarısız', errorMsg);
    } finally {
      popLoading = false;
    }
  }
</script>

<div class="flex min-h-screen flex-col items-center justify-center px-4 py-12">
  <div class="w-full max-w-[400px]">
    <!-- Brand Mark -->
    <div class="mb-8 flex flex-col items-center text-center">
      <div class="mb-4 flex h-12 w-12 items-center justify-center rounded-2xl border border-white/[0.1] bg-zinc-900/90 shadow-lg shadow-black/50">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <rect x="3" y="3" width="18" height="18" rx="5" stroke="rgba(255,255,255,0.28)" stroke-width="1.4" />
          <rect x="6.5" y="6.5" width="11" height="11" rx="3" stroke="#34d399" stroke-width="1.4" />
          <circle cx="12" cy="12" r="2" fill="#34d399" />
        </svg>
      </div>
      <h1 class="text-xl font-semibold tracking-tight text-zinc-100">Crypt-App</h1>
      <p class="mt-1.5 text-xs tracking-wide text-zinc-500">
        Zero-Knowledge Matruşka Kasa • ML-KEM-1024 + X25519
      </p>
    </div>

    <!-- Minimalist Obsidian Card -->
    <div class="rounded-2xl border border-white/[0.08] bg-zinc-900/60 p-7 shadow-2xl shadow-black/60 backdrop-blur-xl">
      <form class="space-y-4" onsubmit={handleSubmit}>
        {#if tauriMode}
          <div>
            <label for="serverUrl" class="mb-1.5 flex items-center gap-1.5 text-[11px] font-medium tracking-wider text-zinc-400 uppercase">
              <Icon name="server" size={12} class="text-zinc-500" />
              Relay Sunucu
            </label>
            <input
              id="serverUrl"
              type="url"
              bind:value={serverUrl}
              placeholder="https://vault.example.com"
              disabled={loading || popLoading}
              class="w-full rounded-xl border border-white/[0.09] bg-zinc-950/80 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-600 transition outline-none focus:border-emerald-400/70 focus:bg-zinc-950"
            />
          </div>
        {/if}

        <div>
          <label for="username" class="mb-1.5 block text-[11px] font-medium tracking-wider text-zinc-400 uppercase">
            Kullanıcı Adı
          </label>
          <input
            id="username"
            type="text"
            autocomplete="username"
            bind:value={username}
            placeholder="admin"
            disabled={loading || popLoading}
            class="w-full rounded-xl border border-white/[0.09] bg-zinc-950/80 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-600 transition outline-none focus:border-emerald-400/70 focus:bg-zinc-950"
          />
        </div>

        <div>
          <label for="password" class="mb-1.5 block text-[11px] font-medium tracking-wider text-zinc-400 uppercase">
            Parola
          </label>
          <input
            id="password"
            type="password"
            autocomplete="current-password"
            bind:value={password}
            placeholder="••••••••••••"
            disabled={loading || popLoading}
            class="w-full rounded-xl border border-white/[0.09] bg-zinc-950/80 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-600 transition outline-none focus:border-emerald-400/70 focus:bg-zinc-950"
          />
        </div>

        {#if errorMsg}
          <div class="flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-950/40 px-3 py-2.5 text-xs text-rose-200">
            <Icon name="alert" size={14} class="mt-0.5 text-rose-400" />
            <span>{errorMsg}</span>
          </div>
        {/if}

        <button
          type="submit"
          disabled={loading || popLoading}
          class="mt-1 flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Icon name="lock" size={15} />
          <span>{loading ? 'Doğrulanıyor...' : 'Parola ile Giriş'}</span>
        </button>
      </form>

      {#if savedDevice}
        <div class="mt-5 border-t border-white/[0.07] pt-5">
          <div class="mb-3 flex items-center justify-between gap-2">
            <span class="flex items-center gap-1.5 text-xs font-medium text-zinc-300">
              <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
              Kayıtlı Cihaz Hazır
            </span>
            <span class="rounded-md border border-white/[0.08] bg-zinc-950 px-2 py-0.5 font-mono text-[10px] text-zinc-400 tabular-nums">
              {savedDevice.publicIdentity.device_id.slice(0, 12)}…
            </span>
          </div>
          <button
            type="button"
            onclick={handleDevicePopLogin}
            disabled={loading || popLoading}
            class="flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20 disabled:opacity-50"
          >
            <Icon name="key" size={14} />
            <span>{popLoading ? 'Ed25519 İmzalanıyor...' : 'Şifresiz Ed25519 PoP Girişi'}</span>
          </button>
        </div>
      {/if}
    </div>

    <p class="mt-6 text-center text-[11px] text-zinc-600">
      Ed25519 (EdDSA) oturum • İstemci tarafı kaskad AEAD
    </p>
  </div>
</div>
