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

<div class="relative flex min-h-screen items-center justify-center overflow-hidden px-4 py-12">
  <div
    class="absolute inset-0 bg-cover bg-center"
    style="background-image: url('/login-wp.jpg');"
  ></div>
  <div class="absolute inset-0 bg-gradient-to-br from-slate-950/90 via-slate-900/80 to-indigo-950/70 backdrop-blur-[2px]"></div>

  <div class="relative z-10 w-full max-w-md rounded-3xl border border-white/15 bg-slate-950/75 p-8 shadow-2xl backdrop-blur-xl">
    <div class="mb-7 flex flex-col items-center text-center">
      <div class="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-emerald-400/30 bg-emerald-500/15 text-2xl font-bold text-emerald-300 shadow-inner">
        C
      </div>
      <h1 class="text-2xl font-semibold tracking-tight text-white">Crypt-App</h1>
      <p class="mt-1 text-xs tracking-wide text-slate-300">
        Zero-Knowledge Matruşka Kasa • ML-KEM-1024 + X25519 + Kaskad AEAD
      </p>
    </div>

    <form class="space-y-4" onsubmit={handleSubmit}>
      {#if tauriMode}
        <div>
          <label for="serverUrl" class="mb-1.5 block text-xs font-medium tracking-wide text-slate-300 uppercase">
            Relay Sunucu Adresi
          </label>
          <input
            id="serverUrl"
            type="url"
            bind:value={serverUrl}
            placeholder="https://vault.example.com"
            disabled={loading || popLoading}
            class="w-full rounded-xl border border-white/15 bg-white/10 px-4 py-2.5 text-sm text-white placeholder-slate-400 transition outline-none focus:border-emerald-400 focus:bg-white/15"
          />
        </div>
      {/if}

      <div>
        <label for="username" class="mb-1.5 block text-xs font-medium tracking-wide text-slate-300 uppercase">
          Kullanıcı Adı
        </label>
        <input
          id="username"
          type="text"
          autocomplete="username"
          bind:value={username}
          placeholder="admin"
          disabled={loading || popLoading}
          class="w-full rounded-xl border border-white/15 bg-white/10 px-4 py-3 text-sm text-white placeholder-slate-400 transition outline-none focus:border-emerald-400 focus:bg-white/15"
        />
      </div>

      <div>
        <label for="password" class="mb-1.5 block text-xs font-medium tracking-wide text-slate-300 uppercase">
          Parola
        </label>
        <input
          id="password"
          type="password"
          autocomplete="current-password"
          bind:value={password}
          placeholder="••••••••••••"
          disabled={loading || popLoading}
          class="w-full rounded-xl border border-white/15 bg-white/10 px-4 py-3 text-sm text-white placeholder-slate-400 transition outline-none focus:border-emerald-400 focus:bg-white/15"
        />
      </div>

      {#if errorMsg}
        <div class="rounded-xl border border-rose-500/40 bg-rose-950/60 px-3.5 py-2.5 text-xs text-rose-200">
          {errorMsg}
        </div>
      {/if}

      <button
        type="submit"
        disabled={loading || popLoading}
        class="mt-2 w-full cursor-pointer rounded-xl bg-emerald-600 px-4 py-3 text-sm font-semibold text-white shadow-lg shadow-emerald-950/50 transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
      >
        {loading ? 'Doğrulanıyor...' : 'Parola ile Giriş Yap'}
      </button>
    </form>

    {#if savedDevice}
      <div class="mt-5 rounded-2xl border border-sky-400/30 bg-sky-950/40 p-4">
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs font-semibold text-sky-200">Kayıtlı Tarayıcı Cihazı Bulundu</span>
          <span class="rounded-full bg-sky-500/20 px-2 py-0.5 font-mono text-[10px] text-sky-300">
            {savedDevice.publicIdentity.device_id.slice(0, 14)}…
          </span>
        </div>
        <button
          type="button"
          onclick={handleDevicePopLogin}
          disabled={loading || popLoading}
          class="mt-3 w-full cursor-pointer rounded-xl border border-sky-400/40 bg-sky-600/80 px-3 py-2.5 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:opacity-60"
        >
          {popLoading ? 'Ed25519 İmzalanıyor...' : 'Şifresiz Ed25519 PoP ile Giriş Yap'}
        </button>
      </div>
    {/if}

    <p class="mt-6 text-center text-[11px] text-slate-400">
      Ed25519 (EdDSA) HttpOnly oturum çerezi • WebCrypto IndexedDB korumalı cihaz kimliği
    </p>
  </div>
</div>
