<script>
  import { goto } from '$app/navigation';
  import { login } from '$lib/api.js';
  import { pushToast } from '$lib/toast.svelte.js';

  let username = $state('');
  let password = $state('');
  let loading = $state(false);
  let errorMsg = $state('');

  async function handleSubmit(event) {
    event.preventDefault();
    errorMsg = '';

    if (!username.trim() || !password) {
      errorMsg = 'Lütfen kullanıcı adı ve parola girin.';
      return;
    }

    loading = true;
    try {
      await login(username.trim(), password);
      pushToast('success', 'Giriş Başarılı', 'Güvenli oturum başlatıldı.');
      await goto('/');
    } catch (err) {
      errorMsg = err?.message || 'Kullanıcı adı veya parola hatalı.';
      pushToast('error', 'Giriş Başarısız', errorMsg);
    } finally {
      loading = false;
    }
  }
</script>

<div class="relative flex min-h-screen items-center justify-center overflow-hidden px-4 py-12">
  <div
    class="absolute inset-0 bg-cover bg-center"
    style="background-image: url('/login-wp.jpg');"
  ></div>
  <div class="absolute inset-0 bg-gradient-to-br from-slate-950/85 via-slate-900/75 to-rose-950/60 backdrop-blur-[2px]"></div>

  <div class="relative z-10 w-full max-w-md rounded-3xl border border-white/15 bg-slate-950/70 p-8 shadow-2xl backdrop-blur-xl">
    <div class="mb-8 flex flex-col items-center text-center">
      <div class="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-white/20 bg-white/10 text-2xl font-bold text-white shadow-inner">
        C
      </div>
      <h1 class="text-2xl font-semibold tracking-tight text-white">Crypt-App</h1>
      <p class="mt-1 text-xs tracking-wide text-slate-300">
        ML-KEM-1024 + X25519 • AES-256-GCM-SIV → XChaCha20-Poly1305
      </p>
    </div>

    <form class="space-y-4" onsubmit={handleSubmit}>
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
          disabled={loading}
          class="w-full rounded-xl border border-white/15 bg-white/10 px-4 py-3 text-sm text-white placeholder-slate-400 transition outline-none focus:border-rose-400 focus:bg-white/15"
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
          disabled={loading}
          class="w-full rounded-xl border border-white/15 bg-white/10 px-4 py-3 text-sm text-white placeholder-slate-400 transition outline-none focus:border-rose-400 focus:bg-white/15"
        />
      </div>

      {#if errorMsg}
        <div class="rounded-xl border border-rose-500/40 bg-rose-950/60 px-3.5 py-2.5 text-xs text-rose-200">
          {errorMsg}
        </div>
      {/if}

      <button
        type="submit"
        disabled={loading}
        class="mt-2 w-full cursor-pointer rounded-xl bg-rose-600 px-4 py-3 text-sm font-semibold text-white shadow-lg shadow-rose-950/50 transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-60"
      >
        {loading ? 'Doğrulanıyor...' : 'Giriş Yap'}
      </button>
    </form>

    <p class="mt-6 text-center text-[11px] text-slate-400">
      Ed25519 (EdDSA) HttpOnly oturum çerezi • Argon2id doğrulama
    </p>
  </div>
</div>
