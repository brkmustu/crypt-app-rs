<script>
  import { onDestroy, onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { decryptEnvelope, encryptMessage, fetchMe, logout } from '$lib/api.js';
  import { createCryptSocket } from '$lib/ws.js';
  import { pushToast } from '$lib/toast.svelte.js';

  let session = $state(null);
  let checkingSession = $state(true);
  let wsStatus = $state('disconnected');
  let inputMessage = $state('');
  let aadContext = $state('crypt-app:v1:payload');
  let outputMessage = $state('');
  let loading = $state(false);

  const socket = createCryptSocket(
    (status) => {
      wsStatus = status;
    },
    async () => {
      try {
        const me = await fetchMe();
        if (!me) {
          await goto('/login');
          return true;
        }
      } catch {
        // Keep retry behavior for transient network issues
      }
      return false;
    }
  );

  onMount(async () => {
    try {
      const me = await fetchMe();
      if (!me) {
        await goto('/login');
        return;
      }
      session = me;
      socket.connect();
    } catch {
      await goto('/login');
    } finally {
      checkingSession = false;
    }
  });

  onDestroy(() => {
    socket.disconnect();
  });

  async function handleEncrypt() {
    if (!inputMessage) {
      pushToast('warn', 'Uyarı', 'Lütfen şifrelenecek bir mesaj girin.');
      return;
    }

    loading = true;
    try {
      await socket.ensureConnected();
      const { message_id } = await encryptMessage(inputMessage, aadContext);
      const resultJson = await socket.waitForMessage(message_id);
      try {
        outputMessage = JSON.stringify(JSON.parse(resultJson), null, 2);
      } catch {
        outputMessage = resultJson;
      }
      pushToast('success', 'Şifrelendi', 'Hibrit ML-KEM-1024 + kaskad AEAD zarfı oluşturuldu.');
    } catch (err) {
      pushToast('error', 'Hata', err?.message || 'Şifreleme işlemi başarısız.');
    } finally {
      loading = false;
    }
  }

  async function handleDecrypt() {
    if (!inputMessage.trim()) {
      pushToast('warn', 'Uyarı', 'Lütfen çözülecek JSON zarfını girin.');
      return;
    }

    let envelope;
    try {
      envelope = JSON.parse(inputMessage);
    } catch {
      pushToast('error', 'Format Hatası', 'Geçersiz şifreli zarf JSON formatı.');
      return;
    }

    loading = true;
    try {
      await socket.ensureConnected();
      const { message_id } = await decryptEnvelope(envelope, aadContext);
      outputMessage = await socket.waitForMessage(message_id);
      pushToast('success', 'Çözüldü', 'Mesaj AAD doğrulamasıyla başarıyla çözüldü.');
    } catch (err) {
      pushToast('error', 'Hata', err?.message || 'Şifre çözme işlemi başarısız.');
    } finally {
      loading = false;
    }
  }

  async function handleCopy() {
    if (!outputMessage) return;
    try {
      await navigator.clipboard.writeText(outputMessage);
      pushToast('success', 'Kopyalandı', 'Çıktı panoya kopyalandı.');
    } catch {
      pushToast('error', 'Hata', 'Panoya kopyalama başarısız.');
    }
  }

  async function handleLogout() {
    socket.disconnect();
    await logout();
    await goto('/login');
  }

  const wsBadge = {
    connected: { text: 'WebSocket Bağlı', dot: 'bg-emerald-400', cls: 'border-emerald-500/30 bg-emerald-950/60 text-emerald-200' },
    connecting: { text: 'Bağlanıyor...', dot: 'bg-amber-400', cls: 'border-amber-500/30 bg-amber-950/60 text-amber-200' },
    reconnecting: { text: 'Yeniden Bağlanıyor...', dot: 'bg-amber-400', cls: 'border-amber-500/30 bg-amber-950/60 text-amber-200' },
    error: { text: 'WS Hatası', dot: 'bg-rose-400', cls: 'border-rose-500/30 bg-rose-950/60 text-rose-200' },
    disconnected: { text: 'Bağlı Değil', dot: 'bg-slate-400', cls: 'border-slate-700 bg-slate-900 text-slate-300' }
  };
</script>

{#if checkingSession}
  <div class="flex min-h-screen items-center justify-center text-sm text-slate-400">
    Oturum doğrulanıyor...
  </div>
{:else if session}
  <div class="min-h-screen bg-slate-950">
    <nav class="border-b border-slate-800/80 bg-slate-900/70 backdrop-blur">
      <div class="mx-auto flex h-16 max-w-5xl items-center justify-between px-4 sm:px-6">
        <div class="flex items-center gap-3">
          <div class="flex h-9 w-9 items-center justify-center rounded-xl bg-rose-600/20 text-sm font-bold text-rose-400 ring-1 ring-rose-500/30">
            C
          </div>
          <div>
            <h1 class="text-base font-semibold text-white">Şifreleme Paneli</h1>
            <p class="text-[11px] text-slate-400">
              Kullanıcı: <span class="text-slate-200">{session.username}</span> • Anahtar: <span class="font-mono text-slate-200">{session.active_key_id}</span>
            </p>
          </div>
        </div>

        <div class="flex items-center gap-3">
          <span class={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${wsBadge[wsStatus]?.cls}`}>
            <span class={`h-2 w-2 rounded-full ${wsBadge[wsStatus]?.dot}`}></span>
            {wsBadge[wsStatus]?.text}
          </span>

          <button
            type="button"
            onclick={handleLogout}
            class="cursor-pointer rounded-xl border border-rose-500/40 bg-rose-600/15 px-3.5 py-2 text-xs font-semibold text-rose-200 transition hover:bg-rose-600/30"
          >
            Çıkış Yap
          </button>
        </div>
      </div>
    </nav>

    <main class="mx-auto max-w-5xl px-4 py-8 sm:px-6">
      <div class="mb-6 rounded-2xl border border-slate-800 bg-slate-900/60 px-4 py-3 text-xs text-slate-300">
        <span class="font-semibold text-slate-100">Aktif Kripto Paketi:</span>
        <span class="ml-2 font-mono text-rose-300">{session.suite}</span>
      </div>

      <div class="space-y-6 rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-xl">
        <div>
          <label for="context" class="mb-1.5 block text-xs font-medium tracking-wide text-slate-300 uppercase">
            AAD Bağlamı (Context)
          </label>
          <input
            id="context"
            type="text"
            bind:value={aadContext}
            disabled={loading}
            class="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 font-mono text-xs text-slate-100 outline-none focus:border-rose-500"
          />
        </div>

        <div>
          <label for="input-msg" class="mb-1.5 block text-xs font-medium tracking-wide text-slate-300 uppercase">
            Girdi (Açık Metin veya Şifreli Zarf JSON)
          </label>
          <textarea
            id="input-msg"
            rows="5"
            bind:value={inputMessage}
            disabled={loading}
            placeholder="Şifrelemek istediğiniz metni veya çözmek istediğiniz EncryptedEnvelope JSON çıktısını girin..."
            class="w-full rounded-xl border border-slate-700 bg-slate-950/70 p-3.5 font-mono text-sm text-slate-100 placeholder-slate-500 outline-none focus:border-rose-500 disabled:opacity-60"
          ></textarea>
        </div>

        <div class="flex flex-wrap items-center justify-center gap-3">
          <button
            type="button"
            onclick={handleEncrypt}
            disabled={loading}
            class="cursor-pointer rounded-xl bg-rose-600 px-6 py-2.5 text-sm font-semibold text-white shadow-lg shadow-rose-950/40 transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {loading ? 'İşleniyor...' : 'Şifrele'}
          </button>
          <button
            type="button"
            onclick={handleDecrypt}
            disabled={loading}
            class="cursor-pointer rounded-xl border border-slate-700 bg-slate-800 px-6 py-2.5 text-sm font-semibold text-slate-100 transition hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {loading ? 'İşleniyor...' : 'Şifreyi Çöz'}
          </button>
        </div>

        <div>
          <div class="mb-1.5 flex items-center justify-between">
            <label for="output-msg" class="block text-xs font-medium tracking-wide text-slate-300 uppercase">
              Sonuç
            </label>
            {#if outputMessage}
              <button
                type="button"
                onclick={handleCopy}
                class="cursor-pointer rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:bg-slate-700"
              >
                Kopyala
              </button>
            {/if}
          </div>
          <textarea
            id="output-msg"
            rows="6"
            readonly
            value={outputMessage}
            placeholder="İşlem sonucu burada görünecek..."
            class="w-full rounded-xl border border-slate-800 bg-slate-950 p-3.5 font-mono text-xs text-emerald-200 placeholder-slate-600 outline-none"
          ></textarea>
        </div>
      </div>
    </main>
  </div>
{/if}
