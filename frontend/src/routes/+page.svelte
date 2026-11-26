<script>
  import { onDestroy, onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import {
    fetchMe,
    hydrateBearerToken,
    listDevices,
    listPendingTransfers,
    listVaults,
    logout
  } from '$lib/api.js';
  import { cacheVault, listCachedVaults, loadDeviceIdentity } from '$lib/device-store.js';
  import { vaultCrypto } from '$lib/crypto-bridge.js';
  import { getPlatformInfo } from '$lib/runtime.js';
  import { createVaultSocket } from '$lib/ws.js';
  import { pushToast } from '$lib/toast.svelte.js';
  import VaultExplorer from '$lib/components/VaultExplorer.svelte';
  import TransfersPanel from '$lib/components/TransfersPanel.svelte';
  import DevicesPanel from '$lib/components/DevicesPanel.svelte';

  const AUTO_LOCK_MS = 5 * 60 * 1000;

  let session = $state(null);
  let checkingSession = $state(true);
  let wsStatus = $state('disconnected');
  let activeTab = $state('vaults'); // 'vaults' | 'transfers' | 'devices'

  let localDevice = $state(null);
  let devices = $state([]);
  let serverVaults = $state([]);
  let pendingTransfers = $state([]);
  let platformInfo = $state({ runtime: 'web', platform: 'web', sqliteOffline: false });

  let lockVaultsFn = () => {};
  let autoLockTimer = null;

  const socket = createVaultSocket(
    async (event) => {
      if (event.event === 'vault_updated') {
        await refreshVaults();
        pushToast(
          'info',
          event.deleted ? 'Kasa Silindi' : 'Kasa Güncellendi',
          `Revizyon #${event.revision} başka bir cihazdan senkronize edildi.`
        );
      } else if (event.event === 'transfer_available') {
        await refreshTransfers();
        pushToast(
          'success',
          'Yeni Cihaz Aktarımı Geldi',
          'Gelen Aktarımlar sekmesinden doğrulayıp içe aktarabilirsiniz.'
        );
      }
    },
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
        // Retry transiently
      }
      return false;
    }
  );

  function resetAutoLockTimer() {
    if (autoLockTimer) clearTimeout(autoLockTimer);
    autoLockTimer = setTimeout(() => {
      lockVaultsFn();
      vaultCrypto.terminateWorker();
      pushToast('info', 'Otomatik Kilitleme', 'Hareketsizlik nedeniyle açık kasa anahtarları bellekten silindi.');
    }, AUTO_LOCK_MS);
  }

  async function refreshDevices() {
    try {
      devices = await listDevices();
    } catch {
      devices = [];
    }
  }

  async function refreshVaults() {
    if (!session?.device_id) {
      serverVaults = [];
      return;
    }
    try {
      const remote = await listVaults();
      serverVaults = remote;
      for (const rec of remote) {
        if (rec?.vault) {
          await cacheVault(
            session.username,
            rec.vault,
            rec.updated_by_device_id || session.device_id,
            rec.updated_at || null,
            rec.deleted_at || null,
            'synced'
          );
        }
      }
    } catch {
      const cached = await listCachedVaults(session.username, true);
      if (cached.length > 0) {
        serverVaults = cached;
        pushToast(
          'info',
          'Çevrimdışı Önbellek Aktif',
          'Sunucuya ulaşılamadığı için SQLite yerel kasa önbelleği gösteriliyor.'
        );
      } else {
        serverVaults = [];
      }
    }
  }

  async function refreshTransfers() {
    if (!session?.device_id) {
      pendingTransfers = [];
      return;
    }
    try {
      pendingTransfers = await listPendingTransfers();
    } catch {
      pendingTransfers = [];
    }
  }

  async function reloadSessionAndData() {
    platformInfo = await getPlatformInfo();
    const me = await fetchMe();
    if (!me) {
      await goto('/login');
      return;
    }
    await hydrateBearerToken(me.username);
    session = me;
    localDevice = await loadDeviceIdentity(me.username);
    await refreshDevices();

    if (me.device_id) {
      await Promise.all([refreshVaults(), refreshTransfers()]);
      socket.connect();
    } else {
      socket.disconnect();
      activeTab = 'devices';
    }
  }

  onMount(async () => {
    try {
      await reloadSessionAndData();
      resetAutoLockTimer();
    } catch {
      await goto('/login');
    } finally {
      checkingSession = false;
    }
  });

  onDestroy(() => {
    if (autoLockTimer) clearTimeout(autoLockTimer);
    lockVaultsFn();
    socket.disconnect();
  });

  async function handleLogout() {
    lockVaultsFn();
    vaultCrypto.terminateWorker();
    socket.disconnect();
    const uid = session?.username || null;
    localDevice = null;
    serverVaults = [];
    pendingTransfers = [];
    devices = [];
    session = null;
    try {
      await logout(uid);
      pushToast('info', 'Çıkış Yapıldı', 'Oturum ve jti anahtarı iptal edildi.');
    } catch (err) {
      pushToast('warn', 'Çıkış Uyarısı', err?.message || 'Sunucu çıkış onayı alınamadı.');
    } finally {
      await goto('/login');
    }
  }

  const wsBadgeTone = {
    connected: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    connecting: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
    reconnecting: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
    disconnected: 'border-slate-700 bg-slate-800/70 text-slate-300',
    error: 'border-rose-500/40 bg-rose-500/15 text-rose-300'
  };
</script>

<svelte:window
  onpointerdown={resetAutoLockTimer}
  onkeydown={resetAutoLockTimer}
  onbeforeunload={() => lockVaultsFn()}
/>

{#if checkingSession}
  <div class="flex min-h-screen items-center justify-center text-sm text-slate-400">
    Güvenli oturum ve WebAssembly kripto motoru hazırlanıyor...
  </div>
{:else if session}
  <div class="min-h-screen bg-slate-950 text-slate-100">
    <!-- Top Header -->
    <header class="border-b border-slate-800/80 bg-slate-900/70 px-6 py-4 backdrop-blur-md">
      <div class="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4">
        <div>
          <h1 class="text-lg font-semibold tracking-tight text-white">
            Crypt-App Zero-Knowledge Vault
          </h1>
          <p class="text-xs text-slate-400">
            Kullanıcı: <span class="font-medium text-slate-200">{session.username}</span>
            •
            {#if session.device_id}
              Cihaz PoP Oturumu: <span class="font-mono text-emerald-300">{session.device_id.slice(0, 14)}…</span>
            {:else}
              <span class="text-amber-300">Cihazsız Parola Oturumu (Kasa erişimi için cihaz bağlayın)</span>
            {/if}
            •
            <span class="font-mono text-slate-300">
              {platformInfo.runtime === 'tauri'
                ? `Native Rust + SQLite (${platformInfo.platform})`
                : 'Web WASM Worker'}
            </span>
          </p>
        </div>

        <div class="flex flex-wrap items-center gap-2.5">
          <span class={`rounded-full border px-3 py-1 text-xs font-medium ${wsBadgeTone[wsStatus] || wsBadgeTone.disconnected}`}>
            WSS: {wsStatus}
          </span>
          <button
            type="button"
            onclick={() => {
              lockVaultsFn();
              pushToast('info', 'Kilitlendi', 'Tüm açık kasa katmanları ve DEK anahtarları bellekten silindi.');
            }}
            class="cursor-pointer rounded-xl border border-amber-500/40 bg-amber-950/40 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-900/40"
          >
            Tüm Kasaları Kilitle
          </button>
          <button
            type="button"
            onclick={handleLogout}
            class="cursor-pointer rounded-xl border border-slate-700 bg-slate-800 px-3.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
          >
            Çıkış Yap
          </button>
        </div>
      </div>

      <!-- Navigation Tabs -->
      <nav class="mx-auto mt-4 flex max-w-6xl gap-2">
        <button
          type="button"
          onclick={() => (activeTab = 'vaults')}
          class={`cursor-pointer rounded-xl px-4 py-2 text-xs font-semibold transition ${
            activeTab === 'vaults' ? 'bg-emerald-600 text-white' : 'bg-slate-800/80 text-slate-300 hover:bg-slate-800'
          }`}
        >
          Kasalarım ({serverVaults.filter((v) => !v.deleted_at).length})
        </button>
        <button
          type="button"
          onclick={() => (activeTab = 'transfers')}
          class={`cursor-pointer rounded-xl px-4 py-2 text-xs font-semibold transition ${
            activeTab === 'transfers' ? 'bg-emerald-600 text-white' : 'bg-slate-800/80 text-slate-300 hover:bg-slate-800'
          }`}
        >
          Gelen Aktarımlar ({pendingTransfers.length})
        </button>
        <button
          type="button"
          onclick={() => (activeTab = 'devices')}
          class={`cursor-pointer rounded-xl px-4 py-2 text-xs font-semibold transition ${
            activeTab === 'devices' ? 'bg-emerald-600 text-white' : 'bg-slate-800/80 text-slate-300 hover:bg-slate-800'
          }`}
        >
          Cihazlar & QR/SAS ({devices.length})
        </button>
      </nav>
    </header>

    <main class="mx-auto max-w-6xl px-6 py-8">
      {#if !session.device_id}
        <div class="mb-6 rounded-2xl border border-amber-500/40 bg-amber-950/35 p-4 text-xs text-amber-200">
          Kasa senkronizasyonu ve cihazlar arası Zero-Knowledge aktarım için önce
          <strong>Cihazlar & QR/SAS</strong> sekmesinden bu tarayıcıyı güvenilir cihaz olarak kaydedip Ed25519 PoP oturumu başlatın.
        </div>
      {/if}

      {#if activeTab === 'vaults'}
        <VaultExplorer
          username={session.username}
          activeDeviceId={session.device_id}
          {localDevice}
          {devices}
          {serverVaults}
          onSyncRefresh={refreshVaults}
          registerLockHandler={(fn) => (lockVaultsFn = fn)}
        />
      {:else if activeTab === 'transfers'}
        <TransfersPanel
          username={session.username}
          {localDevice}
          {devices}
          {pendingTransfers}
          onRefresh={refreshTransfers}
          onVaultImported={refreshVaults}
        />
      {:else}
        <DevicesPanel
          username={session.username}
          activeDeviceId={session.device_id}
          {localDevice}
          {devices}
          onRefresh={refreshDevices}
          onDeviceUpdated={reloadSessionAndData}
        />
      {/if}
    </main>
  </div>
{/if}
