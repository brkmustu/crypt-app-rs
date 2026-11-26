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
  import Icon from '$lib/components/Icon.svelte';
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
          'Aktarımlar sekmesinden doğrulayıp içe aktarabilirsiniz.'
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

  const wsDotTone = {
    connected: 'bg-emerald-400',
    connecting: 'bg-amber-400 animate-pulse',
    reconnecting: 'bg-amber-400 animate-pulse',
    disconnected: 'bg-zinc-600',
    error: 'bg-rose-400'
  };

  const activeVaultCount = $derived(serverVaults.filter((v) => !v.deleted_at).length);
</script>

<svelte:window
  onpointerdown={resetAutoLockTimer}
  onkeydown={resetAutoLockTimer}
  onbeforeunload={() => lockVaultsFn()}
/>

{#if checkingSession}
  <div class="flex min-h-screen flex-col items-center justify-center gap-3 text-xs text-zinc-400">
    <div class="h-5 w-5 animate-spin rounded-full border-2 border-zinc-800 border-t-emerald-400"></div>
    <span>Güvenli oturum ve kripto motoru hazırlanıyor...</span>
  </div>
{:else if session}
  <div class="min-h-screen">
    <!-- Minimalist Sticky Top Bar -->
    <header class="sticky top-0 z-30 border-b border-white/[0.07] bg-[#09090b]/80 backdrop-blur-xl">
      <div class="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <!-- Brand + Runtime -->
        <div class="flex items-center gap-3">
          <div class="flex h-8 w-8 items-center justify-center rounded-xl border border-white/[0.1] bg-zinc-900">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <rect x="3" y="3" width="18" height="18" rx="5" stroke="rgba(255,255,255,0.3)" stroke-width="1.6" />
              <rect x="7" y="7" width="10" height="10" rx="2.5" stroke="#34d399" stroke-width="1.6" />
            </svg>
          </div>
          <div class="flex items-center gap-2">
            <span class="text-sm font-semibold tracking-tight text-zinc-100">Crypt-App</span>
            <span class="hidden rounded-md border border-white/[0.08] bg-white/[0.03] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 sm:inline-block">
              {platformInfo.runtime === 'tauri' ? `SQLite • ${platformInfo.platform}` : 'WASM'}
            </span>
          </div>
        </div>

        <!-- Segmented Navigation -->
        <nav class="order-3 flex w-full items-center gap-1 rounded-xl border border-white/[0.07] bg-zinc-900/80 p-1 md:order-2 md:w-auto">
          <button
            type="button"
            onclick={() => (activeTab = 'vaults')}
            class={`flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition md:flex-initial ${
              activeTab === 'vaults'
                ? 'bg-zinc-100 text-zinc-950 shadow-sm'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <Icon name="layers" size={14} />
            <span>Kasalar</span>
            <span class={`rounded px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
              activeTab === 'vaults' ? 'bg-zinc-900/15 text-zinc-900' : 'bg-white/[0.06] text-zinc-400'
            }`}>
              {activeVaultCount}
            </span>
          </button>

          <button
            type="button"
            onclick={() => (activeTab = 'transfers')}
            class={`flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition md:flex-initial ${
              activeTab === 'transfers'
                ? 'bg-zinc-100 text-zinc-950 shadow-sm'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <Icon name="inbox" size={14} />
            <span>Aktarımlar</span>
            <span class={`rounded px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
              activeTab === 'transfers'
                ? 'bg-zinc-900/15 text-zinc-900'
                : pendingTransfers.length > 0
                  ? 'bg-emerald-500/20 text-emerald-300'
                  : 'bg-white/[0.06] text-zinc-400'
            }`}>
              {pendingTransfers.length}
            </span>
          </button>

          <button
            type="button"
            onclick={() => (activeTab = 'devices')}
            class={`flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition md:flex-initial ${
              activeTab === 'devices'
                ? 'bg-zinc-100 text-zinc-950 shadow-sm'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <Icon name="device" size={14} />
            <span>Cihazlar</span>
            <span class={`rounded px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
              activeTab === 'devices' ? 'bg-zinc-900/15 text-zinc-900' : 'bg-white/[0.06] text-zinc-400'
            }`}>
              {devices.length}
            </span>
          </button>
        </nav>

        <!-- Session, WSS & Actions -->
        <div class="order-2 flex items-center gap-2 md:order-3">
          <div
            class="hidden items-center gap-2 rounded-lg border border-white/[0.07] bg-zinc-900/60 px-2.5 py-1.5 text-[11px] sm:flex"
            title={`WebSocket durumu: ${wsStatus}`}
          >
            <span class={`h-1.5 w-1.5 rounded-full ${wsDotTone[wsStatus] || wsDotTone.disconnected}`}></span>
            <span class="font-medium text-zinc-200">{session.username}</span>
            {#if session.device_id}
              <span class="font-mono text-[10px] text-zinc-500 tabular-nums">{session.device_id.slice(0, 8)}</span>
            {:else}
              <span class="text-[10px] text-amber-400">PoP yok</span>
            {/if}
          </div>

          <button
            type="button"
            onclick={() => {
              lockVaultsFn();
              pushToast('info', 'Kilitlendi', 'Tüm açık kasa katmanları ve DEK anahtarları bellekten silindi.');
            }}
            title="Tüm açık kasaları kilitle"
            class="flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/[0.08] bg-zinc-900/70 px-2.5 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-amber-500/35 hover:text-amber-300"
          >
            <Icon name="lock" size={13} />
            <span class="hidden sm:inline">Kilitle</span>
          </button>

          <button
            type="button"
            onclick={handleLogout}
            title="Güvenli çıkış"
            class="flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/[0.08] bg-zinc-900/70 px-2.5 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-white/[0.18] hover:text-zinc-100"
          >
            <Icon name="logout" size={13} />
            <span class="hidden sm:inline">Çıkış</span>
          </button>
        </div>
      </div>
    </header>

    <main class="mx-auto max-w-6xl px-4 py-7 sm:px-6">
      {#if !session.device_id}
        <div class="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/25 bg-amber-950/20 px-4 py-3 text-xs text-amber-200">
          <div class="flex items-center gap-2.5">
            <Icon name="alert" size={15} class="text-amber-400" />
            <span>
              Kasa senkronizasyonu ve cihazlar arası aktarım için önce bu istemciyi güvenilir cihaz olarak bağlayıp Ed25519 PoP oturumu başlatın.
            </span>
          </div>
          {#if activeTab !== 'devices'}
            <button
              type="button"
              onclick={() => (activeTab = 'devices')}
              class="cursor-pointer rounded-lg border border-amber-400/35 bg-amber-500/15 px-3 py-1 font-medium text-amber-200 transition hover:bg-amber-500/25"
            >
              Cihaza Geç
            </button>
          {/if}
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
