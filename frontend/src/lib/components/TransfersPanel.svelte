<script>
  import {
    ackTransfer,
    getTransfer,
    uploadChunk,
    upsertVault
  } from '$lib/api.js';
  import { vaultCrypto } from '$lib/crypto-bridge.js';
  import { recordSeenTransfer } from '$lib/device-store.js';
  import { pushToast } from '$lib/toast.svelte.js';
  import Icon from './Icon.svelte';

  let {
    username,
    localDevice,
    devices = [],
    pendingTransfers = [],
    onRefresh,
    onVaultImported
  } = $props();

  let busyId = $state('');

  function deviceLabel(deviceId) {
    const found = devices.find((d) => d.device_id === deviceId);
    return found ? `${found.device_name} (${found.platform})` : `${deviceId.slice(0, 14)}…`;
  }

  function formatTs(ts) {
    try {
      return new Date(ts * 1000).toLocaleString('tr-TR');
    } catch {
      return String(ts);
    }
  }

  async function sha256HexFromBase64(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    const digest = await window.crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  async function handleAcceptTransfer(env) {
    if (!localDevice) {
      pushToast('error', 'Cihaz Kimliği Eksik', 'Bu tarayıcıda kayıtlı cihaz anahtarı bulunamadı.');
      return;
    }

    const senderDev = devices.find((d) => d.device_id === env.sender_device_id);
    if (!senderDev?.public_identity || senderDev.status !== 'trusted') {
      pushToast('error', 'Gönderici Doğrulanamadı', 'Gönderici cihaz güvenilir değil veya iptal edilmiş.');
      return;
    }

    busyId = env.transfer_id;
    try {
      const latestEnvelope = (await getTransfer(env.transfer_id)) || env;
      const freshTransfer = await recordSeenTransfer(
        username,
        latestEnvelope.transfer_id,
        latestEnvelope.expires_at
      );
      if (!freshTransfer) {
        throw new Error('Bu aktarım kimliği (transfer_id) daha önce işlenmiş (replay engellendi).');
      }
      const { bundle, ack } = await vaultCrypto.openDeviceTransfer(
        localDevice.secretJson,
        senderDev.public_identity,
        username,
        latestEnvelope
      );

      const inlineChunks = Object.values(bundle.inline_chunks || {});
      for (const chunk of inlineChunks) {
        const blobId = await sha256HexFromBase64(chunk.ciphertext_b64);
        await uploadChunk(blobId, bundle.vault.vault_id, chunk);
      }

      await ackTransfer(env.transfer_id, ack);

      try {
        await upsertVault(bundle.vault.vault_id, null, bundle.vault);
      } catch {
        pushToast(
          'info',
          'Kasa Güncellemesi İndirildi',
          'Aynı vault_id sunucuda zaten mevcut; revizyon çakışması nedeniyle otomatik üzerine yazılmadı.'
        );
      }

      pushToast(
        'success',
        'Aktarım Doğrulandı & Alındı',
        `Ed25519 + ML-KEM-1024 zarfı çözüldü, imzalı ACK gönderildi (${inlineChunks.length} dosya parçası).`
      );
      if (onRefresh) await onRefresh();
      if (onVaultImported) await onVaultImported();
    } catch (err) {
      pushToast('error', 'Aktarım Çözülemedi', err?.message || 'İmza veya zarf doğrulaması başarısız.');
    } finally {
      busyId = '';
    }
  }

  async function handleDownloadBundle(env) {
    if (!localDevice) return;
    const senderDev = devices.find((d) => d.device_id === env.sender_device_id);
    if (!senderDev?.public_identity || senderDev.status !== 'trusted') {
      pushToast('error', 'Hata', 'Gönderici cihaz güvenilir değil veya iptal edilmiş.');
      return;
    }

    busyId = env.transfer_id;
    try {
      const latestEnvelope = (await getTransfer(env.transfer_id)) || env;
      const freshTransfer = await recordSeenTransfer(
        username,
        latestEnvelope.transfer_id,
        latestEnvelope.expires_at
      );
      if (!freshTransfer) {
        throw new Error('Bu aktarım kimliği (transfer_id) daha önce işlenmiş (replay engellendi).');
      }
      const { bundle, ack } = await vaultCrypto.openDeviceTransfer(
        localDevice.secretJson,
        senderDev.public_identity,
        username,
        latestEnvelope
      );
      const bytes = await vaultCrypto.exportPortableBundle(
        bundle.vault,
        Object.values(bundle.inline_chunks || {})
      );
      await ackTransfer(env.transfer_id, ack);

      const blob = new Blob([bytes], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `vault-${bundle.vault.vault_id.slice(0, 8)}.cvault`;
      a.click();
      URL.revokeObjectURL(url);

      pushToast('success', '.cvault İndirildi', 'Aktarım doğrulandı, dosya indirildi ve sunucudan silindi.');
      if (onRefresh) await onRefresh();
    } catch (err) {
      pushToast('error', 'Hata', err?.message || 'Aktarım indirilemedi.');
    } finally {
      busyId = '';
    }
  }
</script>

<section class="rounded-2xl border border-white/[0.08] bg-zinc-900/50 p-6">
  <div class="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.07] pb-4">
    <div>
      <h2 class="text-sm font-semibold tracking-tight text-zinc-100">
        Gelen Şifreli Aktarımlar
        <span class="ml-1.5 font-mono text-xs text-zinc-500 tabular-nums">({pendingTransfers.length})</span>
      </h2>
      <p class="mt-1 text-xs text-zinc-400">
        Ed25519 imzalı + ML-KEM-1024/X25519 zarfları; alımda imzalı ACK sonrası sunucudan kalıcı olarak silinir.
      </p>
    </div>
    <button
      type="button"
      onclick={onRefresh}
      class="flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/[0.08] bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-white/[0.16] hover:text-zinc-100"
    >
      <Icon name="refresh" size={13} />
      <span>Yenile</span>
    </button>
  </div>

  {#if pendingTransfers.length === 0}
    <div class="mt-6 flex flex-col items-center justify-center rounded-xl border border-dashed border-white/[0.08] bg-zinc-950/40 px-6 py-12 text-center">
      <div class="mb-3 flex h-10 w-10 items-center justify-center rounded-xl border border-white/[0.08] bg-zinc-900 text-zinc-500">
        <Icon name="inbox" size={18} />
      </div>
      <p class="text-sm font-medium text-zinc-300">Bekleyen aktarım yok</p>
      <p class="mt-1 text-xs text-zinc-500">Diğer cihazlarınızdan PushOnce zarfı gönderildiğinde burada anlık görünür.</p>
    </div>
  {:else}
    <div class="mt-5 space-y-3">
      {#each pendingTransfers as tr (tr.transfer_id)}
        <div class="rounded-xl border border-white/[0.08] bg-zinc-950/60 p-4 transition hover:border-white/[0.14]">
          <div class="flex flex-wrap items-center justify-between gap-4">
            <div class="min-w-0 space-y-1">
              <div class="flex flex-wrap items-center gap-2">
                <span class="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-emerald-300 uppercase">
                  {tr.mode}
                </span>
                <span class="text-sm font-medium text-zinc-100">
                  {deviceLabel(tr.sender_device_id)}
                </span>
              </div>
              <div class="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-zinc-500 tabular-nums">
                <span>ID: {tr.transfer_id.slice(0, 14)}…</span>
                <span>SHA-256: {tr.ciphertext_sha256.slice(0, 16)}…</span>
              </div>
              <div class="text-[11px] text-zinc-500 tabular-nums">
                Son geçerlilik: {formatTs(tr.expires_at)}
              </div>
            </div>

            <div class="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onclick={() => handleAcceptTransfer(tr)}
                disabled={busyId === tr.transfer_id}
                class="flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:opacity-50"
              >
                <Icon name="check" size={13} />
                <span>{busyId === tr.transfer_id ? 'Doğrulanıyor...' : 'Doğrula & Al'}</span>
              </button>
              <button
                type="button"
                onclick={() => handleDownloadBundle(tr)}
                disabled={busyId === tr.transfer_id}
                class="flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/[0.08] bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-white/[0.16] hover:text-zinc-100 disabled:opacity-50"
              >
                <Icon name="download" size={13} />
                <span>.cvault</span>
              </button>
            </div>
          </div>
        </div>
      {/each}
    </div>
  {/if}
</section>
