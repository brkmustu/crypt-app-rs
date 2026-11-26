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

      // Upload any inline encrypted chunks under ScramDB content-addressed store before syncing vault
      const inlineChunks = Object.values(bundle.inline_chunks || {});
      for (const chunk of inlineChunks) {
        const blobId = await sha256HexFromBase64(chunk.ciphertext_b64);
        await uploadChunk(blobId, bundle.vault.vault_id, chunk);
      }

      // Send signed DeliveryAck so server purges PushOnce envelope immediately
      await ackTransfer(env.transfer_id, ack);

      // Persist received encrypted VaultBlob into user's synced vaults
      try {
        await upsertVault(bundle.vault.vault_id, null, bundle.vault);
      } catch {
        // If vault already exists on server with newer revision, let user inspect/import via .cvault if needed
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

<section class="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
  <div class="flex items-center justify-between gap-3">
    <div>
      <h2 class="text-base font-semibold text-white">
        Bu Cihaza Gelen Şifreli Aktarımlar ({pendingTransfers.length})
      </h2>
      <p class="mt-0.5 text-xs text-slate-400">
        Her paket gönderici Ed25519 imzası + hedef cihaz ML-KEM-1024/X25519 zarfı taşır; alımda ACK sonrası sunucudan silinir.
      </p>
    </div>
    <button
      type="button"
      onclick={onRefresh}
      class="cursor-pointer rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
    >
      Yenile
    </button>
  </div>

  {#if pendingTransfers.length === 0}
    <div class="mt-6 rounded-xl border border-dashed border-slate-700 p-10 text-center text-sm text-slate-400">
      Bu cihaz için bekleyen gelen aktarım bulunmuyor.
    </div>
  {:else}
    <div class="mt-4 space-y-3">
      {#each pendingTransfers as tr (tr.transfer_id)}
        <div class="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
          <div class="flex flex-wrap items-center justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="rounded bg-indigo-500/20 px-2 py-0.5 text-[10px] font-semibold uppercase text-indigo-300">
                  {tr.mode}
                </span>
                <span class="text-sm font-semibold text-white">
                  Gönderen: {deviceLabel(tr.sender_device_id)}
                </span>
              </div>
              <div class="mt-1 font-mono text-[11px] text-slate-400">
                ID: {tr.transfer_id} • SHA-256: {tr.ciphertext_sha256.slice(0, 16)}…
              </div>
              <div class="mt-1 text-xs text-slate-400">
                Son Geçerlilik (TTL): {formatTs(tr.expires_at)}
              </div>
            </div>

            <div class="flex flex-wrap gap-2">
              <button
                type="button"
                onclick={() => handleAcceptTransfer(tr)}
                disabled={busyId === tr.transfer_id}
                class="cursor-pointer rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
              >
                {busyId === tr.transfer_id ? 'Doğrulanıyor...' : 'Doğrula, ACK Gönder & Senkronize Et'}
              </button>
              <button
                type="button"
                onclick={() => handleDownloadBundle(tr)}
                disabled={busyId === tr.transfer_id}
                class="cursor-pointer rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs text-slate-200 hover:bg-slate-700 disabled:opacity-60"
              >
                .cvault İndir
              </button>
            </div>
          </div>
        </div>
      {/each}
    </div>
  {/if}
</section>
