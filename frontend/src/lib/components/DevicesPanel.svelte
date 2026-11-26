<script>
  import { onMount } from 'svelte';
  import { toDataURL as qrToDataUrl } from 'qrcode';
  import {
    approveDevice,
    registerDevice,
    requestDeviceChallenge,
    revokeDevice,
    verifyDeviceChallenge
  } from '$lib/api.js';
  import { vaultCrypto } from '$lib/crypto-bridge.js';
  import { clearDeviceIdentity, saveDeviceIdentity } from '$lib/device-store.js';
  import { getPlatformInfo } from '$lib/runtime.js';
  import { pushToast } from '$lib/toast.svelte.js';

  let {
    username,
    activeDeviceId,
    localDevice,
    devices = [],
    onRefresh,
    onDeviceUpdated
  } = $props();

  let detectedPlatform = $state('web');
  let newDeviceName = $state('Tarayıcı Kasası');

  onMount(async () => {
    const info = await getPlatformInfo();
    detectedPlatform = info.platform || 'web';
    if (info.runtime === 'tauri') {
      newDeviceName = info.platform === 'android' || info.platform === 'ios'
        ? 'Mobil Kasa'
        : 'Masaüstü Kasa';
    }
  });
  let registering = $state(false);
  let elevating = $state(false);
  let actingId = $state('');
  let confirmingSasId = $state('');
  let localSas = $state('');
  let qrDataUrl = $state('');

  $effect(() => {
    if (!localDevice || !username) {
      localSas = '';
      qrDataUrl = '';
      return;
    }
    let cancelled = false;
    (async () => {
      try {
        const sas = await vaultCrypto.computeSasCode(localDevice.publicIdentity, username);
        const payload = JSON.stringify({
          user_id: username,
          device_id: localDevice.publicIdentity.device_id,
          sas_code: sas,
          public_identity: localDevice.publicIdentity
        });
        const dataUrl = await qrToDataUrl(payload, {
          width: 180,
          margin: 1,
          color: { dark: '#0f172a', light: '#ffffff' }
        });
        if (!cancelled) {
          localSas = sas;
          qrDataUrl = dataUrl;
        }
      } catch {
        if (!cancelled) {
          localSas = '';
          qrDataUrl = '';
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  });

  async function elevateSessionWithDevice(deviceRec) {
    const devId = deviceRec.publicIdentity.device_id;
    const ch = await requestDeviceChallenge(username, devId);
    const sig = await vaultCrypto.signAuthChallenge(
      deviceRec.secretJson,
      username,
      ch.challenge_id,
      ch.nonce_b64,
      ch.expires_at
    );
    await verifyDeviceChallenge({
      username,
      deviceId: devId,
      challengeId: ch.challenge_id,
      signatureB64: sig
    });
  }

  async function handleRegisterBrowserDevice() {
    if (!newDeviceName.trim()) {
      pushToast('warn', 'Uyarı', 'Lütfen cihaz için bir isim girin.');
      return;
    }
    registering = true;
    try {
      const generated = await vaultCrypto.generateDeviceIdentity();
      const selfCert = await vaultCrypto.issueDeviceTrustCert(
        generated.secret_json,
        username,
        generated.public_identity,
        365 * 86400
      );
      await saveDeviceIdentity(username, generated.secret_json, generated.public_identity);

      const res = await registerDevice({
        deviceName: newDeviceName.trim(),
        platform: detectedPlatform,
        publicIdentity: generated.public_identity,
        selfTrustCert: selfCert
      });

      const localRec = {
        secretJson: generated.secret_json,
        publicIdentity: generated.public_identity
      };

      if (res.status === 'trusted') {
        await elevateSessionWithDevice(localRec);
        pushToast(
          'success',
          'İlk Cihaz Kaydedildi & Doğrulandı',
          `${res.device_id.slice(0, 14)}… güvenilir cihaz olarak etkinleştirildi.`
        );
      } else {
        pushToast(
          'info',
          'Cihaz Onay Bekliyor (Pending)',
          `SAS Kodu: ${res.sas_code}. Mevcut güvenilir bir cihazdan onaylayın.`
        );
      }

      if (onDeviceUpdated) await onDeviceUpdated(localRec);
      if (onRefresh) await onRefresh();
    } catch (err) {
      pushToast('error', 'Cihaz Kaydı Başarısız', err?.message || 'İşlem başarısız.');
    } finally {
      registering = false;
    }
  }

  async function handleElevateCurrentSession() {
    if (!localDevice) return;
    elevating = true;
    try {
      await elevateSessionWithDevice(localDevice);
      pushToast('success', 'Oturum Cihaza Bağlandı', 'Ed25519 PoP doğrulaması tamamlandı.');
      if (onDeviceUpdated) await onDeviceUpdated(localDevice);
      if (onRefresh) await onRefresh();
    } catch (err) {
      pushToast('error', 'PoP Yükseltme Hatası', err?.message || 'Cihaz henüz onaylı olmayabilir.');
    } finally {
      elevating = false;
    }
  }

  async function handleApprovePending(target) {
    if (!localDevice || !activeDeviceId) {
      pushToast('warn', 'Yetki Gerekli', 'Onay için güvenilir cihaz PoP oturumu gerekir.');
      return;
    }
    actingId = target.device_id;
    try {
      const cert = await vaultCrypto.issueDeviceTrustCert(
        localDevice.secretJson,
        username,
        target.public_identity,
        365 * 86400
      );
      await approveDevice(cert);
      confirmingSasId = '';
      pushToast('success', 'Cihaz Onaylandı', `${target.device_name} güven zincirine eklendi.`);
      if (onRefresh) await onRefresh();
    } catch (err) {
      pushToast('error', 'Onay Hatası', err?.message || 'Cihaz onaylanamadı.');
    } finally {
      actingId = '';
    }
  }

  async function handleRevoke(target) {
    actingId = target.device_id;
    try {
      await revokeDevice(target.device_id);
      pushToast('warn', 'Cihaz İptal Edildi', `${target.device_name} erişimi sonlandırıldı.`);
      if (onRefresh) await onRefresh();
    } catch (err) {
      pushToast('error', 'İptal Hatası', err?.message || 'Cihaz iptal edilemedi.');
    } finally {
      actingId = '';
    }
  }

  async function handleForgetLocalDevice() {
    await clearDeviceIdentity(username);
    pushToast('info', 'Yerel Anahtar Silindi', 'Bu tarayıcıdaki cihaz kimliği IndexedDB üzerinden silindi.');
    if (onDeviceUpdated) await onDeviceUpdated(null);
  }

  const localServerRecord = $derived(
    localDevice ? devices.find((d) => d.device_id === localDevice.publicIdentity.device_id) : null
  );

  const statusTone = {
    trusted: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    pending: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
    revoked: 'border-rose-500/40 bg-rose-500/15 text-rose-300'
  };
</script>

<div class="grid gap-6 lg:grid-cols-3">
  <!-- Local Browser Device Card -->
  <section class="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
    <h2 class="text-base font-semibold text-white">
      {detectedPlatform === 'web' ? 'Bu Tarayıcı Cihazı' : 'Bu Mobil/Masaüstü Cihazı'}
    </h2>
    <p class="mt-1 text-xs text-slate-400">
      {detectedPlatform === 'web'
        ? 'Ed25519 + ML-KEM-1024 + X25519 anahtarları WebCrypto ile IndexedDB içinde korunur.'
        : 'Ed25519 + ML-KEM-1024 + X25519 anahtarları AES-256-GCM-SIV ile gömülü SQLite içinde korunur.'}
    </p>

    {#if localDevice}
      <div class="mt-4 space-y-4">
        <div class="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
          <div class="text-[11px] text-slate-400">Cihaz Kimliği</div>
          <div class="mt-0.5 break-all font-mono text-xs text-slate-200">
            {localDevice.publicIdentity.device_id}
          </div>
          <div class="mt-2 flex items-center gap-2">
            <span class="text-[11px] text-slate-400">Sunucu Durumu:</span>
            {#if localServerRecord}
              <span class={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${statusTone[localServerRecord.status] || ''}`}>
                {localServerRecord.status}
              </span>
            {:else}
              <span class="rounded-full border border-slate-700 px-2 py-0.5 text-[10px] text-slate-400">
                kayıtsız
              </span>
            {/if}
          </div>
        </div>

        {#if localSas}
          <div class="flex flex-col items-center rounded-xl border border-slate-800 bg-white p-4 text-slate-900">
            {#if qrDataUrl}
              <img src={qrDataUrl} alt="Cihaz QR doğrulama kodu" class="h-[180px] w-[180px] rounded-lg" />
            {/if}
            <div class="mt-2 text-[10px] font-semibold tracking-wider text-slate-500 uppercase">
              QR & SAS Doğrulama Kodu
            </div>
            <div class="mt-0.5 font-mono text-sm font-bold text-slate-950">{localSas}</div>
          </div>
        {/if}

        <div class="flex flex-col gap-2">
          {#if localServerRecord?.status === 'trusted' && activeDeviceId !== localDevice.publicIdentity.device_id}
            <button
              type="button"
              onclick={handleElevateCurrentSession}
              disabled={elevating}
              class="w-full cursor-pointer rounded-xl bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
            >
              {elevating ? 'PoP İmzalanıyor...' : 'Bu Cihazla Oturumu Etkinleştir (PoP)'}
            </button>
          {/if}

          <button
            type="button"
            onclick={handleForgetLocalDevice}
            class="w-full cursor-pointer rounded-xl border border-slate-700 bg-slate-800/70 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800"
          >
            Yerel Cihaz Anahtarını Temizle
          </button>
        </div>
      </div>
    {:else}
      <div class="mt-4 space-y-3">
        <label class="block text-xs text-slate-300">
          Cihaz Adı
          <input
            type="text"
            bind:value={newDeviceName}
            maxlength="64"
            class="mt-1 w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white outline-none focus:border-emerald-400"
          />
        </label>
        <button
          type="button"
          onclick={handleRegisterBrowserDevice}
          disabled={registering}
          class="w-full cursor-pointer rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
        >
          {registering
            ? 'Anahtarlar Üretiliyor...'
            : detectedPlatform === 'web'
              ? 'Bu Tarayıcıyı Cihaz Olarak Kaydet'
              : 'Bu Cihazı Hesaba Kaydet'}
        </button>
      </div>
    {/if}
  </section>

  <!-- Registered Devices List -->
  <section class="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 lg:col-span-2">
    <div class="flex items-center justify-between gap-3">
      <div>
        <h2 class="text-base font-semibold text-white">Hesaptaki Tüm Cihazlar ({devices.length})</h2>
        <p class="mt-0.5 text-xs text-slate-400">
          Yeni cihazlar SAS kodu karşılaştırılarak güvenilir bir cihaz tarafından Ed25519 ile onaylanır.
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

    {#if devices.length === 0}
      <div class="mt-6 rounded-xl border border-dashed border-slate-700 p-8 text-center text-sm text-slate-400">
        Henüz kayıtlı cihaz yok. Sol panelden ilk cihazınızı oluşturup kaydedin.
      </div>
    {:else}
      <div class="mt-4 space-y-3">
        {#each devices as dev (dev.device_id)}
          <div class="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
            <div class="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div class="flex items-center gap-2">
                  <span class="text-sm font-semibold text-white">{dev.device_name}</span>
                  <span class="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-300">
                    {dev.platform}
                  </span>
                  <span class={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${statusTone[dev.status] || ''}`}>
                    {dev.status}
                  </span>
                  {#if dev.device_id === activeDeviceId}
                    <span class="rounded-full bg-sky-500/20 px-2 py-0.5 text-[10px] font-semibold text-sky-300">
                      Aktif Oturum
                    </span>
                  {/if}
                </div>
                <div class="mt-1 font-mono text-[11px] text-slate-400">{dev.device_id}</div>
                <div class="mt-1 text-xs text-slate-300">
                  SAS Kodu: <span class="font-mono font-semibold text-emerald-300">{dev.sas_code}</span>
                </div>
              </div>

              <div class="flex flex-wrap gap-2">
                {#if dev.status === 'pending' && activeDeviceId && localDevice}
                  {#if confirmingSasId === dev.device_id}
                    <div class="flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-950/50 px-2.5 py-1.5">
                      <span class="text-[11px] text-amber-200">SAS kodunu doğruladım:</span>
                      <button
                        type="button"
                        onclick={() => handleApprovePending(dev)}
                        disabled={actingId === dev.device_id}
                        class="cursor-pointer rounded bg-emerald-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
                      >
                        {actingId === dev.device_id ? 'İmzalanıyor...' : 'İmzala & Onayla'}
                      </button>
                      <button
                        type="button"
                        onclick={() => (confirmingSasId = '')}
                        class="cursor-pointer rounded bg-slate-800 px-2 py-1 text-xs text-slate-300"
                      >
                        İptal
                      </button>
                    </div>
                  {:else}
                    <button
                      type="button"
                      onclick={() => (confirmingSasId = dev.device_id)}
                      class="cursor-pointer rounded-lg bg-amber-600/80 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
                    >
                      Onayla (Trust Cert)
                    </button>
                  {/if}
                {/if}

                {#if dev.status !== 'revoked'}
                  <button
                    type="button"
                    onclick={() => handleRevoke(dev)}
                    disabled={actingId === dev.device_id}
                    class="cursor-pointer rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-1.5 text-xs text-rose-200 hover:bg-rose-900/50 disabled:opacity-60"
                  >
                    İptal Et
                  </button>
                {/if}
              </div>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </section>
</div>
