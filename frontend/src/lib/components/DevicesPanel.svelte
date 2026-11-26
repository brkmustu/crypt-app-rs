<script>
  import { onMount } from 'svelte';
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
  import Icon from './Icon.svelte';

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
        const [{ toDataURL: qrToDataUrl }, sas] = await Promise.all([
          import('qrcode'),
          vaultCrypto.computeSasCode(localDevice.publicIdentity, username)
        ]);
        const payload = JSON.stringify({
          user_id: username,
          device_id: localDevice.publicIdentity.device_id,
          sas_code: sas,
          public_identity: localDevice.publicIdentity
        });
        const dataUrl = await qrToDataUrl(payload, {
          width: 168,
          margin: 1,
          color: { dark: '#09090b', light: '#ffffff' }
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
    pushToast('info', 'Yerel Anahtar Silindi', 'Bu cihazdaki anahtar kaydı güvenli şekilde silindi.');
    if (onDeviceUpdated) await onDeviceUpdated(null);
  }

  const localServerRecord = $derived(
    localDevice ? devices.find((d) => d.device_id === localDevice.publicIdentity.device_id) : null
  );

  const statusTone = {
    trusted: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
    pending: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
    revoked: 'border-rose-500/30 bg-rose-500/10 text-rose-300'
  };

  const statusDot = {
    trusted: 'bg-emerald-400',
    pending: 'bg-amber-400',
    revoked: 'bg-rose-400'
  };
</script>

<div class="grid gap-6 lg:grid-cols-12">
  <!-- Local Device Card -->
  <section class="rounded-2xl border border-white/[0.08] bg-zinc-900/50 p-6 lg:col-span-4">
    <div class="flex items-center gap-2">
      <Icon name="shield" size={16} class="text-emerald-400" />
      <h2 class="text-sm font-semibold tracking-tight text-zinc-100">
        {detectedPlatform === 'web' ? 'Bu Tarayıcı Cihazı' : 'Bu Yerel Cihaz'}
      </h2>
    </div>
    <p class="mt-1.5 text-xs leading-relaxed text-zinc-400">
      {detectedPlatform === 'web'
        ? 'Ed25519 + ML-KEM-1024 + X25519 anahtarları WebCrypto ile IndexedDB içinde korunur.'
        : 'Ed25519 + ML-KEM-1024 + X25519 anahtarları AES-256-GCM-SIV ile SQLite içinde korunur.'}
    </p>

    {#if localDevice}
      <div class="mt-5 space-y-4">
        <div class="rounded-xl border border-white/[0.07] bg-zinc-950/70 p-3.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-[10px] font-medium tracking-wider text-zinc-500 uppercase">Cihaz Kimliği</span>
            {#if localServerRecord}
              <span class={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${statusTone[localServerRecord.status] || ''}`}>
                <span class={`h-1.5 w-1.5 rounded-full ${statusDot[localServerRecord.status] || 'bg-zinc-500'}`}></span>
                {localServerRecord.status}
              </span>
            {:else}
              <span class="rounded-md border border-white/[0.08] px-2 py-0.5 text-[10px] text-zinc-400">
                kayıtsız
              </span>
            {/if}
          </div>
          <div class="mt-1.5 break-all font-mono text-[11px] text-zinc-300">
            {localDevice.publicIdentity.device_id}
          </div>
        </div>

        {#if localSas}
          <div class="flex flex-col items-center rounded-xl border border-white/[0.08] bg-zinc-950/70 p-4 text-center">
            {#if qrDataUrl}
              <div class="rounded-xl bg-white p-2.5 shadow-inner">
                <img src={qrDataUrl} alt="Cihaz QR doğrulama kodu" class="h-[152px] w-[152px] rounded" />
              </div>
            {/if}
            <div class="mt-3 flex items-center gap-1.5 text-[10px] font-medium tracking-wider text-zinc-500 uppercase">
              <Icon name="qr" size={12} />
              <span>QR & SAS Kodu</span>
            </div>
            <div class="mt-1 font-mono text-sm font-semibold tracking-wider text-emerald-300 tabular-nums">
              {localSas}
            </div>
          </div>
        {/if}

        <div class="flex flex-col gap-2">
          {#if localServerRecord?.status === 'trusted' && activeDeviceId !== localDevice.publicIdentity.device_id}
            <button
              type="button"
              onclick={handleElevateCurrentSession}
              disabled={elevating}
              class="flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-emerald-500 px-3 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              <Icon name="key" size={14} />
              <span>{elevating ? 'PoP İmzalanıyor...' : 'Oturumu Cihaza Bağla (PoP)'}</span>
            </button>
          {/if}

          <button
            type="button"
            onclick={handleForgetLocalDevice}
            class="flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-xl border border-white/[0.08] bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-400 transition hover:border-white/[0.16] hover:text-zinc-200"
          >
            <Icon name="trash" size={13} />
            <span>Yerel Cihaz Anahtarını Temizle</span>
          </button>
        </div>
      </div>
    {:else}
      <div class="mt-5 space-y-3">
        <div>
          <label for="newDeviceName" class="mb-1.5 block text-[11px] font-medium tracking-wider text-zinc-400 uppercase">
            Cihaz Adı
          </label>
          <input
            id="newDeviceName"
            type="text"
            bind:value={newDeviceName}
            maxlength="64"
            class="w-full rounded-xl border border-white/[0.09] bg-zinc-950/80 px-3.5 py-2 text-sm text-zinc-100 outline-none focus:border-emerald-400/70"
          />
        </div>
        <button
          type="button"
          onclick={handleRegisterBrowserDevice}
          disabled={registering}
          class="flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:opacity-50"
        >
          <Icon name="plus" size={14} />
          <span>
            {registering
              ? 'Anahtarlar Üretiliyor...'
              : detectedPlatform === 'web'
                ? 'Bu Tarayıcıyı Cihaz Olarak Kaydet'
                : 'Bu Cihazı Hesaba Kaydet'}
          </span>
        </button>
      </div>
    {/if}
  </section>

  <!-- Registered Devices List -->
  <section class="rounded-2xl border border-white/[0.08] bg-zinc-900/50 p-6 lg:col-span-8">
    <div class="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.07] pb-4">
      <div>
        <h2 class="text-sm font-semibold tracking-tight text-zinc-100">
          Hesaptaki Cihazlar
          <span class="ml-1.5 font-mono text-xs text-zinc-500 tabular-nums">({devices.length})</span>
        </h2>
        <p class="mt-1 text-xs text-zinc-400">
          Yeni cihazlar SAS kodu karşılaştırılarak güvenilir bir cihaz tarafından Ed25519 ile onaylanır.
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

    {#if devices.length === 0}
      <div class="mt-6 flex flex-col items-center justify-center rounded-xl border border-dashed border-white/[0.08] bg-zinc-950/40 px-6 py-12 text-center">
        <div class="mb-3 flex h-10 w-10 items-center justify-center rounded-xl border border-white/[0.08] bg-zinc-900 text-zinc-500">
          <Icon name="device" size={18} />
        </div>
        <p class="text-sm font-medium text-zinc-300">Kayıtlı cihaz bulunamadı</p>
        <p class="mt-1 text-xs text-zinc-500">Sol panelden ilk cihazınızı oluşturup Ed25519 güven zincirini başlatın.</p>
      </div>
    {:else}
      <div class="mt-5 space-y-3">
        {#each devices as dev (dev.device_id)}
          <div class="rounded-xl border border-white/[0.08] bg-zinc-950/60 p-4 transition hover:border-white/[0.14]">
            <div class="flex flex-wrap items-start justify-between gap-3">
              <div class="min-w-0 space-y-1">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="text-sm font-medium text-zinc-100">{dev.device_name}</span>
                  <span class="rounded border border-white/[0.08] bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 uppercase">
                    {dev.platform}
                  </span>
                  <span class={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${statusTone[dev.status] || ''}`}>
                    <span class={`h-1.5 w-1.5 rounded-full ${statusDot[dev.status] || 'bg-zinc-500'}`}></span>
                    {dev.status}
                  </span>
                  {#if dev.device_id === activeDeviceId}
                    <span class="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-300">
                      Bu Oturum
                    </span>
                  {/if}
                </div>
                <div class="break-all font-mono text-[11px] text-zinc-500">{dev.device_id}</div>
                <div class="text-xs text-zinc-400">
                  SAS: <span class="font-mono font-semibold tracking-wide text-zinc-200">{dev.sas_code}</span>
                </div>
              </div>

              <div class="flex flex-wrap items-center gap-2">
                {#if dev.status === 'pending' && activeDeviceId && localDevice}
                  {#if confirmingSasId === dev.device_id}
                    <div class="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/35 bg-amber-950/30 px-2.5 py-1.5">
                      <span class="text-[11px] text-amber-200">SAS eşleşti mi?</span>
                      <button
                        type="button"
                        onclick={() => handleApprovePending(dev)}
                        disabled={actingId === dev.device_id}
                        class="cursor-pointer rounded-md bg-emerald-500 px-2.5 py-1 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:opacity-50"
                      >
                        {actingId === dev.device_id ? 'İmzalanıyor...' : 'İmzala & Onayla'}
                      </button>
                      <button
                        type="button"
                        onclick={() => (confirmingSasId = '')}
                        class="cursor-pointer rounded-md border border-white/[0.08] bg-zinc-900 px-2 py-1 text-xs text-zinc-300 hover:text-zinc-100"
                      >
                        İptal
                      </button>
                    </div>
                  {:else}
                    <button
                      type="button"
                      onclick={() => (confirmingSasId = dev.device_id)}
                      class="flex cursor-pointer items-center gap-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-200 transition hover:bg-amber-500/20"
                    >
                      <Icon name="check" size={13} />
                      <span>Onayla (Trust Cert)</span>
                    </button>
                  {/if}
                {/if}

                {#if dev.status !== 'revoked'}
                  <button
                    type="button"
                    onclick={() => handleRevoke(dev)}
                    disabled={actingId === dev.device_id}
                    class="cursor-pointer rounded-lg border border-rose-500/25 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 transition hover:border-rose-500/45 hover:bg-rose-500/20 disabled:opacity-50"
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
