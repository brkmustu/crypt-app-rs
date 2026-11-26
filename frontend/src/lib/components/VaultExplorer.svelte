<script>
  import {
    deleteVault,
    downloadChunk,
    submitTransfer,
    uploadChunk,
    upsertVault
  } from '$lib/api.js';
  import { vaultCrypto } from '$lib/crypto-bridge.js';
  import { pushToast } from '$lib/toast.svelte.js';

  let {
    username,
    activeDeviceId,
    localDevice,
    devices = [],
    serverVaults = [],
    onSyncRefresh,
    registerLockHandler
  } = $props();

  // Ephemeral in-memory Matryoshka unlock stack: [{ vaultBlob, dekB64, payload }]
  let unlockedStack = $state([]);

  // Modals & forms
  let showCreateRoot = $state(false);
  let createName = $state('');
  let createDesc = $state('');
  let createPassword = $state('');
  let createKdf = $state('standard');
  let createWithRecovery = $state(true);

  let showCreateChild = $state(false);
  let childName = $state('');
  let childPassword = $state('');
  let childKdf = $state('standard');
  let childWithRecovery = $state(false);

  let recoveryDisplayModal = $state(null); // { title, vaultId, recoveryKey, recoveryHint }

  let unlockTarget = $state(null); // { vaultBlob, expectedParentId, replaceIndex: number | null }
  let unlockMode = $state('password'); // 'password' | 'recovery'
  let unlockSecret = $state('');

  // Item creation inside current unlocked layer
  let itemTab = $state('note'); // 'note' | 'secret' | 'file'
  let noteTitle = $state('');
  let noteBody = $state('');
  let secretTitle = $state('');
  let secretKey = $state('parola');
  let secretValue = $state('');
  let secretNotes = $state('');
  let revealedSecretIds = $state({});

  // Key management & Transfer modals
  let showRotateModal = $state(false);
  let rotateNewPassword = $state('');
  let rotateKdf = $state('standard');

  let showTransferModal = $state(false);
  let targetDeviceId = $state('');
  let transferTtl = $state(86400);

  let working = $state(false);

  function lockAllVaults() {
    unlockedStack = [];
    unlockTarget = null;
    unlockSecret = '';
    recoveryDisplayModal = null;
    showCreateRoot = false;
    createPassword = '';
    showCreateChild = false;
    childPassword = '';
    showRotateModal = false;
    rotateNewPassword = '';
    showTransferModal = false;
    noteBody = '';
    secretValue = '';
    secretNotes = '';
    revealedSecretIds = {};
  }

  function lockFromIndex(index) {
    unlockedStack = unlockedStack.slice(0, index);
    revealedSecretIds = {};
  }

  $effect(() => {
    if (registerLockHandler) {
      registerLockHandler(lockAllVaults);
    }
  });

  const activeLayer = $derived(
    unlockedStack.length > 0 ? unlockedStack[unlockedStack.length - 1] : null
  );

  const visibleRootVaults = $derived(serverVaults.filter((v) => !v.deleted_at));
  const trustedOtherDevices = $derived(
    devices.filter((d) => d.status === 'trusted' && d.device_id !== activeDeviceId)
  );

  function nowUnix() {
    return Math.floor(Date.now() / 1000);
  }

  async function saveUpdatedRoot(rootBlob, expectedRevision) {
    await upsertVault(rootBlob.vault_id, expectedRevision, rootBlob);
    if (onSyncRefresh) await onSyncRefresh();
  }

  async function persistLayerPayload(mutatedPayload) {
    if (unlockedStack.length === 0) return;

    // Seal bottom-most unlocked layer first, then bubble updated NestedVault blobs up to Root
    const nextStack = [...unlockedStack];
    const leafIdx = nextStack.length - 1;
    const oldRootRevision = nextStack[0].vaultBlob.revision;

    let currentBlob = await vaultCrypto.sealVaultUpdate(
      nextStack[leafIdx].vaultBlob,
      nextStack[leafIdx].dekB64,
      mutatedPayload
    );
    nextStack[leafIdx] = { ...nextStack[leafIdx], vaultBlob: currentBlob, payload: mutatedPayload };

    for (let i = leafIdx - 1; i >= 0; i -= 1) {
      const parent = nextStack[i];
      const childId = currentBlob.vault_id;
      const nextItems = parent.payload.items.map((item) => {
        if (item.type === 'nested_vault' && item.vault_id === childId) {
          return { type: 'nested_vault', ...currentBlob };
        }
        return item;
      });
      const updatedParentPayload = {
        ...parent.payload,
        metadata: { ...parent.payload.metadata, updated_at: nowUnix() },
        items: nextItems
      };
      currentBlob = await vaultCrypto.sealVaultUpdate(
        parent.vaultBlob,
        parent.dekB64,
        updatedParentPayload
      );
      nextStack[i] = { ...parent, vaultBlob: currentBlob, payload: updatedParentPayload };
    }

    await saveUpdatedRoot(nextStack[0].vaultBlob, oldRootRevision);
    unlockedStack = nextStack;
  }

  async function handleCreateRootVault(e) {
    e.preventDefault();
    if (!createName.trim() || !createPassword) {
      pushToast('warn', 'Eksik Bilgi', 'Kasa adı ve parola gereklidir.');
      return;
    }
    working = true;
    try {
      const ts = nowUnix();
      const payload = {
        depth: 1,
        metadata: {
          name: createName.trim(),
          description: createDesc.trim() || null,
          tags: [],
          created_at: ts,
          updated_at: ts
        },
        items: []
      };
      const res = await vaultCrypto.createRootVault(
        payload,
        createPassword,
        createKdf,
        createWithRecovery
      );
      await saveUpdatedRoot(res.vault, null);

      showCreateRoot = false;
      createName = '';
      createDesc = '';
      createPassword = '';

      if (res.recovery_key) {
        recoveryDisplayModal = {
          title: payload.metadata.name,
          vaultId: res.vault.vault_id,
          recoveryKey: res.recovery_key,
          recoveryHint: res.recovery_hint
        };
      }
      pushToast('success', 'Kök Kasa Oluşturuldu', 'İstemcide şifrelenip ScramDB ile senkronize edildi.');
    } catch (err) {
      pushToast('error', 'Kasa Oluşturulamadı', err?.message || 'İşlem başarısız.');
    } finally {
      working = false;
    }
  }

  async function handleUnlockSubmit(e) {
    e.preventDefault();
    if (!unlockTarget || !unlockSecret) return;
    working = true;
    try {
      const { vaultBlob, expectedParentId } = unlockTarget;
      const unlocked =
        unlockMode === 'recovery'
          ? await vaultCrypto.unlockVaultRecovery(vaultBlob, unlockSecret.trim(), expectedParentId)
          : await vaultCrypto.unlockVaultPassword(vaultBlob, unlockSecret, expectedParentId);

      const frame = {
        vaultBlob,
        dekB64: unlocked.dek_b64,
        payload: unlocked.payload
      };

      if (expectedParentId === null) {
        unlockedStack = [frame];
      } else {
        unlockedStack = [...unlockedStack, frame];
      }

      unlockTarget = null;
      unlockSecret = '';
      pushToast('success', 'Kasa Açıldı', `${unlocked.payload.metadata.name} (Katman ${unlocked.payload.depth})`);
    } catch (err) {
      pushToast('error', 'Kasa Açılamadı', err?.message || 'Parola, kurtarma anahtarı veya soy bağlamı hatalı.');
    } finally {
      working = false;
    }
  }

  async function handleCreateChildVault(e) {
    e.preventDefault();
    if (!activeLayer || !childName.trim() || !childPassword) return;
    working = true;
    try {
      const ts = nowUnix();
      const childPayload = {
        depth: activeLayer.payload.depth + 1,
        metadata: {
          name: childName.trim(),
          description: null,
          tags: [],
          created_at: ts,
          updated_at: ts
        },
        items: []
      };
      const res = await vaultCrypto.createNestedVault(
        activeLayer.vaultBlob.vault_id,
        activeLayer.payload.depth,
        childPayload,
        childPassword,
        childKdf,
        childWithRecovery
      );
      const nextPayload = {
        ...activeLayer.payload,
        metadata: { ...activeLayer.payload.metadata, updated_at: ts },
        items: [...activeLayer.payload.items, { type: 'nested_vault', ...res.vault }]
      };
      await persistLayerPayload(nextPayload);

      showCreateChild = false;
      childName = '';
      childPassword = '';

      if (res.recovery_key) {
        recoveryDisplayModal = {
          title: childPayload.metadata.name,
          vaultId: res.vault.vault_id,
          recoveryKey: res.recovery_key,
          recoveryHint: res.recovery_hint
        };
      }
      pushToast('success', 'Alt Matruşka Kasa Eklendi', `${childPayload.metadata.name} şifrelendi ve bağlandı.`);
    } catch (err) {
      pushToast('error', 'Alt Kasa Eklenemedi', err?.message || 'İşlem başarısız.');
    } finally {
      working = false;
    }
  }

  async function handleAddNote() {
    if (!activeLayer || !noteTitle.trim() || !noteBody.trim()) return;
    working = true;
    try {
      const ts = nowUnix();
      const note = {
        type: 'note',
        id: crypto.randomUUID(),
        title: noteTitle.trim(),
        body: noteBody,
        created_at: ts,
        updated_at: ts
      };
      await persistLayerPayload({
        ...activeLayer.payload,
        metadata: { ...activeLayer.payload.metadata, updated_at: ts },
        items: [...activeLayer.payload.items, note]
      });
      noteTitle = '';
      noteBody = '';
      pushToast('success', 'Not Eklendi', 'Kasa güncellendi ve senkronize edildi.');
    } catch (err) {
      pushToast('error', 'Hata', err?.message || 'Not kaydedilemedi.');
    } finally {
      working = false;
    }
  }

  async function handleAddSecret() {
    if (!activeLayer || !secretTitle.trim() || !secretKey.trim() || !secretValue) return;
    working = true;
    try {
      const ts = nowUnix();
      const secret = {
        type: 'secret',
        id: crypto.randomUUID(),
        title: secretTitle.trim(),
        fields: { [secretKey.trim()]: secretValue },
        notes: secretNotes.trim() || null,
        created_at: ts,
        updated_at: ts
      };
      await persistLayerPayload({
        ...activeLayer.payload,
        metadata: { ...activeLayer.payload.metadata, updated_at: ts },
        items: [...activeLayer.payload.items, secret]
      });
      secretTitle = '';
      secretValue = '';
      secretNotes = '';
      pushToast('success', 'Sır Eklendi', 'Yapılandırılmış sır kasa içinde şifrelendi.');
    } catch (err) {
      pushToast('error', 'Hata', err?.message || 'Sır kaydedilemedi.');
    } finally {
      working = false;
    }
  }

  async function handleFileUpload(event) {
    const file = event.target.files?.[0];
    if (!file || !activeLayer) return;
    working = true;
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      const { manifest, chunks } = await vaultCrypto.encryptFileChunked(
        activeLayer.vaultBlob.vault_id,
        file.name,
        file.type || 'application/octet-stream',
        bytes
      );

      for (let i = 0; i < manifest.chunks.length; i += 1) {
        const ref = manifest.chunks[i];
        await uploadChunk(ref.blob_id, activeLayer.vaultBlob.vault_id, chunks[i]);
      }

      const ts = nowUnix();
      await persistLayerPayload({
        ...activeLayer.payload,
        metadata: { ...activeLayer.payload.metadata, updated_at: ts },
        items: [...activeLayer.payload.items, { type: 'file', ...manifest }]
      });
      event.target.value = '';
      pushToast(
        'success',
        'Şifreli Dosya Yüklendi',
        `${file.name} (${chunks.length} parça AES-GCM-SIV → XChaCha20-Poly1305 ile yüklendi)`
      );
    } catch (err) {
      pushToast('error', 'Dosya Şifrelenemedi', err?.message || 'Yükleme başarısız.');
    } finally {
      working = false;
    }
  }

  async function handleFileDownload(manifest) {
    if (!activeLayer) return;
    working = true;
    try {
      const chunks = [];
      for (const ref of manifest.chunks) {
        const chunk = await downloadChunk(ref.blob_id);
        chunks.push(chunk);
      }
      const plainBytes = await vaultCrypto.decryptFileChunked(
        activeLayer.vaultBlob.vault_id,
        manifest,
        chunks
      );
      const blob = new Blob([plainBytes], {
        type: manifest.mime_type || 'application/octet-stream'
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = manifest.filename;
      a.click();
      URL.revokeObjectURL(url);
      pushToast('success', 'Dosya Çözüldü', `${manifest.filename} bütünlüğü doğrulanıp indirildi.`);
    } catch (err) {
      pushToast('error', 'Dosya Çözülemedi', err?.message || 'Parça bütünlüğü veya anahtar doğrulanamadı.');
    } finally {
      working = false;
    }
  }

  async function handleDeleteItem(idx) {
    if (!activeLayer) return;
    working = true;
    try {
      const ts = nowUnix();
      const nextItems = activeLayer.payload.items.filter((_, i) => i !== idx);
      await persistLayerPayload({
        ...activeLayer.payload,
        metadata: { ...activeLayer.payload.metadata, updated_at: ts },
        items: nextItems
      });
      pushToast('info', 'Öğe Kaldırıldı', 'Kasa güncellendi.');
    } catch (err) {
      pushToast('error', 'Hata', err?.message || 'Öğe silinemedi.');
    } finally {
      working = false;
    }
  }

  async function handleRotatePassword(e) {
    e.preventDefault();
    if (!activeLayer || !rotateNewPassword) return;
    working = true;
    try {
      const rotated = await vaultCrypto.rotateVaultPassword(
        activeLayer.vaultBlob,
        activeLayer.dekB64,
        rotateNewPassword,
        rotateKdf
      );
      // KeySlot mutation without body re-encryption: bump revision on root or replace KeySlot cleanly?
      // Since ScramDB enforces revision increment on updates, seal current payload on rotated blob:
      const oldRootRev = unlockedStack[0].vaultBlob.revision;
      const nextStack = [...unlockedStack];
      const idx = nextStack.length - 1;
      nextStack[idx] = { ...nextStack[idx], vaultBlob: rotated };
      unlockedStack = nextStack;
      await persistLayerPayload(activeLayer.payload);
      // Wait: persistLayerPayload used `oldRootRev` from inside the stack! Note if rotated on root,
      // `rotated` had same `revision`, then `persistLayerPayload` bumped `revision` by +1!
      void oldRootRev;
      showRotateModal = false;
      rotateNewPassword = '';
      pushToast('success', 'Parola Değiştirildi', 'DEK yeniden sarıldı ve senkronize edildi.');
    } catch (err) {
      pushToast('error', 'Parola Güncellenemedi', err?.message || 'İşlem başarısız.');
    } finally {
      working = false;
    }
  }

  async function collectInlineChunksForVault(payload) {
    const collected = [];
    for (const item of payload.items) {
      if (item.type === 'file') {
        for (const ref of item.chunks || []) {
          const chunk = await downloadChunk(ref.blob_id);
          collected.push(chunk);
        }
      }
    }
    return collected;
  }

  async function handleExportCvault() {
    if (!activeLayer) return;
    working = true;
    try {
      const inlineChunks = await collectInlineChunksForVault(activeLayer.payload);
      const bytes = await vaultCrypto.exportPortableBundle(activeLayer.vaultBlob, inlineChunks);
      const blob = new Blob([bytes], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${activeLayer.payload.metadata.name.replace(/\s+/g, '_')}.cvault`;
      a.click();
      URL.revokeObjectURL(url);
      pushToast('success', '.cvault Dışa Aktarıldı', 'Taşınabilir kasa demeti indirildi.');
    } catch (err) {
      pushToast('error', 'Dışa Aktarım Hatası', err?.message || 'Bundle üretilemedi.');
    } finally {
      working = false;
    }
  }

  async function handleImportCvault(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    working = true;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const bundle = await vaultCrypto.parsePortableBundle(bytes);
      const inlineChunks = Object.values(bundle.inline_chunks || {});
      for (const chunk of inlineChunks) {
        const bin = atob(chunk.ciphertext_b64);
        const raw = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) raw[i] = bin.charCodeAt(i);
        const digest = await window.crypto.subtle.digest('SHA-256', raw);
        const blobId = Array.from(new Uint8Array(digest))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        await uploadChunk(blobId, bundle.vault.vault_id, chunk);
      }
      await upsertVault(bundle.vault.vault_id, null, bundle.vault);
      event.target.value = '';
      if (onSyncRefresh) await onSyncRefresh();
      pushToast('success', '.cvault İçe Aktarıldı', 'Kasa ve ekli dosyalar ScramDB ile senkronize edildi.');
    } catch (err) {
      pushToast('error', 'İçe Aktarım Hatası', err?.message || 'Geçersiz .cvault paketi.');
    } finally {
      working = false;
    }
  }

  async function handleSendTransfer(e) {
    e.preventDefault();
    if (!activeLayer || !localDevice || !targetDeviceId) return;
    const recipient = devices.find((d) => d.device_id === targetDeviceId);
    if (!recipient?.public_identity) return;

    working = true;
    try {
      const inlineChunks = await collectInlineChunksForVault(activeLayer.payload);
      const envelope = await vaultCrypto.sealDeviceTransfer(
        localDevice.secretJson,
        recipient.public_identity,
        username,
        'push_once',
        Number(transferTtl),
        activeLayer.vaultBlob,
        inlineChunks
      );
      await submitTransfer(envelope);
      showTransferModal = false;
      pushToast(
        'success',
        'Aktarım Gönderildi',
        `${recipient.device_name} cihazına ML-KEM-1024 + Ed25519 zarfı iletildi.`
      );
    } catch (err) {
      pushToast('error', 'Aktarım Gönderilemedi', err?.message || 'İşlem başarısız.');
    } finally {
      working = false;
    }
  }

  async function handleDeleteRootVault(vaultId) {
    working = true;
    try {
      await deleteVault(vaultId);
      if (unlockedStack[0]?.vaultBlob?.vault_id === vaultId) {
        lockAllVaults();
      }
      if (onSyncRefresh) await onSyncRefresh();
      pushToast('warn', 'Kasa Silindi', 'Diğer cihazlara silme sinyali yayınlandı.');
    } catch (err) {
      pushToast('error', 'Silme Başarısız', err?.message || 'Kasa silinemedi.');
    } finally {
      working = false;
    }
  }

  function downloadRecoveryTxt() {
    if (!recoveryDisplayModal) return;
    const content = `Crypt-App Recovery Key\nKasa: ${recoveryDisplayModal.title}\nVault ID: ${recoveryDisplayModal.vaultId}\nHint: ${recoveryDisplayModal.recoveryHint}\nRecovery Key: ${recoveryDisplayModal.recoveryKey}\n`;
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `recovery-${recoveryDisplayModal.vaultId.slice(0, 8)}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }
</script>

<div class="space-y-6">
  <!-- Breadcrumb Bar -->
  <div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-slate-900/70 px-5 py-3">
    <div class="flex flex-wrap items-center gap-2 text-sm">
      <button
        type="button"
        onclick={lockAllVaults}
        class={`cursor-pointer rounded-lg px-2.5 py-1 font-medium transition ${
          unlockedStack.length === 0
            ? 'bg-emerald-500/20 text-emerald-300'
            : 'text-slate-300 hover:bg-slate-800'
        }`}
      >
        Kök Kasalar ({visibleRootVaults.length})
      </button>

      {#each unlockedStack as frame, idx (frame.vaultBlob.vault_id)}
        <span class="text-slate-600">/</span>
        <button
          type="button"
          onclick={() => lockFromIndex(idx + 1)}
          class={`cursor-pointer rounded-lg px-2.5 py-1 font-medium transition ${
            idx === unlockedStack.length - 1
              ? 'bg-emerald-500/20 text-emerald-300'
              : 'text-slate-300 hover:bg-slate-800'
          }`}
        >
          {frame.payload.metadata.name}
          <span class="ml-1 text-[10px] opacity-75">({frame.payload.depth}/16)</span>
        </button>
      {/each}
    </div>

    <div class="flex flex-wrap items-center gap-2">
      {#if unlockedStack.length === 0}
        <label class="cursor-pointer rounded-xl border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700">
          .cvault İçe Aktar
          <input type="file" accept=".cvault,application/octet-stream" class="hidden" onchange={handleImportCvault} />
        </label>
        <button
          type="button"
          onclick={() => (showCreateRoot = true)}
          disabled={!activeDeviceId}
          class="cursor-pointer rounded-xl bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
        >
          + Yeni Kök Kasa
        </button>
      {:else}
        <button
          type="button"
          onclick={() => (showCreateChild = true)}
          disabled={activeLayer.payload.depth >= 16}
          class="cursor-pointer rounded-xl bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
        >
          + İç Kasa (Matruşka)
        </button>
        <button
          type="button"
          onclick={handleExportCvault}
          class="cursor-pointer rounded-xl border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
        >
          .cvault Dışa Aktar
        </button>
        <button
          type="button"
          onclick={() => {
            targetDeviceId = trustedOtherDevices[0]?.device_id || '';
            showTransferModal = true;
          }}
          disabled={trustedOtherDevices.length === 0}
          class="cursor-pointer rounded-xl border border-sky-500/40 bg-sky-950/60 px-3 py-1.5 text-xs font-semibold text-sky-200 hover:bg-sky-900/60 disabled:opacity-50"
        >
          Cihaza Gönder
        </button>
        <button
          type="button"
          onclick={() => (showRotateModal = true)}
          class="cursor-pointer rounded-xl border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
        >
          Parola Değiştir
        </button>
        <button
          type="button"
          onclick={() => lockFromIndex(unlockedStack.length - 1)}
          class="cursor-pointer rounded-xl border border-amber-500/40 bg-amber-950/50 px-3 py-1.5 text-xs font-semibold text-amber-200 hover:bg-amber-900/50"
        >
          Bu Katmanı Kilitle
        </button>
      {/if}
    </div>
  </div>

  <!-- Root Vaults Grid OR Active Unlocked Layer -->
  {#if !activeLayer}
    {#if visibleRootVaults.length === 0}
      <div class="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-12 text-center">
        <p class="text-sm text-slate-300">Henüz senkronize edilmiş şifreli kök kasanız yok.</p>
        <p class="mt-1 text-xs text-slate-500">
          Birden fazla yan yana kök kasa açabilir, her birinin içine bağımsız parolalı matruşka kasalar yerleştirebilirsiniz.
        </p>
      </div>
    {:else}
      <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {#each visibleRootVaults as entry (entry.vault_id)}
          <div class="flex flex-col justify-between rounded-2xl border border-slate-800 bg-slate-900/75 p-5 shadow-lg">
            <div>
              <div class="flex items-center justify-between">
                <span class="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                  Rev #{entry.revision}
                </span>
                <span class="text-[11px] text-slate-400">
                  {entry.vault.key_slots?.length || 1} KeySlot
                </span>
              </div>
              <div class="mt-3 font-mono text-xs text-emerald-300">
                {entry.vault_id}
              </div>
              <p class="mt-1 text-xs text-slate-400">
                Güncelleyen cihaz: {entry.updated_by_device_id.slice(0, 14)}…
              </p>
              <p class="mt-1 text-[11px] text-slate-500">
                Zero-Knowledge kasa adı ve içeriği açılmadan sunucu veya istemci tarafından okunamaz.
              </p>
            </div>

            <div class="mt-5 flex gap-2">
              <button
                type="button"
                onclick={() => {
                  unlockTarget = { vaultBlob: entry.vault, expectedParentId: null };
                  unlockMode = 'password';
                  unlockSecret = '';
                }}
                class="flex-1 cursor-pointer rounded-xl bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                Kasayı Aç
              </button>
              <button
                type="button"
                onclick={() => handleDeleteRootVault(entry.vault_id)}
                class="cursor-pointer rounded-xl border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200 hover:bg-rose-900/50"
              >
                Sil
              </button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  {:else}
    <!-- Active Unlocked Layer Contents -->
    <div class="grid gap-6 lg:grid-cols-3">
      <!-- Left: Add Items -->
      <section class="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <div class="mb-4 flex gap-1 rounded-xl bg-slate-950 p-1">
          <button
            type="button"
            onclick={() => (itemTab = 'note')}
            class={`flex-1 cursor-pointer rounded-lg py-1.5 text-xs font-semibold ${itemTab === 'note' ? 'bg-slate-800 text-white' : 'text-slate-400'}`}
          >
            Not Ekle
          </button>
          <button
            type="button"
            onclick={() => (itemTab = 'secret')}
            class={`flex-1 cursor-pointer rounded-lg py-1.5 text-xs font-semibold ${itemTab === 'secret' ? 'bg-slate-800 text-white' : 'text-slate-400'}`}
          >
            Sır Ekle
          </button>
          <button
            type="button"
            onclick={() => (itemTab = 'file')}
            class={`flex-1 cursor-pointer rounded-lg py-1.5 text-xs font-semibold ${itemTab === 'file' ? 'bg-slate-800 text-white' : 'text-slate-400'}`}
          >
            Dosya Yükle
          </button>
        </div>

        {#if itemTab === 'note'}
          <div class="space-y-3">
            <input
              type="text"
              bind:value={noteTitle}
              placeholder="Not başlığı"
              class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white outline-none focus:border-emerald-400"
            />
            <textarea
              rows="4"
              bind:value={noteBody}
              placeholder="Şifreli not içeriği..."
              class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white outline-none focus:border-emerald-400"
            ></textarea>
            <button
              type="button"
              onclick={handleAddNote}
              disabled={working}
              class="w-full cursor-pointer rounded-xl bg-emerald-600 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
            >
              Notu Şifrele & Kaydet
            </button>
          </div>
        {:else if itemTab === 'secret'}
          <div class="space-y-3">
            <input
              type="text"
              bind:value={secretTitle}
              placeholder="Sır adı (örn. Banka / Sunucu SSH)"
              class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white outline-none focus:border-emerald-400"
            />
            <div class="grid grid-cols-2 gap-2">
              <input
                type="text"
                bind:value={secretKey}
                placeholder="Alan (örn. api_key)"
                class="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white outline-none focus:border-emerald-400"
              />
              <input
                type="password"
                bind:value={secretValue}
                placeholder="Gizli değer"
                class="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white outline-none focus:border-emerald-400"
              />
            </div>
            <input
              type="text"
              bind:value={secretNotes}
              placeholder="Opsiyonel açıklama"
              class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white outline-none focus:border-emerald-400"
            />
            <button
              type="button"
              onclick={handleAddSecret}
              disabled={working}
              class="w-full cursor-pointer rounded-xl bg-emerald-600 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
            >
              Sırrı Şifrele & Kaydet
            </button>
          </div>
        {:else}
          <div class="space-y-3">
            <p class="text-xs text-slate-400">
              Dosyalar tarayıcı Worker içinde 256 KiB parçalara bölünür; her parça bağımsız HKDF + kaskad AEAD ile şifrelenir.
            </p>
            <label class="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-slate-950/60 p-6 text-center hover:border-emerald-500">
              <span class="text-xs font-semibold text-emerald-300">Dosya Seç & Parçalı Şifrele</span>
              <span class="mt-1 text-[11px] text-slate-500">PDF, fotoğraf, yedek dosyaları vb.</span>
              <input type="file" class="hidden" onchange={handleFileUpload} disabled={working} />
            </label>
          </div>
        {/if}
      </section>

      <!-- Right: Unlocked Items & Child Matryoshka Vaults -->
      <section class="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 lg:col-span-2">
        <div class="mb-4 flex items-center justify-between">
          <div>
            <h2 class="text-lg font-semibold text-white">{activeLayer.payload.metadata.name}</h2>
            <p class="text-xs text-slate-400">
              Katman {activeLayer.payload.depth}/{16} • {activeLayer.payload.items.length} öğe
            </p>
          </div>
          <span class="rounded-full bg-emerald-500/15 px-2.5 py-1 text-[11px] font-semibold text-emerald-300">
            DEK Bellekte Açık
          </span>
        </div>

        {#if activeLayer.payload.items.length === 0}
          <div class="rounded-xl border border-dashed border-slate-700 p-8 text-center text-sm text-slate-400">
            Bu kasa henüz boş. Not, sır, şifreli dosya veya içine yeni bir Matruşka kasa ekleyebilirsiniz.
          </div>
        {:else}
          <div class="space-y-3">
            {#each activeLayer.payload.items as item, idx (item.vault_id || item.file_id || item.id || idx)}
              {#if item.type === 'nested_vault'}
                <div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-indigo-500/35 bg-indigo-950/35 p-4">
                  <div>
                    <div class="flex items-center gap-2">
                      <span class="rounded bg-indigo-500/30 px-2 py-0.5 text-[10px] font-bold uppercase text-indigo-200">
                        Matruşka Kasa
                      </span>
                      <span class="font-mono text-xs text-indigo-200">{item.vault_id}</span>
                    </div>
                    <p class="mt-1 text-[11px] text-slate-400">
                      Soy bağlamlı kilitli alt kasa • Kendi bağımsız parolası ile açılır
                    </p>
                  </div>
                  <div class="flex gap-2">
                    <button
                      type="button"
                      onclick={() => {
                        unlockTarget = {
                          vaultBlob: item,
                          expectedParentId: activeLayer.vaultBlob.vault_id
                        };
                        unlockMode = 'password';
                        unlockSecret = '';
                      }}
                      class="cursor-pointer rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
                    >
                      İçeri Gir & Aç
                    </button>
                    <button
                      type="button"
                      onclick={() => handleDeleteItem(idx)}
                      class="cursor-pointer rounded-lg border border-rose-500/40 px-2.5 py-1.5 text-xs text-rose-200"
                    >
                      Sil
                    </button>
                  </div>
                </div>
              {:else if item.type === 'file'}
                <div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-sky-500/30 bg-sky-950/25 p-4">
                  <div>
                    <div class="flex items-center gap-2">
                      <span class="rounded bg-sky-500/20 px-2 py-0.5 text-[10px] font-bold uppercase text-sky-200">
                        Dosya ({item.chunk_count} parça)
                      </span>
                      <span class="text-sm font-semibold text-white">{item.filename}</span>
                    </div>
                    <p class="mt-1 font-mono text-[11px] text-slate-400">
                      {item.total_plaintext_bytes} bayt • SHA-256: {item.plaintext_sha256.slice(0, 16)}…
                    </p>
                  </div>
                  <div class="flex gap-2">
                    <button
                      type="button"
                      onclick={() => handleFileDownload(item)}
                      disabled={working}
                      class="cursor-pointer rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-60"
                    >
                      İndir & Çöz
                    </button>
                    <button
                      type="button"
                      onclick={() => handleDeleteItem(idx)}
                      class="cursor-pointer rounded-lg border border-rose-500/40 px-2.5 py-1.5 text-xs text-rose-200"
                    >
                      Sil
                    </button>
                  </div>
                </div>
              {:else if item.type === 'secret'}
                <div class="rounded-xl border border-emerald-500/25 bg-slate-950/70 p-4">
                  <div class="flex items-center justify-between gap-2">
                    <div class="flex items-center gap-2">
                      <span class="rounded bg-emerald-500/20 px-2 py-0.5 text-[10px] font-bold uppercase text-emerald-300">
                        Sır
                      </span>
                      <span class="text-sm font-semibold text-white">{item.title}</span>
                    </div>
                    <div class="flex gap-2">
                      <button
                        type="button"
                        onclick={() =>
                          (revealedSecretIds = {
                            ...revealedSecretIds,
                            [item.id]: !revealedSecretIds[item.id]
                          })}
                        class="cursor-pointer rounded bg-slate-800 px-2.5 py-1 text-xs text-slate-200"
                      >
                        {revealedSecretIds[item.id] ? 'Gizle' : 'Göster'}
                      </button>
                      <button
                        type="button"
                        onclick={() => handleDeleteItem(idx)}
                        class="cursor-pointer rounded border border-rose-500/40 px-2.5 py-1 text-xs text-rose-200"
                      >
                        Sil
                      </button>
                    </div>
                  </div>
                  <div class="mt-2 space-y-1 font-mono text-xs text-slate-300">
                    {#each Object.entries(item.fields || {}) as [k, v]}
                      <div>
                        <span class="text-slate-500">{k}:</span>
                        <span class="ml-2">{revealedSecretIds[item.id] ? v : '••••••••••••'}</span>
                      </div>
                    {/each}
                  </div>
                </div>
              {:else if item.type === 'note'}
                <div class="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
                  <div class="flex items-center justify-between gap-2">
                    <span class="text-sm font-semibold text-white">{item.title}</span>
                    <button
                      type="button"
                      onclick={() => handleDeleteItem(idx)}
                      class="cursor-pointer rounded border border-rose-500/40 px-2.5 py-1 text-xs text-rose-200"
                    >
                      Sil
                    </button>
                  </div>
                  <p class="mt-2 whitespace-pre-wrap text-xs text-slate-300">{item.body}</p>
                </div>
              {/if}
            {/each}
          </div>
        {/if}
      </section>
    </div>
  {/if}
</div>

<!-- Modal: Create Root Vault -->
{#if showCreateRoot}
  <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
    <form
      onsubmit={handleCreateRootVault}
      class="w-full max-w-md space-y-4 rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl"
    >
      <h3 class="text-base font-semibold text-white">Yeni Kök Kasa Oluştur</h3>
      <input
        type="text"
        bind:value={createName}
        placeholder="Kasa adı (örn. Kişisel / İş)"
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      />
      <input
        type="text"
        bind:value={createDesc}
        placeholder="Açıklama (opsiyonel)"
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      />
      <input
        type="password"
        bind:value={createPassword}
        placeholder="Kasa parolası"
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      />
      <select
        bind:value={createKdf}
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      >
        <option value="standard">Argon2id Standart (64 MiB)</option>
        <option value="mobile">Argon2id Hafif / Mobil (32 MiB)</option>
      </select>
      <label class="flex items-center gap-2 text-xs text-slate-300">
        <input type="checkbox" bind:checked={createWithRecovery} />
        İsteğe bağlı 256-bit Kurtarma Anahtarı (Recovery Key) oluştur
      </label>
      <div class="flex justify-end gap-2 pt-2">
        <button
          type="button"
          onclick={() => {
            showCreateRoot = false;
            createPassword = '';
          }}
          class="cursor-pointer rounded-xl bg-slate-800 px-4 py-2 text-xs text-slate-300"
        >
          İptal
        </button>
        <button
          type="submit"
          disabled={working}
          class="cursor-pointer rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
        >
          {working ? 'Şifreleniyor...' : 'Oluştur & Senkronize Et'}
        </button>
      </div>
    </form>
  </div>
{/if}

<!-- Modal: Create Nested Child Vault -->
{#if showCreateChild}
  <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
    <form
      onsubmit={handleCreateChildVault}
      class="w-full max-w-md space-y-4 rounded-2xl border border-indigo-500/40 bg-slate-900 p-6 shadow-2xl"
    >
      <h3 class="text-base font-semibold text-white">İç Kasa (Matruşka) Ekle</h3>
      <p class="text-xs text-slate-400">
        Üst kasa açılmadan bu alt kasanın varlığı dahi bilinemez; tamamen bağımsız bir parolası olur.
      </p>
      <input
        type="text"
        bind:value={childName}
        placeholder="Alt kasa adı (örn. Finans / Soğuk Cüzdan)"
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      />
      <input
        type="password"
        bind:value={childPassword}
        placeholder="Bağımsız alt kasa parolası"
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      />
      <select
        bind:value={childKdf}
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      >
        <option value="standard">Argon2id Standart (64 MiB)</option>
        <option value="mobile">Argon2id Hafif / Mobil (32 MiB)</option>
      </select>
      <label class="flex items-center gap-2 text-xs text-slate-300">
        <input type="checkbox" bind:checked={childWithRecovery} />
        Bu alt kasa için de Kurtarma Anahtarı oluştur
      </label>
      <div class="flex justify-end gap-2 pt-2">
        <button
          type="button"
          onclick={() => {
            showCreateChild = false;
            childPassword = '';
          }}
          class="cursor-pointer rounded-xl bg-slate-800 px-4 py-2 text-xs text-slate-300"
        >
          İptal
        </button>
        <button
          type="submit"
          disabled={working}
          class="cursor-pointer rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-60"
        >
          {working ? 'Şifreleniyor...' : 'Alt Kasayı Ekle'}
        </button>
      </div>
    </form>
  </div>
{/if}

<!-- Modal: Unlock Vault (Password or Recovery Key) -->
{#if unlockTarget}
  <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
    <form
      onsubmit={handleUnlockSubmit}
      class="w-full max-w-md space-y-4 rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl"
    >
      <h3 class="text-base font-semibold text-white">Kasa Kilidini Aç</h3>
      <div class="flex gap-1 rounded-xl bg-slate-950 p-1">
        <button
          type="button"
          onclick={() => (unlockMode = 'password')}
          class={`flex-1 cursor-pointer rounded-lg py-1.5 text-xs font-semibold ${unlockMode === 'password' ? 'bg-slate-800 text-white' : 'text-slate-400'}`}
        >
          Parola ile Aç
        </button>
        <button
          type="button"
          onclick={() => (unlockMode = 'recovery')}
          class={`flex-1 cursor-pointer rounded-lg py-1.5 text-xs font-semibold ${unlockMode === 'recovery' ? 'bg-slate-800 text-white' : 'text-slate-400'}`}
        >
          Kurtarma Anahtarı
        </button>
      </div>
      <input
        type={unlockMode === 'password' ? 'password' : 'text'}
        bind:value={unlockSecret}
        placeholder={unlockMode === 'password' ? 'Kasa parolanız' : 'XXXX-XXXX-... (64 hex)'}
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white font-mono"
      />
      <div class="flex justify-end gap-2">
        <button
          type="button"
          onclick={() => {
            unlockTarget = null;
            unlockSecret = '';
          }}
          class="cursor-pointer rounded-xl bg-slate-800 px-4 py-2 text-xs text-slate-300"
        >
          İptal
        </button>
        <button
          type="submit"
          disabled={working}
          class="cursor-pointer rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
        >
          {working ? 'Çözülüyor...' : 'Kilidi Aç'}
        </button>
      </div>
    </form>
  </div>
{/if}

<!-- Modal: Rotate Password -->
{#if showRotateModal}
  <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
    <form
      onsubmit={handleRotatePassword}
      class="w-full max-w-md space-y-4 rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl"
    >
      <h3 class="text-base font-semibold text-white">Kasa Parolasını Değiştir</h3>
      <input
        type="password"
        bind:value={rotateNewPassword}
        placeholder="Yeni kasa parolası"
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      />
      <select
        bind:value={rotateKdf}
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      >
        <option value="standard">Argon2id Standart (64 MiB)</option>
        <option value="mobile">Argon2id Hafif / Mobil (32 MiB)</option>
      </select>
      <div class="flex justify-end gap-2">
        <button
          type="button"
          onclick={() => {
            showRotateModal = false;
            rotateNewPassword = '';
          }}
          class="cursor-pointer rounded-xl bg-slate-800 px-4 py-2 text-xs text-slate-300"
        >
          İptal
        </button>
        <button
          type="submit"
          disabled={working}
          class="cursor-pointer rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white"
        >
          Parolayı Güncelle
        </button>
      </div>
    </form>
  </div>
{/if}

<!-- Modal: Send Transfer to Another Device -->
{#if showTransferModal}
  <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
    <form
      onsubmit={handleSendTransfer}
      class="w-full max-w-md space-y-4 rounded-2xl border border-sky-500/40 bg-slate-900 p-6 shadow-2xl"
    >
      <h3 class="text-base font-semibold text-white">Başka Cihaza Şifreli Gönder (PushOnce)</h3>
      <select
        bind:value={targetDeviceId}
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      >
        {#each trustedOtherDevices as d (d.device_id)}
          <option value={d.device_id}>{d.device_name} ({d.platform}) — {d.device_id.slice(0, 12)}…</option>
        {/each}
      </select>
      <select
        bind:value={transferTtl}
        class="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
      >
        <option value={3600}>1 Saat Geçerlilik (TTL)</option>
        <option value={86400}>24 Saat Geçerlilik (TTL)</option>
        <option value={604800}>7 Gün Geçerlilik (TTL)</option>
      </select>
      <div class="flex justify-end gap-2">
        <button
          type="button"
          onclick={() => (showTransferModal = false)}
          class="cursor-pointer rounded-xl bg-slate-800 px-4 py-2 text-xs text-slate-300"
        >
          İptal
        </button>
        <button
          type="submit"
          disabled={working}
          class="cursor-pointer rounded-xl bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-60"
        >
          {working ? 'Kapsülleniyor...' : 'ML-KEM-1024 + Ed25519 Gönder'}
        </button>
      </div>
    </form>
  </div>
{/if}

<!-- Modal: One-Time Recovery Key Display -->
{#if recoveryDisplayModal}
  <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
    <div class="w-full max-w-lg space-y-4 rounded-2xl border border-amber-500/50 bg-slate-900 p-6 shadow-2xl">
      <h3 class="text-base font-semibold text-amber-300">
        Kurtarma Anahtarınızı Güvenle Saklayın ({recoveryDisplayModal.title})
      </h3>
      <p class="text-xs text-slate-300">
        Bu anahtar sunucuda saklanmaz ve bir daha görüntülenmez. Parolanızı unutursanız kasanızı yalnızca bu anahtarla açabilirsiniz.
      </p>
      <div class="break-all rounded-xl border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-emerald-300">
        {recoveryDisplayModal.recoveryKey}
      </div>
      <div class="flex justify-end gap-2">
        <button
          type="button"
          onclick={downloadRecoveryTxt}
          class="cursor-pointer rounded-xl border border-amber-500/40 bg-amber-950/60 px-4 py-2 text-xs font-semibold text-amber-200"
        >
          .txt İndir
        </button>
        <button
          type="button"
          onclick={() => (recoveryDisplayModal = null)}
          class="cursor-pointer rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white"
        >
          Kaydettim, Kapat
        </button>
      </div>
    </div>
  </div>
{/if}
