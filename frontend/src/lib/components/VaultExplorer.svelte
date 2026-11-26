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
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';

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

  let unlockTarget = $state(null); // { vaultBlob, expectedParentId }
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
  let copiedKey = $state('');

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

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 1024) return `${bytes || 0} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  async function copyText(id, text) {
    try {
      await navigator.clipboard.writeText(text);
      copiedKey = id;
      setTimeout(() => {
        if (copiedKey === id) copiedKey = '';
      }, 1800);
    } catch {
      pushToast('warn', 'Kopyalanamadı', 'Pano erişimi tarayıcı tarafından engellendi.');
    }
  }

  async function saveUpdatedRoot(rootBlob, expectedRevision) {
    await upsertVault(rootBlob.vault_id, expectedRevision, rootBlob);
    if (onSyncRefresh) await onSyncRefresh();
  }

  async function persistLayerPayload(mutatedPayload) {
    if (unlockedStack.length === 0) return;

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
      const oldRootRev = unlockedStack[0].vaultBlob.revision;
      const nextStack = [...unlockedStack];
      const idx = nextStack.length - 1;
      nextStack[idx] = { ...nextStack[idx], vaultBlob: rotated };
      unlockedStack = nextStack;
      await persistLayerPayload(activeLayer.payload);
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
  <!-- Breadcrumb & Layer Action Bar -->
  <div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-white/[0.08] bg-zinc-900/50 px-4 py-3">
    <div class="flex flex-wrap items-center gap-1.5 text-xs">
      <button
        type="button"
        onclick={lockAllVaults}
        class={`flex cursor-pointer items-center gap-1.5 rounded-lg px-2.5 py-1.5 font-medium transition ${
          unlockedStack.length === 0
            ? 'bg-white/[0.08] text-zinc-100'
            : 'text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200'
        }`}
      >
        <Icon name="layers" size={14} class={unlockedStack.length === 0 ? 'text-emerald-400' : 'text-zinc-500'} />
        <span>Kök Kasalar</span>
        <span class="font-mono text-[11px] text-zinc-500 tabular-nums">({visibleRootVaults.length})</span>
      </button>

      {#each unlockedStack as frame, idx (frame.vaultBlob.vault_id)}
        <Icon name="chevron-right" size={14} class="text-zinc-600" />
        <button
          type="button"
          onclick={() => lockFromIndex(idx + 1)}
          class={`flex cursor-pointer items-center gap-1.5 rounded-lg px-2.5 py-1.5 font-medium transition ${
            idx === unlockedStack.length - 1
              ? 'border border-emerald-500/25 bg-emerald-500/10 text-emerald-300'
              : 'text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200'
          }`}
        >
          <span>{frame.payload.metadata.name}</span>
          <span class="font-mono text-[10px] opacity-70 tabular-nums">{frame.payload.depth}/16</span>
        </button>
      {/each}
    </div>

    <div class="flex flex-wrap items-center gap-2">
      {#if unlockedStack.length === 0}
        <label class="flex cursor-pointer items-center gap-1.5 rounded-xl border border-white/[0.08] bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-white/[0.16] hover:text-zinc-100">
          <Icon name="upload" size={13} />
          <span>.cvault İçe Aktar</span>
          <input type="file" accept=".cvault,application/octet-stream" class="hidden" onchange={handleImportCvault} />
        </label>
        <button
          type="button"
          onclick={() => (showCreateRoot = true)}
          disabled={!activeDeviceId}
          class="flex cursor-pointer items-center gap-1.5 rounded-xl bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-45"
        >
          <Icon name="plus" size={14} />
          <span>Yeni Kasa</span>
        </button>
      {:else}
        <button
          type="button"
          onclick={() => (showCreateChild = true)}
          disabled={activeLayer.payload.depth >= 16}
          class="flex cursor-pointer items-center gap-1.5 rounded-xl bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:opacity-45"
        >
          <Icon name="plus" size={14} />
          <span>İç Kasa</span>
        </button>
        <button
          type="button"
          onclick={handleExportCvault}
          class="flex cursor-pointer items-center gap-1.5 rounded-xl border border-white/[0.08] bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-white/[0.16] hover:text-zinc-100"
        >
          <Icon name="download" size={13} />
          <span>.cvault</span>
        </button>
        <button
          type="button"
          onclick={() => {
            targetDeviceId = trustedOtherDevices[0]?.device_id || '';
            showTransferModal = true;
          }}
          disabled={trustedOtherDevices.length === 0}
          class="flex cursor-pointer items-center gap-1.5 rounded-xl border border-white/[0.08] bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-white/[0.16] hover:text-zinc-100 disabled:opacity-45"
        >
          <Icon name="send" size={13} />
          <span>Gönder</span>
        </button>
        <button
          type="button"
          onclick={() => (showRotateModal = true)}
          class="flex cursor-pointer items-center gap-1.5 rounded-xl border border-white/[0.08] bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-white/[0.16] hover:text-zinc-100"
        >
          <Icon name="key" size={13} />
          <span>Parola</span>
        </button>
        <button
          type="button"
          onclick={() => lockFromIndex(unlockedStack.length - 1)}
          class="flex cursor-pointer items-center gap-1.5 rounded-xl border border-amber-500/25 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-200 transition hover:bg-amber-500/20"
        >
          <Icon name="lock" size={13} />
          <span>Kilitle</span>
        </button>
      {/if}
    </div>
  </div>

  <!-- Root Vaults Grid OR Active Unlocked Layer -->
  {#if !activeLayer}
    {#if visibleRootVaults.length === 0}
      <div class="flex flex-col items-center justify-center rounded-2xl border border-dashed border-white/[0.09] bg-zinc-900/30 px-6 py-16 text-center">
        <div class="mb-4 flex h-12 w-12 items-center justify-center rounded-2xl border border-white/[0.08] bg-zinc-900 text-zinc-400">
          <Icon name="lock" size={20} />
        </div>
        <p class="text-sm font-medium text-zinc-200">Henüz senkronize edilmiş şifreli kasanız yok</p>
        <p class="mt-1.5 max-w-md text-xs leading-relaxed text-zinc-500">
          Yan yana bağımsız kök kasalar açabilir, her birinin içine kendi parolasına sahip iç içe Matruşka kasalar yerleştirebilirsiniz.
        </p>
      </div>
    {:else}
      <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {#each visibleRootVaults as entry (entry.vault_id)}
          <div class="group flex flex-col justify-between rounded-2xl border border-white/[0.08] bg-zinc-900/50 p-5 transition hover:border-white/[0.16]">
            <div>
              <div class="flex items-center justify-between gap-2">
                <div class="flex h-8 w-8 items-center justify-center rounded-lg border border-white/[0.08] bg-zinc-950 text-emerald-400">
                  <Icon name="lock" size={15} />
                </div>
                <div class="flex items-center gap-1.5 font-mono text-[10px] text-zinc-400 tabular-nums">
                  <span class="rounded border border-white/[0.07] bg-zinc-950 px-2 py-0.5">
                    Rev #{entry.revision}
                  </span>
                  <span class="rounded border border-white/[0.07] bg-zinc-950 px-2 py-0.5">
                    {entry.vault.key_slots?.length || 1} Slot
                  </span>
                </div>
              </div>

              <div class="mt-4 truncate font-mono text-xs font-medium text-zinc-200" title={entry.vault_id}>
                {entry.vault_id}
              </div>
              <p class="mt-1 font-mono text-[11px] text-zinc-500">
                Cihaz: {entry.updated_by_device_id.slice(0, 12)}…
              </p>
              <p class="mt-2.5 text-[11px] leading-relaxed text-zinc-500">
                Zero-Knowledge kapsülü: kilit açılmadan kasa adı ve içeriği okunamaz.
              </p>
            </div>

            <div class="mt-5 flex items-center gap-2 border-t border-white/[0.06] pt-4">
              <button
                type="button"
                onclick={() => {
                  unlockTarget = { vaultBlob: entry.vault, expectedParentId: null };
                  unlockMode = 'password';
                  unlockSecret = '';
                }}
                class="flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-xl bg-emerald-500 px-3 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400"
              >
                <Icon name="unlock" size={14} />
                <span>Kilidi Aç</span>
              </button>
              <button
                type="button"
                onclick={() => handleDeleteRootVault(entry.vault_id)}
                title="Kasayı sil"
                aria-label="Kasayı sil"
                class="cursor-pointer rounded-xl border border-white/[0.08] bg-zinc-950 p-2 text-zinc-500 transition hover:border-rose-500/35 hover:text-rose-300"
              >
                <Icon name="trash" size={15} />
              </button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  {:else}
    <!-- Active Unlocked Layer Contents -->
    <div class="grid gap-6 lg:grid-cols-12">
      <!-- Left: Add Items Composer -->
      <section class="h-fit rounded-2xl border border-white/[0.08] bg-zinc-900/50 p-5 lg:col-span-4">
        <div class="mb-4 grid grid-cols-3 gap-1 rounded-xl border border-white/[0.06] bg-zinc-950/90 p-1">
          <button
            type="button"
            onclick={() => (itemTab = 'note')}
            class={`flex cursor-pointer items-center justify-center gap-1.5 rounded-lg py-1.5 text-xs font-medium transition ${
              itemTab === 'note' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            <Icon name="note" size={13} />
            <span>Not</span>
          </button>
          <button
            type="button"
            onclick={() => (itemTab = 'secret')}
            class={`flex cursor-pointer items-center justify-center gap-1.5 rounded-lg py-1.5 text-xs font-medium transition ${
              itemTab === 'secret' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            <Icon name="key" size={13} />
            <span>Sır</span>
          </button>
          <button
            type="button"
            onclick={() => (itemTab = 'file')}
            class={`flex cursor-pointer items-center justify-center gap-1.5 rounded-lg py-1.5 text-xs font-medium transition ${
              itemTab === 'file' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            <Icon name="file" size={13} />
            <span>Dosya</span>
          </button>
        </div>

        {#if itemTab === 'note'}
          <div class="space-y-3">
            <input
              type="text"
              bind:value={noteTitle}
              placeholder="Not başlığı"
              class="w-full rounded-xl border border-white/[0.09] bg-zinc-950/80 px-3.5 py-2 text-sm text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
            />
            <textarea
              rows="5"
              bind:value={noteBody}
              placeholder="Şifreli not içeriği..."
              class="w-full rounded-xl border border-white/[0.09] bg-zinc-950/80 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
            ></textarea>
            <button
              type="button"
              onclick={handleAddNote}
              disabled={working}
              class="flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-xl bg-emerald-500 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              <Icon name="plus" size={14} />
              <span>Notu Şifrele & Kaydet</span>
            </button>
          </div>
        {:else if itemTab === 'secret'}
          <div class="space-y-3">
            <input
              type="text"
              bind:value={secretTitle}
              placeholder="Kayıt adı (örn. Sunucu SSH)"
              class="w-full rounded-xl border border-white/[0.09] bg-zinc-950/80 px-3.5 py-2 text-sm text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
            />
            <div class="grid grid-cols-2 gap-2">
              <input
                type="text"
                bind:value={secretKey}
                placeholder="Alan (örn. api_key)"
                class="rounded-xl border border-white/[0.09] bg-zinc-950/80 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
              />
              <input
                type="password"
                bind:value={secretValue}
                placeholder="Gizli değer"
                class="rounded-xl border border-white/[0.09] bg-zinc-950/80 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
              />
            </div>
            <input
              type="text"
              bind:value={secretNotes}
              placeholder="Opsiyonel açıklama"
              class="w-full rounded-xl border border-white/[0.09] bg-zinc-950/80 px-3.5 py-2 text-xs text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
            />
            <button
              type="button"
              onclick={handleAddSecret}
              disabled={working}
              class="flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-xl bg-emerald-500 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              <Icon name="plus" size={14} />
              <span>Sırrı Şifrele & Kaydet</span>
            </button>
          </div>
        {:else}
          <div class="space-y-3">
            <p class="text-xs leading-relaxed text-zinc-400">
              Dosyalar istemci içinde 256 KiB parçalara ayrılıp bağımsız HKDF + kaskad AEAD ile şifrelenir.
            </p>
            <label class="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-white/[0.12] bg-zinc-950/60 p-6 text-center transition hover:border-emerald-500/45 hover:bg-zinc-950">
              <Icon name="upload" size={18} class="mb-2 text-emerald-400" />
              <span class="text-xs font-semibold text-zinc-200">Dosya Seç & Şifrele</span>
              <span class="mt-1 text-[11px] text-zinc-500">PDF, görsel veya yedek dosyaları</span>
              <input type="file" class="hidden" onchange={handleFileUpload} disabled={working} />
            </label>
          </div>
        {/if}
      </section>

      <!-- Right: Unlocked Items & Nested Matryoshka Vaults -->
      <section class="rounded-2xl border border-white/[0.08] bg-zinc-900/50 p-6 lg:col-span-8">
        <div class="mb-5 flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.07] pb-4">
          <div>
            <h2 class="text-base font-semibold tracking-tight text-zinc-100">
              {activeLayer.payload.metadata.name}
            </h2>
            <p class="mt-0.5 font-mono text-[11px] text-zinc-500 tabular-nums">
              Katman {activeLayer.payload.depth}/16 • {activeLayer.payload.items.length} öğe
            </p>
          </div>
          <span class="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
            <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
            DEK Bellekte Açık
          </span>
        </div>

        {#if activeLayer.payload.items.length === 0}
          <div class="rounded-xl border border-dashed border-white/[0.08] bg-zinc-950/40 px-6 py-12 text-center">
            <p class="text-sm font-medium text-zinc-300">Bu katman henüz boş</p>
            <p class="mt-1 text-xs text-zinc-500">
              Sol taraftan şifreli not, sır, dosya ekleyebilir veya üst menüden içine Matruşka alt kasa açabilirsiniz.
            </p>
          </div>
        {:else}
          <div class="space-y-3">
            {#each activeLayer.payload.items as item, idx (item.vault_id || item.file_id || item.id || idx)}
              {#if item.type === 'nested_vault'}
                <div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-500/20 bg-zinc-950/70 p-4 transition hover:border-emerald-500/35">
                  <div class="min-w-0">
                    <div class="flex flex-wrap items-center gap-2">
                      <span class="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold tracking-wider text-emerald-300 uppercase">
                        <Icon name="layers" size={11} />
                        Matruşka Kasa
                      </span>
                      <span class="truncate font-mono text-xs text-zinc-200">{item.vault_id}</span>
                    </div>
                    <p class="mt-1.5 text-[11px] text-zinc-500">
                      Soy bağlamlı kilitli alt katman • Kendi bağımsız parolası ile açılır
                    </p>
                  </div>
                  <div class="flex items-center gap-2">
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
                      class="flex cursor-pointer items-center gap-1.5 rounded-lg bg-zinc-100 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-white"
                    >
                      <Icon name="unlock" size={13} />
                      <span>İçeri Gir</span>
                    </button>
                    <button
                      type="button"
                      onclick={() => handleDeleteItem(idx)}
                      aria-label="Alt kasayı sil"
                      class="cursor-pointer rounded-lg border border-white/[0.08] p-1.5 text-zinc-500 transition hover:border-rose-500/35 hover:text-rose-300"
                    >
                      <Icon name="trash" size={14} />
                    </button>
                  </div>
                </div>
              {:else if item.type === 'file'}
                <div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-zinc-950/60 p-4 transition hover:border-white/[0.14]">
                  <div class="min-w-0">
                    <div class="flex flex-wrap items-center gap-2">
                      <span class="inline-flex items-center gap-1 rounded-md border border-white/[0.08] bg-white/[0.04] px-2 py-0.5 text-[10px] font-medium text-zinc-300">
                        <Icon name="file" size={11} />
                        {item.chunk_count} parça
                      </span>
                      <span class="truncate text-sm font-medium text-zinc-100">{item.filename}</span>
                    </div>
                    <p class="mt-1.5 font-mono text-[11px] text-zinc-500 tabular-nums">
                      {formatBytes(item.total_plaintext_bytes)} • SHA-256: {item.plaintext_sha256.slice(0, 16)}…
                    </p>
                  </div>
                  <div class="flex items-center gap-2">
                    <button
                      type="button"
                      onclick={() => handleFileDownload(item)}
                      disabled={working}
                      class="flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/[0.1] bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-white/[0.2] hover:text-white disabled:opacity-50"
                    >
                      <Icon name="download" size={13} />
                      <span>İndir & Çöz</span>
                    </button>
                    <button
                      type="button"
                      onclick={() => handleDeleteItem(idx)}
                      aria-label="Dosyayı sil"
                      class="cursor-pointer rounded-lg border border-white/[0.08] p-1.5 text-zinc-500 transition hover:border-rose-500/35 hover:text-rose-300"
                    >
                      <Icon name="trash" size={14} />
                    </button>
                  </div>
                </div>
              {:else if item.type === 'secret'}
                <div class="rounded-xl border border-white/[0.08] bg-zinc-950/60 p-4">
                  <div class="flex items-center justify-between gap-2">
                    <div class="flex items-center gap-2">
                      <span class="inline-flex items-center gap-1 rounded-md border border-white/[0.08] bg-white/[0.04] px-2 py-0.5 text-[10px] font-medium text-zinc-300">
                        <Icon name="key" size={11} />
                        Sır
                      </span>
                      <span class="text-sm font-medium text-zinc-100">{item.title}</span>
                    </div>
                    <div class="flex items-center gap-1.5">
                      <button
                        type="button"
                        onclick={() =>
                          (revealedSecretIds = {
                            ...revealedSecretIds,
                            [item.id]: !revealedSecretIds[item.id]
                          })}
                        class="flex cursor-pointer items-center gap-1 rounded-lg border border-white/[0.08] bg-zinc-900 px-2.5 py-1 text-xs text-zinc-300 transition hover:text-zinc-100"
                      >
                        <Icon name={revealedSecretIds[item.id] ? 'eye-off' : 'eye'} size={13} />
                        <span>{revealedSecretIds[item.id] ? 'Gizle' : 'Göster'}</span>
                      </button>
                      <button
                        type="button"
                        onclick={() => handleDeleteItem(idx)}
                        aria-label="Sırrı sil"
                        class="cursor-pointer rounded-lg border border-white/[0.08] p-1 text-zinc-500 transition hover:border-rose-500/35 hover:text-rose-300"
                      >
                        <Icon name="trash" size={14} />
                      </button>
                    </div>
                  </div>
                  <div class="mt-3 space-y-1.5">
                    {#each Object.entries(item.fields || {}) as [k, v]}
                      {@const copyToken = `${item.id}:${k}`}
                      <div class="flex items-center justify-between gap-2 rounded-lg border border-white/[0.05] bg-zinc-900/60 px-3 py-1.5 font-mono text-xs">
                        <div class="min-w-0 truncate">
                          <span class="text-zinc-500">{k}:</span>
                          <span class="ml-2 text-zinc-200">{revealedSecretIds[item.id] ? v : '••••••••••••'}</span>
                        </div>
                        <button
                          type="button"
                          onclick={() => copyText(copyToken, v)}
                          title="Değeri kopyala"
                          class="cursor-pointer rounded p-1 text-zinc-500 transition hover:text-emerald-300"
                        >
                          <Icon name={copiedKey === copyToken ? 'check' : 'copy'} size={13} />
                        </button>
                      </div>
                    {/each}
                  </div>
                  {#if item.notes}
                    <p class="mt-2 text-xs text-zinc-500">{item.notes}</p>
                  {/if}
                </div>
              {:else if item.type === 'note'}
                <div class="rounded-xl border border-white/[0.08] bg-zinc-950/60 p-4">
                  <div class="flex items-center justify-between gap-2">
                    <div class="flex items-center gap-2">
                      <Icon name="note" size={14} class="text-zinc-500" />
                      <span class="text-sm font-medium text-zinc-100">{item.title}</span>
                    </div>
                    <button
                      type="button"
                      onclick={() => handleDeleteItem(idx)}
                      aria-label="Notu sil"
                      class="cursor-pointer rounded-lg border border-white/[0.08] p-1 text-zinc-500 transition hover:border-rose-500/35 hover:text-rose-300"
                    >
                      <Icon name="trash" size={14} />
                    </button>
                  </div>
                  <p class="mt-2 whitespace-pre-wrap text-xs leading-relaxed text-zinc-300">{item.body}</p>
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
<Modal
  open={showCreateRoot}
  title="Yeni Kök Kasa"
  subtitle="İstemci içinde Argon2id + Kaskad AEAD ile şifrelenip senkronize edilir."
  onClose={() => {
    showCreateRoot = false;
    createPassword = '';
  }}
>
  <form onsubmit={handleCreateRootVault} class="space-y-3.5">
    <input
      type="text"
      bind:value={createName}
      placeholder="Kasa adı (örn. Kişisel / İş)"
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
    />
    <input
      type="text"
      bind:value={createDesc}
      placeholder="Açıklama (opsiyonel)"
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
    />
    <input
      type="password"
      bind:value={createPassword}
      placeholder="Kasa parolası"
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
    />
    <select
      bind:value={createKdf}
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 outline-none focus:border-emerald-400/70"
    >
      <option value="standard">Argon2id Standart (64 MiB)</option>
      <option value="mobile">Argon2id Hafif / Mobil (32 MiB)</option>
    </select>
    <label class="flex cursor-pointer items-center gap-2.5 text-xs text-zinc-300">
      <input type="checkbox" bind:checked={createWithRecovery} class="accent-emerald-500" />
      <span>İsteğe bağlı 256-bit Kurtarma Anahtarı oluştur</span>
    </label>
    <div class="flex justify-end gap-2 pt-2">
      <button
        type="button"
        onclick={() => {
          showCreateRoot = false;
          createPassword = '';
        }}
        class="cursor-pointer rounded-xl border border-white/[0.08] bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:text-zinc-100"
      >
        İptal
      </button>
      <button
        type="submit"
        disabled={working}
        class="cursor-pointer rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50"
      >
        {working ? 'Şifreleniyor...' : 'Oluştur'}
      </button>
    </div>
  </form>
</Modal>

<!-- Modal: Create Nested Child Vault -->
<Modal
  open={showCreateChild}
  title="İç Kasa (Matruşka)"
  subtitle="Üst katman açılmadan bu alt kasanın varlığı dahi bilinemez; bağımsız parolaya sahip olur."
  onClose={() => {
    showCreateChild = false;
    childPassword = '';
  }}
>
  <form onsubmit={handleCreateChildVault} class="space-y-3.5">
    <input
      type="text"
      bind:value={childName}
      placeholder="Alt kasa adı (örn. Finans / Soğuk Cüzdan)"
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
    />
    <input
      type="password"
      bind:value={childPassword}
      placeholder="Bağımsız alt kasa parolası"
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
    />
    <select
      bind:value={childKdf}
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 outline-none focus:border-emerald-400/70"
    >
      <option value="standard">Argon2id Standart (64 MiB)</option>
      <option value="mobile">Argon2id Hafif / Mobil (32 MiB)</option>
    </select>
    <label class="flex cursor-pointer items-center gap-2.5 text-xs text-zinc-300">
      <input type="checkbox" bind:checked={childWithRecovery} class="accent-emerald-500" />
      <span>Bu alt kasa için de Kurtarma Anahtarı oluştur</span>
    </label>
    <div class="flex justify-end gap-2 pt-2">
      <button
        type="button"
        onclick={() => {
          showCreateChild = false;
          childPassword = '';
        }}
        class="cursor-pointer rounded-xl border border-white/[0.08] bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:text-zinc-100"
      >
        İptal
      </button>
      <button
        type="submit"
        disabled={working}
        class="cursor-pointer rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50"
      >
        {working ? 'Şifreleniyor...' : 'Alt Kasayı Ekle'}
      </button>
    </div>
  </form>
</Modal>

<!-- Modal: Unlock Vault -->
<Modal
  open={Boolean(unlockTarget)}
  title="Kasa Kilidini Aç"
  subtitle="Parolanız yalnızca tarayıcı belleğinde KEK türetmek için kullanılır."
  onClose={() => {
    unlockTarget = null;
    unlockSecret = '';
  }}
>
  <form onsubmit={handleUnlockSubmit} class="space-y-4">
    <div class="grid grid-cols-2 gap-1 rounded-xl border border-white/[0.07] bg-zinc-950 p-1">
      <button
        type="button"
        onclick={() => (unlockMode = 'password')}
        class={`cursor-pointer rounded-lg py-1.5 text-xs font-medium transition ${
          unlockMode === 'password' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
        }`}
      >
        Parola
      </button>
      <button
        type="button"
        onclick={() => (unlockMode = 'recovery')}
        class={`cursor-pointer rounded-lg py-1.5 text-xs font-medium transition ${
          unlockMode === 'recovery' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
        }`}
      >
        Kurtarma Anahtarı
      </button>
    </div>
    <input
      type={unlockMode === 'password' ? 'password' : 'text'}
      bind:value={unlockSecret}
      placeholder={unlockMode === 'password' ? 'Kasa parolanız' : 'XXXX-XXXX-... (64 hex)'}
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 font-mono text-sm text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
    />
    <div class="flex justify-end gap-2">
      <button
        type="button"
        onclick={() => {
          unlockTarget = null;
          unlockSecret = '';
        }}
        class="cursor-pointer rounded-xl border border-white/[0.08] bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:text-zinc-100"
      >
        İptal
      </button>
      <button
        type="submit"
        disabled={working}
        class="cursor-pointer rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50"
      >
        {working ? 'Çözülüyor...' : 'Kilidi Aç'}
      </button>
    </div>
  </form>
</Modal>

<!-- Modal: Rotate Password -->
<Modal
  open={showRotateModal}
  title="Kasa Parolasını Değiştir"
  subtitle="Mevcut DEK yeni Argon2id anahtarı ile yeniden sarılır."
  onClose={() => {
    showRotateModal = false;
    rotateNewPassword = '';
  }}
>
  <form onsubmit={handleRotatePassword} class="space-y-3.5">
    <input
      type="password"
      bind:value={rotateNewPassword}
      placeholder="Yeni kasa parolası"
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-600 outline-none focus:border-emerald-400/70"
    />
    <select
      bind:value={rotateKdf}
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 outline-none focus:border-emerald-400/70"
    >
      <option value="standard">Argon2id Standart (64 MiB)</option>
      <option value="mobile">Argon2id Hafif / Mobil (32 MiB)</option>
    </select>
    <div class="flex justify-end gap-2 pt-1">
      <button
        type="button"
        onclick={() => {
          showRotateModal = false;
          rotateNewPassword = '';
        }}
        class="cursor-pointer rounded-xl border border-white/[0.08] bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:text-zinc-100"
      >
        İptal
      </button>
      <button
        type="submit"
        disabled={working}
        class="cursor-pointer rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50"
      >
        Parolayı Güncelle
      </button>
    </div>
  </form>
</Modal>

<!-- Modal: Send Transfer -->
<Modal
  open={showTransferModal}
  title="Başka Cihaza Gönder (PushOnce)"
  subtitle="ML-KEM-1024 + X25519 kapsülü hedef cihazın kimliğiyle mühürlenir ve alım onayı sonrası silinir."
  onClose={() => (showTransferModal = false)}
>
  <form onsubmit={handleSendTransfer} class="space-y-3.5">
    <select
      bind:value={targetDeviceId}
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 outline-none focus:border-emerald-400/70"
    >
      {#each trustedOtherDevices as d (d.device_id)}
        <option value={d.device_id}>{d.device_name} ({d.platform}) — {d.device_id.slice(0, 12)}…</option>
      {/each}
    </select>
    <select
      bind:value={transferTtl}
      class="w-full rounded-xl border border-white/[0.09] bg-zinc-950 px-3.5 py-2.5 text-sm text-zinc-100 outline-none focus:border-emerald-400/70"
    >
      <option value={3600}>1 Saat Geçerlilik (TTL)</option>
      <option value={86400}>24 Saat Geçerlilik (TTL)</option>
      <option value={604800}>7 Gün Geçerlilik (TTL)</option>
    </select>
    <div class="flex justify-end gap-2 pt-1">
      <button
        type="button"
        onclick={() => (showTransferModal = false)}
        class="cursor-pointer rounded-xl border border-white/[0.08] bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:text-zinc-100"
      >
        İptal
      </button>
      <button
        type="submit"
        disabled={working}
        class="cursor-pointer rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50"
      >
        {working ? 'Kapsülleniyor...' : 'Şifrele & Gönder'}
      </button>
    </div>
  </form>
</Modal>

<!-- Modal: One-Time Recovery Key Display -->
<Modal
  open={Boolean(recoveryDisplayModal)}
  title={recoveryDisplayModal ? `Kurtarma Anahtarı (${recoveryDisplayModal.title})` : ''}
  subtitle="Bu 256-bit anahtar sunucuda saklanmaz ve bir daha gösterilmez."
  maxWidth="max-w-lg"
  tone="warn"
  onClose={() => (recoveryDisplayModal = null)}
>
  {#if recoveryDisplayModal}
    <div class="space-y-4">
      <div class="rounded-xl border border-white/[0.09] bg-zinc-950 p-3.5 font-mono text-xs break-all text-emerald-300 select-all">
        {recoveryDisplayModal.recoveryKey}
      </div>
      <div class="flex flex-wrap justify-end gap-2">
        <button
          type="button"
          onclick={() => copyText('recovery', recoveryDisplayModal.recoveryKey)}
          class="flex cursor-pointer items-center gap-1.5 rounded-xl border border-white/[0.08] bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-white/[0.16]"
        >
          <Icon name={copiedKey === 'recovery' ? 'check' : 'copy'} size={13} />
          <span>{copiedKey === 'recovery' ? 'Kopyalandı' : 'Kopyala'}</span>
        </button>
        <button
          type="button"
          onclick={downloadRecoveryTxt}
          class="flex cursor-pointer items-center gap-1.5 rounded-xl border border-amber-500/35 bg-amber-500/10 px-3.5 py-2 text-xs font-medium text-amber-200 hover:bg-amber-500/20"
        >
          <Icon name="download" size={13} />
          <span>.txt İndir</span>
        </button>
        <button
          type="button"
          onclick={() => (recoveryDisplayModal = null)}
          class="cursor-pointer rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-400"
        >
          Kaydettim, Kapat
        </button>
      </div>
    </div>
  {/if}
</Modal>
