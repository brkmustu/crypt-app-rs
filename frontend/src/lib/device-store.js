import { isTauriRuntime, tauriInvoke } from './runtime.js';

const DB_NAME = 'crypt-app-device-v1';
const STORE_NAME = 'devices';
const SEEN_TRANSFERS_STORE = 'seen_transfers';
const DB_VERSION = 2;

function openDb() {
  return new Promise((resolve, reject) => {
    if (typeof window === 'undefined' || !window.indexedDB) {
      reject(new Error('IndexedDB kullanılamıyor'));
      return;
    }
    const req = window.indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'userId' });
      }
      if (!db.objectStoreNames.contains(SEEN_TRANSFERS_STORE)) {
        db.createObjectStore(SEEN_TRANSFERS_STORE, { keyPath: 'key' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('IndexedDB açılamadı'));
  });
}

function txDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error('IndexedDB yazma hatası'));
    tx.onabort = () => reject(tx.error || new Error('IndexedDB işlemi iptal edildi'));
  });
}

function getRecord(db, userId) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const req = store.get(userId);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error || new Error('IndexedDB okuma hatası'));
  });
}

function makeAad(userId) {
  return new TextEncoder().encode(`crypt-app:device-idb:v1:${userId}`);
}

export async function saveDeviceIdentity(userId, secretJson, publicIdentity) {
  if (!userId || !secretJson || !publicIdentity) {
    throw new Error('Eksik cihaz kimliği parametresi');
  }
  if (isTauriRuntime()) {
    await tauriInvoke('mobile_save_device', {
      userId,
      secretJson,
      publicIdentity
    });
    return;
  }
  if (!window.crypto?.subtle) {
    throw new Error('WebCrypto API kullanılamıyor (güvenli bağlam/HTTPS gerekli)');
  }

  // Generate a non-extractable AES-GCM-256 key so IndexedDB ciphertext cannot be decoded offline by script theft of exportable bytes
  const wrappingKey = await window.crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(secretJson);
  const ciphertext = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: makeAad(userId) },
    wrappingKey,
    encoded
  );

  const db = await openDb();
  try {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    tx.objectStore(STORE_NAME).put({
      userId,
      wrappingKey,
      iv,
      ciphertext: new Uint8Array(ciphertext),
      publicIdentity,
      savedAt: Date.now()
    });
    await txDone(tx);
  } finally {
    db.close();
  }
}

export async function loadDeviceIdentity(userId) {
  if (!userId || typeof window === 'undefined') {
    return null;
  }
  if (isTauriRuntime()) {
    try {
      return await tauriInvoke('mobile_load_device', { userId });
    } catch {
      return null;
    }
  }
  if (!window.indexedDB) {
    return null;
  }
  const db = await openDb();
  try {
    const rec = await getRecord(db, userId);
    if (!rec || !rec.wrappingKey || !rec.iv || !rec.ciphertext) {
      return null;
    }
    const plainBuf = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: rec.iv, additionalData: makeAad(userId) },
      rec.wrappingKey,
      rec.ciphertext
    );
    const secretJson = new TextDecoder().decode(plainBuf);
    return {
      secretJson,
      publicIdentity: rec.publicIdentity
    };
  } catch {
    return null;
  } finally {
    db.close();
  }
}

export async function clearDeviceIdentity(userId) {
  if (!userId || typeof window === 'undefined') {
    return;
  }
  if (isTauriRuntime()) {
    await tauriInvoke('mobile_clear_device', { userId });
    return;
  }
  if (!window.indexedDB) {
    return;
  }
  const db = await openDb();
  try {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    tx.objectStore(STORE_NAME).delete(userId);
    await txDone(tx);
  } finally {
    db.close();
  }
}

// --- Tauri SQLite Offline-First Cache & Outbox Helpers (no-op in Browser mode) ---

export async function saveSessionToken(userId, accessToken) {
  if (!isTauriRuntime() || !userId) return;
  try {
    await tauriInvoke('mobile_save_access_token', { userId, accessToken: accessToken || null });
  } catch {
    // Device identity may not exist yet before onboarding
  }
}

export async function loadSessionToken(userId) {
  if (!isTauriRuntime() || !userId) return null;
  try {
    return await tauriInvoke('mobile_load_access_token', { userId });
  } catch {
    return null;
  }
}

export async function cacheVault(
  userId,
  vault,
  updatedByDeviceId,
  updatedAt = null,
  deletedAt = null,
  syncState = 'synced'
) {
  if (!isTauriRuntime() || !userId) return;
  await tauriInvoke('mobile_cache_vault', {
    userId,
    vault,
    updatedByDeviceId,
    updatedAt,
    deletedAt,
    syncState
  });
}

export async function listCachedVaults(userId, includeDeleted = false) {
  if (!isTauriRuntime() || !userId) return [];
  return tauriInvoke('mobile_list_cached_vaults', { userId, includeDeleted });
}

export async function cacheChunk(userId, blobId, vaultId, chunk, sizeBytes, synced = false) {
  if (!isTauriRuntime() || !userId) return;
  await tauriInvoke('mobile_cache_chunk', {
    userId,
    blobId,
    vaultId,
    chunk,
    sizeBytes,
    synced
  });
}

export async function getCachedChunk(userId, blobId) {
  if (!isTauriRuntime() || !userId) return null;
  return tauriInvoke('mobile_get_cached_chunk', { userId, blobId });
}

export async function enqueueOutbox(userId, kind, entityId, payload) {
  if (!isTauriRuntime() || !userId) return null;
  return tauriInvoke('mobile_enqueue_outbox', {
    userId,
    kind,
    entityId,
    payloadJson: typeof payload === 'string' ? payload : JSON.stringify(payload)
  });
}

export async function listOutbox(userId) {
  if (!isTauriRuntime() || !userId) return [];
  return tauriInvoke('mobile_list_outbox', { userId });
}

export async function completeOutbox(userId, opId) {
  if (!isTauriRuntime() || !userId) return false;
  return tauriInvoke('mobile_complete_outbox', { userId, opId });
}

export async function recordSeenTransfer(userId, transferId, expiresAt) {
  if (!userId || !transferId) return false;
  if (isTauriRuntime()) {
    return tauriInvoke('mobile_record_seen_transfer', { userId, transferId, expiresAt });
  }
  if (typeof window === 'undefined' || !window.indexedDB) {
    return true;
  }
  const now = Math.floor(Date.now() / 1000);
  if (expiresAt <= now) {
    return false;
  }
  const db = await openDb();
  try {
    const key = `${userId}:${transferId}`;
    const tx = db.transaction(SEEN_TRANSFERS_STORE, 'readwrite');
    const store = tx.objectStore(SEEN_TRANSFERS_STORE);
    const existing = await new Promise((resolve, reject) => {
      const r = store.get(key);
      r.onsuccess = () => resolve(r.result || null);
      r.onerror = () => reject(r.error || new Error('IndexedDB replay okuma hatası'));
    });
    if (existing && existing.expiresAt > now) {
      await txDone(tx);
      return false;
    }
    store.put({ key, userId, transferId, expiresAt });
    await txDone(tx);
    return true;
  } finally {
    db.close();
  }
}
