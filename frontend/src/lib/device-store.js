const DB_NAME = 'crypt-app-device-v1';
const STORE_NAME = 'devices';
const DB_VERSION = 1;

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
  if (!userId || typeof window === 'undefined' || !window.indexedDB) {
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
  if (!userId || typeof window === 'undefined' || !window.indexedDB) {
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
