import { getApiBase } from './config.js';
import { loadSessionToken, saveSessionToken } from './device-store.js';
import { isTauriRuntime } from './runtime.js';

let bearerToken = '';

export function getBearerToken() {
  return bearerToken;
}

export async function setBearerToken(token, userId = null) {
  bearerToken = (token || '').trim();
  if (userId) {
    await saveSessionToken(userId, bearerToken || null);
  }
}

export async function hydrateBearerToken(userId) {
  if (!isTauriRuntime() || !userId || bearerToken) {
    return bearerToken;
  }
  const stored = await loadSessionToken(userId);
  if (stored) {
    bearerToken = stored;
  }
  return bearerToken;
}

function buildAuthHeaders(extra = {}) {
  const headers = { ...extra };
  if (bearerToken) {
    headers.Authorization = `Bearer ${bearerToken}`;
  }
  return headers;
}

async function parseError(response, fallback) {
  try {
    const body = await response.json();
    return body?.error || fallback;
  } catch {
    return fallback;
  }
}

async function requestJson(path, options = {}, fallbackError = 'İstek başarısız') {
  const response = await fetch(`${getApiBase()}${path}`, {
    credentials: 'include',
    ...options,
    headers: {
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...buildAuthHeaders(options.headers || {})
    }
  });

  if (!response.ok) {
    const err = new Error(await parseError(response, fallbackError));
    err.status = response.status;
    throw err;
  }

  if (response.status === 204) {
    return null;
  }
  return response.json();
}

// --- Authentication & Session ---

export async function login(username, password, opts = {}) {
  const includeToken = Boolean(opts.includeToken || isTauriRuntime());
  const data = await requestJson(
    '/api/auth/login',
    {
      method: 'POST',
      body: JSON.stringify({
        username,
        password,
        ...(opts.deviceId ? { device_id: opts.deviceId } : {}),
        ...(includeToken ? { include_token: true } : {})
      })
    },
    'Giriş başarısız'
  );
  if (data?.access_token) {
    await setBearerToken(data.access_token, data.username || username);
  }
  return data;
}

export async function logout(userId = null) {
  const response = await fetch(`${getApiBase()}/api/auth/logout`, {
    method: 'POST',
    credentials: 'include',
    headers: buildAuthHeaders()
  });

  await setBearerToken('', userId);

  if (!response.ok && response.status !== 401) {
    throw new Error(await parseError(response, 'Çıkış yapılamadı'));
  }
}

export async function fetchMe() {
  const response = await fetch(`${getApiBase()}/api/auth/me`, {
    method: 'GET',
    credentials: 'include',
    headers: buildAuthHeaders()
  });

  if (response.status === 401) {
    return null;
  }
  if (!response.ok) {
    throw new Error(await parseError(response, 'Oturum bilgisi alınamadı'));
  }
  return response.json();
}

// --- Device Trust Chain & Ed25519 PoP Auth ---

export async function registerDevice({ deviceName, platform, publicIdentity, selfTrustCert = null }) {
  return requestJson(
    '/api/auth/devices/register',
    {
      method: 'POST',
      body: JSON.stringify({
        device_name: deviceName,
        platform,
        public_identity: publicIdentity,
        self_trust_cert: selfTrustCert
      })
    },
    'Cihaz kaydı yapılamadı'
  );
}

export async function listDevices() {
  const data = await requestJson('/api/auth/devices', { method: 'GET' }, 'Cihaz listesi alınamadı');
  return data?.devices || [];
}

export async function approveDevice(trustCert) {
  return requestJson(
    '/api/auth/devices/approve',
    {
      method: 'POST',
      body: JSON.stringify({ trust_cert: trustCert })
    },
    'Cihaz onaylanamadı'
  );
}

export async function revokeDevice(deviceId) {
  return requestJson(
    `/api/auth/devices/${encodeURIComponent(deviceId)}/revoke`,
    {
      method: 'POST',
      body: '{}'
    },
    'Cihaz iptal edilemedi'
  );
}

export async function requestDeviceChallenge(username, deviceId) {
  return requestJson(
    '/api/auth/device-auth/challenge',
    {
      method: 'POST',
      body: JSON.stringify({ username, device_id: deviceId })
    },
    'Cihaz oturum doğrulaması başlatılamadı'
  );
}

export async function verifyDeviceChallenge({ username, deviceId, challengeId, signatureB64 }) {
  const data = await requestJson(
    '/api/auth/device-auth/verify',
    {
      method: 'POST',
      body: JSON.stringify({
        username,
        device_id: deviceId,
        challenge_id: challengeId,
        signature_b64: signatureB64
      })
    },
    'Cihaz PoP doğrulaması başarısız'
  );
  if (data?.access_token) {
    await setBearerToken(data.access_token, data.username || username);
  }
  return data;
}

// --- Persistent Zero-Knowledge Vault Sync ---

export async function listVaults(since = null) {
  const qs = since !== null && since !== undefined ? `?since=${encodeURIComponent(since)}` : '';
  const data = await requestJson(
    `/api/vault/vaults${qs}`,
    { method: 'GET' },
    'Şifreli kasalar alınamadı'
  );
  return data?.vaults || [];
}

export async function getVault(vaultId) {
  return requestJson(
    `/api/vault/vaults/${encodeURIComponent(vaultId)}`,
    { method: 'GET' },
    'Kasa alınamadı'
  );
}

export async function upsertVault(vaultId, expectedRevision, vaultBlob) {
  return requestJson(
    `/api/vault/vaults/${encodeURIComponent(vaultId)}`,
    {
      method: 'PUT',
      body: JSON.stringify({
        expected_revision: expectedRevision,
        vault: vaultBlob
      })
    },
    'Şifreli kasa senkronize edilemedi'
  );
}

export async function deleteVault(vaultId) {
  return requestJson(
    `/api/vault/vaults/${encodeURIComponent(vaultId)}`,
    { method: 'DELETE' },
    'Kasa silinemedi'
  );
}

// --- Content-Addressed Encrypted File Chunks ---

export async function uploadChunk(blobId, vaultId, chunk) {
  return requestJson(
    `/api/vault/chunks/${encodeURIComponent(blobId)}`,
    {
      method: 'PUT',
      body: JSON.stringify({
        vault_id: vaultId,
        chunk
      })
    },
    'Şifreli dosya parçası yüklenemedi'
  );
}

export async function downloadChunk(blobId) {
  const data = await requestJson(
    `/api/vault/chunks/${encodeURIComponent(blobId)}`,
    { method: 'GET' },
    'Şifreli dosya parçası indirilemedi'
  );
  return data?.chunk;
}

// --- Zero-Knowledge Device-to-Device Transfers ---

export async function submitTransfer(envelope) {
  return requestJson(
    '/api/vault/transfers',
    {
      method: 'POST',
      body: JSON.stringify(envelope)
    },
    'Cihazlar arası aktarım gönderilemedi'
  );
}

export async function listPendingTransfers() {
  const data = await requestJson(
    '/api/vault/transfers/pending',
    { method: 'GET' },
    'Bekleyen aktarımlar alınamadı'
  );
  return data?.transfers || [];
}

export async function getTransfer(transferId) {
  const data = await requestJson(
    `/api/vault/transfers/${encodeURIComponent(transferId)}`,
    { method: 'GET' },
    'Aktarım zarfı alınamadı'
  );
  return data?.transfer;
}

export async function ackTransfer(transferId, ack) {
  return requestJson(
    `/api/vault/transfers/${encodeURIComponent(transferId)}/ack`,
    {
      method: 'POST',
      body: JSON.stringify(ack)
    },
    'Aktarım onay bilgisi (DeliveryAck) gönderilemedi'
  );
}
