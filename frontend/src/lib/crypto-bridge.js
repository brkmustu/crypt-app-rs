let worker = null;
let seq = 0;
const pending = new Map();

function getWorker() {
  if (typeof window === 'undefined') {
    throw new Error('WASM Worker yalnızca tarayıcı ortamında çalışır');
  }
  if (!worker) {
    worker = new Worker(new URL('./vault.worker.js', import.meta.url), { type: 'module' });
    worker.onmessage = (event) => {
      const { id, ok, result, error } = event.data || {};
      const entry = pending.get(id);
      if (!entry) return;
      pending.delete(id);
      if (ok) {
        entry.resolve(result);
      } else {
        entry.reject(new Error(error || 'Kripto işlemi başarısız'));
      }
    };
    worker.onerror = (err) => {
      const failure = new Error(err?.message || 'Kripto Worker başlatılamadı');
      for (const [, entry] of pending) {
        entry.reject(failure);
      }
      pending.clear();
    };
  }
  return worker;
}

function callWorker(method, args = [], transfer = []) {
  const w = getWorker();
  const id = ++seq;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    w.postMessage({ id, method, args }, transfer);
  });
}

async function callJson(method, args = [], transfer = []) {
  const raw = await callWorker(method, args, transfer);
  return JSON.parse(raw);
}

export const vaultCrypto = {
  createRootVault(payload, password, kdfProfile = 'standard', withRecoveryKey = false) {
    return callJson('create_root_vault', [
      JSON.stringify(payload),
      password,
      kdfProfile,
      withRecoveryKey
    ]);
  },

  createNestedVault(
    parentVaultId,
    parentDepth,
    payload,
    password,
    kdfProfile = 'standard',
    withRecoveryKey = false
  ) {
    return callJson('create_nested_vault', [
      parentVaultId,
      parentDepth,
      JSON.stringify(payload),
      password,
      kdfProfile,
      withRecoveryKey
    ]);
  },

  unlockVaultPassword(vaultBlob, password, expectedParentId = null) {
    return callJson('unlock_vault_password', [
      JSON.stringify(vaultBlob),
      password,
      expectedParentId
    ]);
  },

  unlockVaultRecovery(vaultBlob, recoveryKey, expectedParentId = null) {
    return callJson('unlock_vault_recovery', [
      JSON.stringify(vaultBlob),
      recoveryKey,
      expectedParentId
    ]);
  },

  sealVaultUpdate(vaultBlob, dekB64, updatedPayload) {
    return callJson('seal_vault_update', [
      JSON.stringify(vaultBlob),
      dekB64,
      JSON.stringify(updatedPayload)
    ]);
  },

  rotateVaultPassword(vaultBlob, dekB64, newPassword, kdfProfile = 'standard') {
    return callJson('rotate_vault_password', [
      JSON.stringify(vaultBlob),
      dekB64,
      newPassword,
      kdfProfile
    ]);
  },

  addVaultRecoveryKey(vaultBlob, dekB64) {
    return callJson('add_vault_recovery_key', [JSON.stringify(vaultBlob), dekB64]);
  },

  revokeVaultRecoveryKeys(vaultBlob) {
    return callJson('revoke_vault_recovery_keys', [JSON.stringify(vaultBlob)]);
  },

  encryptFileChunked(vaultId, filename, mimeType, bytes, chunkSize = 256 * 1024) {
    const arr = bytes instanceof Uint8Array ? new Uint8Array(bytes) : new Uint8Array(bytes);
    return callJson(
      'encrypt_file_chunked',
      [vaultId, filename, mimeType || 'application/octet-stream', arr, chunkSize],
      [arr.buffer]
    );
  },

  decryptFileChunked(vaultId, manifest, chunks) {
    return callWorker('decrypt_file_chunked', [
      vaultId,
      JSON.stringify(manifest),
      JSON.stringify(chunks)
    ]);
  },

  generateDeviceIdentity() {
    return callJson('generate_device_identity');
  },

  restoreDevicePublicIdentity(secretJson) {
    return callJson('restore_device_public_identity', [secretJson]);
  },

  computeSasCode(publicIdentity, userId) {
    return callWorker('compute_sas_code', [JSON.stringify(publicIdentity), userId]);
  },

  issueDeviceTrustCert(issuerSecretJson, userId, subjectPublicIdentity, ttlSecs = 31_536_000) {
    return callJson('issue_device_trust_cert', [
      issuerSecretJson,
      userId,
      JSON.stringify(subjectPublicIdentity),
      ttlSecs
    ]);
  },

  signAuthChallenge(deviceSecretJson, userId, challengeId, nonceB64, expiresAt) {
    return callWorker('sign_auth_challenge', [
      deviceSecretJson,
      userId,
      challengeId,
      nonceB64,
      expiresAt
    ]);
  },

  sealDeviceTransfer(
    senderSecretJson,
    recipientPublicIdentity,
    userId,
    mode,
    ttlSecs,
    vaultBlob,
    inlineChunks = []
  ) {
    return callJson('seal_device_transfer', [
      senderSecretJson,
      JSON.stringify(recipientPublicIdentity),
      userId,
      mode,
      ttlSecs,
      JSON.stringify(vaultBlob),
      JSON.stringify(inlineChunks)
    ]);
  },

  openDeviceTransfer(recipientSecretJson, senderPublicIdentity, expectedUserId, envelope) {
    return callJson('open_device_transfer', [
      recipientSecretJson,
      JSON.stringify(senderPublicIdentity),
      expectedUserId,
      JSON.stringify(envelope)
    ]);
  },

  exportPortableBundle(vaultBlob, inlineChunks = []) {
    return callWorker('export_portable_bundle', [
      JSON.stringify(vaultBlob),
      JSON.stringify(inlineChunks)
    ]);
  },

  parsePortableBundle(bytes) {
    const arr = bytes instanceof Uint8Array ? new Uint8Array(bytes) : new Uint8Array(bytes);
    return callJson('parse_portable_bundle', [arr], [arr.buffer]);
  }
};
