import { isTauriRuntime, tauriInvoke } from './runtime.js';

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

async function tauriInvokeJson(cmd, args = {}) {
  const raw = await tauriInvoke(cmd, args);
  return JSON.parse(raw);
}

export const vaultCrypto = {
  createRootVault(payload, password, kdfProfile = 'standard', withRecoveryKey = false) {
    if (isTauriRuntime()) {
      return tauriInvokeJson('create_root_vault', {
        payloadJson: JSON.stringify(payload),
        password,
        kdfProfile,
        withRecoveryKey
      });
    }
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
    if (isTauriRuntime()) {
      return tauriInvokeJson('create_nested_vault', {
        parentVaultId,
        parentDepth,
        payloadJson: JSON.stringify(payload),
        password,
        kdfProfile,
        withRecoveryKey
      });
    }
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
    if (isTauriRuntime()) {
      return tauriInvokeJson('unlock_vault_password', {
        vaultJson: JSON.stringify(vaultBlob),
        password,
        expectedParentId
      });
    }
    return callJson('unlock_vault_password', [
      JSON.stringify(vaultBlob),
      password,
      expectedParentId
    ]);
  },

  unlockVaultRecovery(vaultBlob, recoveryKey, expectedParentId = null) {
    if (isTauriRuntime()) {
      return tauriInvokeJson('unlock_vault_recovery', {
        vaultJson: JSON.stringify(vaultBlob),
        recoveryKey,
        expectedParentId
      });
    }
    return callJson('unlock_vault_recovery', [
      JSON.stringify(vaultBlob),
      recoveryKey,
      expectedParentId
    ]);
  },

  sealVaultUpdate(vaultBlob, dekB64, updatedPayload) {
    if (isTauriRuntime()) {
      return tauriInvokeJson('seal_vault_update', {
        vaultJson: JSON.stringify(vaultBlob),
        dekB64,
        updatedPayloadJson: JSON.stringify(updatedPayload)
      });
    }
    return callJson('seal_vault_update', [
      JSON.stringify(vaultBlob),
      dekB64,
      JSON.stringify(updatedPayload)
    ]);
  },

  rotateVaultPassword(vaultBlob, dekB64, newPassword, kdfProfile = 'standard') {
    if (isTauriRuntime()) {
      return tauriInvokeJson('rotate_vault_password', {
        vaultJson: JSON.stringify(vaultBlob),
        dekB64,
        newPassword,
        kdfProfile
      });
    }
    return callJson('rotate_vault_password', [
      JSON.stringify(vaultBlob),
      dekB64,
      newPassword,
      kdfProfile
    ]);
  },

  addVaultRecoveryKey(vaultBlob, dekB64) {
    if (isTauriRuntime()) {
      return tauriInvokeJson('add_vault_recovery_key', {
        vaultJson: JSON.stringify(vaultBlob),
        dekB64
      });
    }
    return callJson('add_vault_recovery_key', [JSON.stringify(vaultBlob), dekB64]);
  },

  revokeVaultRecoveryKeys(vaultBlob, dekB64) {
    if (isTauriRuntime()) {
      return tauriInvokeJson('revoke_vault_recovery_keys', {
        vaultJson: JSON.stringify(vaultBlob),
        dekB64
      });
    }
    return callJson('revoke_vault_recovery_keys', [JSON.stringify(vaultBlob), dekB64]);
  },

  encryptFileChunked(vaultId, filename, mimeType, bytes, chunkSize = 256 * 1024) {
    const arr = bytes instanceof Uint8Array ? new Uint8Array(bytes) : new Uint8Array(bytes);
    if (isTauriRuntime()) {
      return tauriInvokeJson('encrypt_file_chunked', {
        vaultId,
        filename,
        mimeType: mimeType || 'application/octet-stream',
        data: Array.from(arr),
        chunkSize
      });
    }
    return callJson(
      'encrypt_file_chunked',
      [vaultId, filename, mimeType || 'application/octet-stream', arr, chunkSize],
      [arr.buffer]
    );
  },

  async decryptFileChunked(vaultId, manifest, chunks) {
    if (isTauriRuntime()) {
      const raw = await tauriInvoke('decrypt_file_chunked', {
        vaultId,
        manifestJson: JSON.stringify(manifest),
        chunksJson: JSON.stringify(chunks)
      });
      return new Uint8Array(raw);
    }
    return callWorker('decrypt_file_chunked', [
      vaultId,
      JSON.stringify(manifest),
      JSON.stringify(chunks)
    ]);
  },

  generateDeviceIdentity() {
    if (isTauriRuntime()) {
      return tauriInvokeJson('generate_device_identity');
    }
    return callJson('generate_device_identity');
  },

  restoreDevicePublicIdentity(secretJson) {
    if (isTauriRuntime()) {
      return tauriInvokeJson('restore_device_public_identity', { secretJson });
    }
    return callJson('restore_device_public_identity', [secretJson]);
  },

  computeSasCode(publicIdentity, userId) {
    if (isTauriRuntime()) {
      return tauriInvoke('compute_sas_code', {
        publicIdentityJson: JSON.stringify(publicIdentity),
        userId
      });
    }
    return callWorker('compute_sas_code', [JSON.stringify(publicIdentity), userId]);
  },

  issueDeviceTrustCert(issuerSecretJson, userId, subjectPublicIdentity, ttlSecs = 31_536_000) {
    if (isTauriRuntime()) {
      return tauriInvokeJson('issue_device_trust_cert', {
        issuerSecretJson,
        userId,
        subjectPublicJson: JSON.stringify(subjectPublicIdentity),
        ttlSecs
      });
    }
    return callJson('issue_device_trust_cert', [
      issuerSecretJson,
      userId,
      JSON.stringify(subjectPublicIdentity),
      ttlSecs
    ]);
  },

  signAuthChallenge(deviceSecretJson, userId, challengeId, nonceB64, expiresAt) {
    if (isTauriRuntime()) {
      return tauriInvoke('sign_auth_challenge', {
        deviceSecretJson,
        userId,
        challengeId,
        nonceB64,
        expiresAt
      });
    }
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
    if (isTauriRuntime()) {
      return tauriInvokeJson('seal_device_transfer', {
        senderSecretJson,
        recipientPublicJson: JSON.stringify(recipientPublicIdentity),
        userId,
        mode,
        ttlSecs,
        vaultJson: JSON.stringify(vaultBlob),
        inlineChunksJson: JSON.stringify(inlineChunks)
      });
    }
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
    if (isTauriRuntime()) {
      return tauriInvokeJson('open_device_transfer', {
        recipientSecretJson,
        senderPublicJson: JSON.stringify(senderPublicIdentity),
        expectedUserId,
        envelopeJson: JSON.stringify(envelope)
      });
    }
    return callJson('open_device_transfer', [
      recipientSecretJson,
      JSON.stringify(senderPublicIdentity),
      expectedUserId,
      JSON.stringify(envelope)
    ]);
  },

  async exportPortableBundle(vaultBlob, inlineChunks = []) {
    if (isTauriRuntime()) {
      const raw = await tauriInvoke('export_portable_bundle', {
        vaultJson: JSON.stringify(vaultBlob),
        inlineChunksJson: JSON.stringify(inlineChunks)
      });
      return new Uint8Array(raw);
    }
    return callWorker('export_portable_bundle', [
      JSON.stringify(vaultBlob),
      JSON.stringify(inlineChunks)
    ]);
  },

  parsePortableBundle(bytes) {
    const arr = bytes instanceof Uint8Array ? new Uint8Array(bytes) : new Uint8Array(bytes);
    if (isTauriRuntime()) {
      return tauriInvokeJson('parse_portable_bundle', {
        bytes: Array.from(arr)
      });
    }
    return callJson('parse_portable_bundle', [arr], [arr.buffer]);
  },

  terminateWorker() {
    if (worker) {
      worker.terminate();
      worker = null;
      for (const [, entry] of pending) {
        entry.reject(new Error('Kripto çalışanı kilitlenip sonlandırıldı'));
      }
      pending.clear();
    }
  }
};
