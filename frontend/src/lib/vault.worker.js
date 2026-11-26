import init, * as wasm from './wasm-pkg/vault_wasm.js';

let initPromise = null;

async function ensureReady() {
  if (!initPromise) {
    initPromise = init();
  }
  await initPromise;
}

const METHODS = {
  create_root_vault: ([payloadJson, password, kdfProfile, withRecovery]) => ({
    value: wasm.create_root_vault(payloadJson, password, kdfProfile, withRecovery)
  }),
  create_nested_vault: ([parentVaultId, parentDepth, payloadJson, password, kdfProfile, withRecovery]) => ({
    value: wasm.create_nested_vault(
      parentVaultId,
      parentDepth,
      payloadJson,
      password,
      kdfProfile,
      withRecovery
    )
  }),
  unlock_vault_password: ([vaultJson, password, expectedParentId]) => ({
    value: wasm.unlock_vault_password(vaultJson, password, expectedParentId ?? undefined)
  }),
  unlock_vault_recovery: ([vaultJson, recoveryKey, expectedParentId]) => ({
    value: wasm.unlock_vault_recovery(vaultJson, recoveryKey, expectedParentId ?? undefined)
  }),
  seal_vault_update: ([vaultJson, dekB64, updatedPayloadJson]) => ({
    value: wasm.seal_vault_update(vaultJson, dekB64, updatedPayloadJson)
  }),
  rotate_vault_password: ([vaultJson, dekB64, newPassword, kdfProfile]) => ({
    value: wasm.rotate_vault_password(vaultJson, dekB64, newPassword, kdfProfile)
  }),
  add_vault_recovery_key: ([vaultJson, dekB64]) => ({
    value: wasm.add_vault_recovery_key(vaultJson, dekB64)
  }),
  revoke_vault_recovery_keys: ([vaultJson]) => ({
    value: wasm.revoke_vault_recovery_keys(vaultJson)
  }),
  encrypt_file_chunked: ([vaultId, filename, mimeType, bytes, chunkSize]) => ({
    value: wasm.encrypt_file_chunked(
      vaultId,
      filename,
      mimeType,
      bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes),
      chunkSize
    )
  }),
  decrypt_file_chunked: ([vaultId, manifestJson, chunksJson]) => {
    const out = wasm.decrypt_file_chunked(vaultId, manifestJson, chunksJson);
    return { value: out, transfer: [out.buffer] };
  },
  generate_device_identity: () => ({
    value: wasm.generate_device_identity()
  }),
  restore_device_public_identity: ([secretJson]) => ({
    value: wasm.restore_device_public_identity(secretJson)
  }),
  compute_sas_code: ([publicIdentityJson, userId]) => ({
    value: wasm.compute_sas_code(publicIdentityJson, userId)
  }),
  issue_device_trust_cert: ([issuerSecretJson, userId, subjectPublicJson, ttlSecs]) => ({
    value: wasm.issue_device_trust_cert(issuerSecretJson, userId, subjectPublicJson, ttlSecs)
  }),
  sign_auth_challenge: ([deviceSecretJson, userId, challengeId, nonceB64, expiresAt]) => ({
    value: wasm.sign_auth_challenge(deviceSecretJson, userId, challengeId, nonceB64, expiresAt)
  }),
  seal_device_transfer: ([
    senderSecretJson,
    recipientPublicJson,
    userId,
    mode,
    ttlSecs,
    vaultJson,
    inlineChunksJson
  ]) => ({
    value: wasm.seal_device_transfer(
      senderSecretJson,
      recipientPublicJson,
      userId,
      mode,
      ttlSecs,
      vaultJson,
      inlineChunksJson
    )
  }),
  open_device_transfer: ([recipientSecretJson, senderPublicJson, expectedUserId, envelopeJson]) => ({
    value: wasm.open_device_transfer(
      recipientSecretJson,
      senderPublicJson,
      expectedUserId,
      envelopeJson
    )
  }),
  export_portable_bundle: ([vaultJson, inlineChunksJson]) => {
    const out = wasm.export_portable_bundle(vaultJson, inlineChunksJson);
    return { value: out, transfer: [out.buffer] };
  },
  parse_portable_bundle: ([bytes]) => ({
    value: wasm.parse_portable_bundle(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes))
  })
};

self.onmessage = async (event) => {
  const { id, method, args = [] } = event.data || {};
  try {
    await ensureReady();
    const handler = METHODS[method];
    if (!handler) {
      throw new Error(`Unknown worker method: ${method}`);
    }
    const res = handler(args);
    self.postMessage({ id, ok: true, result: res.value }, res.transfer || []);
  } catch (err) {
    const message = typeof err === 'string' ? err : err?.message || String(err);
    self.postMessage({ id, ok: false, error: message });
  }
};
