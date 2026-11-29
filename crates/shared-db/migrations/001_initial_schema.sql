CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tofu_bootstrap (
    user_id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    bootstrapped_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    platform TEXT NOT NULL,
    status TEXT NOT NULL,
    public_identity_json TEXT NOT NULL,
    trust_cert_json TEXT,
    sas_code TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    approved_at BIGINT,
    revoked_at BIGINT
);

CREATE TABLE IF NOT EXISTS jwt_revocations (
    jti TEXT PRIMARY KEY,
    expires_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_challenges (
    challenge_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT
);

CREATE TABLE IF NOT EXISTS encrypted_vaults (
    vault_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    parent_vault_id TEXT,
    revision BIGINT NOT NULL,
    vault_blob_json TEXT NOT NULL,
    updated_by_device_id TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    deleted_at BIGINT,
    PRIMARY KEY (user_id, vault_id)
);

CREATE TABLE IF NOT EXISTS encrypted_chunks (
    user_id TEXT NOT NULL,
    blob_id TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    file_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    chunk_json TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (user_id, blob_id)
);

CREATE TABLE IF NOT EXISTS transfer_mailbox (
    transfer_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    recipient_device_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    envelope_sha256 TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (user_id, transfer_id)
);

CREATE TABLE IF NOT EXISTS seen_transfers (
    user_id TEXT NOT NULL,
    transfer_id TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (user_id, transfer_id)
);
