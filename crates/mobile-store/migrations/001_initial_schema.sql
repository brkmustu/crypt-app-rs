CREATE TABLE IF NOT EXISTS local_device_identities (
    user_id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    public_identity_json TEXT NOT NULL,
    encrypted_secret_blob BLOB NOT NULL,
    encrypted_access_token BLOB,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS local_vaults (
    user_id TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    parent_vault_id TEXT,
    revision INTEGER NOT NULL,
    vault_blob_json TEXT NOT NULL,
    updated_by_device_id TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER,
    sync_state TEXT NOT NULL CHECK (sync_state IN ('synced', 'dirty')),
    PRIMARY KEY (user_id, vault_id)
);
CREATE INDEX IF NOT EXISTS idx_local_vaults_user_updated
    ON local_vaults(user_id, updated_at);

CREATE TABLE IF NOT EXISTS local_chunks (
    user_id TEXT NOT NULL,
    blob_id TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    file_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    chunk_json TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    synced INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, blob_id)
);
CREATE INDEX IF NOT EXISTS idx_local_chunks_unsynced
    ON local_chunks(user_id, synced);

CREATE TABLE IF NOT EXISTS trusted_devices (
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    platform TEXT NOT NULL,
    status TEXT NOT NULL,
    public_identity_json TEXT NOT NULL,
    trust_cert_json TEXT,
    sas_code TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, device_id)
);

CREATE TABLE IF NOT EXISTS pending_outbox (
    op_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('upsert_vault', 'delete_vault', 'upload_chunk', 'submit_transfer', 'ack_transfer')),
    entity_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_pending_outbox_user_created
    ON pending_outbox(user_id, created_at);

CREATE TABLE IF NOT EXISTS seen_transfer_ids (
    user_id TEXT NOT NULL,
    transfer_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, transfer_id)
);
CREATE INDEX IF NOT EXISTS idx_seen_transfer_ids_user_exp
    ON seen_transfer_ids(user_id, expires_at);
