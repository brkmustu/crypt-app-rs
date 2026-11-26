/* tslint:disable */
/* eslint-disable */

export function add_vault_recovery_key(vault_json: string, dek_b64: string): string;

export function compute_sas_code(public_identity_json: string, user_id: string): string;

export function create_nested_vault(parent_vault_id: string, parent_depth: number, payload_json: string, password: string, kdf_profile: string, with_recovery_key: boolean): string;

export function create_root_vault(payload_json: string, password: string, kdf_profile: string, with_recovery_key: boolean): string;

export function decrypt_file_chunked(vault_id: string, manifest_json: string, chunks_json: string): Uint8Array;

export function encrypt_file_chunked(vault_id: string, filename: string, mime_type: string, data: Uint8Array | number[], chunk_size: number): string;

export function export_portable_bundle(vault_json: string, inline_chunks_json: string): Uint8Array;

export function generate_device_identity(): string;

export function issue_device_trust_cert(issuer_secret_json: string, user_id: string, subject_public_json: string, ttl_secs: number): string;

export function open_device_transfer(recipient_secret_json: string, sender_public_json: string, expected_user_id: string, envelope_json: string): string;

export function parse_portable_bundle(bytes: Uint8Array | number[]): string;

export function restore_device_public_identity(secret_json: string): string;

export function revoke_vault_recovery_keys(vault_json: string, dek_b64: string): string;

export function rotate_vault_password(vault_json: string, dek_b64: string, new_password: string, kdf_profile: string): string;

export function seal_device_transfer(sender_secret_json: string, recipient_public_json: string, user_id: string, mode: string, ttl_secs: number, vault_json: string, inline_chunks_json: string): string;

export function seal_vault_update(vault_json: string, dek_b64: string, updated_payload_json: string): string;

export function sign_auth_challenge(device_secret_json: string, user_id: string, challenge_id: string, nonce_b64: string, expires_at: number): string;

export function unlock_vault_password(vault_json: string, password: string, expected_parent_id?: string | null): string;

export function unlock_vault_recovery(vault_json: string, recovery_key: string, expected_parent_id?: string | null): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly add_vault_recovery_key: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly compute_sas_code: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly create_nested_vault: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number) => void;
    readonly create_root_vault: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly decrypt_file_chunked: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly encrypt_file_chunked: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => void;
    readonly export_portable_bundle: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly generate_device_identity: (a: number) => void;
    readonly issue_device_trust_cert: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly open_device_transfer: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => void;
    readonly parse_portable_bundle: (a: number, b: number, c: number) => void;
    readonly restore_device_public_identity: (a: number, b: number, c: number) => void;
    readonly revoke_vault_recovery_keys: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly rotate_vault_password: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => void;
    readonly seal_device_transfer: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number) => void;
    readonly seal_vault_update: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly sign_auth_challenge: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => void;
    readonly unlock_vault_password: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly unlock_vault_recovery: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly __wbindgen_export: (a: number) => void;
    readonly __wbindgen_export2: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_add_to_stack_pointer: (a: number) => number;
    readonly __wbindgen_export3: (a: number, b: number) => number;
    readonly __wbindgen_export4: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_export5: (a: number, b: number, c: number) => void;
    readonly __wbindgen_export6: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
