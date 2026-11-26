pub mod commands;
pub mod ws_bridge;

use std::sync::Arc;

use mobile_store::{FileKeystoreProvider, KeystoreProvider, MobileStore};
use tauri::Manager;
use tokio::sync::Semaphore;

use crate::commands::AppState;
use crate::ws_bridge::WsBridgeState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let data_dir = app.path().app_local_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;

            // On Android/iOS production builds, swap FileKeystoreProvider for an OS Keystore /
            // Secure Enclave KeystoreProvider implementation wrapping the 32-byte master key.
            let keystore = FileKeystoreProvider::new(data_dir.join("keystore.key"));
            let master_key = keystore
                .load_or_create_master_key()
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;

            let db_path = data_dir.join("vault_mobile.db");
            let store = tauri::async_runtime::block_on(async {
                MobileStore::connect_file(&db_path, master_key).await
            })
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;

            app.manage(AppState {
                store,
                ws: WsBridgeState::new(),
                argon2_permits: Arc::new(Semaphore::new(2)),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::create_root_vault,
            commands::create_nested_vault,
            commands::unlock_vault_password,
            commands::unlock_vault_recovery,
            commands::seal_vault_update,
            commands::rotate_vault_password,
            commands::add_vault_recovery_key,
            commands::revoke_vault_recovery_keys,
            commands::encrypt_file_chunked,
            commands::decrypt_file_chunked,
            commands::generate_device_identity,
            commands::restore_device_public_identity,
            commands::compute_sas_code,
            commands::issue_device_trust_cert,
            commands::sign_auth_challenge,
            commands::seal_device_transfer,
            commands::open_device_transfer,
            commands::export_portable_bundle,
            commands::parse_portable_bundle,
            commands::mobile_platform_info,
            commands::mobile_save_device,
            commands::mobile_load_device,
            commands::mobile_clear_device,
            commands::mobile_save_access_token,
            commands::mobile_load_access_token,
            commands::mobile_cache_vault,
            commands::mobile_list_cached_vaults,
            commands::mobile_mark_vault_synced,
            commands::mobile_soft_delete_cached_vault,
            commands::mobile_cache_chunk,
            commands::mobile_get_cached_chunk,
            commands::mobile_mark_chunk_synced,
            commands::mobile_replace_trusted_devices,
            commands::mobile_list_trusted_devices,
            commands::mobile_enqueue_outbox,
            commands::mobile_list_outbox,
            commands::mobile_complete_outbox,
            commands::mobile_record_outbox_failure,
            commands::mobile_record_seen_transfer,
            commands::mobile_ws_connect,
            commands::mobile_ws_disconnect,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Crypt-App Tauri application");
}
