use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use vault_core::{
    DeviceIdentity, KdfParams, MAX_VAULT_DEPTH, PROD_MAX_M_COST_KIB, PROD_MIN_M_COST_KIB,
    PROD_MIN_T_COST, PortableVaultBundle, RecoveryKey, TransferMode, VaultBlob, VaultError,
    VaultItem, VaultMetadata, VaultPayload, cascade, decrypt_file_chunks, encrypt_file_chunks,
    open_transfer, seal_transfer, sign_delivery_ack, sign_device_auth_challenge,
    verify_delivery_ack, verify_device_auth_challenge, verify_trust_cert,
};

fn test_kdf() -> KdfParams {
    // Uses production OWASP minimum parameters so full production bounds are exercised live.
    KdfParams {
        m_cost_kib: PROD_MIN_M_COST_KIB,
        t_cost: PROD_MIN_T_COST,
        p_cost: 1,
    }
}

fn make_payload(name: &str, items: Vec<VaultItem>) -> VaultPayload {
    VaultPayload {
        depth: 1,
        metadata: VaultMetadata {
            name: name.to_string(),
            description: Some(format!("{name} desc")),
            tags: vec!["tag1".to_string()],
            created_at: 1_764_000_000,
            updated_at: 1_764_000_000,
        },
        items,
    }
}

fn flip_first_b64_byte(b64: &str) -> String {
    let mut raw = BASE64.decode(b64).expect("valid base64");
    raw[0] ^= 0xFF;
    BASE64.encode(raw)
}

#[test]
fn matryoshka_three_levels_and_sibling_vaults_roundtrip() {
    let kdf = test_kdf();

    // Sibling Root B
    let mut b_fields = BTreeMap::new();
    b_fields.insert("api_key".to_string(), "sk-prod-sibling-999".to_string());
    let (root_b, _) = VaultBlob::create_root(
        make_payload(
            "Work Root",
            vec![VaultItem::Secret {
                id: "sec-b".to_string(),
                title: "Production API".to_string(),
                fields: b_fields,
                notes: None,
                created_at: 100,
                updated_at: 100,
            }],
        ),
        "work-root-pass!",
        kdf,
        false,
    )
    .expect("create root B");

    // Root A (empty initially, then add Matryoshka children A1 -> A1.1 and sibling A2)
    let (root_a_init, _) = VaultBlob::create_root(
        make_payload(
            "Personal Root",
            vec![VaultItem::Note {
                id: "n-a".to_string(),
                title: "Root Note".to_string(),
                body: "Top-level secret note".to_string(),
                created_at: 100,
                updated_at: 100,
            }],
        ),
        "root-a-pass!",
        kdf,
        false,
    )
    .expect("create root A");

    // Bucket padding hides small payload size below 4096 bytes (+32 bytes AEAD tags)
    assert!(BASE64.decode(&root_a_init.ciphertext_b64).unwrap().len() >= 4096);

    let mut unlocked_a = root_a_init
        .unlock_with_password("root-a-pass!", None)
        .expect("unlock root A");
    assert_eq!(unlocked_a.depth(), 1);

    // Child A1
    let (a1_init, _) = unlocked_a
        .create_nested_child(
            make_payload("Finance", vec![]),
            "finance-a1-pass!",
            kdf,
            false,
        )
        .expect("create child A1");
    let mut unlocked_a1 = unlocked_a
        .unlock_child_with_password(&a1_init, "finance-a1-pass!")
        .expect("unlock child A1");
    assert_eq!(unlocked_a1.depth(), 2);

    // Grandchild A1.1
    let mut wallet_fields = BTreeMap::new();
    wallet_fields.insert("seed".to_string(), "abandon ability able ...".to_string());
    let (_a11_blob, _) = unlocked_a1
        .create_nested_child(
            make_payload(
                "Cold Wallet",
                vec![VaultItem::Secret {
                    id: "w-1".to_string(),
                    title: "Hardware Wallet".to_string(),
                    fields: wallet_fields,
                    notes: Some("Keep offline".to_string()),
                    created_at: 200,
                    updated_at: 200,
                }],
            ),
            "wallet-a11-pass!",
            kdf,
            false,
        )
        .expect("create grandchild A1.1");
    let sealed_a1 = a1_init.seal_update(&unlocked_a1).expect("seal A1 update");

    // Replace A1 inside unlocked_a with updated sealed_a1 and add sibling Child A2
    unlocked_a.payload.items[1] = VaultItem::NestedVault(sealed_a1);
    let (_a2_blob, _) = unlocked_a
        .create_nested_child(
            make_payload(
                "IDs",
                vec![VaultItem::Note {
                    id: "id-1".to_string(),
                    title: "Passport".to_string(),
                    body: "TR-12345678".to_string(),
                    created_at: 300,
                    updated_at: 300,
                }],
            ),
            "ids-a2-pass!",
            kdf,
            false,
        )
        .expect("create sibling child A2");
    let sealed_root_a = root_a_init
        .seal_update(&unlocked_a)
        .expect("seal Root A update");
    assert_eq!(sealed_root_a.revision, 2);

    // Verify full traversal from sealed Root A & Root B
    let v_a = sealed_root_a
        .unlock_with_password("root-a-pass!", None)
        .expect("unlock updated root A");
    assert_eq!(v_a.payload.items.len(), 3);

    let child_a1_blob = match &v_a.payload.items[1] {
        VaultItem::NestedVault(b) => b,
        _ => panic!("expected A1 nested vault"),
    };
    let v_a1 = v_a
        .unlock_child_with_password(child_a1_blob, "finance-a1-pass!")
        .expect("unlock A1");

    let grandchild_blob = match &v_a1.payload.items[0] {
        VaultItem::NestedVault(b) => b,
        _ => panic!("expected A1.1 nested vault"),
    };
    let v_a11 = v_a1
        .unlock_child_with_password(grandchild_blob, "wallet-a11-pass!")
        .expect("unlock A1.1");
    assert_eq!(v_a11.depth(), 3);
    match &v_a11.payload.items[0] {
        VaultItem::Secret { fields, .. } => {
            assert_eq!(
                fields.get("seed").map(String::as_str),
                Some("abandon ability able ...")
            );
        }
        _ => panic!("expected wallet secret"),
    }

    let child_a2_blob = match &v_a.payload.items[2] {
        VaultItem::NestedVault(b) => b,
        _ => panic!("expected A2 nested vault"),
    };
    let v_a2 = v_a
        .unlock_child_with_password(child_a2_blob, "ids-a2-pass!")
        .expect("unlock sibling A2");
    assert_eq!(v_a2.payload.metadata.name, "IDs");

    let v_b = root_b
        .unlock_with_password("work-root-pass!", None)
        .expect("unlock sibling root B");
    assert_eq!(v_b.payload.metadata.name, "Work Root");

    // Ensure Debug redacts DEK
    assert!(format!("{v_a:?}").contains("[REDACTED]"));
}

#[test]
fn password_rotation_preserves_ciphertext_and_invalidates_old_password() {
    let kdf = test_kdf();
    let (mut vault, _) = VaultBlob::create_root(
        make_payload("RotateTest", vec![]),
        "old-pass-123",
        kdf,
        false,
    )
    .expect("create vault");
    let original_body_ct = vault.ciphertext_b64.clone();
    let original_revision = vault.revision;

    let unlocked = vault
        .unlock_with_password("old-pass-123", None)
        .expect("unlock old");
    vault
        .rotate_password(unlocked.dek(), "new-pass-456", kdf)
        .expect("rotate password");

    // Body was NOT re-encrypted
    assert_eq!(vault.ciphertext_b64, original_body_ct);
    assert_eq!(vault.revision, original_revision);

    // Old password rejected uniformly
    assert_eq!(
        vault.unlock_with_password("old-pass-123", None).unwrap_err(),
        VaultError::UnlockFailed
    );
    // New password unlocks cleanly
    let reunlocked = vault
        .unlock_with_password("new-pass-456", None)
        .expect("unlock new");
    assert_eq!(reunlocked.payload.metadata.name, "RotateTest");
}

#[test]
fn recovery_key_unlock_display_roundtrip_and_revocation() {
    let kdf = test_kdf();
    let (mut vault, recovery_opt) = VaultBlob::create_root(
        make_payload("Recoverable", vec![]),
        "primary-pass-789",
        kdf,
        true,
    )
    .expect("create with recovery");
    let recovery = recovery_opt.expect("recovery key returned");

    // Format display string & re-parse
    let display = recovery.to_display_string();
    assert!(format!("{recovery:?}").contains("[REDACTED]"));
    let parsed_recovery = RecoveryKey::from_display_string(&display.to_lowercase())
        .expect("parse grouped recovery key");
    assert_eq!(parsed_recovery.key_hint(), recovery.key_hint());

    // Unlock using recovery key
    let unlocked = vault
        .unlock_with_recovery_key(&parsed_recovery, None)
        .expect("unlock via recovery");
    assert_eq!(unlocked.payload.metadata.name, "Recoverable");

    // Revoke recovery keys and confirm rejection (also verify key_slots MAC blocks resurrection)
    let before_revoke_slot = vault.key_slots[1].clone();
    vault
        .revoke_recovery_keys(unlocked.dek())
        .expect("revoke recovery");
    assert_eq!(
        vault
            .unlock_with_recovery_key(&parsed_recovery, None)
            .unwrap_err(),
        VaultError::UnlockFailed
    );
    // Attempting to resurrect the revoked RecoveryKey slot fails MAC verification even against old password
    let mut resurrected = vault.clone();
    resurrected.key_slots.push(before_revoke_slot);
    assert_eq!(
        resurrected
            .unlock_with_recovery_key(&parsed_recovery, None)
            .unwrap_err(),
        VaultError::UnlockFailed
    );
    assert_eq!(
        resurrected
            .unlock_with_password("primary-pass-789", None)
            .unwrap_err(),
        VaultError::UnlockFailed
    );
    // Primary password still works on legitimate vault
    assert!(vault.unlock_with_password("primary-pass-789", None).is_ok());
}

#[test]
fn vault_security_negative_tests_and_depth_kdf_bounds() {
    let kdf = test_kdf();
    let (vault_a, _) =
        VaultBlob::create_root(make_payload("VaultA", vec![]), "passA-1234", kdf, false)
            .expect("create A");
    let (vault_b, _) =
        VaultBlob::create_root(make_payload("VaultB", vec![]), "passB-1234", kdf, false)
            .expect("create B");

    // 1. Wrong password
    assert_eq!(
        vault_a.unlock_with_password("wrong", None).unwrap_err(),
        VaultError::UnlockFailed
    );

    // 2. Parent transplant attack
    let mut unlocked_a = vault_a.unlock_with_password("passA-1234", None).unwrap();
    let (child, _) = unlocked_a
        .create_nested_child(make_payload("Child", vec![]), "child-pass", kdf, false)
        .unwrap();
    assert_eq!(
        child.unlock_with_password("child-pass", None).unwrap_err(),
        VaultError::UnlockFailed
    );
    assert_eq!(
        child
            .unlock_with_password("child-pass", Some(&vault_b.vault_id))
            .unwrap_err(),
        VaultError::UnlockFailed
    );

    // 3. KeySlot swap attack (place vault B's slot into vault A)
    let mut swapped_vault_a = vault_a.clone();
    swapped_vault_a.key_slots[0] = vault_b.key_slots[0].clone();
    assert_eq!(
        swapped_vault_a
            .unlock_with_password("passB-1234", None)
            .unwrap_err(),
        VaultError::UnlockFailed
    );

    // 4. Ciphertext bit-flip
    let mut tampered = vault_a.clone();
    tampered.ciphertext_b64 = flip_first_b64_byte(&tampered.ciphertext_b64);
    assert_eq!(
        tampered.unlock_with_password("passA-1234", None).unwrap_err(),
        VaultError::UnlockFailed
    );

    // 5. Strict KDF production bounds
    assert!(matches!(
        (KdfParams {
            m_cost_kib: PROD_MIN_M_COST_KIB - 1,
            t_cost: PROD_MIN_T_COST,
            p_cost: 1
        })
        .validate_production_bounds(),
        Err(VaultError::InvalidKdfParams(_))
    ));
    assert!(matches!(
        (KdfParams {
            m_cost_kib: PROD_MAX_M_COST_KIB + 1,
            t_cost: PROD_MIN_T_COST,
            p_cost: 1
        })
        .validate_production_bounds(),
        Err(VaultError::InvalidKdfParams(_))
    ));
    assert!(matches!(
        (KdfParams {
            m_cost_kib: PROD_MIN_M_COST_KIB,
            t_cost: 1,
            p_cost: 1
        })
        .validate_production_bounds(),
        Err(VaultError::InvalidKdfParams(_))
    ));

    // 6. Padding invalid trailing bytes rejected
    let mut bad_pad = cascade::pad_payload(b"hello").unwrap();
    let last_idx = bad_pad.len() - 1;
    bad_pad[last_idx] = 0xAA;
    assert_eq!(
        cascade::unpad_payload(&bad_pad).unwrap_err(),
        VaultError::UnlockFailed
    );

    // 7. Depth limit (MAX_VAULT_DEPTH = 16)
    let mut too_deep = make_payload("Deep", vec![]);
    too_deep.depth = MAX_VAULT_DEPTH + 1;
    assert_eq!(
        VaultBlob::create_nested(&vault_a.vault_id, too_deep, "deep-pass", kdf, false)
            .unwrap_err(),
        VaultError::DepthLimitExceeded(MAX_VAULT_DEPTH)
    );
}

#[test]
fn chunked_file_aead_roundtrip_and_tamper_resistance() {
    let vault_id = "vault-file-test-01";
    // 70 KiB file split into 32 KiB chunks -> 3 chunks
    let data: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
    let (manifest, chunks) =
        encrypt_file_chunks(vault_id, "secret.pdf", "application/pdf", &data, 32 * 1024)
            .expect("encrypt file chunks");

    assert_eq!(manifest.chunk_count, 3);
    assert_eq!(chunks.len(), 3);
    assert!(!chunks[0].is_final && !chunks[1].is_final && chunks[2].is_final);
    assert!(format!("{manifest:?}").contains("[REDACTED]"));

    let recovered = decrypt_file_chunks(vault_id, &manifest, &chunks).expect("decrypt file chunks");
    assert_eq!(recovered.as_slice(), data.as_slice());

    // 0-byte file edge case
    let (empty_manifest, empty_chunks) =
        encrypt_file_chunks(vault_id, "empty.txt", "text/plain", &[], 32 * 1024)
            .expect("encrypt empty file");
    assert_eq!(empty_manifest.chunk_count, 1);
    assert!(
        decrypt_file_chunks(vault_id, &empty_manifest, &empty_chunks)
            .unwrap()
            .is_empty()
    );

    // Reorder chunks -> FileDecryptFailed
    let reordered = vec![chunks[1].clone(), chunks[0].clone(), chunks[2].clone()];
    assert_eq!(
        decrypt_file_chunks(vault_id, &manifest, &reordered).unwrap_err(),
        VaultError::FileDecryptFailed
    );

    // Truncated chunks -> FileDecryptFailed
    assert_eq!(
        decrypt_file_chunks(vault_id, &manifest, &chunks[..2]).unwrap_err(),
        VaultError::FileDecryptFailed
    );

    // Flip `is_final` on chunk -> FileDecryptFailed
    let mut flipped_final = chunks.clone();
    flipped_final[2].is_final = false;
    assert_eq!(
        decrypt_file_chunks(vault_id, &manifest, &flipped_final).unwrap_err(),
        VaultError::FileDecryptFailed
    );

    // Wrong vault_id -> FileDecryptFailed
    assert_eq!(
        decrypt_file_chunks("other-vault", &manifest, &chunks).unwrap_err(),
        VaultError::FileDecryptFailed
    );

    // Oversized manifest total_plaintext_bytes rejected prior to allocation without OOM
    let mut bad_total = manifest.clone();
    bad_total.total_plaintext_bytes = u64::MAX / 2;
    assert_eq!(
        decrypt_file_chunks(vault_id, &bad_total, &chunks).unwrap_err(),
        VaultError::FileDecryptFailed
    );
}

#[test]
fn device_identity_trust_cert_and_sas_verification() {
    let user_id = "alice";
    let dev_a = DeviceIdentity::generate();
    let dev_b = DeviceIdentity::generate();
    let dev_b_pub = dev_b.public_identity();
    let dev_a_pub = dev_a.public_identity();

    assert!(format!("{dev_a:?}").contains("[REDACTED]"));

    // Backup & restore roundtrip
    let secret_json = dev_b.export_secret_json().expect("export device identity");
    let restored_b =
        DeviceIdentity::import_secret_json(&secret_json).expect("import device identity");
    assert_eq!(restored_b.device_id, dev_b.device_id);
    assert_eq!(restored_b.public_identity(), dev_b_pub);

    // Tampered device_id on import rejected
    let bad_json = secret_json.replace(&dev_b.device_id, "dev-00000000000000000000000000000000");
    assert!(DeviceIdentity::import_secret_json(&bad_json).is_err());

    // Deterministic SAS tied to user_id and device keys
    assert_eq!(
        dev_b_pub.sas_code(user_id).unwrap(),
        restored_b.public_identity().sas_code(user_id).unwrap()
    );
    assert_ne!(
        dev_b_pub.sas_code(user_id).unwrap(),
        dev_b_pub.sas_code("bob").unwrap()
    );

    // Trust certificate issuance and strict verification
    let now = 1_764_200_000;
    let cert = dev_a
        .issue_trust_cert(user_id, &dev_b_pub, now, 86_400)
        .expect("issue trust cert");
    assert!(verify_trust_cert(&cert, &dev_a_pub, user_id, now + 100).is_ok());

    // Wrong user, expired, tampered cert -> TrustCertInvalid
    assert_eq!(
        verify_trust_cert(&cert, &dev_a_pub, "eve", now + 100).unwrap_err(),
        VaultError::TrustCertInvalid
    );
    assert_eq!(
        verify_trust_cert(&cert, &dev_a_pub, user_id, now + 90_000).unwrap_err(),
        VaultError::TrustCertInvalid
    );
    let mut forged = cert.clone();
    forged.subject.created_at += 1;
    assert_eq!(
        verify_trust_cert(&forged, &dev_a_pub, user_id, now + 100).unwrap_err(),
        VaultError::TrustCertInvalid
    );

    // Ed25519 PoP challenge signing & verification
    let nonce_b64 = BASE64.encode(b"random-challenge-nonce-32-bytes!");
    let sig_b64 =
        sign_device_auth_challenge(&dev_b, user_id, "chg-001", &nonce_b64, now + 120).unwrap();
    assert!(
        verify_device_auth_challenge(&dev_b_pub, user_id, "chg-001", &nonce_b64, now + 120, &sig_b64)
            .is_ok()
    );
    assert_eq!(
        verify_device_auth_challenge(
            &dev_b_pub,
            "eve",
            "chg-001",
            &nonce_b64,
            now + 120,
            &sig_b64
        )
        .unwrap_err(),
        VaultError::TrustCertInvalid
    );
    assert_eq!(
        verify_device_auth_challenge(
            &dev_b_pub,
            user_id,
            "chg-001",
            &BASE64.encode(b"tampered-nonce"),
            now + 120,
            &sig_b64
        )
        .unwrap_err(),
        VaultError::TrustCertInvalid
    );
    assert_eq!(
        verify_device_auth_challenge(
            &dev_a_pub,
            user_id,
            "chg-001",
            &nonce_b64,
            now + 120,
            &sig_b64
        )
        .unwrap_err(),
        VaultError::TrustCertInvalid
    );
}

#[test]
fn full_e2e_device_transfer_matryoshka_and_chunked_file() {
    let kdf = test_kdf();
    let user_id = "alice";
    let now = 1_764_200_000;

    // 1. Setup Device A (Desktop) trusting Device B (Mobile)
    let dev_a = DeviceIdentity::generate();
    let dev_b = DeviceIdentity::generate();
    let trust_b = dev_a
        .issue_trust_cert(user_id, &dev_b.public_identity(), now, 86_400)
        .expect("trust device B");
    verify_trust_cert(&trust_b, &dev_a.public_identity(), user_id, now).expect("verify B");

    // 2. Build Root Vault -> Inner Matryoshka Vault -> Multi-chunk encrypted file
    let (root_init, _) =
        VaultBlob::create_root(make_payload("MobileCarry", vec![]), "outer-pass!", kdf, false)
            .expect("create root");
    let mut unlocked_outer = root_init.unlock_with_password("outer-pass!", None).unwrap();

    let (inner_stub, _) = unlocked_outer
        .create_nested_child(make_payload("DocsVault", vec![]), "inner-pass!", kdf, false)
        .expect("create inner vault");
    let mut unlocked_inner = unlocked_outer
        .unlock_child_with_password(&inner_stub, "inner-pass!")
        .unwrap();

    let file_bytes: Vec<u8> = b"Confidential Post-Quantum File Payload ".repeat(1500);
    let (manifest, file_chunks) = encrypt_file_chunks(
        &unlocked_inner.vault_id,
        "contract.bin",
        "application/octet-stream",
        &file_bytes,
        16 * 1024,
    )
    .expect("encrypt attached file");
    let attached_file_id = manifest.file_id.clone();
    unlocked_inner.payload.items.push(VaultItem::File(manifest));
    let sealed_inner = inner_stub.seal_update(&unlocked_inner).unwrap();

    unlocked_outer.payload.items[0] = VaultItem::NestedVault(sealed_inner);
    let sealed_outer = root_init.seal_update(&unlocked_outer).unwrap();

    // 3. Pack into portable .cvault bundle and wrap inside TransferEnvelope (PushOnce)
    let bundle = PortableVaultBundle::new(sealed_outer, file_chunks);
    let bundle_bytes = bundle.to_bytes().expect("serialize bundle");

    let envelope = seal_transfer(
        &dev_a,
        &dev_b.public_identity(),
        user_id,
        TransferMode::PushOnce,
        now,
        3600,
        &bundle_bytes,
    )
    .expect("seal transfer");

    // Also test SyncUpdate mode
    let sync_env = seal_transfer(
        &dev_a,
        &dev_b.public_identity(),
        user_id,
        TransferMode::SyncUpdate,
        now,
        3600,
        b"sync-revision",
    )
    .expect("seal sync");
    assert_eq!(
        open_transfer(&dev_b, &dev_a.public_identity(), user_id, &sync_env, now + 5)
            .unwrap()
            .as_slice(),
        b"sync-revision"
    );

    // 4. Device B verifies & opens TransferEnvelope, then signs DeliveryAck
    let received_bytes = open_transfer(
        &dev_b,
        &dev_a.public_identity(),
        user_id,
        &envelope,
        now + 10,
    )
    .expect("open transfer on device B");

    let ack = sign_delivery_ack(&dev_b, &envelope, now + 11).expect("sign ack");
    verify_delivery_ack(&ack, &dev_b.public_identity(), &envelope.envelope_sha256())
        .expect("server/sender verifies delivery ack");

    // 5. Device B unpacks .cvault bundle -> Outer -> Inner -> Decrypted file byte-for-byte
    let received_bundle =
        PortableVaultBundle::from_bytes(&received_bytes).expect("parse received .cvault");
    let recv_outer = received_bundle
        .vault
        .unlock_with_password("outer-pass!", None)
        .expect("unlock outer on B");
    let recv_inner_blob = match &recv_outer.payload.items[0] {
        VaultItem::NestedVault(b) => b,
        _ => panic!("expected inner vault"),
    };
    let recv_inner = recv_outer
        .unlock_child_with_password(recv_inner_blob, "inner-pass!")
        .expect("unlock inner on B");
    let recv_manifest = match &recv_inner.payload.items[0] {
        VaultItem::File(m) => m,
        _ => panic!("expected encrypted file manifest"),
    };
    let recv_chunks = received_bundle.chunks_for_file(&attached_file_id);
    let decrypted_file = decrypt_file_chunks(&recv_inner.vault_id, recv_manifest, &recv_chunks)
        .expect("decrypt file on B");
    assert_eq!(decrypted_file.as_slice(), file_bytes.as_slice());

    // 6. Negative transfer checks
    let eve = DeviceIdentity::generate();
    assert_eq!(
        open_transfer(&dev_b, &dev_a.public_identity(), user_id, &envelope, now + 3601)
            .unwrap_err(),
        VaultError::TransferVerifyFailed
    );
    assert_eq!(
        open_transfer(&eve, &dev_a.public_identity(), user_id, &envelope, now + 10)
            .unwrap_err(),
        VaultError::TransferVerifyFailed
    );
    assert_eq!(
        open_transfer(&dev_b, &eve.public_identity(), user_id, &envelope, now + 10)
            .unwrap_err(),
        VaultError::TransferVerifyFailed
    );
    let mut tampered_env = envelope.clone();
    tampered_env.ciphertext_b64 = flip_first_b64_byte(&tampered_env.ciphertext_b64);
    assert_eq!(
        open_transfer(&dev_b, &dev_a.public_identity(), user_id, &tampered_env, now + 10)
            .unwrap_err(),
        VaultError::TransferVerifyFailed
    );
    let mut bad_ack = ack.clone();
    bad_ack.received_at += 1;
    assert_eq!(
        verify_delivery_ack(&bad_ack, &dev_b.public_identity(), &envelope.envelope_sha256())
            .unwrap_err(),
        VaultError::TransferVerifyFailed
    );
}
