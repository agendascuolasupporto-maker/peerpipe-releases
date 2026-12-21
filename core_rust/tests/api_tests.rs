use std::ffi::CString;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use core_rust::api::{
    add_group_member, build_wakeup_push_for_contact, create_group, decrypt_wakeup_push,
    drain_events, export_vault_file, generate_invite_link, get_identity, get_vault_file_size,
    import_invite_link, init_vault, init_vault_with_wrap_key, list_contacts, list_groups,
    list_vault_files, lock_vault, read_vault_chunk, remove_contact, remove_group_member,
    spake2_process_peer_msg, spake2_start_initiator, spake2_start_responder, spake2_verify_confirm,
    unlock_vault, unlock_vault_with_wrap_key, vault_exists,
};
use core_rust::crypto::{DeviceRootSeed, FileRootKey, ProtectedSeed};
use core_rust::ffi::{
    p2pvault_decrypt_wakeup, p2pvault_get_file_size, p2pvault_last_error, p2pvault_read_at,
    p2pvault_validate_opaque_id, FFI_ERR_BUFFER_TOO_SMALL, FFI_ERR_INVALID_ARG, FFI_OK,
};
use core_rust::vault::{
    encrypt_file, hash_blob, validate_blob_path_rel, validate_opaque_hex_id, wrap_file_key,
    TransferStatus, VaultMetadataStore, VaultRecord,
};
use core_rust::WAKEUP_PUSH_SIZE;
use uuid::Uuid;

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("p2pvault-api-{label}-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn opaque_hex_id_and_blob_path_validation_block_path_traversal() {
    let valid_lower = "0123456789abcdef0123456789abcdef";
    let valid_upper = "0123456789ABCDEF0123456789ABCDEF";
    assert!(validate_opaque_hex_id(valid_lower).is_ok());
    assert!(validate_opaque_hex_id(valid_upper).is_ok());
    assert!(validate_blob_path_rel(&format!("blobs/{valid_lower}.vaultblob")).is_ok());

    for bad_rel in [
        "",
        "blobs/../secret.vaultblob",
        "../blobs/0123456789abcdef0123456789abcdef.vaultblob",
        "blobs\\0123456789abcdef0123456789abcdef.vaultblob",
        "/blobs/0123456789abcdef0123456789abcdef.vaultblob",
        "other/0123456789abcdef0123456789abcdef.vaultblob",
        "blobs/0123456789abcdef0123456789abcdef.bin",
    ] {
        assert!(
            validate_blob_path_rel(bad_rel).is_err(),
            "expected rejection for blob rel path: {bad_rel:?}"
        );
    }

    for bad in [
        "",
        "..",
        "../secret.txt",
        "0123456789abcdef/123456789abcdef",
        "0123456789abcdef\\123456789abcdef",
        "0123456789abcdef:123456789abcdef",
        "0123456789abcdef\x00123456789abcdef",
        "0123456789abcdef",
        "0123456789abcdef0123456789abcdef00",
        "0123456789abcdef0123456789abcdeg",
        " 0123456789abcdef0123456789abcdef",
    ] {
        assert!(
            validate_opaque_hex_id(bad).is_err(),
            "expected rejection for opaque id: {bad:?}"
        );
    }

    let c_valid = CString::new(valid_lower).expect("cstr");
    let c_bad = CString::new("../etc/passwd").expect("cstr");
    unsafe {
        assert_eq!(
            p2pvault_validate_opaque_id(std::ptr::null()),
            FFI_ERR_INVALID_ARG
        );
        assert_eq!(p2pvault_validate_opaque_id(c_valid.as_ptr()), FFI_OK);
        assert_eq!(
            p2pvault_validate_opaque_id(c_bad.as_ptr()),
            FFI_ERR_INVALID_ARG
        );

        let mut err_buf = [0u8; 64];
        let n = p2pvault_last_error(err_buf.as_mut_ptr(), err_buf.len());
        assert!(n > 0);
    }
}

#[test]
fn no_plaintext_seed_dpapi_and_wrap_key_modes() {
    let _guard = TEST_LOCK.lock().expect("test lock");

    // 1. init_vault with no PIN on Windows MUST use seed.dpapi and NEVER write seed.raw.
    #[cfg(windows)]
    {
        let dpapi_dir = make_temp_dir("dpapi");
        let dpapi_str = dpapi_dir.to_string_lossy().to_string();
        let id = init_vault(dpapi_str.clone(), "DpapiUser".to_string(), None, true)
            .expect("init dpapi");
        assert!(!id.has_pin);
        assert!(!dpapi_dir.join("seed.raw").exists());
        assert!(dpapi_dir.join("seed.dpapi").exists());
        assert!(vault_exists(dpapi_str.clone()));

        lock_vault().expect("lock dpapi");
        let id2 = unlock_vault(dpapi_str, None, true).expect("unlock dpapi");
        assert_eq!(id2.node_id, id.node_id);
        assert_eq!(id2.nickname, "DpapiUser");
        lock_vault().expect("lock dpapi 2");
        let _ = fs::remove_dir_all(dpapi_dir);
    }

    // 2. init_vault_with_wrap_key / unlock_vault_with_wrap_key roundtrip + wrong key rejected.
    let wrap_dir = make_temp_dir("wrapkey");
    let wrap_str = wrap_dir.to_string_lossy().to_string();
    let wrap_key = vec![0x42u8; 32];
    let wrong_key = vec![0x43u8; 32];

    let wid = init_vault_with_wrap_key(
        wrap_str.clone(),
        "KeystoreUser".to_string(),
        wrap_key.clone(),
        true,
    )
    .expect("init wrap_key");
    assert!(!wrap_dir.join("seed.raw").exists());
    assert!(wrap_dir.join("seed.wrapped").exists());
    assert!(vault_exists(wrap_str.clone()));

    lock_vault().expect("lock wrap");
    assert!(unlock_vault(wrap_str.clone(), None, true).is_err());
    assert!(unlock_vault_with_wrap_key(wrap_str.clone(), wrong_key, true).is_err());
    assert!(unlock_vault_with_wrap_key(wrap_str.clone(), vec![1u8; 16], true).is_err());

    let wid2 = unlock_vault_with_wrap_key(wrap_str, wrap_key, true).expect("unlock wrap");
    assert_eq!(wid2.node_id, wid.node_id);
    assert_eq!(wid2.nickname, "KeystoreUser");
    lock_vault().expect("lock wrap 2");
    let _ = fs::remove_dir_all(wrap_dir);
}

#[test]
fn api_end_to_end_lifecycle_pairing_groups_wakeup_read_and_export() {
    let _guard = TEST_LOCK.lock().expect("test lock");
    let dir = make_temp_dir("lifecycle");
    let export_dir = make_temp_dir("export-outside");
    let state_dir = dir.to_string_lossy().to_string();

    assert!(!vault_exists(state_dir.clone()));

    // 1. init_vault with Argon2id PIN -> lock -> wrong PIN fails -> correct PIN unlocks.
    let id1 = init_vault(
        state_dir.clone(),
        "AliceDevice".to_string(),
        Some("123456".to_string()),
        true,
    )
    .expect("init_vault");
    assert!(id1.has_pin);
    assert!(!dir.join("seed.raw").exists());
    assert!(dir.join("seed.protected").exists());
    assert_eq!(id1.nickname, "AliceDevice");
    assert!(vault_exists(state_dir.clone()));
    assert_eq!(get_identity().expect("get_identity").node_id, id1.node_id);

    lock_vault().expect("lock_vault");
    assert!(get_identity().is_err());

    assert!(unlock_vault(state_dir.clone(), Some("000000".to_string()), true).is_err());
    let id2 = unlock_vault(state_dir.clone(), Some("123456".to_string()), true)
        .expect("unlock_vault correct PIN");
    assert_eq!(id2.node_id, id1.node_id);
    assert_eq!(id2.nickname, "AliceDevice");

    // 2. Invite link `#fragment` roundtrip + reject `?query` / missing `#`.
    let invite = generate_invite_link(600, None).expect("generate_invite_link");
    assert!(invite.uri.starts_with("p2pvault://pair#"));
    assert!(!invite.uri.contains('?'));
    assert!(
        import_invite_link("p2pvault://pair?payload=abc".to_string(), "Bad".to_string()).is_err()
    );
    assert!(import_invite_link("p2pvault://pair".to_string(), "Bad".to_string()).is_err());

    let imported = import_invite_link(invite.uri, "SelfPeer".to_string()).expect("import invite");
    assert_eq!(imported.node_id, id1.node_id);
    assert_eq!(list_contacts().expect("contacts").len(), 1);

    // 3. SPAKE2 pairing API flow WITH identity bundle binding.
    let start_i = spake2_start_initiator("  Blue Fox  99 ".to_string()).expect("start_i");
    let start_r = spake2_start_responder("blue fox 99".to_string()).expect("start_r");
    let _conf_i = spake2_process_peer_msg(start_i.session_id.clone(), start_r.public_msg_b64)
        .expect("proc i");
    let conf_r = spake2_process_peer_msg(start_r.session_id.clone(), start_i.public_msg_b64)
        .expect("proc r");

    // Tampering with direct_addrs MUST fail and permanently terminate the session!
    let mut tampered_addrs = conf_r.direct_addrs.clone();
    tampered_addrs.push("198.51.100.99:9999".to_string());
    assert!(spake2_verify_confirm(
        start_i.session_id.clone(),
        conf_r.confirm_mac_b64.clone(),
        "MitM".to_string(),
        conf_r.node_id.clone(),
        conf_r.sign_pubkey_hex.clone(),
        conf_r.dh_pubkey_hex.clone(),
        tampered_addrs,
    )
    .is_err());
    // Retry even with untampered fields MUST fail (session terminated!).
    assert!(spake2_verify_confirm(
        start_i.session_id,
        conf_r.confirm_mac_b64.clone(),
        "SelfRetry".to_string(),
        conf_r.node_id.clone(),
        conf_r.sign_pubkey_hex.clone(),
        conf_r.dh_pubkey_hex.clone(),
        conf_r.direct_addrs.clone(),
    )
    .is_err());

    // Valid SPAKE2 identity-bound pairing succeeds.
    let ok_i = spake2_start_initiator("silver eagle 7".to_string()).expect("ok_i");
    let ok_r = spake2_start_responder("silver eagle 7".to_string()).expect("ok_r");
    let _ok_ci = spake2_process_peer_msg(ok_i.session_id.clone(), ok_r.public_msg_b64)
        .expect("ok proc i");
    let ok_cr = spake2_process_peer_msg(ok_r.session_id.clone(), ok_i.public_msg_b64)
        .expect("ok proc r");
    let added_contact = spake2_verify_confirm(
        ok_i.session_id,
        ok_cr.confirm_mac_b64,
        "VerifiedSelf".to_string(),
        ok_cr.node_id.clone(),
        ok_cr.sign_pubkey_hex,
        ok_cr.dh_pubkey_hex,
        ok_cr.direct_addrs,
    )
    .expect("valid identity-bound spake2");
    assert_eq!(added_contact.node_id, ok_cr.node_id);

    // Verify mismatched peer_node_id vs peer_sign_pubkey_hex fails.
    let mismatch_i = spake2_start_initiator("iron wolf".to_string()).expect("m_i");
    let mismatch_r = spake2_start_responder("iron wolf".to_string()).expect("m_r");
    let _m_ci = spake2_process_peer_msg(mismatch_i.session_id.clone(), mismatch_r.public_msg_b64)
        .expect("m proc i");
    let m_cr = spake2_process_peer_msg(mismatch_r.session_id.clone(), mismatch_i.public_msg_b64)
        .expect("m proc r");
    let wrong_node_id = hex::encode([0x11u8; 32]);
    assert!(spake2_verify_confirm(
        mismatch_i.session_id,
        m_cr.confirm_mac_b64,
        "Mismatch".to_string(),
        wrong_node_id,
        m_cr.sign_pubkey_hex,
        m_cr.dh_pubkey_hex,
        m_cr.direct_addrs,
    )
    .is_err());

    // 4. Add a second contact via invite ticket for group tests.
    let bob_seed = DeviceRootSeed::from_bytes([0x55u8; 32]);
    let bob_keys = bob_seed.derive_keys().expect("bob keys");
    let bob_id = bob_keys.node_sign_key.public_key().to_bytes();
    let bob_ticket = core_rust::net::InviteTicket::new(
        bob_id,
        bob_id,
        *bob_keys.node_dh_key.public_key().as_bytes(),
        vec!["127.0.0.1:4555".to_string()],
        None,
        core_rust::net::now_unix_s(),
        600,
        None,
    );
    let bob_uri = bob_ticket.to_uri().expect("bob uri");
    let bob_contact = import_invite_link(bob_uri, "Bob".to_string()).expect("import bob");
    let peer_node_id = bob_contact.node_id;

    // 5. Groups: create (epoch 1) -> remove member (epoch 2) -> add member (epoch 3).
    let g1 = create_group("TeamVault".to_string(), vec![peer_node_id.clone()])
        .expect("create_group");
    assert_eq!(g1.epoch, 1);
    assert!(g1.is_admin);
    assert_eq!(g1.members.len(), 2);
    assert_eq!(list_groups().expect("list_groups").len(), 1);

    let g2 = remove_group_member(g1.group_id_hex.clone(), peer_node_id.clone()).expect("remove");
    assert_eq!(g2.epoch, 2);
    assert_eq!(g2.members.len(), 1);

    let g3 = add_group_member(g1.group_id_hex.clone(), peer_node_id.clone()).expect("add");
    assert_eq!(g3.epoch, 3);
    assert_eq!(g3.members.len(), 2);

    // 6. WakeUpPush 256B via API and C-ABI (including length != 256 rejection).
    let target_hex = "aabbccddeeff00112233445566778899";
    let pkt = build_wakeup_push_for_contact(
        id1.node_id.clone(),
        2,
        target_hex.to_string(),
        3,
    )
    .expect("build wakeup");
    assert_eq!(pkt.len(), WAKEUP_PUSH_SIZE);
    let info = decrypt_wakeup_push(pkt.clone()).expect("decrypt wakeup");
    assert_eq!(info.target_id_hex, target_hex);
    assert_eq!(info.group_epoch, 3);
    assert_eq!(info.msg_kind, "GroupOffer");

    unsafe {
        let mut kind = 0u8;
        let mut target = [0u8; 16];
        let mut epoch = 0u64;
        assert_eq!(
            p2pvault_decrypt_wakeup(
                pkt.as_ptr(),
                255,
                &mut kind,
                target.as_mut_ptr(),
                &mut epoch
            ),
            FFI_ERR_INVALID_ARG
        );
        assert_eq!(
            p2pvault_decrypt_wakeup(
                pkt.as_ptr(),
                pkt.len(),
                &mut kind,
                target.as_mut_ptr(),
                &mut epoch
            ),
            FFI_OK
        );
        assert_eq!(kind, 2);
        assert_eq!(hex::encode(target), target_hex);
        assert_eq!(epoch, 3);
    }

    // 7. Seed an encrypted `.vaultblob` into state_dir and test read_vault_chunk, C-ABI, export guard.
    let protected_bytes = fs::read(dir.join("seed.protected")).expect("read seed");
    let seed = ProtectedSeed::from_cbor(&protected_bytes)
        .expect("parse seed")
        .unprotect("123456")
        .expect("unprotect");
    let keys = seed.derive_keys().expect("derive keys");
    let file_id = [0x42u8; 16];
    let file_id_hex = hex::encode(file_id);
    let file_key = FileRootKey::generate();
    let payload: Vec<u8> = (0..70_000usize).map(|i| (i % 251) as u8).collect();
    let src_file = dir.join("orig.bin");
    fs::write(&src_file, &payload).expect("write src");
    let blob_rel = format!("blobs/{file_id_hex}.vaultblob");
    let blob_path = dir.join(&blob_rel);
    encrypt_file(&src_file, &blob_path, &file_key, file_id).expect("encrypt_file");
    let blob_hash = hash_blob(&blob_path).expect("hash_blob");

    lock_vault().expect("lock before inject");
    let mut store = VaultMetadataStore::open_or_create(dir.join("index.vaultdb"), &keys.vault_db_key)
        .expect("open metadata");
    store.upsert(VaultRecord {
        file_id,
        display_name: "SecretDoc.bin".to_string(),
        mime_type: "application/octet-stream".to_string(),
        plaintext_size: payload.len() as u64,
        blob_path_rel: blob_rel,
        blob_hash,
        group_id: None,
        transfer_status: TransferStatus::Seeding,
        created_at: 1_700_000_000,
        wrapped_file_key: wrap_file_key(&keys.local_wrap_key, &file_id, &file_key).expect("wrap"),
    });
    store.save(&keys.vault_db_key).expect("save metadata");
    unlock_vault(state_dir.clone(), Some("123456".to_string()), true).expect("re-unlock");

    let files = list_vault_files(Some("secret".to_string()), None, None).expect("list_vault_files");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].file_id_hex, file_id_hex);

    assert_eq!(
        get_vault_file_size(file_id_hex.clone()).expect("size"),
        payload.len() as u64
    );
    let chunk = read_vault_chunk(file_id_hex.clone(), 65_500, 100).expect("read chunk");
    assert_eq!(chunk, &payload[65_500..65_600]);

    let c_fid = CString::new(file_id_hex.clone()).expect("cstr");
    unsafe {
        let mut size = 0u64;
        assert_eq!(p2pvault_get_file_size(c_fid.as_ptr(), &mut size), FFI_OK);
        assert_eq!(size, payload.len() as u64);

        let mut tiny = [0u8; 4];
        let mut out_len = tiny.len();
        assert_eq!(
            p2pvault_read_at(c_fid.as_ptr(), 65_500, 100, tiny.as_mut_ptr(), &mut out_len),
            FFI_ERR_BUFFER_TOO_SMALL
        );
        assert_eq!(out_len, 100);

        let mut buf = [0u8; 100];
        let mut buf_len = buf.len();
        assert_eq!(
            p2pvault_read_at(c_fid.as_ptr(), 65_500, 100, buf.as_mut_ptr(), &mut buf_len),
            FFI_OK
        );
        assert_eq!(buf_len, 100);
        assert_eq!(&buf[..], &payload[65_500..65_600]);
    }

    // Export inside state_dir MUST be rejected even when confirmed!
    let bad_export_inside = dir.join("leaked_inside.bin");
    assert!(export_vault_file(
        file_id_hex.clone(),
        bad_export_inside.to_string_lossy().to_string(),
        true
    )
    .is_err());
    assert!(!bad_export_inside.exists());

    // Export outside state_dir MUST be blocked without explicit confirmation!
    let export_path = export_dir.join("exported.bin");
    assert!(export_vault_file(
        file_id_hex.clone(),
        export_path.to_string_lossy().to_string(),
        false
    )
    .is_err());
    assert!(!export_path.exists());

    export_vault_file(
        file_id_hex,
        export_path.to_string_lossy().to_string(),
        true,
    )
    .expect("export confirmed");
    assert_eq!(fs::read(&export_path).expect("read exported"), payload);

    remove_contact(peer_node_id).expect("remove_contact");
    assert!(!drain_events().is_empty());

    lock_vault().expect("final lock");
    let _ = fs::remove_dir_all(dir);
    let _ = fs::remove_dir_all(export_dir);
}
