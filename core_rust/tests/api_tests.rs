use std::ffi::CString;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use core_rust::api::{
    add_group_member, build_wakeup_push_for_contact, create_group, decrypt_wakeup_push,
    drain_events, export_vault_file, generate_invite_link, get_identity, get_vault_file_size,
    import_invite_link, init_vault, list_contacts, list_groups, list_vault_files, lock_vault,
    read_vault_chunk, remove_contact, remove_group_member, spake2_process_peer_msg,
    spake2_start_initiator, spake2_start_responder, spake2_verify_confirm, unlock_vault,
    vault_exists,
};
use core_rust::crypto::{DeviceRootSeed, FileRootKey, ProtectedSeed};
use core_rust::ffi::{
    p2pvault_decrypt_wakeup, p2pvault_get_file_size, p2pvault_last_error, p2pvault_read_at,
    p2pvault_validate_opaque_id, FFI_ERR_BUFFER_TOO_SMALL, FFI_ERR_INVALID_ARG, FFI_OK,
};
use core_rust::vault::{
    encrypt_file, hash_blob, validate_opaque_hex_id, wrap_file_key, TransferStatus,
    VaultMetadataStore, VaultRecord,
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
fn opaque_hex_id_validation_blocks_path_traversal() {
    let valid_lower = "0123456789abcdef0123456789abcdef";
    let valid_upper = "0123456789ABCDEF0123456789ABCDEF";
    assert!(validate_opaque_hex_id(valid_lower).is_ok());
    assert!(validate_opaque_hex_id(valid_upper).is_ok());

    for bad in [
        "",
        "..",
        "../secret.txt",
        "0123456789abcdef/123456789abcdef",
        "0123456789abcdef\\123456789abcdef",
        "0123456789abcdef:123456789abcdef",
        "0123456789abcdef\x00123456789abcdef",
        "0123456789abcdef",                   // too short
        "0123456789abcdef0123456789abcdef00", // too long
        "0123456789abcdef0123456789abcdeg",   // non-hex
        " 0123456789abcdef0123456789abcdef",  // whitespace
    ] {
        assert!(
            validate_opaque_hex_id(bad).is_err(),
            "expected rejection for opaque id: {bad:?}"
        );
    }

    // Verify C-ABI wrapper matches.
    let c_valid = CString::new(valid_lower).expect("cstr");
    let c_bad = CString::new("../etc/passwd").expect("cstr");
    unsafe {
        assert_eq!(p2pvault_validate_opaque_id(std::ptr::null()), FFI_ERR_INVALID_ARG);
        assert_eq!(p2pvault_validate_opaque_id(c_valid.as_ptr()), FFI_OK);
        assert_eq!(p2pvault_validate_opaque_id(c_bad.as_ptr()), FFI_ERR_INVALID_ARG);

        let mut err_buf = [0u8; 64];
        let n = p2pvault_last_error(err_buf.as_mut_ptr(), err_buf.len());
        assert!(n > 0);
    }
}

#[test]
fn api_end_to_end_lifecycle_pairing_groups_wakeup_read_and_export() {
    let _guard = TEST_LOCK.lock().expect("test lock");
    let dir = make_temp_dir("lifecycle");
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
    assert!(import_invite_link("p2pvault://pair?payload=abc".to_string(), "Bad".to_string()).is_err());
    assert!(import_invite_link("p2pvault://pair".to_string(), "Bad".to_string()).is_err());

    let imported = import_invite_link(invite.uri, "SelfPeer".to_string()).expect("import invite");
    assert_eq!(imported.node_id, id1.node_id);
    assert_eq!(list_contacts().expect("contacts").len(), 1);

    // 3. SPAKE2 pairing API flow.
    let peer_seed = DeviceRootSeed::from_bytes([0x55u8; 32]);
    let peer_keys = peer_seed.derive_keys().expect("peer keys");
    let peer_node_id = hex::encode(peer_keys.node_sign_key.public_key().as_bytes());
    let peer_sign_hex = hex::encode(peer_keys.node_sign_key.public_key().as_bytes());
    let peer_dh_hex = hex::encode(peer_keys.node_dh_key.public_key().as_bytes());

    let start_i = spake2_start_initiator("  Blue Fox  99 ".to_string()).expect("start_i");
    let start_r = spake2_start_responder("blue fox 99".to_string()).expect("start_r");
    let conf_i = spake2_process_peer_msg(start_i.session_id.clone(), start_r.public_msg_b64)
        .expect("proc i");
    let conf_r = spake2_process_peer_msg(start_r.session_id.clone(), start_i.public_msg_b64)
        .expect("proc r");

    let added_contact = spake2_verify_confirm(
        start_i.session_id,
        conf_r.confirm_mac_b64,
        "Bob".to_string(),
        peer_node_id.clone(),
        peer_sign_hex,
        peer_dh_hex,
        vec!["127.0.0.1:4555".to_string()],
    )
    .expect("spake2 verify confirm");
    assert_eq!(added_contact.node_id, peer_node_id);
    assert_eq!(list_contacts().expect("contacts 2").len(), 2);

    // Verify wrong confirmation MAC fails cleanly.
    let bad_i = spake2_start_initiator("good code".to_string()).expect("bad_i");
    let bad_r = spake2_start_responder("bad code".to_string()).expect("bad_r");
    let bad_ci = spake2_process_peer_msg(bad_i.session_id.clone(), bad_r.public_msg_b64).expect("bi");
    assert!(conf_i.confirm_mac_b64 != bad_ci.confirm_mac_b64);
    assert!(spake2_verify_confirm(
        bad_i.session_id,
        bad_ci.confirm_mac_b64,
        "Bad".to_string(),
        peer_node_id.clone(),
        hex::encode(peer_keys.node_sign_key.public_key().as_bytes()),
        hex::encode(peer_keys.node_dh_key.public_key().as_bytes()),
        vec![],
    )
    .is_err());

    // 4. Groups: create (epoch 1) -> remove member (epoch 2) -> add member (epoch 3).
    let g1 = create_group("TeamVault".to_string(), vec![peer_node_id.clone()]).expect("create_group");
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

    // 5. WakeUpPush 256B via API and C-ABI.
    let target_hex = "aabbccddeeff00112233445566778899";
    let pkt = build_wakeup_push_for_contact(
        id1.node_id.clone(),
        2, // GroupOffer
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

    // 6. Seed an encrypted `.vaultblob` into state_dir and test read_vault_chunk, C-ABI, export guard.
    let protected_bytes = fs::read(dir.join("seed.vaultkey")).expect("read seed");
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

    // Lock, inject record into encrypted metadata store, unlock again.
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

    // C-ABI read_at + buffer-too-small check.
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

    // Export MUST be blocked without explicit user confirmation!
    let export_path = dir.join("exported.bin");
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
}
