use std::fs;

use core_rust::crypto::{DeviceRootSeed, FileRootKey, SymmetricKey};
use core_rust::error::NetError;
use core_rust::net::{
    add_member_and_rotate, apply_signed_group_control, build_wakeup_push, create_group,
    open_group_gossip, open_wakeup_push, remove_member_and_rotate, seal_group_gossip,
    sender_id_hash, unwrap_group_offer_key, wrap_file_key_for_peer, EncryptedFileMeta,
    FileMetaPlain, GroupFileOfferPayload, GroupGossipPayload, GroupMember, GroupRole, GroupStore,
    GroupTopicKey, ReplayGuard, SeederInfo, WakeUpKind, WAKEUP_PUSH_SIZE,
};
use uuid::Uuid;

fn member_from_seed(seed_byte: u8, label: &str, role: GroupRole) -> (core_rust::DerivedKeys, GroupMember) {
    let keys = DeviceRootSeed::from_bytes([seed_byte; 32])
        .derive_keys()
        .expect("derive keys");
    let member = GroupMember {
        node_id: [seed_byte; 32],
        sign_pubkey: keys.node_sign_key.public_key().to_bytes(),
        dh_pubkey: *keys.node_dh_key.public_key().as_bytes(),
        label: label.to_string(),
        role,
    };
    (keys, member)
}

#[test]
fn group_lifecycle_epoch_rotation_and_revocation() {
    let now = 1_700_000_000u64;
    let (admin_keys, admin_m) = member_from_seed(0x01, "AdminAlice", GroupRole::Admin);
    let (bob_keys, bob_m) = member_from_seed(0x02, "MemberBob", GroupRole::Member);
    let (carol_keys, carol_m) = member_from_seed(0x03, "MemberCarol", GroupRole::Member);
    let (eve_keys, _eve_m) = member_from_seed(0x04, "OutsiderEve", GroupRole::Member);

    let (mut admin_state, create_ctrl) =
        create_group(&admin_keys.node_sign_key, admin_m.clone(), "SecretTeamAlpha", vec![bob_m.clone()], now)
            .expect("create_group");
    assert_eq!(admin_state.epoch, 1);
    assert!(format!("{:?}", admin_state.topic_key).contains("[REDACTED]"));
    assert!(!format!("{admin_state:?}").contains("SecretTeamAlpha"));

    // Bob's epoch-1 state mirrors admin.
    let mut bob_state = admin_state.clone();
    let topic_epoch_1 = admin_state.current_topic_id();

    // Verify admin signature on CreateGroup.
    create_ctrl.verify_signature().expect("create ctrl sig ok");

    // Non-admin cannot add or remove members.
    assert!(matches!(
        add_member_and_rotate(&mut admin_state, &bob_keys.node_sign_key, carol_m.clone(), now + 5),
        Err(NetError::NotGroupAdmin)
    ));
    assert!(matches!(
        remove_member_and_rotate(&mut admin_state, &bob_keys.node_sign_key, &bob_m.node_id, now + 5),
        Err(NetError::NotGroupAdmin)
    ));

    // Admin adds Carol -> epoch 2, topic key rotated!
    let add_ctrl =
        add_member_and_rotate(&mut admin_state, &admin_keys.node_sign_key, carol_m.clone(), now + 10)
            .expect("add carol");
    assert_eq!(admin_state.epoch, 2);
    let topic_epoch_2 = admin_state.current_topic_id();
    assert_ne!(topic_epoch_1, topic_epoch_2);

    // Bob applies AddMember control and matches admin's rotated topic key.
    apply_signed_group_control(&mut bob_state, &add_ctrl, &bob_keys.node_dh_key)
        .expect("bob applies add");
    assert_eq!(bob_state.epoch, 2);
    assert_eq!(bob_state.topic_key, admin_state.topic_key);

    // Eve cannot apply AddMember control.
    let mut eve_state = bob_state.clone();
    eve_state.epoch = 1;
    assert!(matches!(
        apply_signed_group_control(&mut eve_state, &add_ctrl, &eve_keys.node_dh_key),
        Err(NetError::KeyUnwrapFailed)
    ));

    // Keep Bob's old epoch-2 state snapshot before removal.
    let bob_stale_state = bob_state.clone();

    // Admin removes Bob -> epoch 3, MANDATORY key rotation!
    let remove_ctrl =
        remove_member_and_rotate(&mut admin_state, &admin_keys.node_sign_key, &bob_m.node_id, now + 20)
            .expect("remove bob");
    assert_eq!(admin_state.epoch, 3);
    assert!(!admin_state.is_member(&bob_m.node_id));
    assert_ne!(admin_state.topic_key, bob_stale_state.topic_key);
    assert_ne!(admin_state.current_topic_id(), bob_stale_state.current_topic_id());

    // Tampered RemoveMember signature is rejected.
    let mut forged_remove = remove_ctrl.clone();
    forged_remove.signature[0] ^= 0x01;
    assert!(matches!(
        apply_signed_group_control(&mut bob_state, &forged_remove, &bob_keys.node_dh_key),
        Err(NetError::InvalidSignature)
    ));

    // Bob CANNOT unwrap the rotated epoch-3 topic key.
    assert!(matches!(
        apply_signed_group_control(&mut bob_state, &remove_ctrl, &bob_keys.node_dh_key),
        Err(NetError::KeyUnwrapFailed)
    ));

    // Build an epoch-3 multi-recipient GroupFileOffer for remaining members (Admin + Carol).
    let file_id = [0xAAu8; 16];
    let blob_hash = [0xBBu8; 32];
    let file_key = FileRootKey::from_bytes([0xCCu8; 32]);
    let enc_meta = EncryptedFileMeta::seal(
        &file_key,
        &file_id,
        &blob_hash,
        &FileMetaPlain {
            display_name: "PostRemovalSecret.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            created_at: now + 30,
        },
    )
    .expect("seal meta");

    let wrapped_keys: Vec<_> = admin_state
        .members
        .iter()
        .map(|m| wrap_file_key_for_peer(&m.dh_pubkey, &blob_hash, &file_key).expect("wrap"))
        .collect();

    let offer = GroupFileOfferPayload {
        group_id: admin_state.group_id,
        epoch: admin_state.epoch,
        file_id,
        iroh_blob_hash: blob_hash,
        vaultblob_blake3: blob_hash,
        blob_size: 4096,
        plaintext_size: 4000,
        encrypted_meta: enc_meta,
        sender_node_id: admin_m.node_id,
        seeders: vec![SeederInfo {
            node_id: admin_m.node_id,
            direct_addrs: vec!["127.0.0.1:4000".to_string()],
            relay_url: None,
        }],
        wrapped_keys,
    };

    let gossip_env = seal_group_gossip(
        &admin_state,
        &admin_keys.node_sign_key,
        GroupGossipPayload::Offer(Box::new(offer.clone())),
        now + 30,
    )
    .expect("seal gossip");

    // Ensure plaintext filename never appears in gossip CBOR.
    let cbor = gossip_env.to_cbor().expect("cbor");
    assert!(!cbor
        .windows("PostRemovalSecret.pdf".len())
        .any(|w| w == b"PostRemovalSecret.pdf"));

    // Carol (still member, epoch 3) opens gossip and unwraps FileRootKey cleanly.
    let mut guard = ReplayGuard::default();
    let (opened, sender_pk) =
        open_group_gossip(&gossip_env, &admin_state, &mut guard, now + 31).expect("open ok");
    assert_eq!(sender_pk, admin_keys.node_sign_key.public_key().to_bytes());
    if let GroupGossipPayload::Offer(dec_offer) = opened {
        let carol_fk = unwrap_group_offer_key(&dec_offer, &carol_keys.node_dh_key)
            .expect("carol unwraps");
        assert_eq!(carol_fk.as_bytes(), file_key.as_bytes());
        assert!(matches!(
            unwrap_group_offer_key(&dec_offer, &bob_keys.node_dh_key),
            Err(NetError::KeyUnwrapFailed)
        ));
        assert!(matches!(
            unwrap_group_offer_key(&dec_offer, &eve_keys.node_dh_key),
            Err(NetError::KeyUnwrapFailed)
        ));
    } else {
        panic!("expected Offer payload");
    }

    // Removed Bob with stale epoch-2 key MUST fail to open epoch-3 gossip (even if epoch spoofed).
    assert!(matches!(
        open_group_gossip(&gossip_env, &bob_stale_state, &mut guard, now + 31),
        Err(NetError::InvalidGroupEpoch)
    ));
    let mut bob_spoof_epoch = bob_stale_state;
    bob_spoof_epoch.epoch = 3;
    assert!(open_group_gossip(&gossip_env, &bob_spoof_epoch, &mut guard, now + 31).is_err());

    // Random wrong GroupTopicKey cannot decrypt.
    let mut wrong_key_state = admin_state.clone();
    wrong_key_state.topic_key = GroupTopicKey::generate();
    assert!(open_group_gossip(&gossip_env, &wrong_key_state, &mut guard, now + 31).is_err());
}

#[test]
fn group_store_encrypts_name_and_labels_on_disk() {
    let dir = std::env::temp_dir().join(format!("p2pvault-groups-test-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("groups.vaultdb");
    let db_key = SymmetricKey::from_bytes([0x66u8; 32]);
    let wrong_key = SymmetricKey::from_bytes([0x99u8; 32]);

    let (admin_keys, admin_m) = member_from_seed(0x10, "SecretAdminLabel", GroupRole::Admin);
    let (state, _) = create_group(
        &admin_keys.node_sign_key,
        admin_m,
        "SuperSecretGroupName",
        vec![],
        1_700_000_000,
    )
    .expect("create_group");

    let mut store = GroupStore::open_or_create(&path, &db_key).expect("open_or_create");
    store.upsert(state.clone());
    store.save(&db_key).expect("save");

    let disk = fs::read(&path).expect("read");
    for secret in ["SuperSecretGroupName", "SecretAdminLabel"] {
        assert!(!disk
            .windows(secret.len())
            .any(|w| w == secret.as_bytes()));
    }

    assert!(GroupStore::load(&path, &wrong_key).is_err());

    let loaded = GroupStore::load(&path, &db_key).expect("reload");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded.get(&state.group_id), Some(&state));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn wakeup_push_is_always_exact_256_bytes_and_authenticated() {
    let alice = DeviceRootSeed::from_bytes([0x71u8; 32])
        .derive_keys()
        .expect("alice");
    let bob = DeviceRootSeed::from_bytes([0x72u8; 32])
        .derive_keys()
        .expect("bob");
    let eve = DeviceRootSeed::from_bytes([0x73u8; 32])
        .derive_keys()
        .expect("eve");

    let s_hash = sender_id_hash(&[0x71u8; 32]);
    let target_id = [0x42u8; 16];
    let now = 1_700_000_123u64;

    for kind in [
        WakeUpKind::FileOffer,
        WakeUpKind::GroupOffer,
        WakeUpKind::GroupControl,
        WakeUpKind::Ping,
    ] {
        let pkt = build_wakeup_push(
            bob.node_dh_key.public_key().as_bytes(),
            kind,
            s_hash,
            target_id,
            7,
            now,
        )
        .expect("build wakeup");
        assert_eq!(pkt.len(), WAKEUP_PUSH_SIZE);
        assert_eq!(pkt.len(), 256);

        let opened = open_wakeup_push(&pkt, &bob.node_dh_key).expect("open wakeup");
        assert_eq!(opened.kind, kind);
        assert_eq!(opened.sender_id_hash, s_hash);
        assert_eq!(opened.target_id, target_id);
        assert_eq!(opened.group_epoch_or_zero, 7);
        assert_eq!(opened.timestamp_unix_s, now);

        // Two packets for the same payload are completely distinct (fresh ephemeral key, nonce, padding).
        let pkt2 = build_wakeup_push(
            bob.node_dh_key.public_key().as_bytes(),
            kind,
            s_hash,
            target_id,
            7,
            now,
        )
        .expect("build wakeup 2");
        assert_ne!(pkt, pkt2);
    }

    let pkt = build_wakeup_push(
        bob.node_dh_key.public_key().as_bytes(),
        WakeUpKind::GroupOffer,
        s_hash,
        target_id,
        0,
        now,
    )
    .expect("build");

    // Reject wrong length.
    assert!(matches!(
        open_wakeup_push(&[], &bob.node_dh_key),
        Err(NetError::InvalidWakeUpPacket)
    ));
    assert!(matches!(
        open_wakeup_push(&pkt[..255], &bob.node_dh_key),
        Err(NetError::InvalidWakeUpPacket)
    ));
    let mut too_long = pkt.to_vec();
    too_long.push(0);
    assert!(matches!(
        open_wakeup_push(&too_long, &bob.node_dh_key),
        Err(NetError::InvalidWakeUpPacket)
    ));

    // Reject wrong recipient DH key.
    assert!(matches!(
        open_wakeup_push(&pkt, &alice.node_dh_key),
        Err(NetError::InvalidWakeUpPacket)
    ));
    assert!(matches!(
        open_wakeup_push(&pkt, &eve.node_dh_key),
        Err(NetError::InvalidWakeUpPacket)
    ));

    // Reject bit-flip anywhere (version, ephem_pub, hint, nonce, ciphertext, tag).
    for idx in [0usize, 1, 33, 41, 65, 255] {
        let mut tampered = pkt;
        tampered[idx] ^= 0x01;
        assert!(
            matches!(
                open_wakeup_push(&tampered, &bob.node_dh_key),
                Err(NetError::InvalidWakeUpPacket)
            ),
            "tampered byte {idx} must fail"
        );
    }
}
