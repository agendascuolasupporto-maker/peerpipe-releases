use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use core_rust::crypto::DeviceRootSeed;
use core_rust::net::{create_group, GroupMember, GroupRole, NodeConfig, P2pNode, WireTransferStatus};
use uuid::Uuid;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("p2pvault-swarm-{label}-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn deterministic_data(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0xCAFE_BABE_1234_5678;
    for i in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push(((state >> 27) as u8) ^ (i.wrapping_mul(13) as u8));
    }
    out
}

#[tokio::test]
async fn e2e_3node_swarm_b_seeds_c_after_a_goes_offline() {
    let dir_a = make_temp_dir("node-a");
    let dir_b = make_temp_dir("node-b");
    let dir_c = make_temp_dir("node-c");

    let seed_a = DeviceRootSeed::from_bytes([0xA1u8; 32]);
    let seed_b = DeviceRootSeed::from_bytes([0xB2u8; 32]);
    let seed_c = DeviceRootSeed::from_bytes([0xC3u8; 32]);

    let keys_a = seed_a.derive_keys().expect("keys a");
    let keys_c = seed_c.derive_keys().expect("keys c");

    // 1. Start A and B; C stays OFFLINE (not started yet!).
    let node_a = P2pNode::start(&seed_a, NodeConfig::offline_memory(&dir_a))
        .await
        .expect("start A");
    let node_b = P2pNode::start(&seed_b, NodeConfig::offline_memory(&dir_b))
        .await
        .expect("start B");

    let member_a = GroupMember {
        node_id: node_a.node_id(),
        sign_pubkey: node_a.sign_pubkey(),
        dh_pubkey: node_a.dh_pubkey(),
        label: "Alice".to_string(),
        role: GroupRole::Admin,
    };
    let member_b = GroupMember {
        node_id: node_b.node_id(),
        sign_pubkey: node_b.sign_pubkey(),
        dh_pubkey: node_b.dh_pubkey(),
        label: "Bob".to_string(),
        role: GroupRole::Member,
    };
    let member_c = GroupMember {
        node_id: keys_c.node_sign_key.public_key().to_bytes(),
        sign_pubkey: keys_c.node_sign_key.public_key().to_bytes(),
        dh_pubkey: *keys_c.node_dh_key.public_key().as_bytes(),
        label: "Carol".to_string(),
        role: GroupRole::Member,
    };

    // 2. A creates group containing A, B, and C.
    let (group_state, _ctrl) = create_group(
        &keys_a.node_sign_key,
        member_a,
        "SwarmTestGroup",
        vec![member_b, member_c],
        core_rust::net::now_unix_s(),
    )
    .expect("create_group");
    let group_id = group_state.group_id;

    node_a
        .register_group(group_state.clone())
        .await
        .expect("A registers group");
    node_b
        .register_group(group_state.clone())
        .await
        .expect("B registers group");

    // Register A <-> B reachability in offline MemoryLookup.
    let a_info = node_a.current_seeder_info();
    let b_info = node_b.current_seeder_info();
    node_a
        .register_peer_addr(b_info.node_id, &b_info.direct_addrs, None)
        .expect("A registers B addr");
    node_b
        .register_peer_addr(a_info.node_id, &a_info.direct_addrs, None)
        .expect("B registers A addr");

    // Join iroh-gossip topic on A and B.
    node_a
        .join_group_topic(&group_id, vec![b_info.node_id])
        .await
        .expect("A joins gossip");
    node_b
        .join_group_topic(&group_id, vec![a_info.node_id])
        .await
        .expect("B joins gossip");

    // Give gossip mesh a moment to connect neighbors in loopback.
    tokio::time::sleep(Duration::from_millis(600)).await;

    // 3. A encrypts a multi-chunk file (> 200 KiB) and broadcasts GroupFileOffer.
    let original = deterministic_data(220 * 1024 + 555);
    let src_path = dir_a.join("swarm_payload.bin");
    fs::write(&src_path, &original).expect("write payload");

    let file_id = node_a
        .send_group_file_offer(
            &group_id,
            &src_path,
            "TeamReleaseNotes.bin",
            "application/octet-stream",
        )
        .await
        .expect("A broadcasts group offer");

    // 4. B receives the offer via iroh-gossip and sees it in Standby.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let transfers = node_b.list_transfers().await;
        if transfers
            .iter()
            .any(|t| t.file_id == file_id && t.status == WireTransferStatus::Standby)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for B to receive group offer via iroh-gossip"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // B accepts, downloads from A, verifies integrity, enters Seeding, and announces self.
    let accepted_b = node_b
        .accept_group_offer(&file_id)
        .await
        .expect("B accepts group offer");
    assert_eq!(accepted_b.display_name, "TeamReleaseNotes.bin");
    assert_eq!(accepted_b.plaintext_size, original.len() as u64);

    let b_seeders = node_b.list_group_seeders(&file_id).await;
    assert!(b_seeders.iter().any(|s| s.node_id == b_info.node_id));

    // Allow B's SeederAnnounce to settle.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 5. A goes OFFLINE completely (shutdown consumes and drops node_a).
    node_a.shutdown().await;

    // 6. C comes online NOW (after A is completely gone!).
    let node_c = P2pNode::start(&seed_c, NodeConfig::offline_memory(&dir_c))
        .await
        .expect("start C");
    node_c
        .register_group(group_state)
        .await
        .expect("C registers group");
    node_c
        .register_peer_addr(b_info.node_id, &b_info.direct_addrs, None)
        .expect("C registers B addr");
    node_c
        .join_group_topic(&group_id, vec![b_info.node_id])
        .await
        .expect("C joins gossip");

    // Catch-up sync directly from B (no central server needed!).
    let synced = node_c
        .sync_group_from_peer(&group_id, &b_info.node_id)
        .await
        .expect("C syncs from B");
    assert_eq!(synced, 1);

    let c_transfers = node_c.list_transfers().await;
    assert_eq!(c_transfers.len(), 1);
    assert_eq!(c_transfers[0].file_id, file_id);
    assert_eq!(c_transfers[0].status, WireTransferStatus::Standby);

    let c_seeders = node_c.list_group_seeders(&file_id).await;
    assert!(
        c_seeders.iter().any(|s| s.node_id == b_info.node_id),
        "C must learn that B is a seeder"
    );

    // 7. C accepts and downloads the .vaultblob EXCLUSIVELY from B (A is offline/dropped!).
    let accepted_c = node_c
        .accept_group_offer(&file_id)
        .await
        .expect("C accepts group offer downloading from B");
    assert_eq!(accepted_c.display_name, "TeamReleaseNotes.bin");
    assert_eq!(accepted_c.plaintext_size, original.len() as u64);

    let c_after = node_c.list_transfers().await;
    assert_eq!(c_after[0].status, WireTransferStatus::Seeding);

    // 8. Verify C's decrypted file matches original byte-for-byte.
    let out_c = dir_c.join("carol_decrypted.bin");
    let written = node_c
        .decrypt_vault_file(&file_id, &out_c)
        .await
        .expect("C decrypts vault file");
    assert_eq!(written, original.len() as u64);
    assert_eq!(fs::read(&out_c).expect("read C output"), original);

    node_b.shutdown().await;
    node_c.shutdown().await;
    let _ = fs::remove_dir_all(dir_a);
    let _ = fs::remove_dir_all(dir_b);
    let _ = fs::remove_dir_all(dir_c);
}
