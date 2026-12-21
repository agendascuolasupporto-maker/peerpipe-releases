use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use core_rust::crypto::DeviceRootSeed;
use core_rust::net::{InviteTicket, NodeConfig, P2pNode, WireTransferStatus};
use uuid::Uuid;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("p2pvault-e2e-{label}-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn deterministic_data(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    for i in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push(((state >> 29) as u8) ^ (i as u8));
    }
    out
}

#[tokio::test]
async fn e2e_1v1_loopback_pair_offer_accept_download_verify_and_decrypt() {
    let dir_a = make_temp_dir("node-a");
    let dir_b = make_temp_dir("node-b");

    let seed_a = DeviceRootSeed::from_bytes([0xA1u8; 32]);
    let seed_b = DeviceRootSeed::from_bytes([0xB2u8; 32]);

    let node_a = P2pNode::start(&seed_a, NodeConfig::offline_memory(&dir_a))
        .await
        .expect("start node A");
    let node_b = P2pNode::start(&seed_b, NodeConfig::offline_memory(&dir_b))
        .await
        .expect("start node B");

    // Mutual pairing via `#fragment` InviteTicket URI.
    let uri_a = node_a.create_invite_ticket(Some(600), None).to_uri().expect("uri A");
    let uri_b = node_b.create_invite_ticket(Some(600), None).to_uri().expect("uri B");

    let ticket_a = InviteTicket::from_uri(&uri_a).expect("parse A");
    let ticket_b = InviteTicket::from_uri(&uri_b).expect("parse B");

    node_a
        .pair_with_ticket(&ticket_b, "Bob")
        .await
        .expect("A pairs B");
    node_b
        .pair_with_ticket(&ticket_a, "Alice")
        .await
        .expect("B pairs A");

    // Create a multi-chunk file (> 200 KiB).
    let original = deterministic_data(220 * 1024 + 317);
    let src_path = dir_a.join("payload.bin");
    fs::write(&src_path, &original).expect("write payload");

    let file_id = node_a
        .send_file_offer(
            &node_b.node_id(),
            &src_path,
            "SecretReport.bin",
            "application/octet-stream",
            None,
        )
        .await
        .expect("A sends FileOffer");

    // B observes offer in Standby.
    let b_transfers = node_b.list_transfers().await;
    assert_eq!(b_transfers.len(), 1);
    assert!(b_transfers[0].incoming);
    assert_eq!(b_transfers[0].file_id, file_id);
    assert_eq!(b_transfers[0].status, WireTransferStatus::Standby);

    // B accepts -> downloads `.vaultblob` via iroh-blobs (no re-encryption) -> verifies -> Seeding.
    let accepted = node_b.accept_offer(&file_id).await.expect("B accepts offer");
    assert_eq!(accepted.file_id, file_id);
    assert_eq!(accepted.display_name, "SecretReport.bin");
    assert_eq!(accepted.plaintext_size, original.len() as u64);

    let b_after = node_b.list_transfers().await;
    assert_eq!(b_after[0].status, WireTransferStatus::Seeding);

    // A eventually sees B's Seeding status update.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let a_after = node_a.list_transfers().await;
    assert_eq!(a_after[0].status, WireTransferStatus::Seeding);

    // Explicit decryption matches original byte-for-byte.
    let out_path = dir_b.join("decrypted.bin");
    let written = node_b
        .decrypt_vault_file(&file_id, &out_path)
        .await
        .expect("decrypt");
    assert_eq!(written, original.len() as u64);
    assert_eq!(fs::read(&out_path).expect("read out"), original);

    node_a.shutdown().await;
    node_b.shutdown().await;
    let _ = fs::remove_dir_all(dir_a);
    let _ = fs::remove_dir_all(dir_b);
}

#[tokio::test]
async fn e2e_1v1_loopback_reject_offer_performs_no_download() {
    let dir_a = make_temp_dir("rej-a");
    let dir_b = make_temp_dir("rej-b");

    let node_a = P2pNode::start(
        &DeviceRootSeed::from_bytes([0xC3u8; 32]),
        NodeConfig::offline_memory(&dir_a),
    )
    .await
    .expect("start A");
    let node_b = P2pNode::start(
        &DeviceRootSeed::from_bytes([0xD4u8; 32]),
        NodeConfig::offline_memory(&dir_b),
    )
    .await
    .expect("start B");

    let uri_a = node_a.create_invite_ticket(Some(600), None).to_uri().expect("uri A");
    let uri_b = node_b.create_invite_ticket(Some(600), None).to_uri().expect("uri B");
    node_a
        .pair_with_ticket(&InviteTicket::from_uri(&uri_b).expect("parse B"), "Bob")
        .await
        .expect("A pairs B");
    node_b
        .pair_with_ticket(&InviteTicket::from_uri(&uri_a).expect("parse A"), "Alice")
        .await
        .expect("B pairs A");

    let src_path = dir_a.join("unwanted.bin");
    fs::write(&src_path, deterministic_data(90_000)).expect("write");

    let file_id = node_a
        .send_file_offer(
            &node_b.node_id(),
            &src_path,
            "Unwanted.bin",
            "application/octet-stream",
            None,
        )
        .await
        .expect("send offer");

    node_b.reject_offer(&file_id).await.expect("reject offer");
    let b_transfers = node_b.list_transfers().await;
    assert_eq!(b_transfers[0].status, WireTransferStatus::Rejected);
    assert!(node_b.blob_path_for(&file_id).await.is_none());

    tokio::time::sleep(Duration::from_millis(100)).await;
    let a_transfers = node_a.list_transfers().await;
    assert_eq!(a_transfers[0].status, WireTransferStatus::Rejected);

    node_a.shutdown().await;
    node_b.shutdown().await;
    let _ = fs::remove_dir_all(dir_a);
    let _ = fs::remove_dir_all(dir_b);
}

#[tokio::test]
async fn e2e_1v1_unpaired_sender_offer_is_rejected() {
    let dir_a = make_temp_dir("unpaired-a");
    let dir_b = make_temp_dir("unpaired-b");

    let node_a = P2pNode::start(
        &DeviceRootSeed::from_bytes([0xE5u8; 32]),
        NodeConfig::offline_memory(&dir_a),
    )
    .await
    .expect("start A");
    let node_b = P2pNode::start(
        &DeviceRootSeed::from_bytes([0xF6u8; 32]),
        NodeConfig::offline_memory(&dir_b),
    )
    .await
    .expect("start B");

    // Only A pairs B; B has NOT paired A!
    let uri_b = node_b.create_invite_ticket(Some(600), None).to_uri().expect("uri B");
    node_a
        .pair_with_ticket(&InviteTicket::from_uri(&uri_b).expect("parse B"), "Bob")
        .await
        .expect("A pairs B");

    let src_path = dir_a.join("unsolicited.bin");
    fs::write(&src_path, deterministic_data(4096)).expect("write");

    let res = node_a
        .send_file_offer(
            &node_b.node_id(),
            &src_path,
            "Unsolicited.bin",
            "application/octet-stream",
            None,
        )
        .await;
    assert!(res.is_err(), "offer from unpaired peer must be rejected");
    assert!(node_b.list_transfers().await.is_empty());

    node_a.shutdown().await;
    node_b.shutdown().await;
    let _ = fs::remove_dir_all(dir_a);
    let _ = fs::remove_dir_all(dir_b);
}
