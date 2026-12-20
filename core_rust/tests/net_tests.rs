use std::fs;

use core_rust::crypto::{DeviceRootSeed, FileRootKey, SymmetricKey};
use core_rust::error::NetError;
use core_rust::net::{
    matches_recipient_hint, normalize_passphrase, unwrap_file_key_for_peer,
    wrap_file_key_for_peer, ContactRecord, ContactStore, EncryptedFileMeta, EnvelopePayload,
    FileMetaPlain, FileOfferPayload, InviteTicket, ReplayGuard, SignedEnvelope, Spake2Session,
    SPAKE2_EXPIRY_SECS,
};
use uuid::Uuid;

#[test]
fn signed_envelope_and_replay_guard_enforce_auth_window_and_nonce() {
    let alice = DeviceRootSeed::from_bytes([0x11u8; 32])
        .derive_keys()
        .expect("alice keys");
    let bob = DeviceRootSeed::from_bytes([0x22u8; 32])
        .derive_keys()
        .expect("bob keys");

    let file_id = [0xAAu8; 16];
    let blob_hash = [0xBBu8; 32];
    let file_key = FileRootKey::from_bytes([0xCCu8; 32]);
    let wrapped =
        wrap_file_key_for_peer(bob.node_dh_key.public_key().as_bytes(), &blob_hash, &file_key)
            .expect("wrap key");

    let secret_name = "UltraConfidentialBlueprint.pdf";
    let meta = FileMetaPlain {
        display_name: secret_name.to_string(),
        mime_type: "application/pdf".to_string(),
        created_at: 1_700_000_000,
    };
    let enc_meta =
        EncryptedFileMeta::seal(&file_key, &file_id, &blob_hash, &meta).expect("seal meta");

    let offer = EnvelopePayload::FileOffer(Box::new(FileOfferPayload {
        file_id,
        iroh_blob_hash: blob_hash,
        vaultblob_blake3: blob_hash,
        blob_size: 8192,
        plaintext_size: 8000,
        wrapped_file_key: wrapped,
        encrypted_meta: enc_meta,
        group_id: None,
    }));

    let now = 1_700_000_000u64;
    let env = SignedEnvelope::sign(&alice.node_sign_key, offer, now).expect("sign env");
    let cbor = env.to_cbor().expect("serialize env");

    // Plaintext filename MUST NOT appear anywhere inside wire CBOR bytes.
    assert!(!cbor
        .windows(secret_name.len())
        .any(|w| w == secret_name.as_bytes()));

    let decoded = SignedEnvelope::from_cbor(&cbor).expect("deserialize env");
    let mut guard = ReplayGuard::default();

    // Tampered signature must fail AND must NOT insert nonce into ReplayGuard.
    let mut bad_sig = decoded.clone();
    bad_sig.signature[0] ^= 0x01;
    assert!(matches!(
        guard.verify_and_accept(&bad_sig, now),
        Err(NetError::InvalidSignature)
    ));
    assert!(guard.is_empty());

    // Valid envelope accepted once; replay rejected.
    guard
        .verify_and_accept(&decoded, now)
        .expect("accept valid");
    assert!(matches!(
        guard.verify_and_accept(&decoded, now),
        Err(NetError::ReplayDetected)
    ));

    // Past & future timestamps outside ±300s window rejected.
    assert!(matches!(
        guard.verify_and_accept(&decoded, now + 301),
        Err(NetError::TimestampOutOfWindow)
    ));
    assert!(matches!(
        guard.verify_and_accept(&decoded, now - 301),
        Err(NetError::TimestampOutOfWindow)
    ));
}

#[test]
fn invite_ticket_roundtrip_and_strict_fragment_validation() {
    let now = 1_700_000_000u64;
    let ticket = InviteTicket::new(
        [1u8; 32],
        [2u8; 32],
        [3u8; 32],
        vec!["127.0.0.1:4433".to_string()],
        Some("https://relay.example.invalid".to_string()),
        now,
        600,
        Some([9u8; 32]),
    );

    // Debug output redacts invite_secret.
    let dbg = format!("{ticket:?}");
    assert!(dbg.contains("[REDACTED]"));

    let uri = ticket.to_uri().expect("to_uri");
    assert!(uri.starts_with("p2pvault://pair#"));
    assert!(!uri.contains('?'));

    let parsed = InviteTicket::from_uri(&uri).expect("from_uri");
    assert_eq!(parsed.node_id, ticket.node_id);
    assert_eq!(parsed.sign_pubkey, ticket.sign_pubkey);
    assert_eq!(parsed.dh_pubkey, ticket.dh_pubkey);
    assert_eq!(parsed.direct_addrs, ticket.direct_addrs);
    assert_eq!(parsed.invite_secret, ticket.invite_secret);
    assert_eq!(parsed.group_id, ticket.group_id);
    assert!(!parsed.is_expired(now + 600));
    assert!(parsed.is_expired(now + 601));

    // HTTPS fragment link allowed.
    let https_uri = ticket
        .to_https_uri("https://p2pvault.example/invite")
        .expect("https uri");
    assert!(https_uri.contains('#'));
    assert!(InviteTicket::from_uri(&https_uri).is_ok());

    // Query string MUST be rejected strictly.
    let payload = ticket.to_base64url().expect("b64");
    assert!(matches!(
        InviteTicket::from_uri(&format!("p2pvault://pair?payload={payload}")),
        Err(NetError::InvalidInviteUri(_))
    ));
    assert!(matches!(
        InviteTicket::from_uri(&format!("https://p2pvault.example/invite?t=1#{payload}")),
        Err(NetError::InvalidInviteUri(_))
    ));

    // Missing fragment or empty fragment MUST be rejected.
    assert!(matches!(
        InviteTicket::from_uri("p2pvault://pair"),
        Err(NetError::InvalidInviteUri(_))
    ));
    assert!(matches!(
        InviteTicket::from_uri("p2pvault://pair#"),
        Err(NetError::InvalidInviteUri(_))
    ));
    assert!(matches!(
        InviteTicket::from_uri(&format!("http://insecure.example/invite#{payload}")),
        Err(NetError::InvalidInviteUri(_))
    ));
}

#[test]
fn key_wrap_roundtrip_hint_and_aad_binding() {
    let bob = DeviceRootSeed::from_bytes([0x31u8; 32])
        .derive_keys()
        .expect("bob");
    let eve = DeviceRootSeed::from_bytes([0x32u8; 32])
        .derive_keys()
        .expect("eve");
    let blob_hash = [0x44u8; 32];
    let wrong_hash = [0x45u8; 32];
    let file_key = FileRootKey::from_bytes([0x77u8; 32]);

    let env1 = wrap_file_key_for_peer(bob.node_dh_key.public_key().as_bytes(), &blob_hash, &file_key)
        .expect("wrap 1");
    let env2 = wrap_file_key_for_peer(bob.node_dh_key.public_key().as_bytes(), &blob_hash, &file_key)
        .expect("wrap 2");

    // Ephemeral DH + HKDF makes hints unlinkable across offers to the same recipient.
    assert_ne!(env1.recipient_hint, env2.recipient_hint);
    assert!(matches_recipient_hint(&bob.node_dh_key, &env1).expect("hint bob"));
    assert!(!matches_recipient_hint(&eve.node_dh_key, &env1).expect("hint eve"));

    let unwrapped =
        unwrap_file_key_for_peer(&bob.node_dh_key, &blob_hash, &env1).expect("unwrap ok");
    assert_eq!(unwrapped.as_bytes(), file_key.as_bytes());

    // Wrong blob_hash AAD fails.
    assert!(matches!(
        unwrap_file_key_for_peer(&bob.node_dh_key, &wrong_hash, &env1),
        Err(NetError::KeyUnwrapFailed)
    ));

    // Wrong recipient key fails.
    assert!(matches!(
        unwrap_file_key_for_peer(&eve.node_dh_key, &blob_hash, &env1),
        Err(NetError::KeyUnwrapFailed)
    ));
}

#[test]
fn spake2_normalization_success_failure_termination_and_expiry() {
    assert_eq!(
        normalize_passphrase("  Alpha   BETA\tGamma  ").as_str(),
        "alpha beta gamma"
    );

    let t0 = 1_700_000_000u64;

    // 1. Successful handshake with different whitespace/casing.
    let (mut init, msg_a) = Spake2Session::start_initiator("  Blue   FOX 42 ", t0).expect("init");
    let (mut resp, msg_b) = Spake2Session::start_responder("blue fox 42", t0).expect("resp");

    let mac_a = init.finish_exchange(&msg_b, t0 + 10).expect("init finish");
    let mac_b = resp.finish_exchange(&msg_a, t0 + 10).expect("resp finish");

    let k_a = init
        .verify_peer_mac(&mac_b, t0 + 11)
        .expect("init verify");
    let k_b = resp
        .verify_peer_mac(&mac_a, t0 + 11)
        .expect("resp verify");
    assert_eq!(k_a.as_ref(), k_b.as_ref());
    assert!(init.is_terminated());
    assert!(resp.is_terminated());

    // 2. Wrong password -> MAC fails and permanently invalidates session even if retried with valid MAC.
    let (mut bad_init, bad_msg_a) =
        Spake2Session::start_initiator("blue fox 42", t0).expect("bad init");
    let (mut bad_resp, bad_msg_b) =
        Spake2Session::start_responder("wrong code 99", t0).expect("bad resp");

    let mac_bad_a = bad_init
        .finish_exchange(&bad_msg_b, t0 + 1)
        .expect("finish a");
    let mac_bad_b = bad_resp
        .finish_exchange(&bad_msg_a, t0 + 1)
        .expect("finish b");

    assert!(matches!(
        bad_init.verify_peer_mac(&mac_bad_b, t0 + 2),
        Err(NetError::InvalidConfirmationMac)
    ));
    assert!(bad_init.is_terminated());
    // Retry on terminated session MUST fail with SessionTerminated.
    assert!(matches!(
        bad_init.verify_peer_mac(&mac_bad_a, t0 + 3),
        Err(NetError::SessionTerminated)
    ));
    assert!(matches!(
        bad_resp.verify_peer_mac(&mac_bad_a, t0 + 2),
        Err(NetError::InvalidConfirmationMac)
    ));
    assert!(bad_resp.is_terminated());

    // 3. Session expires strictly after 5 minutes (300s).
    let (mut exp_init, _exp_msg_a) =
        Spake2Session::start_initiator("timeout code", t0).expect("exp init");
    assert!(matches!(
        exp_init.finish_exchange(&msg_b, t0 + SPAKE2_EXPIRY_SECS + 1),
        Err(NetError::SessionExpired)
    ));
    assert!(exp_init.is_terminated());
}

#[test]
fn contact_store_is_encrypted_and_persists() {
    let dir = std::env::temp_dir().join(format!("p2pvault-contacts-test-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("contacts.vaultdb");
    let key = SymmetricKey::from_bytes([0x5Au8; 32]);
    let wrong_key = SymmetricKey::from_bytes([0xA5u8; 32]);

    let mut store = ContactStore::open_or_create(&path, &key).expect("open_or_create");
    let secret_label = "AlicePrivateContactLabel";
    let contact = ContactRecord {
        node_id: [1u8; 32],
        sign_pubkey: [2u8; 32],
        dh_pubkey: [3u8; 32],
        label: secret_label.to_string(),
        direct_addrs: vec!["127.0.0.1:5000".to_string()],
        relay_url: None,
        paired_at: 1_700_000_000,
    };
    assert!(!format!("{contact:?}").contains(secret_label));
    store.upsert(contact.clone());
    store.save(&key).expect("save");

    let disk = fs::read(&path).expect("read");
    assert!(!disk
        .windows(secret_label.len())
        .any(|w| w == secret_label.as_bytes()));

    assert!(ContactStore::load(&path, &wrong_key).is_err());

    let loaded = ContactStore::load(&path, &key).expect("reload");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded.get(&[1u8; 32]), Some(&contact));

    let _ = fs::remove_dir_all(dir);
}
