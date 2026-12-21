use core_rust::crypto::{
    DeviceRootSeed, FileRootKey, ProtectedSeed, SymmetricKey, DEFAULT_ARGON2_ITERATIONS,
    DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_PARALLELISM, PROTECTED_SEED_SALT_LEN,
};
use core_rust::error::CryptoError;
use ed25519_dalek::{Signer, Verifier};

#[test]
fn hkdf_is_deterministic_and_domain_separated() {
    let seed_a = DeviceRootSeed::from_bytes([0x11u8; 32]);
    let seed_b = DeviceRootSeed::from_bytes([0x22u8; 32]);

    let keys_a1 = seed_a.derive_keys().expect("derive a1");
    let keys_a2 = seed_a.derive_keys().expect("derive a2");
    let keys_b = seed_b.derive_keys().expect("derive b");

    // Deterministic for same seed.
    assert_eq!(
        keys_a1.node_sign_key.as_bytes(),
        keys_a2.node_sign_key.as_bytes()
    );
    assert_eq!(
        keys_a1.node_dh_key.as_bytes(),
        keys_a2.node_dh_key.as_bytes()
    );
    assert_eq!(
        keys_a1.vault_db_key.as_bytes(),
        keys_a2.vault_db_key.as_bytes()
    );
    assert_eq!(
        keys_a1.local_wrap_key.as_bytes(),
        keys_a2.local_wrap_key.as_bytes()
    );

    // Domain separation: all 4 derived keys must differ from one another and from the seed.
    let all = [
        seed_a.as_bytes().as_slice(),
        keys_a1.node_sign_key.as_bytes().as_slice(),
        keys_a1.node_dh_key.as_bytes().as_slice(),
        keys_a1.vault_db_key.as_bytes().as_slice(),
        keys_a1.local_wrap_key.as_bytes().as_slice(),
    ];
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            assert_ne!(all[i], all[j], "key slots {i} and {j} must be distinct");
        }
    }

    // Different root seeds produce different keys across the hierarchy.
    assert_ne!(
        keys_a1.node_sign_key.as_bytes(),
        keys_b.node_sign_key.as_bytes()
    );
    assert_ne!(
        keys_a1.node_dh_key.as_bytes(),
        keys_b.node_dh_key.as_bytes()
    );
    assert_ne!(
        keys_a1.vault_db_key.as_bytes(),
        keys_b.vault_db_key.as_bytes()
    );
    assert_ne!(
        keys_a1.local_wrap_key.as_bytes(),
        keys_b.local_wrap_key.as_bytes()
    );

    // Ed25519 sign/verify sanity.
    let msg = b"p2pvault-ed25519-test";
    let sig = keys_a1.node_sign_key.to_signing_key().sign(msg);
    keys_a1
        .node_sign_key
        .public_key()
        .verify(msg, &sig)
        .expect("signature verifies");

    // X25519 DH agreement sanity.
    let shared_ab = keys_a1
        .node_dh_key
        .to_static_secret()
        .diffie_hellman(&keys_b.node_dh_key.public_key());
    let shared_ba = keys_b
        .node_dh_key
        .to_static_secret()
        .diffie_hellman(&keys_a1.node_dh_key.public_key());
    assert_eq!(shared_ab.as_bytes(), shared_ba.as_bytes());
}

#[test]
fn debug_output_is_redacted_for_all_secret_types() {
    let seed = DeviceRootSeed::from_bytes([0xABu8; 32]);
    let secret_hex = hex::encode([0xABu8; 32]);
    let keys = seed.derive_keys().expect("derive keys");
    let sym = SymmetricKey::from_bytes([0xCDu8; 32]);
    let sym_hex = hex::encode([0xCDu8; 32]);
    let fkey = FileRootKey::from_bytes([0xEFu8; 32]);
    let fkey_hex = hex::encode([0xEFu8; 32]);

    assert!(format!("{seed:?}").contains("[REDACTED]"));
    assert!(!format!("{seed:?}").contains(&secret_hex));
    assert!(!format!("{seed:?}").contains("171"));

    assert!(format!("{:?}", keys.node_sign_key).contains("[REDACTED]"));
    assert!(format!("{:?}", keys.node_dh_key).contains("[REDACTED]"));
    assert!(format!("{:?}", keys.vault_db_key).contains("[REDACTED]"));
    assert!(format!("{:?}", keys.local_wrap_key).contains("[REDACTED]"));
    assert!(format!("{keys:?}").contains("[REDACTED]"));

    assert!(format!("{sym:?}").contains("[REDACTED]"));
    assert!(!format!("{sym:?}").contains(&sym_hex));
    assert!(!format!("{sym:?}").contains("205"));

    assert!(format!("{fkey:?}").contains("[REDACTED]"));
    assert!(!format!("{fkey:?}").contains(&fkey_hex));
    assert!(!format!("{fkey:?}").contains("239"));
}

#[test]
fn random_seed_generation_differs() {
    let s1 = DeviceRootSeed::generate();
    let s2 = DeviceRootSeed::generate();
    assert_ne!(s1.as_bytes(), s2.as_bytes());
}

#[test]
fn argon2id_protected_seed_roundtrip_and_failure_cases() {
    let seed = DeviceRootSeed::from_bytes([0x42u8; 32]);
    let passphrase = "correct horse battery staple !@#";

    let protected = ProtectedSeed::protect(&seed, passphrase).expect("protect seed");
    assert_eq!(protected.m_cost_kib, DEFAULT_ARGON2_MEMORY_KIB);
    assert_eq!(protected.m_cost_kib, 65_536);
    assert_eq!(protected.t_cost, DEFAULT_ARGON2_ITERATIONS);
    assert_eq!(protected.t_cost, 3);
    assert_eq!(protected.p_cost, DEFAULT_ARGON2_PARALLELISM);
    assert_eq!(protected.p_cost, 4);
    assert_eq!(protected.salt.len(), PROTECTED_SEED_SALT_LEN);

    // CBOR serialization roundtrip.
    let cbor = protected.to_cbor().expect("serialize cbor");
    let decoded = ProtectedSeed::from_cbor(&cbor).expect("deserialize cbor");
    assert_eq!(protected, decoded);

    // Debug output does not leak salt/ciphertext bytes.
    let dbg = format!("{decoded:?}");
    assert!(dbg.contains("ProtectedSeed"));
    assert!(dbg.contains("ciphertext_len"));

    // Correct passphrase succeeds.
    let recovered = decoded.unprotect(passphrase).expect("unprotect seed");
    assert_eq!(recovered.as_bytes(), seed.as_bytes());

    // Wrong passphrase fails.
    let err = decoded
        .unprotect("wrong passphrase")
        .expect_err("wrong passphrase must fail");
    assert!(matches!(err, CryptoError::DecryptionFailed));

    // Tampered ciphertext fails.
    let mut bad_ct = decoded.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert!(matches!(
        bad_ct.unprotect(passphrase),
        Err(CryptoError::DecryptionFailed)
    ));

    // Tampered salt (authenticated via AAD and KDF) fails.
    let mut bad_salt = decoded.clone();
    bad_salt.salt[0] ^= 0xFF;
    assert!(matches!(
        bad_salt.unprotect(passphrase),
        Err(CryptoError::DecryptionFailed)
    ));

    // Tampered KDF version fails.
    let mut bad_ver = decoded.clone();
    bad_ver.version = 2;
    assert!(matches!(
        bad_ver.unprotect(passphrase),
        Err(CryptoError::UnsupportedVersion(2))
    ));

    // Excessive Argon2id memory cost MUST be rejected before allocation.
    let mut bad_mem = decoded;
    bad_mem.m_cost_kib = 1024 * 1024; // 1 GiB > 512 MiB cap
    assert!(matches!(
        bad_mem.unprotect(passphrase),
        Err(CryptoError::InvalidArgon2Params)
    ));
}
