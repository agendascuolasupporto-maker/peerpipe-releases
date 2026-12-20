use std::fs::{self, OpenOptions};
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use core_rust::crypto::{FileRootKey, SymmetricKey};
use core_rust::error::{CryptoError, VaultError};
use core_rust::vault::{
    decrypt_to_writer, derive_chunk_nonce, encrypt_file, encrypt_stream, hash_blob,
    unwrap_file_key, wrap_file_key, FileCategory, MetadataQuery, TransferStatus, VaultBlobHeader,
    VaultBlobReader, VaultMetadataStore, VaultRecord, CHUNK_EXP, CHUNK_SIZE,
    CIPHER_ID_XCHACHA20_POLY1305, ENCRYPTED_CHUNK_SIZE, FORMAT_VERSION, HEADER_FLAGS_ZERO,
    HEADER_SIZE, MAGIC, TAG_SIZE,
};
use uuid::Uuid;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("p2pvault-test-{label}-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn deterministic_data(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for i in 0..len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        out.push(((state >> 33) as u8) ^ ((i.wrapping_mul(31)) as u8));
    }
    out
}

fn write_encrypted_blob(dir: &Path, name: &str, data: &[u8], file_key: &FileRootKey, file_id: [u8; 16]) -> (PathBuf, VaultBlobHeader) {
    let path = dir.join(name);
    let mut out = Vec::new();
    let (header, written) =
        encrypt_stream(&mut Cursor::new(data), &mut out, file_key, file_id).expect("encrypt_stream");
    assert_eq!(written, data.len() as u64);
    fs::write(&path, &out).expect("write blob");
    (path, header)
}

#[test]
fn header_encoding_and_nonce_layout_exact() {
    let file_id = [0xAAu8; 16];
    let base_nonce = [0x55u8; 16];
    let header = VaultBlobHeader::with_nonce(file_id, base_nonce);
    let raw = header.encode();

    assert_eq!(raw.len(), 64);
    assert_eq!(&raw[0..4], MAGIC);
    assert_eq!(raw[4], FORMAT_VERSION);
    assert_eq!(raw[5], CIPHER_ID_XCHACHA20_POLY1305);
    assert_eq!(raw[6], CHUNK_EXP);
    assert_eq!(raw[7], HEADER_FLAGS_ZERO);
    assert_eq!(&raw[8..24], &base_nonce);
    assert_eq!(&raw[24..40], &file_id);
    assert!(raw[40..64].iter().all(|&b| b == 0));

    let parsed = VaultBlobHeader::decode(&raw).expect("decode header");
    assert_eq!(parsed, header);

    // Nonce format: base_nonce(16B) || chunk_index(7B BE) || last_flag(1B)
    let nonce_0 = derive_chunk_nonce(&base_nonce, 0, false).expect("nonce 0");
    assert_eq!(&nonce_0[0..16], &base_nonce);
    assert_eq!(&nonce_0[16..23], &[0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(nonce_0[23], 0x00);

    let nonce_last = derive_chunk_nonce(&base_nonce, 0x0001_0203_0405_0607, true).expect("nonce last");
    assert_eq!(&nonce_last[0..16], &base_nonce);
    assert_eq!(&nonce_last[16..23], &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
    assert_eq!(nonce_last[23], 0x01);

    // Overflowing 7-byte chunk index must fail.
    let too_big = 1u64 << 56;
    assert!(matches!(
        derive_chunk_nonce(&base_nonce, too_big, false),
        Err(VaultError::InvalidChunkIndex(_))
    ));
}

#[test]
fn roundtrip_boundary_file_sizes() {
    let dir = make_temp_dir("boundaries");
    let cases = [
        ("empty", 0usize, (HEADER_SIZE + TAG_SIZE) as u64, 1u64),
        ("one_byte", 1usize, (HEADER_SIZE + 1 + TAG_SIZE) as u64, 1u64),
        (
            "exact_one_chunk",
            CHUNK_SIZE,
            (HEADER_SIZE + ENCRYPTED_CHUNK_SIZE) as u64,
            1u64,
        ),
        (
            "one_chunk_plus_one",
            CHUNK_SIZE + 1,
            (HEADER_SIZE + ENCRYPTED_CHUNK_SIZE + 1 + TAG_SIZE) as u64,
            2u64,
        ),
        (
            "multi_chunk",
            5 * CHUNK_SIZE + 12_345,
            (HEADER_SIZE + 5 * ENCRYPTED_CHUNK_SIZE + 12_345 + TAG_SIZE) as u64,
            6u64,
        ),
    ];

    for (name, len, expected_disk_size, expected_chunks) in cases {
        let data = deterministic_data(len);
        let key_bytes = [0x33u8; 32];
        let file_id = [0x77u8; 16];
        let (path, header) =
            write_encrypted_blob(&dir, &format!("{name}.vaultblob"), &data, &FileRootKey::from_bytes(key_bytes), file_id);

        let disk_len = fs::metadata(&path).expect("metadata").len();
        assert_eq!(disk_len, expected_disk_size, "disk size mismatch for {name}");

        let reader = VaultBlobReader::open(&path, FileRootKey::from_bytes(key_bytes)).expect("open blob");
        assert_eq!(reader.header(), &header);
        assert_eq!(reader.plaintext_size(), len as u64);
        assert_eq!(reader.num_chunks(), expected_chunks);

        reader.verify_all().expect("verify_all");

        let mut recovered = Vec::new();
        let written = reader.decrypt_to_writer(&mut recovered).expect("decrypt_to_writer");
        assert_eq!(written, len as u64);
        assert_eq!(recovered, data, "plaintext mismatch for {name}");

        // Verify read_at EOF semantics on empty file.
        if len == 0 {
            assert!(reader.read_at(0, 16).expect("read_at empty").is_empty());
        }
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn random_access_read_at_across_chunks_and_eof() {
    let dir = make_temp_dir("read-at");
    let data = deterministic_data(5 * CHUNK_SIZE + 12_345);
    let key_bytes = [0x99u8; 32];
    let file_id = [0x12u8; 16];
    let (path, _) = write_encrypted_blob(
        &dir,
        "multi.vaultblob",
        &data,
        &FileRootKey::from_bytes(key_bytes),
        file_id,
    );

    let reader = VaultBlobReader::open(&path, FileRootKey::from_bytes(key_bytes)).expect("open");

    // Zero length & EOF reads.
    assert!(reader.read_at(0, 0).expect("len=0").is_empty());
    assert!(reader.read_at(data.len() as u64, 100).expect("at eof").is_empty());
    assert!(reader.read_at(data.len() as u64 + 999, 100).expect("past eof").is_empty());

    // Straddling chunk boundary (chunk 0 -> chunk 1).
    let off = CHUNK_SIZE - 17;
    let len = 100;
    assert_eq!(
        reader.read_at(off as u64, len).expect("cross boundary"),
        &data[off..off + len]
    );

    // Spanning 3 chunks (chunk 1 -> chunk 2 -> chunk 3).
    let off3 = CHUNK_SIZE + 500;
    let len3 = CHUNK_SIZE * 2;
    assert_eq!(
        reader.read_at(off3 as u64, len3).expect("span 3 chunks"),
        &data[off3..off3 + len3]
    );

    // Clamped past EOF.
    let tail_off = data.len() - 50;
    assert_eq!(
        reader.read_at(tail_off as u64, 10_000).expect("clamp eof"),
        &data[tail_off..]
    );

    // Deterministic pseudo-random seeks across the entire file.
    let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABE;
    for _ in 0..100 {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let offset = (rng as usize) % (data.len() + 64);
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let len = (rng as usize) % (CHUNK_SIZE + 1024);

        let got = reader.read_at(offset as u64, len).expect("random read_at");
        if offset >= data.len() || len == 0 {
            assert!(got.is_empty());
        } else {
            let end = offset.saturating_add(len).min(data.len());
            assert_eq!(got, &data[offset..end]);
        }
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn rejects_header_corruption() {
    let dir = make_temp_dir("header-corrupt");
    let data = deterministic_data(CHUNK_SIZE + 500);
    let key_bytes = [0x44u8; 32];
    let file_id = [0x88u8; 16];
    let (orig_path, _) = write_encrypted_blob(
        &dir,
        "orig.vaultblob",
        &data,
        &FileRootKey::from_bytes(key_bytes),
        file_id,
    );
    let orig = fs::read(&orig_path).expect("read orig");

    let cases: &[(usize, u8, &str)] = &[
        (0, b'X', "bad_magic"),
        (4, 2, "bad_version"),
        (5, 9, "bad_cipher"),
        (6, 15, "bad_chunk_exp"),
        (7, 1, "bad_flags"),
        (40, 1, "bad_reserved"),
    ];

    for &(idx, val, label) in cases {
        let mut buf = orig.clone();
        buf[idx] = val;
        let p = dir.join(format!("{label}.vaultblob"));
        fs::write(&p, &buf).expect("write corrupt");
        assert!(
            VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)).is_err(),
            "expected error for {label}"
        );
    }

    // Bit-flip in base_nonce and file_id must pass header decode but fail Poly1305.
    for &(idx, label) in &[(8usize, "flip_base_nonce"), (24usize, "flip_file_id")] {
        let mut buf = orig.clone();
        buf[idx] ^= 0x01;
        let p = dir.join(format!("{label}.vaultblob"));
        fs::write(&p, &buf).expect("write flipped header");
        let reader = VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes))
            .expect("header shape still valid");
        assert!(matches!(
            reader.read_at(0, 16),
            Err(VaultError::AuthenticationFailed { chunk_index: 0 })
        ));
        assert!(reader.verify_all().is_err());
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn rejects_bitflips_truncation_reordering_and_appending() {
    let dir = make_temp_dir("tamper");
    let data = deterministic_data(2 * CHUNK_SIZE + 512);
    let key_bytes = [0x51u8; 32];
    let file_id = [0x62u8; 16];
    let (orig_path, _) = write_encrypted_blob(
        &dir,
        "orig.vaultblob",
        &data,
        &FileRootKey::from_bytes(key_bytes),
        file_id,
    );
    let orig = fs::read(&orig_path).expect("read orig");

    // 1. Bit-flip in chunk 0 payload.
    {
        let mut buf = orig.clone();
        buf[HEADER_SIZE + 10] ^= 0x80;
        let p = dir.join("flip_payload.vaultblob");
        fs::write(&p, &buf).expect("write");
        let r = VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)).expect("open");
        assert!(matches!(
            r.read_at(0, 128),
            Err(VaultError::AuthenticationFailed { chunk_index: 0 })
        ));
        assert!(r.verify_all().is_err());
    }

    // 2. Bit-flip in chunk 0 Poly1305 tag.
    {
        let mut buf = orig.clone();
        buf[HEADER_SIZE + ENCRYPTED_CHUNK_SIZE - 1] ^= 0x01;
        let p = dir.join("flip_tag.vaultblob");
        fs::write(&p, &buf).expect("write");
        let r = VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)).expect("open");
        assert!(matches!(
            r.read_at(0, 16),
            Err(VaultError::AuthenticationFailed { chunk_index: 0 })
        ));
    }

    // 3. Bit-flip in last chunk fails even when reading across chunk 1 -> chunk 2.
    {
        let mut buf = orig.clone();
        let last_idx = buf.len() - 1;
        buf[last_idx] ^= 0x04;
        let p = dir.join("flip_last.vaultblob");
        fs::write(&p, &buf).expect("write");
        let r = VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)).expect("open");
        assert!(matches!(
            r.read_at((2 * CHUNK_SIZE - 10) as u64, 32),
            Err(VaultError::AuthenticationFailed { chunk_index: 2 })
        ));
    }

    // 4. Wrong key fails Poly1305.
    {
        let r = VaultBlobReader::open(&orig_path, FileRootKey::from_bytes([0x00u8; 32])).expect("open");
        assert!(matches!(
            r.read_at(0, 16),
            Err(VaultError::AuthenticationFailed { chunk_index: 0 })
        ));
    }

    // 5. Truncated right after header.
    {
        let p = dir.join("trunc_header.vaultblob");
        fs::write(&p, &orig[..HEADER_SIZE]).expect("write");
        assert!(matches!(
            VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)),
            Err(VaultError::Truncated)
        ));
    }

    // 6. Truncated mid-chunk (leaves <= TAG_SIZE in trailing chunk).
    {
        let p = dir.join("trunc_mid.vaultblob");
        fs::write(&p, &orig[..HEADER_SIZE + ENCRYPTED_CHUNK_SIZE + 8]).expect("write");
        assert!(VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)).is_err());
    }

    // 7. Truncated by removing final chunk (remaining chunk 1 has last_flag=0x00, expected 0x01).
    {
        let p = dir.join("trunc_last_chunk.vaultblob");
        fs::write(&p, &orig[..HEADER_SIZE + 2 * ENCRYPTED_CHUNK_SIZE]).expect("write");
        let r = VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)).expect("open");
        assert!(matches!(
            r.read_at(CHUNK_SIZE as u64, 16),
            Err(VaultError::AuthenticationFailed { chunk_index: 1 })
        ));
        assert!(r.verify_all().is_err());
    }

    // 8. Chunks swapped (chunk 0 <-> chunk 1).
    {
        let mut buf = orig.clone();
        let c0 = buf[HEADER_SIZE..HEADER_SIZE + ENCRYPTED_CHUNK_SIZE].to_vec();
        let c1 = buf[HEADER_SIZE + ENCRYPTED_CHUNK_SIZE..HEADER_SIZE + 2 * ENCRYPTED_CHUNK_SIZE].to_vec();
        buf[HEADER_SIZE..HEADER_SIZE + ENCRYPTED_CHUNK_SIZE].copy_from_slice(&c1);
        buf[HEADER_SIZE + ENCRYPTED_CHUNK_SIZE..HEADER_SIZE + 2 * ENCRYPTED_CHUNK_SIZE].copy_from_slice(&c0);
        let p = dir.join("swapped.vaultblob");
        fs::write(&p, &buf).expect("write");
        let r = VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)).expect("open");
        assert!(matches!(
            r.read_at(0, 16),
            Err(VaultError::AuthenticationFailed { chunk_index: 0 })
        ));
        assert!(r.verify_all().is_err());
    }

    // 9. Extra byte appended at end.
    {
        let mut buf = orig.clone();
        buf.push(0xAA);
        let p = dir.join("extra_byte.vaultblob");
        fs::write(&p, &buf).expect("write");
        let r = VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)).expect("open");
        assert!(r.verify_all().is_err());
    }

    // 10. Extra valid chunk appended at end.
    {
        let exact_data = deterministic_data(CHUNK_SIZE);
        let (exact_path, _) = write_encrypted_blob(
            &dir,
            "exact.vaultblob",
            &exact_data,
            &FileRootKey::from_bytes(key_bytes),
            file_id,
        );
        let mut buf = fs::read(&exact_path).expect("read exact");
        let chunk0 = buf[HEADER_SIZE..].to_vec();
        buf.extend_from_slice(&chunk0);
        let p = dir.join("extra_chunk.vaultblob");
        fs::write(&p, &buf).expect("write");
        let r = VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)).expect("open");
        assert!(r.verify_all().is_err());
    }

    // 11. Spurious empty trailing chunk (16B) appended after full chunk.
    {
        let exact_data = deterministic_data(CHUNK_SIZE);
        let (exact_path, _) = write_encrypted_blob(
            &dir,
            "exact2.vaultblob",
            &exact_data,
            &FileRootKey::from_bytes(key_bytes),
            file_id,
        );
        let mut buf = fs::read(&exact_path).expect("read exact2");
        buf.extend_from_slice(&[0u8; TAG_SIZE]);
        let p = dir.join("spurious_empty.vaultblob");
        fs::write(&p, &buf).expect("write");
        assert!(VaultBlobReader::open(&p, FileRootKey::from_bytes(key_bytes)).is_err());
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn encrypt_file_and_hash_blob_work() {
    let dir = make_temp_dir("encrypt-file-hash");
    let src = dir.join("source.bin");
    let dst = dir.join("out.vaultblob");
    let payload = deterministic_data(CHUNK_SIZE * 2 + 777);
    fs::write(&src, &payload).expect("write src");

    let key_bytes = [0x24u8; 32];
    let file_id = [0x91u8; 16];
    let (_, plain_len) =
        encrypt_file(&src, &dst, &FileRootKey::from_bytes(key_bytes), file_id).expect("encrypt_file");
    assert_eq!(plain_len, payload.len() as u64);

    let disk_bytes = fs::read(&dst).expect("read dst");
    let expected_hash = *blake3::hash(&disk_bytes).as_bytes();
    assert_eq!(hash_blob(&dst).expect("hash_blob"), expected_hash);

    let mut decrypted = Vec::new();
    decrypt_to_writer(&dst, FileRootKey::from_bytes(key_bytes), &mut decrypted).expect("decrypt");
    assert_eq!(decrypted, payload);

    // Flipping 1 bit on disk changes BLAKE3 hash.
    let mut f = OpenOptions::new().read(true).write(true).open(&dst).expect("open rw");
    f.seek(SeekFrom::Start(HEADER_SIZE as u64)).expect("seek");
    f.write_all(&[disk_bytes[HEADER_SIZE] ^ 0x01]).expect("flip");
    drop(f);
    assert_ne!(hash_blob(&dst).expect("hash after flip"), expected_hash);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn metadata_store_encrypts_all_names_and_supports_crud_and_filters() {
    let dir = make_temp_dir("metadata");
    let store_path = dir.join("index.vaultdb");

    let db_key = SymmetricKey::from_bytes([0x10u8; 32]);
    let wrap_key = SymmetricKey::from_bytes([0x20u8; 32]);
    let wrong_key = SymmetricKey::from_bytes([0xFFu8; 32]);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix time")
        .as_secs();

    let group_a = [0xAAu8; 32];
    let id1 = [1u8; 16];
    let id2 = [2u8; 16];
    let id3 = [3u8; 16];
    let id4 = [4u8; 16];
    let fkey1 = FileRootKey::from_bytes([0x71u8; 32]);

    let mut store = VaultMetadataStore::open_or_create(&store_path, &db_key).expect("open_or_create");
    assert!(store.is_empty());

    let r1 = VaultRecord {
        file_id: id1,
        display_name: "TopSecretContract.pdf".to_string(),
        mime_type: "application/pdf".to_string(),
        plaintext_size: 4096,
        blob_path_rel: "blobs/01.vaultblob".to_string(),
        blob_hash: [0x11u8; 32],
        group_id: Some(group_a),
        transfer_status: TransferStatus::Seeding,
        created_at: now + 10,
        wrapped_file_key: wrap_file_key(&wrap_key, &id1, &fkey1).expect("wrap key"),
    };
    let r2 = VaultRecord {
        file_id: id2,
        display_name: "SummerVacation.png".to_string(),
        mime_type: "image/png".to_string(),
        plaintext_size: 1024,
        blob_path_rel: "blobs/02.vaultblob".to_string(),
        blob_hash: [0x22u8; 32],
        group_id: Some(group_a),
        transfer_status: TransferStatus::Downloading,
        created_at: now + 20,
        wrapped_file_key: wrap_file_key(&wrap_key, &id2, &FileRootKey::generate()).expect("wrap"),
    };
    let r3 = VaultRecord {
        file_id: id3,
        display_name: "BackupArchive.zip".to_string(),
        mime_type: "application/octet-stream".to_string(),
        plaintext_size: 99_999,
        blob_path_rel: "blobs/03.vaultblob".to_string(),
        blob_hash: [0x33u8; 32],
        group_id: None,
        transfer_status: TransferStatus::Standby,
        created_at: now + 30,
        wrapped_file_key: wrap_file_key(&wrap_key, &id3, &FileRootKey::generate()).expect("wrap"),
    };
    let r4 = VaultRecord {
        file_id: id4,
        display_name: "HolidayClip.mp4".to_string(),
        mime_type: "video/mp4".to_string(),
        plaintext_size: 5_000_000,
        blob_path_rel: "blobs/04.vaultblob".to_string(),
        blob_hash: [0x44u8; 32],
        group_id: None,
        transfer_status: TransferStatus::Accepted,
        created_at: now + 40,
        wrapped_file_key: wrap_file_key(&wrap_key, &id4, &FileRootKey::generate()).expect("wrap"),
    };

    store.insert(r1.clone()).expect("insert r1");
    assert!(matches!(store.insert(r1.clone()), Err(VaultError::DuplicateFileId)));
    store.insert(r2).expect("insert r2");
    store.insert(r3).expect("insert r3");
    store.insert(r4).expect("insert r4");
    store.save(&db_key).expect("save store");

    // Verify NO plaintext display_name appears on disk.
    let disk_bytes_1 = fs::read(&store_path).expect("read store bytes");
    for secret_name in [
        "TopSecretContract.pdf",
        "SummerVacation.png",
        "BackupArchive.zip",
        "HolidayClip.mp4",
    ] {
        assert!(
            !disk_bytes_1
                .windows(secret_name.len())
                .any(|w| w == secret_name.as_bytes()),
            "plaintext filename leaked on disk: {secret_name}"
        );
    }

    // Re-saving produces a fresh random nonce/ciphertext.
    store.save(&db_key).expect("re-save store");
    let disk_bytes_2 = fs::read(&store_path).expect("read store bytes 2");
    assert_ne!(disk_bytes_1, disk_bytes_2);

    // Wrong key fails to load.
    assert!(matches!(
        VaultMetadataStore::load(&store_path, &wrong_key),
        Err(VaultError::Crypto(CryptoError::DecryptionFailed))
    ));

    // Reload and verify all records + filters.
    let mut loaded = VaultMetadataStore::load(&store_path, &db_key).expect("reload store");
    assert_eq!(loaded.len(), 4);

    // Debug output omits display_name.
    let rec_dbg = format!("{:?}", loaded.get(&id1).expect("get r1"));
    assert!(!rec_dbg.contains("TopSecretContract"));

    // Unwrap key succeeds for matching id1 + wrap_key, fails for wrong key or wrong file_id.
    let rec1 = loaded.get(&id1).expect("get r1");
    let unwrapped = unwrap_file_key(&wrap_key, &id1, &rec1.wrapped_file_key).expect("unwrap ok");
    assert_eq!(unwrapped.as_bytes(), fkey1.as_bytes());
    assert!(matches!(
        unwrap_file_key(&wrong_key, &id1, &rec1.wrapped_file_key),
        Err(CryptoError::DecryptionFailed)
    ));
    assert!(matches!(
        unwrap_file_key(&wrap_key, &id2, &rec1.wrapped_file_key),
        Err(CryptoError::DecryptionFailed)
    ));

    // Filters.
    assert_eq!(loaded.filter_by_category(FileCategory::Document).len(), 1);
    assert_eq!(loaded.filter_by_category(FileCategory::Image).len(), 1);
    assert_eq!(loaded.filter_by_category(FileCategory::Archive).len(), 1);
    assert_eq!(loaded.filter_by_category(FileCategory::Video).len(), 1);
    assert_eq!(loaded.filter_by_mime("image/").len(), 1);
    assert_eq!(loaded.filter_by_group(group_a).len(), 2);

    let search_res = loaded.search(&MetadataQuery {
        text: Some("contract"),
        group_id: Some(group_a),
        status: Some(TransferStatus::Seeding),
        ..MetadataQuery::default()
    });
    assert_eq!(search_res.len(), 1);
    assert_eq!(search_res[0].file_id, id1);

    // Update status + remove + persist.
    loaded
        .update_status(&id3, TransferStatus::Complete)
        .expect("update status");
    assert_eq!(
        loaded.get(&id3).expect("get r3").transfer_status,
        TransferStatus::Complete
    );
    assert!(matches!(
        loaded.update_status(&[0xEEu8; 16], TransferStatus::Failed),
        Err(VaultError::RecordNotFound)
    ));
    assert!(loaded.remove(&id4).is_some());
    loaded.save(&db_key).expect("save after update");

    let reloaded = VaultMetadataStore::load(&store_path, &db_key).expect("reload 2");
    assert_eq!(reloaded.len(), 3);
    assert_eq!(
        reloaded.get(&id3).expect("r3").transfer_status,
        TransferStatus::Complete
    );
    assert!(reloaded.get(&id4).is_none());

    // Tampered store ciphertext fails to load.
    let mut raw = fs::read(&store_path).expect("read");
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    fs::write(&store_path, &raw).expect("write tampered");
    assert!(VaultMetadataStore::load(&store_path, &db_key).is_err());

    let _ = fs::remove_dir_all(dir);
}
