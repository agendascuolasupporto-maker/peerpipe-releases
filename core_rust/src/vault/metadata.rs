use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{FileRootKey, SymmetricKey, KEY_LEN};
use crate::error::{CryptoError, VaultError};
use crate::vault::format::{FILE_ID_LEN, NONCE_LEN, TAG_SIZE};

/// Magic header for encrypted local metadata store files.
pub const METADATA_MAGIC: &[u8; 4] = b"P2VM";

/// Current encrypted metadata store file format version.
pub const METADATA_VERSION: u8 = 1;

/// Fixed envelope header length (`magic(4) + version(1) + reserved(3)`).
const METADATA_HEADER_LEN: usize = 8;

/// Domain-separated AAD prefix for wrapping per-file root keys with `LocalWrapKey`.
const WRAP_KEY_AAD_PREFIX: &[u8] = b"p2pvault/v1/wrapped-file-key";

/// Transfer / swarm lifecycle status for a vault record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    Standby,
    Accepted,
    Downloading,
    Paused,
    Seeding,
    Complete,
    Rejected,
    Cancelled,
    Failed,
}

/// High-level file category for vault browsing and filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileCategory {
    Image,
    Video,
    Document,
    Archive,
    Other,
}

impl FileCategory {
    /// Classifies a file based on MIME type (with extension fallback for generic MIME types).
    pub fn from_mime_and_name(mime_type: &str, display_name: &str) -> Self {
        let mime = mime_type.trim().to_ascii_lowercase();
        if mime.starts_with("image/") {
            return Self::Image;
        }
        if mime.starts_with("video/") {
            return Self::Video;
        }
        if matches!(
            mime.as_str(),
            "application/pdf"
                | "application/msword"
                | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                | "application/vnd.ms-excel"
                | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                | "application/vnd.ms-powerpoint"
                | "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                | "application/rtf"
                | "application/vnd.oasis.opendocument.text"
        ) || mime.starts_with("text/")
        {
            return Self::Document;
        }
        if matches!(
            mime.as_str(),
            "application/zip"
                | "application/x-tar"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-7z-compressed"
                | "application/x-rar-compressed"
                | "application/vnd.rar"
                | "application/x-bzip2"
                | "application/x-xz"
                | "application/zstd"
        ) {
            return Self::Archive;
        }

        // Extension fallback when MIME is missing or generic.
        if mime.is_empty() || mime == "application/octet-stream" {
            let ext = Path::new(display_name)
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            return match ext.as_str() {
                "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "heic" | "avif" | "svg" => {
                    Self::Image
                }
                "mp4" | "mkv" | "mov" | "avi" | "webm" | "m4v" => Self::Video,
                "pdf" | "txt" | "md" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx"
                | "odt" | "rtf" | "csv" => Self::Document,
                "zip" | "tar" | "gz" | "tgz" | "7z" | "rar" | "bz2" | "xz" | "zst" => Self::Archive,
                _ => Self::Other,
            };
        }

        Self::Other
    }
}

/// `FileRootKey` wrapped with `LocalWrapKey` using `XChaCha20-Poly1305` and bound to `file_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKey {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Wraps a `FileRootKey` with `local_wrap_key`, binding the ciphertext to `file_id` via AAD.
pub fn wrap_file_key(
    local_wrap_key: &SymmetricKey,
    file_id: &[u8; FILE_ID_LEN],
    file_key: &FileRootKey,
) -> Result<WrappedKey, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let aad = build_wrap_aad(file_id);
    let cipher = XChaCha20Poly1305::new(local_wrap_key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: file_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(WrappedKey { nonce, ciphertext })
}

/// Unwraps a `FileRootKey` previously protected by `wrap_file_key` for the same `file_id`.
pub fn unwrap_file_key(
    local_wrap_key: &SymmetricKey,
    file_id: &[u8; FILE_ID_LEN],
    wrapped: &WrappedKey,
) -> Result<FileRootKey, CryptoError> {
    if wrapped.ciphertext.len() != KEY_LEN + TAG_SIZE {
        return Err(CryptoError::InvalidCiphertextLength);
    }

    let aad = build_wrap_aad(file_id);
    let cipher = XChaCha20Poly1305::new(local_wrap_key.as_bytes().into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&wrapped.nonce),
                Payload {
                    msg: &wrapped.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::InvalidCiphertextLength);
    }

    let mut key_bytes = [0u8; KEY_LEN];
    key_bytes.copy_from_slice(&plaintext);
    Ok(FileRootKey::from_bytes(key_bytes))
}

fn build_wrap_aad(file_id: &[u8; FILE_ID_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WRAP_KEY_AAD_PREFIX.len() + FILE_ID_LEN);
    aad.extend_from_slice(WRAP_KEY_AAD_PREFIX);
    aad.extend_from_slice(file_id);
    aad
}

/// Encrypted metadata record indexed by opaque `file_id`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultRecord {
    pub file_id: [u8; FILE_ID_LEN],
    pub display_name: String,
    pub mime_type: String,
    pub plaintext_size: u64,
    pub blob_path_rel: String,
    pub blob_hash: [u8; 32],
    pub group_id: Option<[u8; 32]>,
    pub transfer_status: TransferStatus,
    pub created_at: u64,
    pub wrapped_file_key: WrappedKey,
}

impl std::fmt::Debug for VaultRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately omit `display_name` and key material to prevent accidental secret leakage.
        f.debug_struct("VaultRecord")
            .field("file_id", &self.file_id)
            .field("mime_type", &self.mime_type)
            .field("plaintext_size", &self.plaintext_size)
            .field("group_id", &self.group_id)
            .field("transfer_status", &self.transfer_status)
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl VaultRecord {
    /// Returns the derived `FileCategory` for this record.
    pub fn category(&self) -> FileCategory {
        FileCategory::from_mime_and_name(&self.mime_type, &self.display_name)
    }
}

/// Search and filter criteria for querying `VaultMetadataStore`.
#[derive(Debug, Clone, Default)]
pub struct MetadataQuery<'a> {
    pub text: Option<&'a str>,
    pub category: Option<FileCategory>,
    pub mime_prefix: Option<&'a str>,
    pub group_id: Option<[u8; 32]>,
    pub ungrouped_only: bool,
    pub status: Option<TransferStatus>,
}

#[derive(Serialize, Deserialize, Default)]
struct StorePayload {
    records: BTreeMap<[u8; FILE_ID_LEN], VaultRecord>,
}

/// Encrypted local metadata index stored as a single AEAD-protected CBOR file.
///
/// Format on disk:
/// `magic ("P2VM", 4B) || version (1u8) || reserved (3B zeros) || nonce (24B) || ciphertext+tag`
/// encrypted with `XChaCha20-Poly1305` under `VaultDbKey` and using the 8-byte header as AAD.
/// All saves use atomic write-to-temp + `sync_all` + rename in the same directory.
pub struct VaultMetadataStore {
    path: PathBuf,
    records: BTreeMap<[u8; FILE_ID_LEN], VaultRecord>,
}

impl VaultMetadataStore {
    /// Creates a new empty in-memory store bound to `path` (not yet persisted until `save`).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            records: BTreeMap::new(),
        }
    }

    /// Loads and decrypts an existing metadata store file using `db_key`.
    pub fn load(path: impl Into<PathBuf>, db_key: &SymmetricKey) -> Result<Self, VaultError> {
        let path = path.into();
        let raw = fs::read(&path)?;
        if raw.len() < METADATA_HEADER_LEN + NONCE_LEN + TAG_SIZE {
            return Err(VaultError::MetadataCorrupted("file shorter than minimum envelope"));
        }

        let header = &raw[0..METADATA_HEADER_LEN];
        if &header[0..4] != METADATA_MAGIC {
            return Err(VaultError::MetadataCorrupted("invalid metadata magic"));
        }
        if header[4] != METADATA_VERSION {
            return Err(VaultError::UnsupportedVersion(header[4]));
        }
        if header[5..8].iter().any(|&b| b != 0) {
            return Err(VaultError::MetadataCorrupted("non-zero reserved header bytes"));
        }

        let nonce = &raw[METADATA_HEADER_LEN..METADATA_HEADER_LEN + NONCE_LEN];
        let ciphertext = &raw[METADATA_HEADER_LEN + NONCE_LEN..];

        let cipher = XChaCha20Poly1305::new(db_key.as_bytes().into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: header,
                    },
                )
                .map_err(|_| CryptoError::DecryptionFailed)?,
        );

        let payload: StorePayload = ciborium::from_reader(plaintext.as_slice())
            .map_err(|e| VaultError::DeserializationFailed(e.to_string()))?;

        Ok(Self {
            path,
            records: payload.records,
        })
    }

    /// Opens an existing encrypted metadata store or initializes and persists a new empty one.
    pub fn open_or_create(
        path: impl Into<PathBuf>,
        db_key: &SymmetricKey,
    ) -> Result<Self, VaultError> {
        let path = path.into();
        if path.exists() {
            Self::load(path, db_key)
        } else {
            let store = Self::new(path);
            store.save(db_key)?;
            Ok(store)
        }
    }

    /// Returns the filesystem path associated with this metadata store.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Encrypts the full store with a fresh random nonce and atomically replaces the file on disk.
    pub fn save(&self, db_key: &SymmetricKey) -> Result<(), VaultError> {
        let payload = StorePayload {
            records: self.records.clone(),
        };
        let mut plaintext = Zeroizing::new(Vec::new());
        ciborium::into_writer(&payload, &mut *plaintext)
            .map_err(|e| VaultError::SerializationFailed(e.to_string()))?;

        let mut header = [0u8; METADATA_HEADER_LEN];
        header[0..4].copy_from_slice(METADATA_MAGIC);
        header[4] = METADATA_VERSION;

        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let cipher = XChaCha20Poly1305::new(db_key.as_bytes().into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &header,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let tmp_path = parent.join(format!(".p2pvault-meta-{}.tmp", Uuid::new_v4()));
        let write_result = (|| -> Result<(), VaultError> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&header)?;
            file.write_all(&nonce)?;
            file.write_all(&ciphertext)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();

        match write_result {
            Ok(()) => {
                if let Err(err) = fs::rename(&tmp_path, &self.path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(VaultError::Io(err));
                }
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(err)
            }
        }
    }

    /// Inserts a new record, returning `VaultError::DuplicateFileId` if `file_id` already exists.
    pub fn insert(&mut self, record: VaultRecord) -> Result<(), VaultError> {
        if self.records.contains_key(&record.file_id) {
            return Err(VaultError::DuplicateFileId);
        }
        self.records.insert(record.file_id, record);
        Ok(())
    }

    /// Inserts or replaces a record by `file_id`.
    pub fn upsert(&mut self, record: VaultRecord) {
        self.records.insert(record.file_id, record);
    }

    /// Looks up a record by its opaque `file_id`.
    pub fn get(&self, file_id: &[u8; FILE_ID_LEN]) -> Option<&VaultRecord> {
        self.records.get(file_id)
    }

    /// Removes and returns the record matching `file_id`, if present.
    pub fn remove(&mut self, file_id: &[u8; FILE_ID_LEN]) -> Option<VaultRecord> {
        self.records.remove(file_id)
    }

    /// Updates the `transfer_status` of an existing record.
    pub fn update_status(
        &mut self,
        file_id: &[u8; FILE_ID_LEN],
        status: TransferStatus,
    ) -> Result<(), VaultError> {
        let record = self
            .records
            .get_mut(file_id)
            .ok_or(VaultError::RecordNotFound)?;
        record.transfer_status = status;
        Ok(())
    }

    /// Returns the total number of records in the store.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if the store contains no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Lists all records sorted by `created_at` descending, then `file_id`.
    pub fn list_all(&self) -> Vec<&VaultRecord> {
        let mut items: Vec<&VaultRecord> = self.records.values().collect();
        items.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.file_id.cmp(&b.file_id))
        });
        items
    }

    /// Queries records matching all specified filter criteria.
    pub fn search(&self, query: &MetadataQuery<'_>) -> Vec<&VaultRecord> {
        let needle = query.text.map(|t| t.trim().to_ascii_lowercase());
        let mime_prefix = query.mime_prefix.map(|p| p.trim().to_ascii_lowercase());

        let mut results: Vec<&VaultRecord> = self
            .records
            .values()
            .filter(|rec| {
                if let Some(ref text) = needle {
                    if !text.is_empty() && !rec.display_name.to_ascii_lowercase().contains(text) {
                        return false;
                    }
                }
                if let Some(cat) = query.category {
                    if rec.category() != cat {
                        return false;
                    }
                }
                if let Some(ref prefix) = mime_prefix {
                    if !prefix.is_empty()
                        && !rec.mime_type.to_ascii_lowercase().starts_with(prefix)
                    {
                        return false;
                    }
                }
                if query.ungrouped_only && rec.group_id.is_some() {
                    return false;
                }
                if let Some(group_id) = query.group_id {
                    if rec.group_id != Some(group_id) {
                        return false;
                    }
                }
                if let Some(status) = query.status {
                    if rec.transfer_status != status {
                        return false;
                    }
                }
                true
            })
            .collect();

        results.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.file_id.cmp(&b.file_id))
        });
        results
    }

    /// Lists all records matching a specific `FileCategory`.
    pub fn filter_by_category(&self, category: FileCategory) -> Vec<&VaultRecord> {
        self.search(&MetadataQuery {
            category: Some(category),
            ..MetadataQuery::default()
        })
    }

    /// Lists all records matching a MIME prefix (e.g. `"image/"` or `"application/pdf"`).
    pub fn filter_by_mime(&self, mime_prefix: &str) -> Vec<&VaultRecord> {
        self.search(&MetadataQuery {
            mime_prefix: Some(mime_prefix),
            ..MetadataQuery::default()
        })
    }

    /// Lists all records belonging to a specific `group_id`.
    pub fn filter_by_group(&self, group_id: [u8; 32]) -> Vec<&VaultRecord> {
        self.search(&MetadataQuery {
            group_id: Some(group_id),
            ..MetadataQuery::default()
        })
    }
}
