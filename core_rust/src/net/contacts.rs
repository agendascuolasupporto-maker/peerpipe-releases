use std::collections::BTreeMap;
use std::fmt;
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

use crate::crypto::SymmetricKey;
use crate::error::{CryptoError, NetError};
use crate::vault::{NONCE_LEN, TAG_SIZE};

/// Magic prefix for encrypted local contact store files.
pub const CONTACTS_MAGIC: &[u8; 4] = b"P2VC";

/// Current version for encrypted local contact store files.
pub const CONTACTS_VERSION: u8 = 1;

const CONTACTS_HEADER_LEN: usize = 8;

/// Paired peer contact persisted inside the encrypted `ContactStore`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRecord {
    pub node_id: [u8; 32],
    pub sign_pubkey: [u8; 32],
    pub dh_pubkey: [u8; 32],
    pub label: String,
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub paired_at: u64,
}

impl fmt::Debug for ContactRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately omit `label` to avoid leaking user-assigned contact names in logs.
        f.debug_struct("ContactRecord")
            .field("node_id", &self.node_id)
            .field("direct_addrs", &self.direct_addrs)
            .field("relay_url", &self.relay_url)
            .field("paired_at", &self.paired_at)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Default)]
struct ContactStorePayload {
    contacts: BTreeMap<[u8; 32], ContactRecord>,
}

/// Encrypted local peer contact store protected with `VaultDbKey` (`XChaCha20-Poly1305`).
pub struct ContactStore {
    path: PathBuf,
    contacts: BTreeMap<[u8; 32], ContactRecord>,
}

impl ContactStore {
    /// Creates an empty in-memory contact store bound to `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            contacts: BTreeMap::new(),
        }
    }

    /// Loads and authenticates an existing contact store file from disk.
    pub fn load(path: impl Into<PathBuf>, db_key: &SymmetricKey) -> Result<Self, NetError> {
        let path = path.into();
        let raw = fs::read(&path)?;
        if raw.len() < CONTACTS_HEADER_LEN + NONCE_LEN + TAG_SIZE {
            return Err(NetError::ContactStoreCorrupted(
                "file shorter than minimum envelope",
            ));
        }

        let header = &raw[0..CONTACTS_HEADER_LEN];
        if &header[0..4] != CONTACTS_MAGIC {
            return Err(NetError::ContactStoreCorrupted("invalid contacts magic"));
        }
        if header[4] != CONTACTS_VERSION {
            return Err(NetError::ContactStoreCorrupted("unsupported contacts version"));
        }
        if header[5..8].iter().any(|&b| b != 0) {
            return Err(NetError::ContactStoreCorrupted(
                "non-zero reserved header bytes",
            ));
        }

        let nonce = &raw[CONTACTS_HEADER_LEN..CONTACTS_HEADER_LEN + NONCE_LEN];
        let ciphertext = &raw[CONTACTS_HEADER_LEN + NONCE_LEN..];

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

        let payload: ContactStorePayload = ciborium::from_reader(plaintext.as_slice())
            .map_err(|e| NetError::DeserializationFailed(e.to_string()))?;

        Ok(Self {
            path,
            contacts: payload.contacts,
        })
    }

    /// Opens an existing contact store or creates and persists an empty one.
    pub fn open_or_create(
        path: impl Into<PathBuf>,
        db_key: &SymmetricKey,
    ) -> Result<Self, NetError> {
        let path = path.into();
        if path.exists() {
            Self::load(path, db_key)
        } else {
            let store = Self::new(path);
            store.save(db_key)?;
            Ok(store)
        }
    }

    /// Encrypts and atomically writes the contact store using a fresh random nonce.
    pub fn save(&self, db_key: &SymmetricKey) -> Result<(), NetError> {
        let payload = ContactStorePayload {
            contacts: self.contacts.clone(),
        };
        let mut plaintext = Zeroizing::new(Vec::new());
        ciborium::into_writer(&payload, &mut *plaintext)
            .map_err(|e| NetError::SerializationFailed(e.to_string()))?;

        let mut header = [0u8; CONTACTS_HEADER_LEN];
        header[0..4].copy_from_slice(CONTACTS_MAGIC);
        header[4] = CONTACTS_VERSION;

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

        let tmp_path = parent.join(format!(".p2pvault-contacts-{}.tmp", Uuid::new_v4()));
        let write_result = (|| -> Result<(), NetError> {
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
                    return Err(NetError::Io(err));
                }
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(err)
            }
        }
    }

    pub fn upsert(&mut self, contact: ContactRecord) {
        self.contacts.insert(contact.node_id, contact);
    }

    pub fn get(&self, node_id: &[u8; 32]) -> Option<&ContactRecord> {
        self.contacts.get(node_id)
    }

    pub fn remove(&mut self, node_id: &[u8; 32]) -> Option<ContactRecord> {
        self.contacts.remove(node_id)
    }

    pub fn list_all(&self) -> Vec<&ContactRecord> {
        self.contacts.values().collect()
    }

    pub fn len(&self) -> usize {
        self.contacts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.contacts.is_empty()
    }
}
