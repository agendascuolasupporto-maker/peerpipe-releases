use std::collections::HashMap;
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{FileRootKey, NodeSignKey};
use crate::error::NetError;
use crate::net::key_wrap::WrappedKeyEnvelope;
use crate::vault::{TransferStatus, FILE_ID_LEN, NONCE_LEN};

/// Current wire version for `SignedEnvelope`.
pub const ENVELOPE_VERSION: u8 = 1;

/// Domain separation prefix included in every Ed25519 envelope signature.
const ENVELOPE_SIGN_DOMAIN: &[u8] = b"p2pvault/v1/signed-envelope";

/// Domain separation prefix for encrypting `FileMetaPlain` inside `FileOfferPayload`.
const FILE_META_AAD_PREFIX: &[u8] = b"p2pvault/v1/file-meta";

/// Default anti-replay timestamp window in seconds (±5 minutes).
pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 300;

/// Default maximum number of cached `(sender_pubkey, nonce)` entries in `ReplayGuard`.
pub const DEFAULT_REPLAY_MAX_ENTRIES: usize = 16_384;

/// Wire-level lifecycle status values exchanged inside `TransferStatusUpdate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireTransferStatus {
    Standby,
    Accepted,
    Downloading,
    Paused,
    Seeding,
    Rejected,
    Cancelled,
}

impl From<WireTransferStatus> for TransferStatus {
    fn from(value: WireTransferStatus) -> Self {
        match value {
            WireTransferStatus::Standby => Self::Standby,
            WireTransferStatus::Accepted => Self::Accepted,
            WireTransferStatus::Downloading => Self::Downloading,
            WireTransferStatus::Paused => Self::Paused,
            WireTransferStatus::Seeding => Self::Seeding,
            WireTransferStatus::Rejected => Self::Rejected,
            WireTransferStatus::Cancelled => Self::Cancelled,
        }
    }
}

/// Sensitive file metadata encrypted under the file's `FileRootKey` before network transmission.
///
/// `display_name` and `mime_type` never travel in plaintext inside `SignedEnvelope`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetaPlain {
    pub display_name: String,
    pub mime_type: String,
    pub created_at: u64,
}

impl fmt::Debug for FileMetaPlain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileMetaPlain")
            .field("mime_type", &self.mime_type)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// `XChaCha20-Poly1305` encrypted wrapper for `FileMetaPlain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedFileMeta {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl EncryptedFileMeta {
    /// Encrypts `meta` under `file_key`, bound to `file_id` and `vaultblob_blake3` via AAD.
    pub fn seal(
        file_key: &FileRootKey,
        file_id: &[u8; FILE_ID_LEN],
        vaultblob_blake3: &[u8; 32],
        meta: &FileMetaPlain,
    ) -> Result<Self, NetError> {
        let mut plaintext = Zeroizing::new(Vec::new());
        ciborium::into_writer(meta, &mut *plaintext)
            .map_err(|e| NetError::SerializationFailed(e.to_string()))?;

        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let aad = build_meta_aad(file_id, vaultblob_blake3);
        let cipher = XChaCha20Poly1305::new(file_key.as_bytes().into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| NetError::MetadataCryptoFailed)?;

        Ok(Self { nonce, ciphertext })
    }

    /// Decrypts and authenticates `FileMetaPlain` using `file_key`, `file_id`, and `vaultblob_blake3`.
    pub fn open(
        &self,
        file_key: &FileRootKey,
        file_id: &[u8; FILE_ID_LEN],
        vaultblob_blake3: &[u8; 32],
    ) -> Result<FileMetaPlain, NetError> {
        let aad = build_meta_aad(file_id, vaultblob_blake3);
        let cipher = XChaCha20Poly1305::new(file_key.as_bytes().into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&self.nonce),
                    Payload {
                        msg: &self.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| NetError::MetadataCryptoFailed)?,
        );

        ciborium::from_reader(plaintext.as_slice())
            .map_err(|e| NetError::DeserializationFailed(e.to_string()))
    }
}

fn build_meta_aad(file_id: &[u8; FILE_ID_LEN], vaultblob_blake3: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(FILE_META_AAD_PREFIX.len() + FILE_ID_LEN + 32);
    aad.extend_from_slice(FILE_META_AAD_PREFIX);
    aad.extend_from_slice(file_id);
    aad.extend_from_slice(vaultblob_blake3);
    aad
}

/// Encrypted file offer sent 1v1 (and reusable for Phase 3 groups).
///
/// Hash mapping note:
/// - `iroh_blob_hash`: raw 32-byte `iroh_blobs::Hash` (BLAKE3 Bao root hash for raw blobs).
/// - `vaultblob_blake3`: streaming BLAKE3 digest of the `.vaultblob` file on disk.
///
/// For raw `.vaultblob` files both values are identical BLAKE3 digests, and both are verified
/// independently on the receiver before marking a transfer `Seeding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOfferPayload {
    pub file_id: [u8; FILE_ID_LEN],
    pub iroh_blob_hash: [u8; 32],
    pub vaultblob_blake3: [u8; 32],
    pub blob_size: u64,
    pub plaintext_size: u64,
    pub wrapped_file_key: WrappedKeyEnvelope,
    pub encrypted_meta: EncryptedFileMeta,
    pub group_id: Option<[u8; 32]>,
}

/// Transfer state update broadcast between peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferStatusUpdatePayload {
    pub file_id: [u8; FILE_ID_LEN],
    pub status: WireTransferStatus,
}

/// Explicit accept or reject response to a `FileOffer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferResponsePayload {
    pub file_id: [u8; FILE_ID_LEN],
    pub accepted: bool,
}

/// Control-channel acknowledgement referencing the original envelope's `msg_nonce`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlAckPayload {
    pub acked_nonce: [u8; 16],
    pub ok: bool,
}

/// Request sent over `CTRL_ALPN` by a peer returning online to catch up on missed group offers
/// and seeder announcements from an online group member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSyncRequestPayload {
    pub group_id: [u8; 32],
    pub epoch: u64,
}

/// Response containing topic-encrypted CBOR `GroupGossipEnvelope` blobs for catch-up sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSyncResponsePayload {
    pub group_id: [u8; 32],
    pub epoch: u64,
    pub envelopes_cbor: Vec<Vec<u8>>,
}

/// Tagged payload carried inside a `SignedEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvelopePayload {
    FileOffer(Box<FileOfferPayload>),
    TransferStatusUpdate(TransferStatusUpdatePayload),
    OfferResponse(OfferResponsePayload),
    ControlAck(ControlAckPayload),
    GroupSyncRequest(GroupSyncRequestPayload),
    GroupSyncResponse(GroupSyncResponsePayload),
    GroupControl(Vec<u8>),
}

#[derive(Serialize)]
struct EnvelopeBodyRef<'a> {
    version: u8,
    sender_sign_pubkey: &'a [u8; 32],
    msg_nonce: &'a [u8; 16],
    timestamp_unix_s: u64,
    payload: &'a EnvelopePayload,
}

/// Authenticated, anti-replay CBOR envelope signed with the sender's Ed25519 `NodeSignKey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope {
    pub version: u8,
    pub sender_sign_pubkey: [u8; 32],
    pub msg_nonce: [u8; 16],
    pub timestamp_unix_s: u64,
    pub payload: EnvelopePayload,
    #[serde(with = "serde_sig64")]
    pub signature: [u8; 64],
}

impl SignedEnvelope {
    /// Constructs and signs a new `SignedEnvelope` with a fresh random 16-byte nonce.
    pub fn sign(
        sign_key: &NodeSignKey,
        payload: EnvelopePayload,
        timestamp_unix_s: u64,
    ) -> Result<Self, NetError> {
        let mut msg_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut msg_nonce);
        Self::sign_with_nonce(sign_key, payload, msg_nonce, timestamp_unix_s)
    }

    /// Constructs and signs a `SignedEnvelope` with an explicit 16-byte nonce.
    pub fn sign_with_nonce(
        sign_key: &NodeSignKey,
        payload: EnvelopePayload,
        msg_nonce: [u8; 16],
        timestamp_unix_s: u64,
    ) -> Result<Self, NetError> {
        let sender_sign_pubkey = sign_key.public_key().to_bytes();
        let signing_input = build_signing_input(
            ENVELOPE_VERSION,
            &sender_sign_pubkey,
            &msg_nonce,
            timestamp_unix_s,
            &payload,
        )?;
        let signature = sign_key.to_signing_key().sign(&signing_input).to_bytes();

        Ok(Self {
            version: ENVELOPE_VERSION,
            sender_sign_pubkey,
            msg_nonce,
            timestamp_unix_s,
            payload,
            signature,
        })
    }

    /// Verifies the envelope version and Ed25519 signature without mutating any replay cache.
    pub fn verify_signature(&self) -> Result<(), NetError> {
        if self.version != ENVELOPE_VERSION {
            return Err(NetError::UnsupportedEnvelopeVersion(self.version));
        }

        let verifying_key = VerifyingKey::from_bytes(&self.sender_sign_pubkey)
            .map_err(|_| NetError::InvalidSignature)?;
        let signature = Signature::from_bytes(&self.signature);
        let signing_input = build_signing_input(
            self.version,
            &self.sender_sign_pubkey,
            &self.msg_nonce,
            self.timestamp_unix_s,
            &self.payload,
        )?;

        verifying_key
            .verify_strict(&signing_input, &signature)
            .map_err(|_| NetError::InvalidSignature)
    }

    /// Serializes this envelope to canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, NetError> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out)
            .map_err(|e| NetError::SerializationFailed(e.to_string()))?;
        Ok(out)
    }

    /// Deserializes a `SignedEnvelope` from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, NetError> {
        ciborium::from_reader(bytes)
            .map_err(|e| NetError::DeserializationFailed(e.to_string()))
    }
}

fn build_signing_input(
    version: u8,
    sender_sign_pubkey: &[u8; 32],
    msg_nonce: &[u8; 16],
    timestamp_unix_s: u64,
    payload: &EnvelopePayload,
) -> Result<Vec<u8>, NetError> {
    let mut out = Vec::with_capacity(ENVELOPE_SIGN_DOMAIN.len() + 128);
    out.extend_from_slice(ENVELOPE_SIGN_DOMAIN);
    let body = EnvelopeBodyRef {
        version,
        sender_sign_pubkey,
        msg_nonce,
        timestamp_unix_s,
        payload,
    };
    ciborium::into_writer(&body, &mut out)
        .map_err(|e| NetError::SerializationFailed(e.to_string()))?;
    Ok(out)
}

/// Anti-replay guard tracking seen `(sender_sign_pubkey, msg_nonce)` tuples within a time window.
///
/// Always verifies the Ed25519 signature and timestamp window **before** consulting or inserting
/// into the cache so forged envelopes cannot poison replay state.
pub struct ReplayGuard {
    window_secs: u64,
    max_entries: usize,
    seen: HashMap<([u8; 32], [u8; 16]), u64>,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_WINDOW_SECS, DEFAULT_REPLAY_MAX_ENTRIES)
    }
}

impl ReplayGuard {
    /// Creates a new `ReplayGuard` with a symmetric clock-skew window and entry cap.
    pub fn new(window_secs: u64, max_entries: usize) -> Self {
        Self {
            window_secs,
            max_entries: max_entries.max(1),
            seen: HashMap::new(),
        }
    }

    /// Removes entries older than `now_unix_s - window_secs`.
    pub fn prune(&mut self, now_unix_s: u64) {
        let cutoff = now_unix_s.saturating_sub(self.window_secs);
        self.seen.retain(|_, ts| *ts >= cutoff);
    }

    /// Number of nonces currently retained in the cache.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns `true` if no nonces are currently cached.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Verifies signature, timestamp window, and nonce uniqueness before recording the nonce.
    pub fn verify_and_accept(
        &mut self,
        envelope: &SignedEnvelope,
        now_unix_s: u64,
    ) -> Result<(), NetError> {
        if envelope.version != ENVELOPE_VERSION {
            return Err(NetError::UnsupportedEnvelopeVersion(envelope.version));
        }

        if now_unix_s.abs_diff(envelope.timestamp_unix_s) > self.window_secs {
            return Err(NetError::TimestampOutOfWindow);
        }

        // Verify Ed25519 signature FIRST before touching the replay cache.
        envelope.verify_signature()?;

        self.check_and_insert(
            envelope.sender_sign_pubkey,
            envelope.msg_nonce,
            envelope.timestamp_unix_s,
            now_unix_s,
        )
    }

    /// Checks nonce uniqueness and inserts it into the replay cache (call ONLY after signature
    /// verification and timestamp window validation succeed).
    pub fn check_and_insert(
        &mut self,
        sender_sign_pubkey: [u8; 32],
        msg_nonce: [u8; 16],
        timestamp_unix_s: u64,
        now_unix_s: u64,
    ) -> Result<(), NetError> {
        self.prune(now_unix_s);

        let key = (sender_sign_pubkey, msg_nonce);
        if self.seen.contains_key(&key) {
            return Err(NetError::ReplayDetected);
        }

        if self.seen.len() >= self.max_entries {
            // Evict the oldest cached entry to keep memory bounded.
            if let Some(oldest_key) = self
                .seen
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| *k)
            {
                self.seen.remove(&oldest_key);
            }
        }

        self.seen.insert(key, timestamp_unix_s);
        Ok(())
    }

    /// Same as `verify_and_accept`, additionally enforcing an expected sender Ed25519 pubkey.
    pub fn verify_and_accept_from(
        &mut self,
        envelope: &SignedEnvelope,
        expected_sender_pubkey: &[u8; 32],
        now_unix_s: u64,
    ) -> Result<(), NetError> {
        if &envelope.sender_sign_pubkey != expected_sender_pubkey {
            return Err(NetError::UnexpectedSender);
        }
        self.verify_and_accept(envelope, now_unix_s)
    }
}

pub(crate) mod serde_sig64 {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = ciborium::Value::deserialize(deserializer)?;
        match value {
            ciborium::Value::Bytes(bytes) => bytes
                .try_into()
                .map_err(|_| D::Error::custom("expected 64-byte Ed25519 signature")),
            ciborium::Value::Array(items) => {
                if items.len() != 64 {
                    return Err(D::Error::custom("expected 64-byte Ed25519 signature"));
                }
                let mut out = [0u8; 64];
                for (i, item) in items.into_iter().enumerate() {
                    match item {
                        ciborium::Value::Integer(n) => {
                            let val: u8 = n
                                .try_into()
                                .map_err(|_| D::Error::custom("invalid signature byte"))?;
                            out[i] = val;
                        }
                        _ => return Err(D::Error::custom("invalid signature element")),
                    }
                }
                Ok(out)
            }
            _ => Err(D::Error::custom("expected byte string for signature")),
        }
    }
}
