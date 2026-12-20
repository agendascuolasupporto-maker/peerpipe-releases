use thiserror::Error;

/// Typed errors produced by cryptographic key derivation, wrapping, and protection.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("HKDF expansion failed")]
    HkdfExpandFailed,

    #[error("invalid Argon2id parameters")]
    InvalidArgon2Params,

    #[error("key derivation failed")]
    KeyDerivationFailed,

    #[error("AEAD encryption failed")]
    EncryptionFailed,

    #[error("AEAD decryption or authentication failed")]
    DecryptionFailed,

    #[error("unsupported protected seed version: {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported KDF algorithm identifier: {0}")]
    UnsupportedKdf(u8),

    #[error("invalid ciphertext length")]
    InvalidCiphertextLength,

    #[error("CBOR serialization failed: {0}")]
    SerializationFailed(String),

    #[error("CBOR deserialization failed: {0}")]
    DeserializationFailed(String),
}

/// Typed errors produced by `.vaultblob` STREAM encryption/reading and metadata storage.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid vaultblob magic header")]
    InvalidMagic,

    #[error("unsupported vaultblob version: {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported cipher identifier: {0}")]
    UnsupportedCipher(u8),

    #[error("unsupported chunk exponent: {0}")]
    UnsupportedChunkExp(u8),

    #[error("invalid header flags byte: {0:#04x}")]
    InvalidFlags(u8),

    #[error("non-zero bytes in reserved header region")]
    NonZeroReserved,

    #[error("chunk index exceeds 7-byte encoding limit: {0}")]
    InvalidChunkIndex(u64),

    #[error("vaultblob is truncated")]
    Truncated,

    #[error("invalid vaultblob structure: {0}")]
    InvalidFileStructure(&'static str),

    #[error("Poly1305 authentication failed for chunk {chunk_index}")]
    AuthenticationFailed { chunk_index: u64 },

    #[error("metadata store is invalid or corrupted: {0}")]
    MetadataCorrupted(&'static str),

    #[error("file record already exists in metadata store")]
    DuplicateFileId,

    #[error("file record not found in metadata store")]
    RecordNotFound,

    #[error("internal lock or state error: {0}")]
    InternalState(&'static str),

    #[error("CBOR serialization failed: {0}")]
    SerializationFailed(String),

    #[error("CBOR deserialization failed: {0}")]
    DeserializationFailed(String),
}

/// Typed errors produced by P2P networking, signed envelopes, pairing, and key wrapping.
#[derive(Debug, Error)]
pub enum NetError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unsupported envelope version: {0}")]
    UnsupportedEnvelopeVersion(u8),

    #[error("invalid Ed25519 signature or public key")]
    InvalidSignature,

    #[error("envelope timestamp outside allowed replay window")]
    TimestampOutOfWindow,

    #[error("replayed message nonce rejected")]
    ReplayDetected,

    #[error("unexpected sender public key")]
    UnexpectedSender,

    #[error("invalid invite ticket version: {0}")]
    UnsupportedTicketVersion(u8),

    #[error("invalid invite URI: {0}")]
    InvalidInviteUri(&'static str),

    #[error("invite ticket has expired")]
    InviteExpired,

    #[error("base64url decoding failed: {0}")]
    Base64Decode(String),

    #[error("CBOR serialization failed: {0}")]
    SerializationFailed(String),

    #[error("CBOR deserialization failed: {0}")]
    DeserializationFailed(String),

    #[error("SPAKE2 session has expired (5 minute limit)")]
    SessionExpired,

    #[error("SPAKE2 session has been permanently terminated")]
    SessionTerminated,

    #[error("SPAKE2 exchange failed")]
    Spake2Failed,

    #[error("SPAKE2 confirmation MAC verification failed; session terminated")]
    InvalidConfirmationMac,

    #[error("SPAKE2 invalid state transition: {0}")]
    InvalidSessionState(&'static str),

    #[error("failed to wrap or unwrap peer file key")]
    KeyUnwrapFailed,

    #[error("metadata encryption or decryption failed")]
    MetadataCryptoFailed,

    #[error("contact store is invalid or corrupted: {0}")]
    ContactStoreCorrupted(&'static str),

    #[error("contact not found")]
    ContactNotFound,

    #[error("offer not found")]
    OfferNotFound,

    #[error("invalid transfer state transition: {0}")]
    InvalidStateTransition(&'static str),

    #[error("frame exceeds maximum allowed size")]
    FrameTooLarge,

    #[error("peer address invalid: {0}")]
    InvalidPeerAddress(String),

    #[error("hash mismatch after blob download")]
    BlobHashMismatch,

    #[error("iroh transport or blob error: {0}")]
    Transport(String),

    #[error("invalid or unauthenticated WakeUpPush packet")]
    InvalidWakeUpPacket,

    #[error("group store is invalid or corrupted: {0}")]
    GroupStoreCorrupted(&'static str),

    #[error("group not found")]
    GroupNotFound,

    #[error("group control action requires admin signature")]
    NotGroupAdmin,

    #[error("invalid group epoch")]
    InvalidGroupEpoch,
}
