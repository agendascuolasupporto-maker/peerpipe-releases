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
