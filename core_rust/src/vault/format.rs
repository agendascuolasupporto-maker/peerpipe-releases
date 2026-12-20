use rand::rngs::OsRng;
use rand::RngCore;

use crate::error::VaultError;

/// Exact magic prefix for `.vaultblob` files (4 bytes).
pub const MAGIC: &[u8; 4] = b"P2PV";

/// Current `.vaultblob` binary format version.
pub const FORMAT_VERSION: u8 = 1;

/// Cipher identifier for `XChaCha20-Poly1305`.
pub const CIPHER_ID_XCHACHA20_POLY1305: u8 = 1;

/// Base-2 exponent for chunk plaintext length (`2^16 = 65,536` bytes).
pub const CHUNK_EXP: u8 = 16;

/// Reserved flags byte (must be `0` in version 1).
///
/// NOTE on exact 64-byte alignment:
/// `magic(4) + version(1) + cipher_id(1) + chunk_exp(1) + base_nonce(16) + file_id(16) + reserved(24) = 63`.
/// The `flags` byte at offset `7` pads the header to exactly 64 bytes while reserving space for
/// future format flags. Decoders strictly reject non-zero `flags` in version 1.
pub const HEADER_FLAGS_ZERO: u8 = 0;

/// Length of the random base nonce stored in the header (bytes).
pub const BASE_NONCE_LEN: usize = 16;

/// Length of the opaque file identifier stored in the header (bytes).
pub const FILE_ID_LEN: usize = 16;

/// Length of the zero-filled reserved trailer region in the header (bytes).
pub const RESERVED_LEN: usize = 24;

/// Exact fixed header size in bytes.
///
/// Layout:
/// - `0..4`:   `magic` (`b"P2PV"`)
/// - `4`:      `version` (`1u8`)
/// - `5`:      `cipher_id` (`1u8` = XChaCha20-Poly1305)
/// - `6`:      `chunk_exp` (`16u8` => chunk plaintext size 65,536B)
/// - `7`:      `flags` (`0u8`, reserved for 64B alignment)
/// - `8..24`:  `base_nonce` (16B)
/// - `24..40`: `file_id` (16B)
/// - `40..64`: `reserved` (24B, all `0`)
pub const HEADER_SIZE: usize = 64;

/// Plaintext chunk size in bytes (`1 << 16 = 65,536`).
pub const CHUNK_SIZE: usize = 1usize << CHUNK_EXP;

/// Plaintext chunk size as `u64`.
pub const CHUNK_SIZE_U64: u64 = CHUNK_SIZE as u64;

/// Poly1305 authentication tag size in bytes.
pub const TAG_SIZE: usize = 16;

/// Full encrypted chunk size on disk (`65,536 + 16 = 65,552` bytes).
pub const ENCRYPTED_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_SIZE;

/// Full encrypted chunk size as `u64`.
pub const ENCRYPTED_CHUNK_SIZE_U64: u64 = ENCRYPTED_CHUNK_SIZE as u64;

/// Full `XChaCha20-Poly1305` nonce size in bytes.
pub const NONCE_LEN: usize = 24;

/// Maximum encodable 7-byte big-endian chunk index (`2^56 - 1`).
pub const MAX_CHUNK_INDEX: u64 = (1u64 << 56) - 1;

/// Nonce final-chunk domain flag values.
const LAST_FLAG_INTERMEDIATE: u8 = 0x00;
const LAST_FLAG_FINAL: u8 = 0x01;

/// Parsed and validated 64-byte `.vaultblob` STREAM header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultBlobHeader {
    pub version: u8,
    pub cipher_id: u8,
    pub chunk_exp: u8,
    pub flags: u8,
    pub base_nonce: [u8; BASE_NONCE_LEN],
    pub file_id: [u8; FILE_ID_LEN],
    pub reserved: [u8; RESERVED_LEN],
}

impl VaultBlobHeader {
    /// Creates a new version-1 header with a fresh CSPRNG `base_nonce` for the given `file_id`.
    pub fn new(file_id: [u8; FILE_ID_LEN]) -> Self {
        let mut base_nonce = [0u8; BASE_NONCE_LEN];
        OsRng.fill_bytes(&mut base_nonce);
        Self {
            version: FORMAT_VERSION,
            cipher_id: CIPHER_ID_XCHACHA20_POLY1305,
            chunk_exp: CHUNK_EXP,
            flags: HEADER_FLAGS_ZERO,
            base_nonce,
            file_id,
            reserved: [0u8; RESERVED_LEN],
        }
    }

    /// Creates a new version-1 header with an explicit `base_nonce` and `file_id`.
    pub fn with_nonce(file_id: [u8; FILE_ID_LEN], base_nonce: [u8; BASE_NONCE_LEN]) -> Self {
        Self {
            version: FORMAT_VERSION,
            cipher_id: CIPHER_ID_XCHACHA20_POLY1305,
            chunk_exp: CHUNK_EXP,
            flags: HEADER_FLAGS_ZERO,
            base_nonce,
            file_id,
            reserved: [0u8; RESERVED_LEN],
        }
    }

    /// Encodes this header into its exact 64-byte wire representation (also used as AEAD AAD).
    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(MAGIC);
        buf[4] = self.version;
        buf[5] = self.cipher_id;
        buf[6] = self.chunk_exp;
        buf[7] = self.flags;
        buf[8..24].copy_from_slice(&self.base_nonce);
        buf[24..40].copy_from_slice(&self.file_id);
        buf[40..64].copy_from_slice(&self.reserved);
        buf
    }

    /// Parses and strictly validates a 64-byte `.vaultblob` header.
    pub fn decode(raw: &[u8; HEADER_SIZE]) -> Result<Self, VaultError> {
        if &raw[0..4] != MAGIC {
            return Err(VaultError::InvalidMagic);
        }

        let version = raw[4];
        if version != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }

        let cipher_id = raw[5];
        if cipher_id != CIPHER_ID_XCHACHA20_POLY1305 {
            return Err(VaultError::UnsupportedCipher(cipher_id));
        }

        let chunk_exp = raw[6];
        if chunk_exp != CHUNK_EXP {
            return Err(VaultError::UnsupportedChunkExp(chunk_exp));
        }

        let flags = raw[7];
        if flags != HEADER_FLAGS_ZERO {
            return Err(VaultError::InvalidFlags(flags));
        }

        let mut base_nonce = [0u8; BASE_NONCE_LEN];
        base_nonce.copy_from_slice(&raw[8..24]);

        let mut file_id = [0u8; FILE_ID_LEN];
        file_id.copy_from_slice(&raw[24..40]);

        let mut reserved = [0u8; RESERVED_LEN];
        reserved.copy_from_slice(&raw[40..64]);
        if reserved.iter().any(|&b| b != 0) {
            return Err(VaultError::NonZeroReserved);
        }

        Ok(Self {
            version,
            cipher_id,
            chunk_exp,
            flags,
            base_nonce,
            file_id,
            reserved,
        })
    }
}

/// Derives the 24-byte `XChaCha20-Poly1305` STREAM nonce for a specific chunk.
///
/// Format: `base_nonce (16B) || chunk_index (7B BE) || last_flag (1B)`.
pub fn derive_chunk_nonce(
    base_nonce: &[u8; BASE_NONCE_LEN],
    chunk_index: u64,
    is_last: bool,
) -> Result<[u8; NONCE_LEN], VaultError> {
    if chunk_index > MAX_CHUNK_INDEX {
        return Err(VaultError::InvalidChunkIndex(chunk_index));
    }

    let mut nonce = [0u8; NONCE_LEN];
    nonce[0..16].copy_from_slice(base_nonce);
    let idx_be = chunk_index.to_be_bytes();
    nonce[16..23].copy_from_slice(&idx_be[1..8]);
    nonce[23] = if is_last {
        LAST_FLAG_FINAL
    } else {
        LAST_FLAG_INTERMEDIATE
    };
    Ok(nonce)
}

/// Computed chunk layout of a `.vaultblob` file from its on-disk byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobLayout {
    pub num_chunks: u64,
    pub plaintext_size: u64,
    pub last_chunk_cipher_len: usize,
    pub last_chunk_plain_len: usize,
}

impl BlobLayout {
    /// Validates the on-disk byte size and derives exact chunk counts and plaintext length.
    ///
    /// Rules enforced:
    /// - Minimum disk size is `64 (header) + 16 (empty final chunk tag) = 80` bytes.
    /// - Every file has at least one chunk, and only the final chunk may be shorter than
    ///   `CHUNK_SIZE`.
    /// - For non-empty files, a trailing chunk with `<= TAG_SIZE` bytes is rejected (catches
    ///   truncation and spurious empty trailing chunks).
    pub fn from_disk_size(disk_size: u64) -> Result<Self, VaultError> {
        let min_size = (HEADER_SIZE + TAG_SIZE) as u64;
        if disk_size < min_size {
            return Err(VaultError::Truncated);
        }

        let body_len = disk_size - HEADER_SIZE as u64;
        if body_len == TAG_SIZE as u64 {
            return Ok(Self {
                num_chunks: 1,
                plaintext_size: 0,
                last_chunk_cipher_len: TAG_SIZE,
                last_chunk_plain_len: 0,
            });
        }

        let full_chunks = body_len / ENCRYPTED_CHUNK_SIZE_U64;
        let rem = body_len % ENCRYPTED_CHUNK_SIZE_U64;

        let (num_chunks, last_chunk_cipher_len, last_chunk_plain_len, plaintext_size) = if rem == 0
        {
            let plain = full_chunks
                .checked_mul(CHUNK_SIZE_U64)
                .ok_or(VaultError::InvalidFileStructure("plaintext size overflow"))?;
            (full_chunks, ENCRYPTED_CHUNK_SIZE, CHUNK_SIZE, plain)
        } else if rem <= TAG_SIZE as u64 {
            return Err(VaultError::InvalidFileStructure(
                "trailing chunk is truncated or empty after non-empty chunks",
            ));
        } else {
            let num_chunks = full_chunks
                .checked_add(1)
                .ok_or(VaultError::InvalidFileStructure("chunk count overflow"))?;
            let last_cipher = rem as usize;
            let last_plain = last_cipher - TAG_SIZE;
            let full_plain = full_chunks
                .checked_mul(CHUNK_SIZE_U64)
                .ok_or(VaultError::InvalidFileStructure("plaintext size overflow"))?;
            let plain = full_plain
                .checked_add(last_plain as u64)
                .ok_or(VaultError::InvalidFileStructure("plaintext size overflow"))?;
            (num_chunks, last_cipher, last_plain, plain)
        };

        let last_index = num_chunks
            .checked_sub(1)
            .ok_or(VaultError::InvalidFileStructure("blob has zero chunks"))?;
        if last_index > MAX_CHUNK_INDEX {
            return Err(VaultError::InvalidChunkIndex(last_index));
        }

        Ok(Self {
            num_chunks,
            plaintext_size,
            last_chunk_cipher_len,
            last_chunk_plain_len,
        })
    }

    /// Returns `(byte_offset_on_disk, expected_ciphertext_len, is_last)` for a chunk index.
    pub fn chunk_location(&self, chunk_index: u64) -> Result<(u64, usize, bool), VaultError> {
        if chunk_index >= self.num_chunks {
            return Err(VaultError::InvalidChunkIndex(chunk_index));
        }
        let rel_offset = chunk_index
            .checked_mul(ENCRYPTED_CHUNK_SIZE_U64)
            .ok_or(VaultError::InvalidFileStructure("chunk offset overflow"))?;
        let disk_offset = (HEADER_SIZE as u64)
            .checked_add(rel_offset)
            .ok_or(VaultError::InvalidFileStructure("disk offset overflow"))?;
        let is_last = chunk_index == self.num_chunks - 1;
        let cipher_len = if is_last {
            self.last_chunk_cipher_len
        } else {
            ENCRYPTED_CHUNK_SIZE
        };
        Ok((disk_offset, cipher_len, is_last))
    }
}
