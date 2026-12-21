pub mod blob;
pub mod format;
pub mod metadata;
pub mod opaque;

pub use blob::{decrypt_to_writer, encrypt_file, encrypt_stream, hash_blob, VaultBlobReader};
pub use format::{
    derive_chunk_nonce, BlobLayout, VaultBlobHeader, BASE_NONCE_LEN, CHUNK_EXP, CHUNK_SIZE,
    CIPHER_ID_XCHACHA20_POLY1305, ENCRYPTED_CHUNK_SIZE, FILE_ID_LEN, FORMAT_VERSION,
    HEADER_FLAGS_ZERO, HEADER_SIZE, MAGIC, MAX_CHUNK_INDEX, NONCE_LEN, RESERVED_LEN, TAG_SIZE,
};
pub use metadata::{
    unwrap_file_key, wrap_file_key, FileCategory, MetadataQuery, TransferStatus,
    VaultMetadataStore, VaultRecord, WrappedKey, METADATA_MAGIC, METADATA_VERSION,
};
pub use opaque::{validate_blob_path_rel, validate_opaque_hex_id};
