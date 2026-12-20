use crate::error::VaultError;
use crate::vault::FILE_ID_LEN;

/// Validates an opaque 16-byte file identifier encoded as exact 32-character ASCII hex.
///
/// Strictly rejects path-traversal characters (`..`, `/`, `\`, `:`, `\0`), whitespace,
/// non-hex characters, and wrong lengths.
pub fn validate_opaque_hex_id(id: &str) -> Result<[u8; FILE_ID_LEN], VaultError> {
    if id.is_empty()
        || id.contains("..")
        || id.contains('/')
        || id.contains('\\')
        || id.contains(':')
        || id.contains('\0')
    {
        return Err(VaultError::InvalidFileStructure("invalid opaque file id"));
    }

    if id.len() != FILE_ID_LEN * 2 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VaultError::InvalidFileStructure(
            "opaque file id must be exactly 32 ASCII hex characters",
        ));
    }

    let decoded = hex::decode(id)
        .map_err(|_| VaultError::InvalidFileStructure("opaque file id hex decode failed"))?;
    decoded
        .try_into()
        .map_err(|_| VaultError::InvalidFileStructure("opaque file id must decode to 16 bytes"))
}
