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

/// Strictly validates a relative `.vaultblob` storage path inside the vault `state_dir`.
///
/// Requires the exact canonical shape `blobs/<32-hex-chars>.vaultblob` and rejects any path
/// traversal sequences (`..`), backslashes, drive prefixes, colons, NUL bytes, or absolute paths.
pub fn validate_blob_path_rel(rel: &str) -> Result<String, VaultError> {
    if rel.is_empty()
        || rel.contains("..")
        || rel.contains('\\')
        || rel.contains(':')
        || rel.contains('\0')
        || rel.starts_with('/')
    {
        return Err(VaultError::InvalidFileStructure("invalid relative blob path"));
    }

    let Some(rest) = rel.strip_prefix("blobs/") else {
        return Err(VaultError::InvalidFileStructure(
            "relative blob path must live under blobs/",
        ));
    };
    let Some(hex_id) = rest.strip_suffix(".vaultblob") else {
        return Err(VaultError::InvalidFileStructure(
            "relative blob path must end with .vaultblob",
        ));
    };
    let _ = validate_opaque_hex_id(hex_id)?;
    Ok(rel.to_string())
}
