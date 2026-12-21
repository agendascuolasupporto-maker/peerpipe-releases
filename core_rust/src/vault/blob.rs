use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::FileRootKey;
use crate::error::VaultError;
use crate::vault::format::{
    derive_chunk_nonce, BlobLayout, VaultBlobHeader, CHUNK_SIZE, CHUNK_SIZE_U64, FILE_ID_LEN,
    HEADER_SIZE, MAX_CHUNK_INDEX,
};

/// Encrypts an arbitrary `Read` stream into the `.vaultblob` STREAM format written to `writer`.
///
/// Guarantees:
/// - Writes the exact 64-byte header first and uses it as AEAD AAD for every chunk.
/// - Emits a single empty authenticated chunk (`last_flag = 0x01`, 16B tag) for 0-byte inputs.
/// - Never emits a spurious empty trailing chunk after non-empty data.
/// - Zeroizes plaintext chunk buffers in RAM after use.
pub fn encrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    file_key: &FileRootKey,
    file_id: [u8; FILE_ID_LEN],
) -> Result<(VaultBlobHeader, u64), VaultError> {
    let header = VaultBlobHeader::new(file_id);
    encrypt_stream_with_header(reader, writer, file_key, header)
}

/// Encrypts an arbitrary `Read` stream using a caller-provided `VaultBlobHeader`.
pub fn encrypt_stream_with_header<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    file_key: &FileRootKey,
    header: VaultBlobHeader,
) -> Result<(VaultBlobHeader, u64), VaultError> {
    let header_bytes = header.encode();
    // Validate the provided header against version-1 invariants before emitting any bytes.
    VaultBlobHeader::decode(&header_bytes)?;

    writer.write_all(&header_bytes)?;

    let cipher = XChaCha20Poly1305::new(file_key.as_bytes().into());
    let mut cur_buf = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut next_buf = Zeroizing::new(vec![0u8; CHUNK_SIZE]);

    let mut cur_len = read_full_or_eof(reader, cur_buf.as_mut_slice())?;
    let mut total_plaintext: u64 = 0;

    if cur_len == 0 {
        write_encrypted_chunk(&cipher, &header, &header_bytes, 0, true, &[], writer)?;
        writer.flush()?;
        return Ok((header, 0));
    }

    let mut chunk_index: u64 = 0;
    loop {
        if chunk_index > MAX_CHUNK_INDEX {
            return Err(VaultError::InvalidChunkIndex(chunk_index));
        }

        total_plaintext = total_plaintext
            .checked_add(cur_len as u64)
            .ok_or(VaultError::InvalidFileStructure("plaintext size overflow"))?;

        if cur_len < CHUNK_SIZE {
            write_encrypted_chunk(
                &cipher,
                &header,
                &header_bytes,
                chunk_index,
                true,
                &cur_buf[..cur_len],
                writer,
            )?;
            break;
        }

        let next_len = read_full_or_eof(reader, next_buf.as_mut_slice())?;
        if next_len == 0 {
            write_encrypted_chunk(
                &cipher,
                &header,
                &header_bytes,
                chunk_index,
                true,
                &cur_buf[..cur_len],
                writer,
            )?;
            break;
        }

        write_encrypted_chunk(
            &cipher,
            &header,
            &header_bytes,
            chunk_index,
            false,
            &cur_buf[..cur_len],
            writer,
        )?;

        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(VaultError::InvalidChunkIndex(u64::MAX))?;
        std::mem::swap(&mut cur_buf, &mut next_buf);
        cur_len = next_len;
    }

    writer.flush()?;
    Ok((header, total_plaintext))
}

/// Encrypts a file from `src_path` into a new `.vaultblob` written atomically to `dest_path`.
pub fn encrypt_file(
    src_path: &Path,
    dest_path: &Path,
    file_key: &FileRootKey,
    file_id: [u8; FILE_ID_LEN],
) -> Result<(VaultBlobHeader, u64), VaultError> {
    let mut src_file = File::open(src_path)?;
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let tmp_name = format!(".p2pvault-{}.tmp", Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);

    let result = (|| -> Result<(VaultBlobHeader, u64), VaultError> {
        let tmp_file = File::create(&tmp_path)?;
        let mut writer = BufWriter::new(tmp_file);
        let outcome = encrypt_stream(&mut src_file, &mut writer, file_key, file_id)?;
        let file = writer
            .into_inner()
            .map_err(|e| VaultError::Io(e.into_error()))?;
        file.sync_all()?;
        Ok(outcome)
    })();

    match result {
        Ok(outcome) => {
            if let Err(err) = fs::rename(&tmp_path, dest_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(VaultError::Io(err));
            }
            Ok(outcome)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

/// Computes the streaming BLAKE3 digest of an encrypted `.vaultblob` file on disk.
pub fn hash_blob(path: &Path) -> Result<[u8; 32], VaultError> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Random-access seekable reader for `.vaultblob` STREAM files.
///
/// Every `read_at(offset, len)` call runs in **O(1)** relative to the total file size: it seeks
/// directly to the intersecting encrypted chunks, verifies each Poly1305 authentication tag using
/// the full 64-byte header as AAD and `(base_nonce, chunk_index, last_flag)` as nonce, and only
/// then copies the requested plaintext slice into the output buffer.
pub struct VaultBlobReader {
    file: Mutex<File>,
    header: VaultBlobHeader,
    header_bytes: [u8; HEADER_SIZE],
    layout: BlobLayout,
    file_key: FileRootKey,
}

impl VaultBlobReader {
    /// Opens an existing `.vaultblob` file, validates its header and structural size invariants,
    /// and retains a copy of the `FileRootKey` (zeroized on drop).
    pub fn open(path: &Path, file_key: FileRootKey) -> Result<Self, VaultError> {
        let mut file = File::open(path)?;
        let disk_size = file.metadata()?.len();
        let layout = BlobLayout::from_disk_size(disk_size)?;

        let mut header_bytes = [0u8; HEADER_SIZE];
        file.seek(SeekFrom::Start(0))?;
        read_exact_or_truncated(&mut file, &mut header_bytes)?;
        let header = VaultBlobHeader::decode(&header_bytes)?;

        Ok(Self {
            file: Mutex::new(file),
            header,
            header_bytes,
            layout,
            file_key,
        })
    }

    /// Returns the validated 64-byte `.vaultblob` header.
    pub fn header(&self) -> &VaultBlobHeader {
        &self.header
    }

    /// Returns the total authenticated plaintext size of the encrypted file (in bytes).
    pub fn plaintext_size(&self) -> u64 {
        self.layout.plaintext_size
    }

    /// Returns the total number of chunks in the `.vaultblob` file.
    pub fn num_chunks(&self) -> u64 {
        self.layout.num_chunks
    }

    /// Reads and authenticates up to `len` plaintext bytes starting at `offset` in O(1) seek time.
    ///
    /// - Returns `Ok(Vec::new())` if `len == 0` or `offset >= plaintext_size()`.
    /// - Clamps cleanly at EOF if `offset + len > plaintext_size()`.
    /// - Fails with `VaultError::AuthenticationFailed` before returning any unverified bytes if
    ///   any intersecting chunk fails Poly1305 verification.
    pub fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, VaultError> {
        if len == 0 || offset >= self.layout.plaintext_size {
            return Ok(Vec::new());
        }

        let end = offset
            .saturating_add(len as u64)
            .min(self.layout.plaintext_size);
        let total_out = (end - offset) as usize;

        let first_chunk = offset / CHUNK_SIZE_U64;
        let last_chunk = (end - 1) / CHUNK_SIZE_U64;

        let cipher = XChaCha20Poly1305::new(self.file_key.as_bytes().into());
        let mut output = Zeroizing::new(Vec::with_capacity(total_out));

        let mut file = self
            .file
            .lock()
            .map_err(|_| VaultError::InternalState("vaultblob file mutex poisoned"))?;

        let mut cipher_buf = Zeroizing::new(Vec::new());

        for chunk_index in first_chunk..=last_chunk {
            let plaintext_chunk = self.read_and_decrypt_chunk(
                &mut file,
                &cipher,
                chunk_index,
                &mut cipher_buf,
            )?;

            let chunk_start = chunk_index * CHUNK_SIZE_U64;
            let slice_start = offset.saturating_sub(chunk_start) as usize;
            let slice_end = (end - chunk_start).min(plaintext_chunk.len() as u64) as usize;

            if slice_start >= slice_end || slice_end > plaintext_chunk.len() {
                return Err(VaultError::InvalidFileStructure(
                    "chunk plaintext length mismatch",
                ));
            }

            output.extend_from_slice(&plaintext_chunk[slice_start..slice_end]);
        }

        Ok(std::mem::take(&mut *output))
    }

    /// Reads and verifies every chunk in the `.vaultblob` file from chunk 0 through the final chunk.
    ///
    /// Rejects header tampering, bit-flips, chunk reordering, truncation, and appended garbage/chunks.
    pub fn verify_all(&self) -> Result<(), VaultError> {
        let cipher = XChaCha20Poly1305::new(self.file_key.as_bytes().into());
        let mut file = self
            .file
            .lock()
            .map_err(|_| VaultError::InternalState("vaultblob file mutex poisoned"))?;
        let mut cipher_buf = Zeroizing::new(Vec::new());

        for chunk_index in 0..self.layout.num_chunks {
            let _plaintext_chunk = self.read_and_decrypt_chunk(
                &mut file,
                &cipher,
                chunk_index,
                &mut cipher_buf,
            )?;
        }

        Ok(())
    }

    /// Streams the entire authenticated plaintext into `writer`.
    ///
    /// Every chunk is authenticated with Poly1305 before its bytes are written to `writer`.
    pub fn decrypt_to_writer<W: Write>(&self, writer: &mut W) -> Result<u64, VaultError> {
        let cipher = XChaCha20Poly1305::new(self.file_key.as_bytes().into());
        let mut file = self
            .file
            .lock()
            .map_err(|_| VaultError::InternalState("vaultblob file mutex poisoned"))?;
        let mut cipher_buf = Zeroizing::new(Vec::new());
        let mut written: u64 = 0;

        for chunk_index in 0..self.layout.num_chunks {
            let plaintext_chunk = self.read_and_decrypt_chunk(
                &mut file,
                &cipher,
                chunk_index,
                &mut cipher_buf,
            )?;
            writer.write_all(&plaintext_chunk)?;
            written = written
                .checked_add(plaintext_chunk.len() as u64)
                .ok_or(VaultError::InvalidFileStructure("plaintext size overflow"))?;
        }

        writer.flush()?;
        Ok(written)
    }

    fn read_and_decrypt_chunk(
        &self,
        file: &mut File,
        cipher: &XChaCha20Poly1305,
        chunk_index: u64,
        cipher_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let (disk_offset, expected_cipher_len, is_last) =
            self.layout.chunk_location(chunk_index)?;
        file.seek(SeekFrom::Start(disk_offset))?;

        cipher_buf.resize(expected_cipher_len, 0);
        read_exact_or_truncated(file, cipher_buf.as_mut_slice())?;

        let nonce = derive_chunk_nonce(&self.header.base_nonce, chunk_index, is_last)?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: cipher_buf.as_slice(),
                        aad: &self.header_bytes,
                    },
                )
                .map_err(|_| VaultError::AuthenticationFailed { chunk_index })?,
        );

        let expected_plain_len = if is_last {
            self.layout.last_chunk_plain_len
        } else {
            CHUNK_SIZE
        };
        if plaintext.len() != expected_plain_len {
            return Err(VaultError::InvalidFileStructure(
                "decrypted chunk length does not match layout",
            ));
        }

        Ok(plaintext)
    }
}

/// Convenience function to open a `.vaultblob` file and stream its authenticated plaintext to `writer`.
pub fn decrypt_to_writer<W: Write>(
    blob_path: &Path,
    file_key: FileRootKey,
    writer: &mut W,
) -> Result<u64, VaultError> {
    let reader = VaultBlobReader::open(blob_path, file_key)?;
    reader.decrypt_to_writer(writer)
}

fn write_encrypted_chunk<W: Write>(
    cipher: &XChaCha20Poly1305,
    header: &VaultBlobHeader,
    header_bytes: &[u8; HEADER_SIZE],
    chunk_index: u64,
    is_last: bool,
    plaintext: &[u8],
    writer: &mut W,
) -> Result<(), VaultError> {
    let nonce = derive_chunk_nonce(&header.base_nonce, chunk_index, is_last)?;
    let ciphertext = Zeroizing::new(
        cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: header_bytes,
                },
            )
            .map_err(|_| crate::error::CryptoError::EncryptionFailed)?,
    );
    writer.write_all(&ciphertext)?;
    Ok(())
}

fn read_full_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, VaultError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(VaultError::Io(err)),
        }
    }
    Ok(filled)
}

fn read_exact_or_truncated<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), VaultError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Err(VaultError::Truncated),
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(VaultError::Io(err)),
        }
    }
    Ok(())
}
