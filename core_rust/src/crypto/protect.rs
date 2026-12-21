use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::keys::{DeviceRootSeed, KEY_LEN, SEED_LEN};
use crate::error::CryptoError;

/// Current serialization format version for `ProtectedSeed`.
pub const PROTECTED_SEED_VERSION: u8 = 1;

/// KDF identifier for Argon2id.
pub const KDF_ID_ARGON2ID: u8 = 1;

/// Default Argon2id memory cost: 64 MiB (65,536 KiB).
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 65_536;

/// Default Argon2id iteration count.
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;

/// Default Argon2id parallelism (lanes).
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;

/// Maximum permitted Argon2id memory cost when unprotecting untrusted envelopes (512 MiB).
pub const MAX_ARGON2_MEMORY_KIB: u32 = 512 * 1024;

/// Maximum permitted Argon2id iteration count when unprotecting untrusted envelopes.
pub const MAX_ARGON2_ITERATIONS: u32 = 16;

/// Maximum permitted Argon2id parallelism (lanes) when unprotecting untrusted envelopes.
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

/// Length of the random Argon2id salt in bytes.
pub const PROTECTED_SEED_SALT_LEN: usize = 16;

/// Length of the XChaCha20-Poly1305 nonce in bytes.
const XNONCE_LEN: usize = 24;

/// Length of the Poly1305 authentication tag in bytes.
const TAG_LEN: usize = 16;

/// Password-protected `DeviceRootSeed` envelope serializable with CBOR.
///
/// The root seed is encrypted with `XChaCha20-Poly1305` under a key derived from the
/// user passphrase using Argon2id (64 MiB, 3 iterations, 4 lanes, 16B random salt).
/// The version, KDF identifier, Argon2id parameters, and salt are authenticated as AAD.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectedSeed {
    pub version: u8,
    pub kdf_id: u8,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; PROTECTED_SEED_SALT_LEN],
    pub nonce: [u8; XNONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for ProtectedSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectedSeed")
            .field("version", &self.version)
            .field("kdf_id", &self.kdf_id)
            .field("m_cost_kib", &self.m_cost_kib)
            .field("t_cost", &self.t_cost)
            .field("p_cost", &self.p_cost)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl ProtectedSeed {
    /// Protects a `DeviceRootSeed` using the default hardened Argon2id parameters
    /// (`64 MiB`, `t = 3`, `p = 4`) and a fresh random 16-byte salt and 24-byte nonce.
    pub fn protect(seed: &DeviceRootSeed, passphrase: &str) -> Result<Self, CryptoError> {
        let mut salt = [0u8; PROTECTED_SEED_SALT_LEN];
        let mut nonce = [0u8; XNONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);

        let m_cost_kib = DEFAULT_ARGON2_MEMORY_KIB;
        let t_cost = DEFAULT_ARGON2_ITERATIONS;
        let p_cost = DEFAULT_ARGON2_PARALLELISM;

        let kek = derive_kek_argon2id(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
        let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
        let aad = build_aad(
            PROTECTED_SEED_VERSION,
            KDF_ID_ARGON2ID,
            m_cost_kib,
            t_cost,
            p_cost,
            &salt,
        );

        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: seed.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        Ok(Self {
            version: PROTECTED_SEED_VERSION,
            kdf_id: KDF_ID_ARGON2ID,
            m_cost_kib,
            t_cost,
            p_cost,
            salt,
            nonce,
            ciphertext,
        })
    }

    /// Decrypts and authenticates the protected seed with the provided passphrase.
    pub fn unprotect(&self, passphrase: &str) -> Result<DeviceRootSeed, CryptoError> {
        if self.version != PROTECTED_SEED_VERSION {
            return Err(CryptoError::UnsupportedVersion(self.version));
        }
        if self.kdf_id != KDF_ID_ARGON2ID {
            return Err(CryptoError::UnsupportedKdf(self.kdf_id));
        }
        if self.ciphertext.len() != SEED_LEN + TAG_LEN {
            return Err(CryptoError::InvalidCiphertextLength);
        }

        let kek = derive_kek_argon2id(
            passphrase,
            &self.salt,
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
        )?;
        let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
        let aad = build_aad(
            self.version,
            self.kdf_id,
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
            &self.salt,
        );

        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&self.nonce),
                    Payload {
                        msg: &self.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::DecryptionFailed)?,
        );

        if plaintext.len() != SEED_LEN {
            return Err(CryptoError::InvalidCiphertextLength);
        }

        let mut seed_bytes = [0u8; SEED_LEN];
        seed_bytes.copy_from_slice(&plaintext);
        Ok(DeviceRootSeed::from_bytes(seed_bytes))
    }

    /// Serializes this `ProtectedSeed` envelope to CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, CryptoError> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out)
            .map_err(|e| CryptoError::SerializationFailed(e.to_string()))?;
        Ok(out)
    }

    /// Deserializes a `ProtectedSeed` envelope from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, CryptoError> {
        ciborium::from_reader(bytes)
            .map_err(|e| CryptoError::DeserializationFailed(e.to_string()))
    }
}

fn derive_kek_argon2id(
    passphrase: &str,
    salt: &[u8; PROTECTED_SEED_SALT_LEN],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if m_cost_kib == 0
        || m_cost_kib > MAX_ARGON2_MEMORY_KIB
        || t_cost == 0
        || t_cost > MAX_ARGON2_ITERATIONS
        || p_cost == 0
        || p_cost > MAX_ARGON2_PARALLELISM
    {
        return Err(CryptoError::InvalidArgon2Params);
    }

    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|_| CryptoError::InvalidArgon2Params)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let pass_bytes = Zeroizing::new(passphrase.as_bytes().to_vec());
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(&pass_bytes, salt, kek.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok(kek)
}

fn build_aad(
    version: u8,
    kdf_id: u8,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: &[u8; PROTECTED_SEED_SALT_LEN],
) -> [u8; 36] {
    let mut aad = [0u8; 36];
    aad[0..6].copy_from_slice(b"P2PVSK");
    aad[6] = version;
    aad[7] = kdf_id;
    aad[8..12].copy_from_slice(&m_cost_kib.to_le_bytes());
    aad[12..16].copy_from_slice(&t_cost.to_le_bytes());
    aad[16..20].copy_from_slice(&p_cost.to_le_bytes());
    aad[20..36].copy_from_slice(salt);
    aad
}
