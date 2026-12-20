use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroizing;

use crate::crypto::{FileRootKey, NodeDhKey, KEY_LEN};
use crate::error::NetError;
use crate::vault::{NONCE_LEN, TAG_SIZE};

/// Protocol salt for HKDF-SHA256 in ephemeral X25519 file key wrapping.
const KEY_WRAP_HKDF_SALT: &[u8] = b"p2pvault-peer-key-wrap-salt-v1";

/// HKDF info label for deriving the symmetric wrapping key (KEK).
const INFO_KEY_WRAP_KEK: &[u8] = b"p2pvault/v1/peer-key-wrap/kek";

/// HKDF info label for deriving the anonymous 8-byte recipient hint.
const INFO_RECIPIENT_HINT: &[u8] = b"p2pvault/v1/peer-key-wrap/recipient-hint";

/// Domain-separated AAD prefix binding the wrapped key to the target `blob_hash`.
const KEY_WRAP_AAD_PREFIX: &[u8] = b"p2pvault/v1/peer-key-wrap/aad";

/// Length of the anonymous unlinkable recipient hint in bytes.
pub const RECIPIENT_HINT_LEN: usize = 8;

/// `FileRootKey` wrapped for a specific peer using ephemeral X25519 DH + HKDF-SHA256 +
/// `XChaCha20-Poly1305`, with `blob_hash` authenticated in AAD.
///
/// The `recipient_hint` is an anonymous 8-byte tag derived from the ephemeral DH shared secret
/// so it is unlinkable across distinct offers (and reusable in Phase 3 group envelopes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKeyEnvelope {
    pub recipient_hint: [u8; RECIPIENT_HINT_LEN],
    pub ephemeral_pubkey: [u8; 32],
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Wraps a `FileRootKey` for `recipient_dh_pubkey`, binding the AEAD tag to `blob_hash`.
pub fn wrap_file_key_for_peer(
    recipient_dh_pubkey: &[u8; 32],
    blob_hash: &[u8; 32],
    file_key: &FileRootKey,
) -> Result<WrappedKeyEnvelope, NetError> {
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret);
    let ephemeral_pub_bytes = *ephemeral_pub.as_bytes();
    let recipient_pub = X25519PublicKey::from(*recipient_dh_pubkey);

    let shared = Zeroizing::new(*ephemeral_secret.diffie_hellman(&recipient_pub).as_bytes());
    let (kek, recipient_hint) = derive_kek_and_hint(&shared, &ephemeral_pub_bytes, recipient_dh_pubkey)?;

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let aad = build_aad(blob_hash, &ephemeral_pub_bytes, &recipient_hint);
    let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: file_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| NetError::KeyUnwrapFailed)?;

    Ok(WrappedKeyEnvelope {
        recipient_hint,
        ephemeral_pubkey: ephemeral_pub_bytes,
        nonce,
        ciphertext,
    })
}

/// Unwraps a `WrappedKeyEnvelope` using the recipient's `NodeDhKey` and expected `blob_hash`.
///
/// Validates the anonymous 8-byte `recipient_hint` in constant time and verifies the
/// `XChaCha20-Poly1305` tag with `blob_hash` in AAD before returning the `FileRootKey`.
pub fn unwrap_file_key_for_peer(
    recipient_dh_key: &NodeDhKey,
    blob_hash: &[u8; 32],
    envelope: &WrappedKeyEnvelope,
) -> Result<FileRootKey, NetError> {
    if envelope.ciphertext.len() != KEY_LEN + TAG_SIZE {
        return Err(NetError::KeyUnwrapFailed);
    }

    let recipient_pub_bytes = *recipient_dh_key.public_key().as_bytes();
    let ephemeral_pub = X25519PublicKey::from(envelope.ephemeral_pubkey);
    let shared = Zeroizing::new(
        *recipient_dh_key
            .to_static_secret()
            .diffie_hellman(&ephemeral_pub)
            .as_bytes(),
    );

    let (kek, expected_hint) =
        derive_kek_and_hint(&shared, &envelope.ephemeral_pubkey, &recipient_pub_bytes)?;

    if expected_hint.ct_eq(&envelope.recipient_hint).unwrap_u8() != 1 {
        return Err(NetError::KeyUnwrapFailed);
    }

    let aad = build_aad(blob_hash, &envelope.ephemeral_pubkey, &envelope.recipient_hint);
    let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| NetError::KeyUnwrapFailed)?,
    );

    if plaintext.len() != KEY_LEN {
        return Err(NetError::KeyUnwrapFailed);
    }

    let mut key_bytes = [0u8; KEY_LEN];
    key_bytes.copy_from_slice(&plaintext);
    Ok(FileRootKey::from_bytes(key_bytes))
}

/// Checks in constant time whether a `WrappedKeyEnvelope` matches `recipient_dh_key`
/// without exposing the key material (useful for scanning Phase 3 multi-recipient envelopes).
pub fn matches_recipient_hint(
    recipient_dh_key: &NodeDhKey,
    envelope: &WrappedKeyEnvelope,
) -> Result<bool, NetError> {
    let recipient_pub_bytes = *recipient_dh_key.public_key().as_bytes();
    let ephemeral_pub = X25519PublicKey::from(envelope.ephemeral_pubkey);
    let shared = Zeroizing::new(
        *recipient_dh_key
            .to_static_secret()
            .diffie_hellman(&ephemeral_pub)
            .as_bytes(),
    );
    let (_, expected_hint) =
        derive_kek_and_hint(&shared, &envelope.ephemeral_pubkey, &recipient_pub_bytes)?;
    Ok(expected_hint.ct_eq(&envelope.recipient_hint).unwrap_u8() == 1)
}

fn derive_kek_and_hint(
    shared_secret: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
) -> Result<(Zeroizing<[u8; KEY_LEN]>, [u8; RECIPIENT_HINT_LEN]), NetError> {
    let hkdf = Hkdf::<Sha256>::new(Some(KEY_WRAP_HKDF_SALT), shared_secret);

    let mut kek_info = Vec::with_capacity(INFO_KEY_WRAP_KEK.len() + 64);
    kek_info.extend_from_slice(INFO_KEY_WRAP_KEK);
    kek_info.extend_from_slice(ephemeral_pub);
    kek_info.extend_from_slice(recipient_pub);

    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(&kek_info, kek.as_mut())
        .map_err(|_| NetError::KeyUnwrapFailed)?;

    let mut hint_info = Vec::with_capacity(INFO_RECIPIENT_HINT.len() + 32);
    hint_info.extend_from_slice(INFO_RECIPIENT_HINT);
    hint_info.extend_from_slice(ephemeral_pub);

    let mut hint = [0u8; RECIPIENT_HINT_LEN];
    hkdf.expand(&hint_info, &mut hint)
        .map_err(|_| NetError::KeyUnwrapFailed)?;

    Ok((kek, hint))
}

fn build_aad(
    blob_hash: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    recipient_hint: &[u8; RECIPIENT_HINT_LEN],
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(KEY_WRAP_AAD_PREFIX.len() + 32 + 32 + RECIPIENT_HINT_LEN);
    aad.extend_from_slice(KEY_WRAP_AAD_PREFIX);
    aad.extend_from_slice(blob_hash);
    aad.extend_from_slice(ephemeral_pub);
    aad.extend_from_slice(recipient_hint);
    aad
}
