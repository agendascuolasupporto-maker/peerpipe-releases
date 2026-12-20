use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroizing;

use crate::crypto::{NodeDhKey, KEY_LEN};
use crate::error::NetError;
use crate::vault::{NONCE_LEN, TAG_SIZE};

/// Exact wire size of every `WakeUpPush` packet sent to push relay servers (256 bytes).
pub const WAKEUP_PUSH_SIZE: usize = 256;

/// Current wire version for `WakeUpPush`.
pub const WAKEUP_PUSH_VERSION: u8 = 1;

/// Fixed plaintext size inside `WakeUpPush` (`256 - 1 - 32 - 8 - 24 - 16 = 175` bytes).
pub const WAKEUP_PLAINTEXT_SIZE: usize = 175;

/// Fixed random padding size inside `WakeUpPush` plaintext (134 bytes).
pub const WAKEUP_PADDING_SIZE: usize = 134;

/// Length of the anonymous unlinkable recipient hint in `WakeUpPush`.
pub const WAKEUP_HINT_LEN: usize = 8;

/// Header bytes authenticated as AAD: `version(1B) || ephem_pub(32B) || recipient_hint(8B)`.
const WAKEUP_HEADER_LEN: usize = 1 + 32 + WAKEUP_HINT_LEN; // 41 bytes

const WAKEUP_HKDF_SALT: &[u8] = b"p2pvault-wakeup-push-salt-v1";
const WAKEUP_INFO_KEY: &[u8] = b"p2pvault/wakeup-push/v1";
const WAKEUP_INFO_HINT: &[u8] = b"p2pvault/wakeup-push/hint/v1";
const WAKEUP_SENDER_HASH_DOMAIN: &[u8] = b"p2pvault/wakeup-push/sender-hash/v1";

/// Coarse notification category carried inside an encrypted `WakeUpPush`.
///
/// Never includes file names, file sizes, or MIME types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WakeUpKind {
    FileOffer = 1,
    GroupOffer = 2,
    GroupControl = 3,
    Ping = 4,
}

impl WakeUpKind {
    fn from_byte(b: u8) -> Result<Self, NetError> {
        match b {
            1 => Ok(Self::FileOffer),
            2 => Ok(Self::GroupOffer),
            3 => Ok(Self::GroupControl),
            4 => Ok(Self::Ping),
            _ => Err(NetError::InvalidWakeUpPacket),
        }
    }
}

/// Decrypted opaque payload extracted from a verified 256-byte `WakeUpPush`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeUpPayload {
    pub kind: WakeUpKind,
    pub sender_id_hash: [u8; 8],
    pub target_id: [u8; 16],
    pub group_epoch_or_zero: u64,
    pub timestamp_unix_s: u64,
}

/// Computes an opaque 8-byte domain-separated hash of a sender's 32-byte `node_id`.
pub fn sender_id_hash(node_id: &[u8; 32]) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(WAKEUP_SENDER_HASH_DOMAIN);
    hasher.update(node_id);
    let digest = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.as_bytes()[..8]);
    out
}

/// Builds an end-to-end encrypted, fixed-size **256-byte** `WakeUpPush` packet.
///
/// Wire layout (256 bytes exact):
/// `version(1B) || ephem_x25519_pub(32B) || recipient_hint(8B) || nonce(24B) || ciphertext+tag(191B)`
///
/// Plaintext layout (175 bytes exact):
/// `msg_kind(1B) || sender_id_hash(8B) || target_id(16B) || group_epoch_or_zero(8B BE) ||`
/// `timestamp_unix_s(8B BE) || random_padding(134B)`
pub fn build_wakeup_push(
    recipient_dh_pubkey: &[u8; 32],
    kind: WakeUpKind,
    sender_id_hash: [u8; 8],
    target_id: [u8; 16],
    group_epoch_or_zero: u64,
    timestamp_unix_s: u64,
) -> Result<[u8; WAKEUP_PUSH_SIZE], NetError> {
    let ephem_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephem_pub = *X25519PublicKey::from(&ephem_secret).as_bytes();
    let recipient_pub = X25519PublicKey::from(*recipient_dh_pubkey);
    let shared = Zeroizing::new(*ephem_secret.diffie_hellman(&recipient_pub).as_bytes());

    let (aead_key, recipient_hint) = derive_wakeup_key_and_hint(&shared, &ephem_pub)?;

    let mut plaintext = Zeroizing::new([0u8; WAKEUP_PLAINTEXT_SIZE]);
    plaintext[0] = kind as u8;
    plaintext[1..9].copy_from_slice(&sender_id_hash);
    plaintext[9..25].copy_from_slice(&target_id);
    plaintext[25..33].copy_from_slice(&group_epoch_or_zero.to_be_bytes());
    plaintext[33..41].copy_from_slice(&timestamp_unix_s.to_be_bytes());
    OsRng.fill_bytes(&mut plaintext[41..WAKEUP_PLAINTEXT_SIZE]);

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let mut aad = [0u8; WAKEUP_HEADER_LEN];
    aad[0] = WAKEUP_PUSH_VERSION;
    aad[1..33].copy_from_slice(&ephem_pub);
    aad[33..41].copy_from_slice(&recipient_hint);

    let cipher = XChaCha20Poly1305::new(aead_key.as_ref().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_ref(),
                aad: &aad,
            },
        )
        .map_err(|_| NetError::InvalidWakeUpPacket)?;

    if ciphertext.len() != WAKEUP_PLAINTEXT_SIZE + TAG_SIZE {
        return Err(NetError::InvalidWakeUpPacket);
    }

    let mut packet = [0u8; WAKEUP_PUSH_SIZE];
    packet[0..WAKEUP_HEADER_LEN].copy_from_slice(&aad);
    packet[WAKEUP_HEADER_LEN..WAKEUP_HEADER_LEN + NONCE_LEN].copy_from_slice(&nonce);
    packet[WAKEUP_HEADER_LEN + NONCE_LEN..WAKEUP_PUSH_SIZE].copy_from_slice(&ciphertext);
    Ok(packet)
}

/// Validates and decrypts an exact 256-byte `WakeUpPush` packet using `recipient_dh`.
///
/// Enforces exact 256-byte length, version 1, constant-time `recipient_hint`, and Poly1305 tag
/// authentication over `version || ephem_pub || recipient_hint` AAD.
pub fn open_wakeup_push(
    packet: &[u8],
    recipient_dh: &NodeDhKey,
) -> Result<WakeUpPayload, NetError> {
    if packet.len() != WAKEUP_PUSH_SIZE {
        return Err(NetError::InvalidWakeUpPacket);
    }
    if packet[0] != WAKEUP_PUSH_VERSION {
        return Err(NetError::InvalidWakeUpPacket);
    }

    let mut ephem_pub = [0u8; 32];
    ephem_pub.copy_from_slice(&packet[1..33]);
    let mut recipient_hint = [0u8; WAKEUP_HINT_LEN];
    recipient_hint.copy_from_slice(&packet[33..41]);
    let aad = &packet[0..WAKEUP_HEADER_LEN];
    let nonce = &packet[WAKEUP_HEADER_LEN..WAKEUP_HEADER_LEN + NONCE_LEN];
    let ciphertext = &packet[WAKEUP_HEADER_LEN + NONCE_LEN..WAKEUP_PUSH_SIZE];

    let shared = Zeroizing::new(
        *recipient_dh
            .to_static_secret()
            .diffie_hellman(&X25519PublicKey::from(ephem_pub))
            .as_bytes(),
    );
    let (aead_key, expected_hint) = derive_wakeup_key_and_hint(&shared, &ephem_pub)?;

    if expected_hint.ct_eq(&recipient_hint).unwrap_u8() != 1 {
        return Err(NetError::InvalidWakeUpPacket);
    }

    let cipher = XChaCha20Poly1305::new(aead_key.as_ref().into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| NetError::InvalidWakeUpPacket)?,
    );

    if plaintext.len() != WAKEUP_PLAINTEXT_SIZE {
        return Err(NetError::InvalidWakeUpPacket);
    }

    let kind = WakeUpKind::from_byte(plaintext[0])?;
    let mut sender_hash = [0u8; 8];
    sender_hash.copy_from_slice(&plaintext[1..9]);
    let mut target_id = [0u8; 16];
    target_id.copy_from_slice(&plaintext[9..25]);
    let mut epoch_be = [0u8; 8];
    epoch_be.copy_from_slice(&plaintext[25..33]);
    let mut ts_be = [0u8; 8];
    ts_be.copy_from_slice(&plaintext[33..41]);

    Ok(WakeUpPayload {
        kind,
        sender_id_hash: sender_hash,
        target_id,
        group_epoch_or_zero: u64::from_be_bytes(epoch_be),
        timestamp_unix_s: u64::from_be_bytes(ts_be),
    })
}

fn derive_wakeup_key_and_hint(
    shared: &[u8; 32],
    ephem_pub: &[u8; 32],
) -> Result<(Zeroizing<[u8; KEY_LEN]>, [u8; WAKEUP_HINT_LEN]), NetError> {
    let hkdf = Hkdf::<Sha256>::new(Some(WAKEUP_HKDF_SALT), shared);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(WAKEUP_INFO_KEY, key.as_mut())
        .map_err(|_| NetError::InvalidWakeUpPacket)?;

    let mut hint_info = Vec::with_capacity(WAKEUP_INFO_HINT.len() + 32);
    hint_info.extend_from_slice(WAKEUP_INFO_HINT);
    hint_info.extend_from_slice(ephem_pub);
    let mut hint = [0u8; WAKEUP_HINT_LEN];
    hkdf.expand(&hint_info, &mut hint)
        .map_err(|_| NetError::InvalidWakeUpPacket)?;

    Ok((key, hint))
}
