use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_PARALLELISM, KEY_LEN,
};
use crate::error::NetError;

/// Current binary version for `InviteTicket`.
pub const INVITE_TICKET_VERSION: u8 = 1;

/// Default lifetime for QR/link invite tickets (10 minutes).
pub const DEFAULT_INVITE_TTL_SECS: u64 = 600;

/// Strict expiration timeout for SPAKE2 pairing sessions (5 minutes).
pub const SPAKE2_EXPIRY_SECS: u64 = 300;

/// Fixed 16-byte protocol salt used for Argon2id hardening of shared SPAKE2 codes.
///
/// Rationale: in a 1-round PAKE using an out-of-band short passphrase with no pre-exchanged
/// salt, both sides must derive the identical hardened password scalar deterministically.
const SPAKE2_ARGON2_SALT_V1: &[u8; 16] = b"P2PV-SPAKE2-V1!!";

const SPAKE2_ID_INITIATOR: &[u8] = b"p2pvault/v1/spake2/initiator";
const SPAKE2_ID_RESPONDER: &[u8] = b"p2pvault/v1/spake2/responder";
const SPAKE2_HKDF_SALT: &[u8] = b"p2pvault-spake2-hkdf-salt-v1";
const SPAKE2_INFO_SESSION_KEY: &[u8] = b"p2pvault/v1/spake2/session-key";
const SPAKE2_INFO_MAC_INITIATOR: &[u8] = b"p2pvault/v1/spake2/mac-key-initiator";
const SPAKE2_INFO_MAC_RESPONDER: &[u8] = b"p2pvault/v1/spake2/mac-key-responder";
const SPAKE2_CONFIRM_DOMAIN: &[u8] = b"p2pvault/v1/spake2/confirm";

/// Invite URI scheme used for QR codes and deep links.
pub const INVITE_URI_PREFIX: &str = "p2pvault://pair#";

/// CBOR-serialized invite ticket transported exclusively in URI `#fragment` (Base64URL no-pad).
///
/// `invite_secret` is zeroized on drop and redacted in `Debug`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct InviteTicket {
    pub version: u8,
    pub node_id: [u8; 32],
    pub sign_pubkey: [u8; 32],
    pub dh_pubkey: [u8; 32],
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
    pub invite_secret: [u8; 32],
    pub group_id: Option<[u8; 32]>,
}

impl fmt::Debug for InviteTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteTicket")
            .field("version", &self.version)
            .field("node_id", &self.node_id)
            .field("direct_addrs", &self.direct_addrs)
            .field("relay_url", &self.relay_url)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("group_id", &self.group_id)
            .field("invite_secret", &"[REDACTED]")
            .finish()
    }
}

impl InviteTicket {
    /// Generates a new invite ticket with a fresh CSPRNG `invite_secret`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        node_id: [u8; 32],
        sign_pubkey: [u8; 32],
        dh_pubkey: [u8; 32],
        direct_addrs: Vec<String>,
        relay_url: Option<String>,
        now_unix_s: u64,
        ttl_secs: u64,
        group_id: Option<[u8; 32]>,
    ) -> Self {
        let mut invite_secret = [0u8; 32];
        OsRng.fill_bytes(&mut invite_secret);
        Self {
            version: INVITE_TICKET_VERSION,
            node_id,
            sign_pubkey,
            dh_pubkey,
            direct_addrs,
            relay_url,
            created_at: now_unix_s,
            expires_at: now_unix_s.saturating_add(ttl_secs),
            invite_secret,
            group_id,
        }
    }

    /// Returns `true` if `now_unix_s` is strictly past `expires_at`.
    pub fn is_expired(&self, now_unix_s: u64) -> bool {
        now_unix_s > self.expires_at
    }

    /// Encodes the ticket as CBOR + Base64URL (`URL_SAFE_NO_PAD`).
    pub fn to_base64url(&self) -> Result<String, NetError> {
        let mut cbor = Zeroizing::new(Vec::new());
        ciborium::into_writer(self, &mut *cbor)
            .map_err(|e| NetError::SerializationFailed(e.to_string()))?;
        Ok(URL_SAFE_NO_PAD.encode(cbor.as_slice()))
    }

    /// Decodes a Base64URL (`URL_SAFE_NO_PAD`) CBOR ticket and validates its version.
    pub fn from_base64url(encoded: &str) -> Result<Self, NetError> {
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded.trim())
                .map_err(|e| NetError::Base64Decode(e.to_string()))?,
        );
        let ticket: Self = ciborium::from_reader(raw.as_slice())
            .map_err(|e| NetError::DeserializationFailed(e.to_string()))?;
        if ticket.version != INVITE_TICKET_VERSION {
            return Err(NetError::UnsupportedTicketVersion(ticket.version));
        }
        Ok(ticket)
    }

    /// Encodes the ticket as a `p2pvault://pair#<base64url>` URI.
    pub fn to_uri(&self) -> Result<String, NetError> {
        let payload = self.to_base64url()?;
        Ok(format!("{INVITE_URI_PREFIX}{payload}"))
    }

    /// Encodes the ticket as an HTTPS URI placing the payload strictly inside `#fragment`.
    pub fn to_https_uri(&self, base_url: &str) -> Result<String, NetError> {
        let trimmed = base_url.trim();
        if !trimmed.starts_with("https://") {
            return Err(NetError::InvalidInviteUri(
                "https invite base URL must use https://",
            ));
        }
        if trimmed.contains('?') {
            return Err(NetError::InvalidInviteUri(
                "query strings are forbidden in invite URIs",
            ));
        }
        if trimmed.contains('#') {
            return Err(NetError::InvalidInviteUri(
                "base URL must not already contain a fragment",
            ));
        }
        let payload = self.to_base64url()?;
        Ok(format!("{trimmed}#{payload}"))
    }

    /// Parses an invite URI, strictly rejecting query strings (`?`) and missing `#fragment`.
    pub fn from_uri(uri: &str) -> Result<Self, NetError> {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            return Err(NetError::InvalidInviteUri("URI is empty"));
        }

        // Security invariant: invite payloads must never travel in query strings.
        if trimmed.contains('?') {
            return Err(NetError::InvalidInviteUri(
                "query strings are forbidden in invite URIs",
            ));
        }

        let (before_hash, fragment) = trimmed
            .split_once('#')
            .ok_or(NetError::InvalidInviteUri("missing #fragment payload"))?;

        if fragment.is_empty() || fragment.contains('#') {
            return Err(NetError::InvalidInviteUri(
                "invalid or empty #fragment payload",
            ));
        }

        let valid_scheme = before_hash == "p2pvault://pair" || before_hash.starts_with("https://");
        if !valid_scheme {
            return Err(NetError::InvalidInviteUri(
                "unsupported invite URI scheme (expected p2pvault://pair# or https://...#)",
            ));
        }

        Self::from_base64url(fragment)
    }
}

/// Role in a SPAKE2 pairing session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spake2Role {
    Initiator,
    Responder,
}

/// Builds a deterministic, length-prefixed canonical identity bundle covering the peer's
/// `node_id`, Ed25519 `sign_pubkey`, X25519 `dh_pubkey`, and sorted `direct_addrs`.
///
/// Bound inside SPAKE2 confirmation MACs so a MitM cannot substitute peer keys or addresses.
pub fn canonical_identity_bundle(
    node_id: &str,
    sign_pubkey: &[u8; 32],
    dh_pubkey: &[u8; 32],
    direct_addrs: &[String],
) -> Vec<u8> {
    const DOMAIN: &[u8] = b"p2pvault/v1/spake2/identity-bundle";
    let mut addrs: Vec<&str> = direct_addrs.iter().map(|s| s.trim()).collect();
    addrs.sort_unstable();
    addrs.dedup();

    let node_id_bytes = node_id.trim().as_bytes();
    let mut out = Vec::with_capacity(DOMAIN.len() + 4 + node_id_bytes.len() + 64 + 4 + addrs.len() * 24);
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(&(node_id_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(node_id_bytes);
    out.extend_from_slice(sign_pubkey);
    out.extend_from_slice(dh_pubkey);
    out.extend_from_slice(&(addrs.len() as u32).to_be_bytes());
    for addr in addrs {
        let ab = addr.as_bytes();
        out.extend_from_slice(&(ab.len() as u32).to_be_bytes());
        out.extend_from_slice(ab);
    }
    out
}

/// Normalizes a human-entered short pairing code before Argon2id hardening:
/// 1. Applies Unicode NFC normalization.
/// 2. Trims leading/trailing whitespace.
/// 3. Collapses internal whitespace runs into a single ASCII space (`' '`).
/// 4. Lowercases (Unicode case-fold via `to_lowercase()`).
pub fn normalize_passphrase(input: &str) -> Zeroizing<String> {
    let nfc: String = input.nfc().collect();
    let mut normalized = String::with_capacity(nfc.len());
    let mut first = true;
    for token in nfc.split_whitespace() {
        if !first {
            normalized.push(' ');
        }
        for ch in token.chars().flat_map(|c| c.to_lowercase()) {
            normalized.push(ch);
        }
        first = false;
    }
    Zeroizing::new(normalized)
}

fn harden_passphrase_argon2id(normalized: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, NetError> {
    let params = Params::new(
        DEFAULT_ARGON2_MEMORY_KIB,
        DEFAULT_ARGON2_ITERATIONS,
        DEFAULT_ARGON2_PARALLELISM,
        Some(KEY_LEN),
    )
    .map_err(|_| NetError::Spake2Failed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(normalized.as_bytes(), SPAKE2_ARGON2_SALT_V1, out.as_mut())
        .map_err(|_| NetError::Spake2Failed)?;
    Ok(out)
}

type HmacSha256 = Hmac<Sha256>;

struct DerivedMacMaterial {
    session_key: [u8; KEY_LEN],
    initiator_mac_key: [u8; KEY_LEN],
    responder_mac_key: [u8; KEY_LEN],
    transcript: Vec<u8>,
}

impl Zeroize for DerivedMacMaterial {
    fn zeroize(&mut self) {
        self.session_key.zeroize();
        self.initiator_mac_key.zeroize();
        self.responder_mac_key.zeroize();
        self.transcript.zeroize();
    }
}

impl Drop for DerivedMacMaterial {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DerivedMacMaterial {}

/// Stateful single-use SPAKE2 (`Ed25519Group`) pairing session with Argon2id hardening,
/// strict 5-minute expiry, and permanent channel invalidation on the first failed MAC check.
pub struct Spake2Session {
    role: Spake2Role,
    expires_at: u64,
    terminated: bool,
    outbound_msg: Vec<u8>,
    state: Option<Spake2<Ed25519Group>>,
    derived: Option<DerivedMacMaterial>,
}

impl fmt::Debug for Spake2Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spake2Session")
            .field("role", &self.role)
            .field("expires_at", &self.expires_at)
            .field("terminated", &self.terminated)
            .field("secret_material", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for Spake2Session {
    fn zeroize(&mut self) {
        self.terminated = true;
        self.outbound_msg.zeroize();
        self.state = None;
        if let Some(ref mut derived) = self.derived {
            derived.zeroize();
        }
        self.derived = None;
    }
}

impl Drop for Spake2Session {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Spake2Session {}

impl Spake2Session {
    /// Starts a new initiator-side SPAKE2 session valid for 5 minutes from `now_unix_s`.
    pub fn start_initiator(
        passphrase: &str,
        now_unix_s: u64,
    ) -> Result<(Self, Vec<u8>), NetError> {
        Self::start_with_role(Spake2Role::Initiator, passphrase, now_unix_s)
    }

    /// Starts a new responder-side SPAKE2 session valid for 5 minutes from `now_unix_s`.
    pub fn start_responder(
        passphrase: &str,
        now_unix_s: u64,
    ) -> Result<(Self, Vec<u8>), NetError> {
        Self::start_with_role(Spake2Role::Responder, passphrase, now_unix_s)
    }

    fn start_with_role(
        role: Spake2Role,
        passphrase: &str,
        now_unix_s: u64,
    ) -> Result<(Self, Vec<u8>), NetError> {
        let normalized = normalize_passphrase(passphrase);
        let hardened = harden_passphrase_argon2id(&normalized)?;
        let pw = Password::new(hardened.as_ref());
        let id_a = Identity::new(SPAKE2_ID_INITIATOR);
        let id_b = Identity::new(SPAKE2_ID_RESPONDER);

        let (state, outbound_msg) = match role {
            Spake2Role::Initiator => Spake2::<Ed25519Group>::start_a(&pw, &id_a, &id_b),
            Spake2Role::Responder => Spake2::<Ed25519Group>::start_b(&pw, &id_a, &id_b),
        };

        let session = Self {
            role,
            expires_at: now_unix_s.saturating_add(SPAKE2_EXPIRY_SECS),
            terminated: false,
            outbound_msg: outbound_msg.clone(),
            state: Some(state),
            derived: None,
        };
        Ok((session, outbound_msg))
    }

    /// Returns `true` if this session has been permanently terminated (failure, expiry, or completion).
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    /// Returns the Unix expiration timestamp (`start + 300s`).
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Completes the SPAKE2 key exchange with `peer_msg`, derives session and confirmation MAC keys,
    /// and returns this side's 32-byte `HMAC-SHA256` confirmation MAC (without identity bundle).
    pub fn finish_exchange(
        &mut self,
        peer_msg: &[u8],
        now_unix_s: u64,
    ) -> Result<[u8; 32], NetError> {
        self.finish_exchange_with_identity(peer_msg, &[], now_unix_s)
    }

    /// Completes the SPAKE2 key exchange with `peer_msg`, derives session and confirmation MAC keys,
    /// and returns this side's 32-byte `HMAC-SHA256` confirmation MAC authenticating both the
    /// SPAKE2 transcript, this side's role label, and `own_identity_bundle`.
    pub fn finish_exchange_with_identity(
        &mut self,
        peer_msg: &[u8],
        own_identity_bundle: &[u8],
        now_unix_s: u64,
    ) -> Result<[u8; 32], NetError> {
        self.check_active(now_unix_s)?;

        let state = self
            .state
            .take()
            .ok_or(NetError::InvalidSessionState("exchange already completed"))?;

        let raw_shared = match state.finish(peer_msg) {
            Ok(key) => Zeroizing::new(key),
            Err(_) => {
                self.terminate_and_zeroize();
                return Err(NetError::Spake2Failed);
            }
        };

        let hkdf = Hkdf::<Sha256>::new(Some(SPAKE2_HKDF_SALT), raw_shared.as_slice());
        let mut session_key = Zeroizing::new([0u8; KEY_LEN]);
        let mut initiator_mac_key = Zeroizing::new([0u8; KEY_LEN]);
        let mut responder_mac_key = Zeroizing::new([0u8; KEY_LEN]);

        if hkdf
            .expand(SPAKE2_INFO_SESSION_KEY, session_key.as_mut())
            .is_err()
            || hkdf
                .expand(SPAKE2_INFO_MAC_INITIATOR, initiator_mac_key.as_mut())
                .is_err()
            || hkdf
                .expand(SPAKE2_INFO_MAC_RESPONDER, responder_mac_key.as_mut())
                .is_err()
        {
            self.terminate_and_zeroize();
            return Err(NetError::Spake2Failed);
        }

        // Canonical transcript binds both outbound messages in initiator || responder order.
        let mut transcript = Vec::with_capacity(self.outbound_msg.len() + peer_msg.len() + 8);
        match self.role {
            Spake2Role::Initiator => {
                transcript.extend_from_slice(&(self.outbound_msg.len() as u32).to_be_bytes());
                transcript.extend_from_slice(&self.outbound_msg);
                transcript.extend_from_slice(&(peer_msg.len() as u32).to_be_bytes());
                transcript.extend_from_slice(peer_msg);
            }
            Spake2Role::Responder => {
                transcript.extend_from_slice(&(peer_msg.len() as u32).to_be_bytes());
                transcript.extend_from_slice(peer_msg);
                transcript.extend_from_slice(&(self.outbound_msg.len() as u32).to_be_bytes());
                transcript.extend_from_slice(&self.outbound_msg);
            }
        }

        let own_mac_key = match self.role {
            Spake2Role::Initiator => &initiator_mac_key,
            Spake2Role::Responder => &responder_mac_key,
        };
        let own_mac = compute_confirm_mac(own_mac_key, self.role, &transcript, own_identity_bundle)?;

        self.derived = Some(DerivedMacMaterial {
            session_key: *session_key,
            initiator_mac_key: *initiator_mac_key,
            responder_mac_key: *responder_mac_key,
            transcript,
        });

        Ok(own_mac)
    }

    /// Verifies the peer's confirmation MAC in constant time (without identity bundle).
    pub fn verify_peer_mac(
        &mut self,
        peer_mac: &[u8; 32],
        now_unix_s: u64,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, NetError> {
        self.verify_peer_mac_with_identity(peer_mac, &[], now_unix_s)
    }

    /// Verifies the peer's confirmation MAC in constant time, authenticating the peer's role label,
    /// the SPAKE2 transcript, and `peer_identity_bundle`.
    ///
    /// On the **first** failure, this session is permanently terminated and all derived key
    /// material is zeroized immediately; every subsequent call returns `SessionTerminated`.
    /// On success, the session is closed as single-use and the 32-byte session key is returned.
    pub fn verify_peer_mac_with_identity(
        &mut self,
        peer_mac: &[u8; 32],
        peer_identity_bundle: &[u8],
        now_unix_s: u64,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, NetError> {
        self.check_active(now_unix_s)?;

        let (expected_mac, session_key) = {
            let derived = self
                .derived
                .as_ref()
                .ok_or(NetError::InvalidSessionState("exchange not yet completed"))?;
            let (peer_role, peer_mac_key) = match self.role {
                Spake2Role::Initiator => (Spake2Role::Responder, &derived.responder_mac_key),
                Spake2Role::Responder => (Spake2Role::Initiator, &derived.initiator_mac_key),
            };
            let mac = compute_confirm_mac(
                peer_mac_key,
                peer_role,
                &derived.transcript,
                peer_identity_bundle,
            )?;
            (mac, Zeroizing::new(derived.session_key))
        };

        let ok = expected_mac.ct_eq(peer_mac).unwrap_u8() == 1;
        // Always terminate + zeroize on completion OR first failure (single-use channel).
        self.terminate_and_zeroize();

        if !ok {
            return Err(NetError::InvalidConfirmationMac);
        }

        Ok(session_key)
    }

    fn check_active(&mut self, now_unix_s: u64) -> Result<(), NetError> {
        if self.terminated {
            return Err(NetError::SessionTerminated);
        }
        if now_unix_s > self.expires_at {
            self.terminate_and_zeroize();
            return Err(NetError::SessionExpired);
        }
        Ok(())
    }

    fn terminate_and_zeroize(&mut self) {
        self.zeroize();
    }
}

fn compute_confirm_mac(
    key: &[u8; KEY_LEN],
    role: Spake2Role,
    transcript: &[u8],
    identity_bundle: &[u8],
) -> Result<[u8; 32], NetError> {
    let role_tag: &[u8] = match role {
        Spake2Role::Initiator => b"initiator",
        Spake2Role::Responder => b"responder",
    };
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).map_err(|_| NetError::Spake2Failed)?;
    mac.update(SPAKE2_CONFIRM_DOMAIN);
    mac.update(role_tag);
    mac.update(&(transcript.len() as u32).to_be_bytes());
    mac.update(transcript);
    mac.update(&(identity_bundle.len() as u32).to_be_bytes());
    mac.update(identity_bundle);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    Ok(out)
}
