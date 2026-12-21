use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{FileRootKey, NodeDhKey, NodeSignKey, SymmetricKey, KEY_LEN};
use crate::error::{CryptoError, NetError};
use crate::net::envelope::{EncryptedFileMeta, ReplayGuard, DEFAULT_REPLAY_WINDOW_SECS};
use crate::net::key_wrap::{
    matches_recipient_hint, unwrap_file_key_for_peer, wrap_file_key_for_peer, WrappedKeyEnvelope,
};
use crate::vault::{FILE_ID_LEN, NONCE_LEN, TAG_SIZE};

/// Magic prefix for encrypted local group store files.
pub const GROUP_STORE_MAGIC: &[u8; 4] = b"P2VG";

/// Current version for encrypted local group store files.
pub const GROUP_STORE_VERSION: u8 = 1;

/// Current version for encrypted group gossip envelopes.
pub const GROUP_ENVELOPE_VERSION: u8 = 1;

/// Current version for signed group control messages.
pub const GROUP_CONTROL_VERSION: u8 = 1;

const GROUP_STORE_HEADER_LEN: usize = 8;
const GOSSIP_TOPIC_DOMAIN: &[u8] = b"p2pvault/gossip-topic/v1";
const GROUP_TOPIC_BIND_DOMAIN: &[u8] = b"p2pvault/v1/group-topic-key-bind";
const GROUP_GOSSIP_AAD_DOMAIN: &[u8] = b"p2pvault/v1/group-gossip-aad";
const GROUP_GOSSIP_SIGN_DOMAIN: &[u8] = b"p2pvault/v1/group-gossip-sign";
const GROUP_CONTROL_SIGN_DOMAIN: &[u8] = b"p2pvault/v1/group-control-sign";

/// Secret 256-bit group topic encryption key rotated on every membership change.
///
/// Always zeroized on drop and redacted in `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GroupTopicKey([u8; KEY_LEN]);

impl GroupTopicKey {
    /// Generates a new random 256-bit `GroupTopicKey` from `OsRng`.
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Reconstructs a `GroupTopicKey` from raw 32 bytes.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns a reference to the raw 32-byte key.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Deterministically derives the `iroh-gossip` `TopicId` bytes from `group_id`, `epoch`,
    /// and this `GroupTopicKey` using domain separation `p2pvault/gossip-topic/v1`.
    ///
    /// Including `topic_key` ensures removed members who lack the rotated key cannot derive
    /// or locate the new epoch's gossip topic.
    pub fn derive_topic_id(&self, group_id: &[u8; 32], epoch: u64) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(GOSSIP_TOPIC_DOMAIN);
        hasher.update(group_id);
        hasher.update(&epoch.to_be_bytes());
        hasher.update(&self.0);
        *hasher.finalize().as_bytes()
    }
}

impl fmt::Debug for GroupTopicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GroupTopicKey([REDACTED])")
    }
}

/// Role assigned to a member inside a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupRole {
    Admin,
    Member,
}

/// Local group member record (stored encrypted in `GroupStore`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMember {
    pub node_id: [u8; 32],
    pub sign_pubkey: [u8; 32],
    pub dh_pubkey: [u8; 32],
    pub label: String,
    pub role: GroupRole,
}

impl fmt::Debug for GroupMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Omit user-assigned `label` from Debug logs.
        f.debug_struct("GroupMember")
            .field("node_id", &self.node_id)
            .field("role", &self.role)
            .finish()
    }
}

/// Wire-safe member descriptor without local labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberPublic {
    pub node_id: [u8; 32],
    pub sign_pubkey: [u8; 32],
    pub dh_pubkey: [u8; 32],
    pub role: GroupRole,
}

impl From<&GroupMember> for GroupMemberPublic {
    fn from(m: &GroupMember) -> Self {
        Self {
            node_id: m.node_id,
            sign_pubkey: m.sign_pubkey,
            dh_pubkey: m.dh_pubkey,
            role: m.role,
        }
    }
}

/// Full persisted state of a single P2PVault group.
///
/// The group `name` is only stored encrypted inside `GroupStore` and never transmitted over
/// gossip or `WakeUpPush`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupState {
    pub group_id: [u8; 32],
    pub name: String,
    pub epoch: u64,
    pub topic_key: GroupTopicKey,
    pub members: Vec<GroupMember>,
    pub admin_pubkey: [u8; 32],
}

impl fmt::Debug for GroupState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Omit plaintext `name` and secret `topic_key`.
        f.debug_struct("GroupState")
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("topic_key", &self.topic_key)
            .field("members_count", &self.members.len())
            .finish()
    }
}

impl GroupState {
    /// Derives the `iroh-gossip` 32-byte topic ID for the current group epoch and key.
    pub fn current_topic_id(&self) -> [u8; 32] {
        self.topic_key.derive_topic_id(&self.group_id, self.epoch)
    }

    /// Returns `true` if `node_id` is currently a member of this group.
    pub fn is_member(&self, node_id: &[u8; 32]) -> bool {
        self.members.iter().any(|m| &m.node_id == node_id)
    }

    /// Finds a member by their Ed25519 `sign_pubkey`.
    pub fn member_by_sign_pubkey(&self, sign_pubkey: &[u8; 32]) -> Option<&GroupMember> {
        self.members.iter().find(|m| &m.sign_pubkey == sign_pubkey)
    }
}

#[derive(Serialize, Deserialize, Default)]
struct GroupStorePayload {
    groups: BTreeMap<[u8; 32], GroupState>,
}

/// Encrypted local store for group definitions and current epoch topic keys (`P2VG` v1).
pub struct GroupStore {
    path: PathBuf,
    groups: BTreeMap<[u8; 32], GroupState>,
}

impl GroupStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            groups: BTreeMap::new(),
        }
    }

    pub fn load(path: impl Into<PathBuf>, db_key: &SymmetricKey) -> Result<Self, NetError> {
        let path = path.into();
        let raw = fs::read(&path)?;
        if raw.len() < GROUP_STORE_HEADER_LEN + NONCE_LEN + TAG_SIZE {
            return Err(NetError::GroupStoreCorrupted(
                "file shorter than minimum envelope",
            ));
        }
        let header = &raw[0..GROUP_STORE_HEADER_LEN];
        if &header[0..4] != GROUP_STORE_MAGIC {
            return Err(NetError::GroupStoreCorrupted("invalid group store magic"));
        }
        if header[4] != GROUP_STORE_VERSION {
            return Err(NetError::GroupStoreCorrupted(
                "unsupported group store version",
            ));
        }
        if header[5..8].iter().any(|&b| b != 0) {
            return Err(NetError::GroupStoreCorrupted(
                "non-zero reserved header bytes",
            ));
        }

        let nonce = &raw[GROUP_STORE_HEADER_LEN..GROUP_STORE_HEADER_LEN + NONCE_LEN];
        let ciphertext = &raw[GROUP_STORE_HEADER_LEN + NONCE_LEN..];

        let cipher = XChaCha20Poly1305::new(db_key.as_bytes().into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: header,
                    },
                )
                .map_err(|_| CryptoError::DecryptionFailed)?,
        );

        let payload: GroupStorePayload = ciborium::from_reader(plaintext.as_slice())
            .map_err(|e| NetError::DeserializationFailed(e.to_string()))?;
        Ok(Self {
            path,
            groups: payload.groups,
        })
    }

    pub fn open_or_create(
        path: impl Into<PathBuf>,
        db_key: &SymmetricKey,
    ) -> Result<Self, NetError> {
        let path = path.into();
        if path.exists() {
            Self::load(path, db_key)
        } else {
            let store = Self::new(path);
            store.save(db_key)?;
            Ok(store)
        }
    }

    pub fn save(&self, db_key: &SymmetricKey) -> Result<(), NetError> {
        let payload = GroupStorePayload {
            groups: self.groups.clone(),
        };
        let mut plaintext = Zeroizing::new(Vec::new());
        ciborium::into_writer(&payload, &mut *plaintext)
            .map_err(|e| NetError::SerializationFailed(e.to_string()))?;

        let mut header = [0u8; GROUP_STORE_HEADER_LEN];
        header[0..4].copy_from_slice(GROUP_STORE_MAGIC);
        header[4] = GROUP_STORE_VERSION;

        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let cipher = XChaCha20Poly1305::new(db_key.as_bytes().into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &header,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let tmp_path = parent.join(format!(".p2pvault-groups-{}.tmp", uuid::Uuid::new_v4()));
        let write_result = (|| -> Result<(), NetError> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&header)?;
            file.write_all(&nonce)?;
            file.write_all(&ciphertext)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();

        match write_result {
            Ok(()) => {
                if let Err(err) = fs::rename(&tmp_path, &self.path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(NetError::Io(err));
                }
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(err)
            }
        }
    }

    pub fn upsert(&mut self, state: GroupState) {
        self.groups.insert(state.group_id, state);
    }

    pub fn get(&self, group_id: &[u8; 32]) -> Option<&GroupState> {
        self.groups.get(group_id)
    }

    pub fn remove(&mut self, group_id: &[u8; 32]) -> Option<GroupState> {
        self.groups.remove(group_id)
    }

    pub fn list_all(&self) -> Vec<&GroupState> {
        self.groups.values().collect()
    }

    pub fn len(&self) -> usize {
        self.groups.len()
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }
}

/// Admin-signed group membership control operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupControlAction {
    CreateGroup {
        group_id: [u8; 32],
        epoch: u64,
        admin_pubkey: [u8; 32],
        members: Vec<GroupMemberPublic>,
        wrapped_topic_keys: Vec<WrappedKeyEnvelope>,
    },
    AddMember {
        group_id: [u8; 32],
        new_epoch: u64,
        added_member: GroupMemberPublic,
        members: Vec<GroupMemberPublic>,
        wrapped_topic_keys: Vec<WrappedKeyEnvelope>,
    },
    RemoveMember {
        group_id: [u8; 32],
        new_epoch: u64,
        removed_node_id: [u8; 32],
        members: Vec<GroupMemberPublic>,
        wrapped_topic_keys: Vec<WrappedKeyEnvelope>,
    },
}

#[derive(Serialize)]
struct GroupControlSignBody<'a> {
    version: u8,
    admin_sign_pubkey: &'a [u8; 32],
    msg_nonce: &'a [u8; 16],
    timestamp_unix_s: u64,
    action: &'a GroupControlAction,
}

/// Ed25519-signed group control message authored strictly by the group's admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGroupControl {
    pub version: u8,
    pub admin_sign_pubkey: [u8; 32],
    pub msg_nonce: [u8; 16],
    pub timestamp_unix_s: u64,
    pub action: GroupControlAction,
    #[serde(with = "crate::net::envelope::serde_sig64")]
    pub signature: [u8; 64],
}

impl SignedGroupControl {
    pub fn sign(
        admin_sign_key: &NodeSignKey,
        action: GroupControlAction,
        timestamp_unix_s: u64,
    ) -> Result<Self, NetError> {
        let mut msg_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut msg_nonce);
        let admin_sign_pubkey = admin_sign_key.public_key().to_bytes();
        let signing_input = build_control_signing_input(
            GROUP_CONTROL_VERSION,
            &admin_sign_pubkey,
            &msg_nonce,
            timestamp_unix_s,
            &action,
        )?;
        let signature = admin_sign_key.to_signing_key().sign(&signing_input).to_bytes();
        Ok(Self {
            version: GROUP_CONTROL_VERSION,
            admin_sign_pubkey,
            msg_nonce,
            timestamp_unix_s,
            action,
            signature,
        })
    }

    pub fn verify_signature(&self) -> Result<(), NetError> {
        if self.version != GROUP_CONTROL_VERSION {
            return Err(NetError::UnsupportedEnvelopeVersion(self.version));
        }
        let vk = VerifyingKey::from_bytes(&self.admin_sign_pubkey)
            .map_err(|_| NetError::InvalidSignature)?;
        let sig = Signature::from_bytes(&self.signature);
        let input = build_control_signing_input(
            self.version,
            &self.admin_sign_pubkey,
            &self.msg_nonce,
            self.timestamp_unix_s,
            &self.action,
        )?;
        vk.verify_strict(&input, &sig)
            .map_err(|_| NetError::InvalidSignature)
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, NetError> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out)
            .map_err(|e| NetError::SerializationFailed(e.to_string()))?;
        Ok(out)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, NetError> {
        ciborium::from_reader(bytes)
            .map_err(|e| NetError::DeserializationFailed(e.to_string()))
    }
}

fn build_control_signing_input(
    version: u8,
    admin_sign_pubkey: &[u8; 32],
    msg_nonce: &[u8; 16],
    timestamp_unix_s: u64,
    action: &GroupControlAction,
) -> Result<Vec<u8>, NetError> {
    let mut out = Vec::with_capacity(GROUP_CONTROL_SIGN_DOMAIN.len() + 128);
    out.extend_from_slice(GROUP_CONTROL_SIGN_DOMAIN);
    let body = GroupControlSignBody {
        version,
        admin_sign_pubkey,
        msg_nonce,
        timestamp_unix_s,
        action,
    };
    ciborium::into_writer(&body, &mut out)
        .map_err(|e| NetError::SerializationFailed(e.to_string()))?;
    Ok(out)
}

fn group_topic_bind_hash(group_id: &[u8; 32], epoch: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(GROUP_TOPIC_BIND_DOMAIN);
    hasher.update(group_id);
    hasher.update(&epoch.to_be_bytes());
    *hasher.finalize().as_bytes()
}

fn wrap_topic_key_for_members(
    group_id: &[u8; 32],
    epoch: u64,
    topic_key: &GroupTopicKey,
    members: &[GroupMember],
) -> Result<Vec<WrappedKeyEnvelope>, NetError> {
    let bind_hash = group_topic_bind_hash(group_id, epoch);
    let tmp_key = FileRootKey::from_bytes(*topic_key.as_bytes());
    let mut wrapped = Vec::with_capacity(members.len());
    for member in members {
        wrapped.push(wrap_file_key_for_peer(&member.dh_pubkey, &bind_hash, &tmp_key)?);
    }
    Ok(wrapped)
}

fn unwrap_topic_key_for_self(
    group_id: &[u8; 32],
    epoch: u64,
    wrapped_keys: &[WrappedKeyEnvelope],
    self_dh: &NodeDhKey,
) -> Result<GroupTopicKey, NetError> {
    let bind_hash = group_topic_bind_hash(group_id, epoch);
    for env in wrapped_keys {
        if matches_recipient_hint(self_dh, env)? {
            let key = unwrap_file_key_for_peer(self_dh, &bind_hash, env)?;
            return Ok(GroupTopicKey::from_bytes(*key.as_bytes()));
        }
    }
    Err(NetError::KeyUnwrapFailed)
}

/// Creates a new epoch-1 group owned by `admin_sign_key` and produces the signed `CreateGroup`
/// control message containing the `GroupTopicKey` wrapped for every initial member.
pub fn create_group(
    admin_sign_key: &NodeSignKey,
    admin_member: GroupMember,
    name: impl Into<String>,
    initial_members: Vec<GroupMember>,
    now_unix_s: u64,
) -> Result<(GroupState, SignedGroupControl), NetError> {
    let mut group_id = [0u8; 32];
    OsRng.fill_bytes(&mut group_id);
    let epoch = 1u64;
    let topic_key = GroupTopicKey::generate();
    let admin_pubkey = admin_sign_key.public_key().to_bytes();

    let mut members = vec![GroupMember {
        role: GroupRole::Admin,
        ..admin_member
    }];
    for m in initial_members {
        if !members.iter().any(|existing| existing.node_id == m.node_id) {
            members.push(m);
        }
    }

    let wrapped_topic_keys = wrap_topic_key_for_members(&group_id, epoch, &topic_key, &members)?;
    let public_members: Vec<GroupMemberPublic> = members.iter().map(Into::into).collect();

    let control = SignedGroupControl::sign(
        admin_sign_key,
        GroupControlAction::CreateGroup {
            group_id,
            epoch,
            admin_pubkey,
            members: public_members,
            wrapped_topic_keys,
        },
        now_unix_s,
    )?;

    let state = GroupState {
        group_id,
        name: name.into(),
        epoch,
        topic_key,
        members,
        admin_pubkey,
    };
    Ok((state, control))
}

/// Admin-only operation adding a member, incrementing `epoch`, and rotating `GroupTopicKey`.
pub fn add_member_and_rotate(
    state: &mut GroupState,
    admin_sign_key: &NodeSignKey,
    new_member: GroupMember,
    now_unix_s: u64,
) -> Result<SignedGroupControl, NetError> {
    if admin_sign_key.public_key().to_bytes() != state.admin_pubkey {
        return Err(NetError::NotGroupAdmin);
    }

    let new_epoch = state
        .epoch
        .checked_add(1)
        .ok_or(NetError::InvalidGroupEpoch)?;
    let new_topic_key = GroupTopicKey::generate();

    let added_public = GroupMemberPublic::from(&new_member);
    if !state.is_member(&new_member.node_id) {
        state.members.push(new_member);
    }

    let wrapped_topic_keys =
        wrap_topic_key_for_members(&state.group_id, new_epoch, &new_topic_key, &state.members)?;
    let public_members: Vec<GroupMemberPublic> = state.members.iter().map(Into::into).collect();

    let control = SignedGroupControl::sign(
        admin_sign_key,
        GroupControlAction::AddMember {
            group_id: state.group_id,
            new_epoch,
            added_member: added_public,
            members: public_members,
            wrapped_topic_keys,
        },
        now_unix_s,
    )?;

    state.epoch = new_epoch;
    state.topic_key = new_topic_key;
    Ok(control)
}

/// Admin-only operation removing a member, incrementing `epoch`, and **mandatorily rotating**
/// `GroupTopicKey` so the removed member cannot decrypt future offers or derive the new topic.
pub fn remove_member_and_rotate(
    state: &mut GroupState,
    admin_sign_key: &NodeSignKey,
    removed_node_id: &[u8; 32],
    now_unix_s: u64,
) -> Result<SignedGroupControl, NetError> {
    if admin_sign_key.public_key().to_bytes() != state.admin_pubkey {
        return Err(NetError::NotGroupAdmin);
    }

    let orig_len = state.members.len();
    let remaining: Vec<GroupMember> = state
        .members
        .iter()
        .filter(|m| &m.node_id != removed_node_id)
        .cloned()
        .collect();
    if remaining.len() == orig_len {
        return Err(NetError::ContactNotFound);
    }

    let new_epoch = state
        .epoch
        .checked_add(1)
        .ok_or(NetError::InvalidGroupEpoch)?;
    let new_topic_key = GroupTopicKey::generate();
    let wrapped_topic_keys =
        wrap_topic_key_for_members(&state.group_id, new_epoch, &new_topic_key, &remaining)?;
    let public_members: Vec<GroupMemberPublic> = remaining.iter().map(Into::into).collect();

    let control = SignedGroupControl::sign(
        admin_sign_key,
        GroupControlAction::RemoveMember {
            group_id: state.group_id,
            new_epoch,
            removed_node_id: *removed_node_id,
            members: public_members,
            wrapped_topic_keys,
        },
        now_unix_s,
    )?;

    state.members = remaining;
    state.epoch = new_epoch;
    state.topic_key = new_topic_key;
    Ok(control)
}

/// Verifies an admin-signed `SignedGroupControl` and updates `state` with the rotated
/// `GroupTopicKey`. Fails if signature is invalid, sender is not admin, epoch did not advance,
/// or this device was removed (cannot unwrap the new `GroupTopicKey`).
pub fn apply_signed_group_control(
    state: &mut GroupState,
    control: &SignedGroupControl,
    self_dh: &NodeDhKey,
) -> Result<(), NetError> {
    if control.admin_sign_pubkey != state.admin_pubkey {
        return Err(NetError::NotGroupAdmin);
    }
    control.verify_signature()?;

    let (group_id, new_epoch, public_members, wrapped_keys) = match &control.action {
        GroupControlAction::CreateGroup {
            group_id,
            epoch,
            members,
            wrapped_topic_keys,
            ..
        } => (group_id, *epoch, members, wrapped_topic_keys),
        GroupControlAction::AddMember {
            group_id,
            new_epoch,
            members,
            wrapped_topic_keys,
            ..
        } => (group_id, *new_epoch, members, wrapped_topic_keys),
        GroupControlAction::RemoveMember {
            group_id,
            new_epoch,
            members,
            wrapped_topic_keys,
            ..
        } => (group_id, *new_epoch, members, wrapped_topic_keys),
    };

    if group_id != &state.group_id {
        return Err(NetError::GroupNotFound);
    }
    if new_epoch <= state.epoch {
        return Err(NetError::InvalidGroupEpoch);
    }

    let new_topic_key = unwrap_topic_key_for_self(group_id, new_epoch, wrapped_keys, self_dh)?;

    // Preserve local labels for existing members.
    let updated_members = public_members
        .iter()
        .map(|pm| {
            let label = state
                .members
                .iter()
                .find(|existing| existing.node_id == pm.node_id)
                .map(|existing| existing.label.clone())
                .unwrap_or_default();
            GroupMember {
                node_id: pm.node_id,
                sign_pubkey: pm.sign_pubkey,
                dh_pubkey: pm.dh_pubkey,
                label,
                role: pm.role,
            }
        })
        .collect();

    state.epoch = new_epoch;
    state.topic_key = new_topic_key;
    state.members = updated_members;
    Ok(())
}

/// Reachability descriptor for a seeder holding an encrypted `.vaultblob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeederInfo {
    pub node_id: [u8; 32],
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
}

/// Group file offer encrypted inside `GroupGossipEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupFileOfferPayload {
    pub group_id: [u8; 32],
    pub epoch: u64,
    pub file_id: [u8; FILE_ID_LEN],
    pub iroh_blob_hash: [u8; 32],
    pub vaultblob_blake3: [u8; 32],
    pub blob_size: u64,
    pub plaintext_size: u64,
    pub encrypted_meta: EncryptedFileMeta,
    pub sender_node_id: [u8; 32],
    pub seeders: Vec<SeederInfo>,
    pub wrapped_keys: Vec<WrappedKeyEnvelope>,
}

/// Seeder availability announcement broadcast when a member finishes downloading and enters `Seeding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSeederAnnounce {
    pub group_id: [u8; 32],
    pub epoch: u64,
    pub file_id: [u8; FILE_ID_LEN],
    pub vaultblob_blake3: [u8; 32],
    pub seeder: SeederInfo,
}

/// Payload carried inside an authenticated, topic-encrypted `GroupGossipEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupGossipPayload {
    Offer(Box<GroupFileOfferPayload>),
    SeederAnnounce(GroupSeederAnnounce),
}

#[derive(Serialize, Deserialize)]
struct SignedGroupInner {
    sender_sign_pubkey: [u8; 32],
    msg_nonce: [u8; 16],
    timestamp_unix_s: u64,
    payload: GroupGossipPayload,
    #[serde(with = "crate::net::envelope::serde_sig64")]
    signature: [u8; 64],
}

#[derive(Serialize)]
struct GroupInnerSignBody<'a> {
    group_id: &'a [u8; 32],
    epoch: u64,
    sender_sign_pubkey: &'a [u8; 32],
    msg_nonce: &'a [u8; 16],
    timestamp_unix_s: u64,
    payload: &'a GroupGossipPayload,
}

/// Outer encrypted envelope broadcast over `iroh-gossip` (protected with `GroupTopicKey`).
///
/// Non-members and removed members cannot decrypt the inner payload or sender identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupGossipEnvelope {
    pub version: u8,
    pub group_id: [u8; 32],
    pub epoch: u64,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl GroupGossipEnvelope {
    pub fn to_cbor(&self) -> Result<Vec<u8>, NetError> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out)
            .map_err(|e| NetError::SerializationFailed(e.to_string()))?;
        Ok(out)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, NetError> {
        ciborium::from_reader(bytes)
            .map_err(|e| NetError::DeserializationFailed(e.to_string()))
    }
}

fn build_gossip_aad(
    version: u8,
    group_id: &[u8; 32],
    epoch: u64,
    nonce: &[u8; NONCE_LEN],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(GROUP_GOSSIP_AAD_DOMAIN.len() + 1 + 32 + 8 + NONCE_LEN);
    aad.extend_from_slice(GROUP_GOSSIP_AAD_DOMAIN);
    aad.push(version);
    aad.extend_from_slice(group_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(nonce);
    aad
}

fn build_gossip_sign_input(
    group_id: &[u8; 32],
    epoch: u64,
    sender_sign_pubkey: &[u8; 32],
    msg_nonce: &[u8; 16],
    timestamp_unix_s: u64,
    payload: &GroupGossipPayload,
) -> Result<Vec<u8>, NetError> {
    let mut out = Vec::with_capacity(GROUP_GOSSIP_SIGN_DOMAIN.len() + 128);
    out.extend_from_slice(GROUP_GOSSIP_SIGN_DOMAIN);
    let body = GroupInnerSignBody {
        group_id,
        epoch,
        sender_sign_pubkey,
        msg_nonce,
        timestamp_unix_s,
        payload,
    };
    ciborium::into_writer(&body, &mut out)
        .map_err(|e| NetError::SerializationFailed(e.to_string()))?;
    Ok(out)
}

/// Signs and encrypts a `GroupGossipPayload` under `group.topic_key` for `group.epoch`.
pub fn seal_group_gossip(
    group: &GroupState,
    sender_sign_key: &NodeSignKey,
    payload: GroupGossipPayload,
    timestamp_unix_s: u64,
) -> Result<GroupGossipEnvelope, NetError> {
    let mut msg_nonce = [0u8; 16];
    OsRng.fill_bytes(&mut msg_nonce);
    let sender_sign_pubkey = sender_sign_key.public_key().to_bytes();

    let sign_input = build_gossip_sign_input(
        &group.group_id,
        group.epoch,
        &sender_sign_pubkey,
        &msg_nonce,
        timestamp_unix_s,
        &payload,
    )?;
    let signature = sender_sign_key.to_signing_key().sign(&sign_input).to_bytes();

    let inner = SignedGroupInner {
        sender_sign_pubkey,
        msg_nonce,
        timestamp_unix_s,
        payload,
        signature,
    };

    let mut plaintext = Zeroizing::new(Vec::new());
    ciborium::into_writer(&inner, &mut *plaintext)
        .map_err(|e| NetError::SerializationFailed(e.to_string()))?;

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let aad = build_gossip_aad(GROUP_ENVELOPE_VERSION, &group.group_id, group.epoch, &nonce);

    let cipher = XChaCha20Poly1305::new(group.topic_key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(GroupGossipEnvelope {
        version: GROUP_ENVELOPE_VERSION,
        group_id: group.group_id,
        epoch: group.epoch,
        nonce,
        ciphertext,
    })
}

/// Decrypts, authenticates, verifies member signature, and enforces anti-replay on a
/// `GroupGossipEnvelope`. Returns `(payload, sender_sign_pubkey)`.
pub fn open_group_gossip(
    envelope: &GroupGossipEnvelope,
    group: &GroupState,
    replay_guard: &mut ReplayGuard,
    now_unix_s: u64,
) -> Result<(GroupGossipPayload, [u8; 32]), NetError> {
    if envelope.version != GROUP_ENVELOPE_VERSION {
        return Err(NetError::UnsupportedEnvelopeVersion(envelope.version));
    }
    if envelope.group_id != group.group_id {
        return Err(NetError::GroupNotFound);
    }
    if envelope.epoch != group.epoch {
        return Err(NetError::InvalidGroupEpoch);
    }

    let aad = build_gossip_aad(
        envelope.version,
        &envelope.group_id,
        envelope.epoch,
        &envelope.nonce,
    );
    let cipher = XChaCha20Poly1305::new(group.topic_key.as_bytes().into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    let inner: SignedGroupInner = ciborium::from_reader(plaintext.as_slice())
        .map_err(|e| NetError::DeserializationFailed(e.to_string()))?;

    // Check timestamp window before touching replay state.
    if now_unix_s.abs_diff(inner.timestamp_unix_s) > DEFAULT_REPLAY_WINDOW_SECS {
        return Err(NetError::TimestampOutOfWindow);
    }

    // Verify sender is a current member of this group.
    if group
        .member_by_sign_pubkey(&inner.sender_sign_pubkey)
        .is_none()
    {
        return Err(NetError::UnexpectedSender);
    }

    // Verify Ed25519 signature FIRST before recording replay nonce.
    let vk = VerifyingKey::from_bytes(&inner.sender_sign_pubkey)
        .map_err(|_| NetError::InvalidSignature)?;
    let sig = Signature::from_bytes(&inner.signature);
    let sign_input = build_gossip_sign_input(
        &envelope.group_id,
        envelope.epoch,
        &inner.sender_sign_pubkey,
        &inner.msg_nonce,
        inner.timestamp_unix_s,
        &inner.payload,
    )?;
    vk.verify_strict(&sign_input, &sig)
        .map_err(|_| NetError::InvalidSignature)?;

    replay_guard.check_and_insert(
        inner.sender_sign_pubkey,
        inner.msg_nonce,
        inner.timestamp_unix_s,
        now_unix_s,
    )?;

    Ok((inner.payload, inner.sender_sign_pubkey))
}

/// Locates this device's wrapped entry inside a `GroupFileOfferPayload` via constant-time
/// `recipient_hint` matching and unwraps the `FileRootKey` with `vaultblob_blake3` in AAD.
pub fn unwrap_group_offer_key(
    offer: &GroupFileOfferPayload,
    recipient_dh: &NodeDhKey,
) -> Result<FileRootKey, NetError> {
    for env in &offer.wrapped_keys {
        if matches_recipient_hint(recipient_dh, env)? {
            return unwrap_file_key_for_peer(recipient_dh, &offer.vaultblob_blake3, env);
        }
    }
    Err(NetError::KeyUnwrapFailed)
}
