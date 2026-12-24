use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{DeviceRootSeed, ProtectedSeed, SymmetricKey};
use crate::net::{
    build_wakeup_push, canonical_identity_bundle, now_unix_s, sender_id_hash, ContactRecord,
    GroupRole, GroupState, InviteTicket, NodeConfig, P2pNode, Spake2Session, TransferSummary,
    WakeUpKind, WireTransferStatus,
};
use crate::vault::{
    validate_opaque_hex_id, FileCategory, TransferStatus, VaultRecord, NONCE_LEN, TAG_SIZE,
};

const PROTECTED_SEED_FILE: &str = "seed.protected";
const DPAPI_SEED_FILE: &str = "seed.dpapi";
const WRAPPED_SEED_FILE: &str = "seed.wrapped";
const OS_WRAP_AAD: &[u8] = b"P2PV-OSWRAP-V1";
const PROFILE_FILE: &str = "profile.vaultdb";
const PROFILE_MAGIC: &[u8; 4] = b"P2VP";
const PROFILE_VERSION: u8 = 1;
const PROFILE_HEADER_LEN: usize = 8;
const MAX_EVENT_QUEUE: usize = 512;
const MAX_SPAKE2_SESSIONS: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultIdentityDto {
    pub node_id: String,
    pub sign_pubkey_hex: String,
    pub dh_pubkey_hex: String,
    pub nickname: String,
    pub has_pin: bool,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactDto {
    pub node_id: String,
    pub label: String,
    pub sign_pubkey_hex: String,
    pub dh_pubkey_hex: String,
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub added_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMemberDto {
    pub node_id: String,
    pub label: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupDto {
    pub group_id_hex: String,
    pub name: String,
    pub epoch: u64,
    pub members: Vec<GroupMemberDto>,
    pub is_admin: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatusDto {
    Standby,
    Accepted,
    Downloading,
    Paused,
    Seeding,
    Rejected,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferItemDto {
    pub file_id_hex: String,
    pub display_name: String,
    pub mime_type: String,
    pub category: String,
    pub plaintext_size: u64,
    pub blob_size: u64,
    pub blob_hash_hex: String,
    pub group_id_hex: Option<String>,
    pub sender_node_id: Option<String>,
    pub is_incoming: bool,
    pub status: TransferStatusDto,
    pub seeder_count: u32,
    pub progress_percent: u8,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFileDto {
    pub file_id_hex: String,
    pub display_name: String,
    pub mime_type: String,
    pub category: String,
    pub plaintext_size: u64,
    pub blob_hash_hex: String,
    pub group_id_hex: Option<String>,
    pub status: TransferStatusDto,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteLinkDto {
    pub uri: String,
    pub expires_at: u64,
    pub group_id_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpakeStartDto {
    pub session_id: String,
    pub public_msg_b64: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpakeConfirmDto {
    pub session_id: String,
    pub confirm_mac_b64: String,
    pub sign_pubkey_hex: String,
    pub dh_pubkey_hex: String,
    pub node_id: String,
    pub direct_addrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeUpInfoDto {
    pub msg_kind: String,
    pub sender_id_hash_hex: String,
    pub target_id_hex: String,
    pub group_epoch: u64,
    pub timestamp_unix_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BridgeEventDto {
    TransferUpdated(TransferItemDto),
    GroupUpdated(GroupDto),
    ContactAdded(ContactDto),
    NodeStatusChanged { online: bool, active_seeders: u32 },
    ErrorOccurred { message: String },
}

#[derive(Serialize, Deserialize)]
struct ProfilePayload {
    nickname: String,
    has_pin: bool,
    created_at: u64,
}

struct RuntimeState {
    runtime: tokio::runtime::Runtime,
    node: P2pNode,
    state_dir: PathBuf,
    nickname: String,
    has_pin: bool,
    created_at: u64,
}

static RUNTIME: LazyLock<Mutex<Option<RuntimeState>>> = LazyLock::new(|| Mutex::new(None));
static SPAKE2_SESSIONS: LazyLock<Mutex<HashMap<String, Spake2Session>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static EVENT_QUEUE: LazyLock<Mutex<VecDeque<BridgeEventDto>>> =
    LazyLock::new(|| Mutex::new(VecDeque::new()));

fn push_event(event: BridgeEventDto) {
    if let Ok(mut queue) = EVENT_QUEUE.lock() {
        if queue.len() >= MAX_EVENT_QUEUE {
            queue.pop_front();
        }
        queue.push_back(event);
    }
}

/// Drains all queued bridge events (ready for polling or forwarding to a `StreamSink`).
///
/// Also checks the node's lock-free `state_dirty` flag so incoming QUIC/gossip offers,
/// remote accept/reject responses, and group updates surface automatically in real time.
pub fn drain_events() -> Vec<BridgeEventDto> {
    let mut events: Vec<BridgeEventDto> = match EVENT_QUEUE.lock() {
        Ok(mut queue) => queue.drain(..).collect(),
        Err(_) => Vec::new(),
    };

    if let Ok(guard) = RUNTIME.try_lock() {
        if let Some(s) = guard.as_ref() {
            if s.node.take_state_dirty() {
                let transfers = s.runtime.block_on(s.node.list_transfers());
                let mut active_seeders = 0u32;
                for t in transfers {
                    let rec = s.runtime.block_on(s.node.get_vault_record(&t.file_id));
                    let seeders = s.runtime.block_on(s.node.list_group_seeders(&t.file_id));
                    let seeder_count =
                        seeders.len().max(usize::from(t.status == WireTransferStatus::Seeding))
                            as u32;
                    if t.status == WireTransferStatus::Seeding {
                        active_seeders = active_seeders.saturating_add(1);
                    }
                    let dto = transfer_summary_to_dto(&t, rec.as_ref(), seeder_count);
                    events.push(BridgeEventDto::TransferUpdated(dto));
                }
                let groups = s.runtime.block_on(s.node.list_groups());
                for g in &groups {
                    events.push(BridgeEventDto::GroupUpdated(group_to_dto(
                        g,
                        &s.node.sign_pubkey(),
                    )));
                }
                events.push(BridgeEventDto::NodeStatusChanged {
                    online: true,
                    active_seeders,
                });
            }
        }
    }

    events
}

/// Returns `true` if a protected vault seed exists inside `state_dir`.
///
/// Never checks or accepts plaintext `seed.raw` files.
pub fn vault_exists(state_dir: String) -> bool {
    let dir = Path::new(&state_dir);
    dir.join(PROTECTED_SEED_FILE).exists()
        || dir.join(DPAPI_SEED_FILE).exists()
        || dir.join(WRAPPED_SEED_FILE).exists()
}

/// Initializes a new vault with zero plaintext seed material written to disk:
/// - If `pin` is `Some(p)` non-empty: encrypts `DeviceRootSeed` with Argon2id (64 MiB, t=3, p=4)
///   + `XChaCha20-Poly1305` into `seed.protected`.
/// - If `pin` is `None` or empty:
///   - On Windows: automatically protects `DeviceRootSeed` with Windows DPAPI into `seed.dpapi`.
///   - On non-Windows (e.g. Android): returns an explicit error directing callers to provide a
///     PIN or use `init_vault_with_wrap_key` backed by Android Keystore.
pub fn init_vault(
    state_dir: String,
    nickname: String,
    pin: Option<String>,
    offline_mode: bool,
) -> Result<VaultIdentityDto, String> {
    let _ = lock_vault();

    let dir = PathBuf::from(&state_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create state dir: {e}"))?;

    let seed = DeviceRootSeed::generate();
    let has_pin = match pin.as_deref() {
        Some(p) if !p.is_empty() => {
            let protected =
                ProtectedSeed::protect(&seed, p).map_err(|e| format!("protect seed failed: {e}"))?;
            let cbor = protected
                .to_cbor()
                .map_err(|e| format!("serialize seed failed: {e}"))?;
            atomic_write(&dir.join(PROTECTED_SEED_FILE), &cbor)?;
            let _ = fs::remove_file(dir.join(DPAPI_SEED_FILE));
            let _ = fs::remove_file(dir.join(WRAPPED_SEED_FILE));
            true
        }
        _ => {
            #[cfg(windows)]
            {
                crate::fs_windows::dpapi::DpapiKeystore::save_protected_seed(
                    &dir.join(DPAPI_SEED_FILE),
                    &seed,
                )
                .map_err(|e| format!("DPAPI protect seed failed: {e}"))?;
                let _ = fs::remove_file(dir.join(PROTECTED_SEED_FILE));
                let _ = fs::remove_file(dir.join(WRAPPED_SEED_FILE));
                false
            }
            #[cfg(not(windows))]
            {
                return Err(
                    "PIN obbligatorio senza Keystore esterno: usa init_vault_with_wrap_key o imposta un PIN."
                        .to_string(),
                );
            }
        }
    };

    finalize_init_vault(seed, dir, nickname, has_pin, offline_mode)
}

/// Initializes a new vault whose `DeviceRootSeed` is wrapped with a caller-supplied 32-byte
/// OS Keystore key (`XChaCha20-Poly1305` with AAD `b"P2PV-OSWRAP-V1"`) into `seed.wrapped`.
pub fn init_vault_with_wrap_key(
    state_dir: String,
    nickname: String,
    wrap_key: Vec<u8>,
    offline_mode: bool,
) -> Result<VaultIdentityDto, String> {
    let wrap_key = Zeroizing::new(wrap_key);
    let key_bytes: [u8; 32] = wrap_key
        .as_slice()
        .try_into()
        .map_err(|_| "wrap_key must be exactly 32 bytes".to_string())?;

    let _ = lock_vault();

    let dir = PathBuf::from(&state_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create state dir: {e}"))?;

    let seed = DeviceRootSeed::generate();
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let cipher = XChaCha20Poly1305::new((&key_bytes).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: seed.as_bytes(),
                aad: OS_WRAP_AAD,
            },
        )
        .map_err(|_| "failed to wrap seed".to_string())?;

    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    atomic_write(&dir.join(WRAPPED_SEED_FILE), &out)?;
    let _ = fs::remove_file(dir.join(PROTECTED_SEED_FILE));
    let _ = fs::remove_file(dir.join(DPAPI_SEED_FILE));

    finalize_init_vault(seed, dir, nickname, false, offline_mode)
}

fn finalize_init_vault(
    seed: DeviceRootSeed,
    dir: PathBuf,
    nickname: String,
    has_pin: bool,
    offline_mode: bool,
) -> Result<VaultIdentityDto, String> {
    let created_at = now_unix_s();
    let keys = seed
        .derive_keys()
        .map_err(|e| format!("key derivation failed: {e}"))?;
    let profile = ProfilePayload {
        nickname,
        has_pin,
        created_at,
    };
    save_profile(&dir.join(PROFILE_FILE), &keys.vault_db_key, &profile)?;
    start_runtime(seed, dir, profile, offline_mode)
}

/// Unlocks an existing vault using `pin` (for `seed.protected`) or Windows DPAPI (for
/// `seed.dpapi`). Never reads plaintext `seed.raw` files.
pub fn unlock_vault(
    state_dir: String,
    pin: Option<String>,
    offline_mode: bool,
) -> Result<VaultIdentityDto, String> {
    let dir = PathBuf::from(&state_dir);
    let seed_protected = dir.join(PROTECTED_SEED_FILE);
    let seed_dpapi = dir.join(DPAPI_SEED_FILE);
    let seed_wrapped = dir.join(WRAPPED_SEED_FILE);

    let (seed, has_pin) = if seed_protected.exists() {
        let pass = pin
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| "PIN required to unlock protected vault".to_string())?;
        let bytes = fs::read(&seed_protected).map_err(|e| format!("failed to read seed: {e}"))?;
        let protected =
            ProtectedSeed::from_cbor(&bytes).map_err(|e| format!("invalid seed envelope: {e}"))?;
        let seed = protected
            .unprotect(pass)
            .map_err(|_| "invalid PIN or corrupted vault seed".to_string())?;
        (seed, true)
    } else if seed_dpapi.exists() {
        #[cfg(windows)]
        {
            let seed = crate::fs_windows::dpapi::DpapiKeystore::load_protected_seed(&seed_dpapi)
                .map_err(|_| "DPAPI failed to unprotect vault seed".to_string())?;
            (seed, false)
        }
        #[cfg(not(windows))]
        {
            return Err("seed.dpapi can only be unlocked on Windows".to_string());
        }
    } else if seed_wrapped.exists() {
        return Err(
            "vault seed is OS-wrapped; use unlock_vault_with_wrap_key".to_string(),
        );
    } else {
        return Err("no protected vault found in state_dir".to_string());
    };

    finish_unlock_vault(seed, dir, has_pin, offline_mode)
}

/// Unlocks an existing vault protected by `init_vault_with_wrap_key`.
pub fn unlock_vault_with_wrap_key(
    state_dir: String,
    wrap_key: Vec<u8>,
    offline_mode: bool,
) -> Result<VaultIdentityDto, String> {
    let wrap_key = Zeroizing::new(wrap_key);
    let key_bytes: [u8; 32] = wrap_key
        .as_slice()
        .try_into()
        .map_err(|_| "wrap_key must be exactly 32 bytes".to_string())?;

    let dir = PathBuf::from(&state_dir);
    let seed_wrapped = dir.join(WRAPPED_SEED_FILE);
    if !seed_wrapped.exists() {
        return Err("no wrapped vault seed found in state_dir".to_string());
    }

    let raw = Zeroizing::new(
        fs::read(&seed_wrapped).map_err(|e| format!("failed to read wrapped seed: {e}"))?,
    );
    if raw.len() != NONCE_LEN + 32 + TAG_SIZE {
        return Err("corrupted wrapped seed length".to_string());
    }
    let nonce = &raw[..NONCE_LEN];
    let ciphertext = &raw[NONCE_LEN..];

    let cipher = XChaCha20Poly1305::new((&key_bytes).into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: OS_WRAP_AAD,
                },
            )
            .map_err(|_| "invalid wrap_key or corrupted wrapped seed".to_string())?,
    );
    let mut seed_arr = Zeroizing::new([0u8; 32]);
    seed_arr.copy_from_slice(&plain);
    let seed = DeviceRootSeed::from_bytes(*seed_arr);

    finish_unlock_vault(seed, dir, false, offline_mode)
}

fn finish_unlock_vault(
    seed: DeviceRootSeed,
    dir: PathBuf,
    has_pin: bool,
    offline_mode: bool,
) -> Result<VaultIdentityDto, String> {
    let keys = seed
        .derive_keys()
        .map_err(|e| format!("key derivation failed: {e}"))?;
    let profile_path = dir.join(PROFILE_FILE);
    let profile = if profile_path.exists() {
        load_profile(&profile_path, &keys.vault_db_key)?
    } else {
        ProfilePayload {
            nickname: "Device".to_string(),
            has_pin,
            created_at: now_unix_s(),
        }
    };

    let _ = lock_vault();
    start_runtime(seed, dir, profile, offline_mode)
}

fn start_runtime(
    seed: DeviceRootSeed,
    state_dir: PathBuf,
    profile: ProfilePayload,
    offline_mode: bool,
) -> Result<VaultIdentityDto, String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to create async runtime: {e}"))?;

    let config = if offline_mode {
        NodeConfig::offline_memory(&state_dir)
    } else {
        NodeConfig::persistent_default(&state_dir)
    };

    let node = runtime
        .block_on(P2pNode::start(&seed, config))
        .map_err(|e| format!("failed to start P2P node: {e}"))?;

    let dto = VaultIdentityDto {
        node_id: hex::encode(node.node_id()),
        sign_pubkey_hex: hex::encode(node.sign_pubkey()),
        dh_pubkey_hex: hex::encode(node.dh_pubkey()),
        nickname: profile.nickname.clone(),
        has_pin: profile.has_pin,
        created_at: profile.created_at,
    };

    let mut guard = RUNTIME
        .lock()
        .map_err(|_| "internal runtime lock poisoned".to_string())?;
    *guard = Some(RuntimeState {
        runtime,
        node,
        state_dir,
        nickname: profile.nickname,
        has_pin: profile.has_pin,
        created_at: profile.created_at,
    });

    push_event(BridgeEventDto::NodeStatusChanged {
        online: true,
        active_seeders: 0,
    });

    Ok(dto)
}

/// Locks the vault, zeroizes all active SPAKE2 sessions and node keys in RAM, and shuts down Iroh.
pub fn lock_vault() -> Result<(), String> {
    if let Ok(mut sessions) = SPAKE2_SESSIONS.lock() {
        sessions.clear();
    }

    let prev = {
        let mut guard = RUNTIME
            .lock()
            .map_err(|_| "internal runtime lock poisoned".to_string())?;
        guard.take()
    };

    if let Some(state) = prev {
        state.runtime.block_on(state.node.shutdown());
        drop(state.runtime);
    }

    if let Ok(mut queue) = EVENT_QUEUE.lock() {
        queue.clear();
    }
    Ok(())
}

/// Alias for `lock_vault()` shutting down the live Iroh node cleanly.
pub fn shutdown_node() -> Result<(), String> {
    lock_vault()
}

/// Returns the active node's public identity DTO.
pub fn get_identity() -> Result<VaultIdentityDto, String> {
    with_runtime(|s| {
        Ok(VaultIdentityDto {
            node_id: hex::encode(s.node.node_id()),
            sign_pubkey_hex: hex::encode(s.node.sign_pubkey()),
            dh_pubkey_hex: hex::encode(s.node.dh_pubkey()),
            nickname: s.nickname.clone(),
            has_pin: s.has_pin,
            created_at: s.created_at,
        })
    })
}

/// Lists all paired contacts from the encrypted `ContactStore`.
pub fn list_contacts() -> Result<Vec<ContactDto>, String> {
    with_runtime(|s| {
        let list = s.runtime.block_on(s.node.list_contacts());
        Ok(list.into_iter().map(contact_to_dto).collect())
    })
}

/// Removes a paired contact by hex `node_id`.
pub fn remove_contact(node_id: String) -> Result<(), String> {
    let id = parse_hex_32(&node_id)?;
    with_runtime(|s| {
        s.runtime
            .block_on(s.node.remove_contact(&id))
            .map_err(|e| format!("failed to remove contact: {e}"))
    })
}

/// Generates a `#fragment` Base64URL CBOR invite URI (never uses query strings).
pub fn generate_invite_link(
    expires_in_secs: u64,
    group_id_hex: Option<String>,
) -> Result<InviteLinkDto, String> {
    let group_id = match group_id_hex.as_deref() {
        Some(h) if !h.trim().is_empty() => Some(parse_hex_32(h)?),
        _ => None,
    };

    with_runtime(|s| {
        s.runtime.block_on(s.node.ensure_online());
        let ticket = s.node.create_invite_ticket(Some(expires_in_secs), group_id);
        let uri = ticket
            .to_uri()
            .map_err(|e| format!("failed to encode invite URI: {e}"))?;
        Ok(InviteLinkDto {
            uri,
            expires_at: ticket.expires_at,
            group_id_hex: group_id.map(hex::encode),
        })
    })
}

/// Imports a `#fragment` invite URI, strictly rejecting `?query` and missing `#`.
pub fn import_invite_link(uri: String, label: String) -> Result<ContactDto, String> {
    let ticket = InviteTicket::from_uri(&uri).map_err(|e| format!("invalid invite link: {e}"))?;
    with_runtime(|s| {
        let contact = s
            .runtime
            .block_on(s.node.pair_with_ticket(&ticket, label))
            .map_err(|e| format!("failed to import invite: {e}"))?;
        let dto = contact_to_dto(contact);
        push_event(BridgeEventDto::ContactAdded(dto.clone()));
        Ok(dto)
    })
}

/// Starts an initiator-side SPAKE2 pairing session hardened with Argon2id (64 MiB, t=3, p=4).
pub fn spake2_start_initiator(passphrase: String) -> Result<SpakeStartDto, String> {
    start_spake2(true, &passphrase)
}

/// Starts a responder-side SPAKE2 pairing session hardened with Argon2id (64 MiB, t=3, p=4).
pub fn spake2_start_responder(passphrase: String) -> Result<SpakeStartDto, String> {
    start_spake2(false, &passphrase)
}

fn start_spake2(initiator: bool, passphrase: &str) -> Result<SpakeStartDto, String> {
    let now = now_unix_s();
    let (session, outbound) = if initiator {
        Spake2Session::start_initiator(passphrase, now)
    } else {
        Spake2Session::start_responder(passphrase, now)
    }
    .map_err(|e| format!("SPAKE2 init failed: {e}"))?;

    let expires_at = session.expires_at();
    let session_id = Uuid::new_v4().simple().to_string();

    let mut sessions = SPAKE2_SESSIONS
        .lock()
        .map_err(|_| "SPAKE2 session lock poisoned".to_string())?;
    // Prune expired or terminated sessions and enforce an upper cap.
    sessions.retain(|_, s| !s.is_terminated() && now < s.expires_at());
    if sessions.len() >= MAX_SPAKE2_SESSIONS {
        return Err("too many active SPAKE2 sessions".to_string());
    }
    sessions.insert(session_id.clone(), session);

    Ok(SpakeStartDto {
        session_id,
        public_msg_b64: URL_SAFE_NO_PAD.encode(outbound),
        expires_at,
    })
}

/// Processes the peer's SPAKE2 outbound message and returns our confirmation MAC bound to our
/// local identity bundle (`node_id`, `sign_pubkey`, `dh_pubkey`, `direct_addrs`).
pub fn spake2_process_peer_msg(
    session_id: String,
    peer_msg_b64: String,
) -> Result<SpakeConfirmDto, String> {
    let peer_msg = URL_SAFE_NO_PAD
        .decode(peer_msg_b64.trim())
        .map_err(|_| "invalid Base64URL peer message".to_string())?;

    let (node_id_hex, sign_pubkey, dh_pubkey, direct_addrs) = with_runtime(|s| {
        let addrs: Vec<String> = s
            .node
            .direct_addrs()
            .into_iter()
            .map(|a| a.to_string())
            .collect();
        Ok((
            hex::encode(s.node.node_id()),
            s.node.sign_pubkey(),
            s.node.dh_pubkey(),
            addrs,
        ))
    })?;

    let own_bundle =
        canonical_identity_bundle(&node_id_hex, &sign_pubkey, &dh_pubkey, &direct_addrs);

    let confirm_mac = {
        let mut sessions = SPAKE2_SESSIONS
            .lock()
            .map_err(|_| "SPAKE2 session lock poisoned".to_string())?;
        let session = sessions
            .get_mut(&session_id)
            .ok_or_else(|| "SPAKE2 session not found".to_string())?;
        match session.finish_exchange_with_identity(&peer_msg, &own_bundle, now_unix_s()) {
            Ok(mac) => mac,
            Err(err) => {
                sessions.remove(&session_id);
                return Err(format!("SPAKE2 exchange failed: {err}"));
            }
        }
    };

    Ok(SpakeConfirmDto {
        session_id,
        confirm_mac_b64: URL_SAFE_NO_PAD.encode(confirm_mac),
        sign_pubkey_hex: hex::encode(sign_pubkey),
        dh_pubkey_hex: hex::encode(dh_pubkey),
        node_id: node_id_hex,
        direct_addrs,
    })
}

/// Verifies the peer's SPAKE2 confirmation MAC in constant time against the peer's canonical
/// identity bundle (`node_id`, `sign_pubkey`, `dh_pubkey`, `direct_addrs`) and verifies that
/// `peer_node_id` matches `peer_sign_pubkey_hex`. Permanently terminates and removes the SPAKE2
/// session on the first failure (or completion).
pub fn spake2_verify_confirm(
    session_id: String,
    peer_confirm_b64: String,
    peer_label: String,
    peer_node_id: String,
    peer_sign_pubkey_hex: String,
    peer_dh_pubkey_hex: String,
    direct_addrs: Vec<String>,
) -> Result<ContactDto, String> {
    let mut session = {
        let mut sessions = SPAKE2_SESSIONS
            .lock()
            .map_err(|_| "SPAKE2 session lock poisoned".to_string())?;
        sessions
            .remove(&session_id)
            .ok_or_else(|| "SPAKE2 session not found or already terminated".to_string())?
    };

    let peer_mac_vec = URL_SAFE_NO_PAD
        .decode(peer_confirm_b64.trim())
        .map_err(|_| "invalid Base64URL confirmation MAC".to_string())?;
    let peer_mac: [u8; 32] = peer_mac_vec
        .try_into()
        .map_err(|_| "invalid confirmation MAC length".to_string())?;

    let node_id = parse_hex_32(&peer_node_id)?;
    let sign_pubkey = parse_hex_32(&peer_sign_pubkey_hex)?;
    let dh_pubkey = parse_hex_32(&peer_dh_pubkey_hex)?;

    // Strictly verify that peer_node_id matches the peer's Ed25519 sign_pubkey.
    let _iroh_pk = iroh::PublicKey::from_bytes(&sign_pubkey)
        .map_err(|_| "invalid peer Ed25519 public key".to_string())?;
    if node_id != sign_pubkey {
        return Err("peer_node_id does not match peer_sign_pubkey".to_string());
    }

    let peer_bundle = canonical_identity_bundle(
        &hex::encode(node_id),
        &sign_pubkey,
        &dh_pubkey,
        &direct_addrs,
    );

    let _session_key = session
        .verify_peer_mac_with_identity(&peer_mac, &peer_bundle, now_unix_s())
        .map_err(|e| format!("SPAKE2 confirmation failed: {e}"))?;

    let contact = ContactRecord {
        node_id,
        sign_pubkey,
        dh_pubkey,
        label: peer_label,
        direct_addrs,
        relay_url: None,
        paired_at: now_unix_s(),
    };

    with_runtime(|s| {
        s.runtime
            .block_on(s.node.upsert_contact(contact.clone()))
            .map_err(|e| format!("failed to persist paired contact: {e}"))?;
        let dto = contact_to_dto(contact);
        push_event(BridgeEventDto::ContactAdded(dto.clone()));
        Ok(dto)
    })
}

/// Creates a new epoch-1 group from paired contacts.
pub fn create_group(name: String, member_node_ids: Vec<String>) -> Result<GroupDto, String> {
    let mut ids = Vec::with_capacity(member_node_ids.len());
    for h in member_node_ids {
        ids.push(parse_hex_32(&h)?);
    }

    with_runtime(|s| {
        let state = s
            .runtime
            .block_on(s.node.create_group_from_contacts(name, &ids))
            .map_err(|e| format!("create_group failed: {e}"))?;
        let dto = group_to_dto(&state, &s.node.sign_pubkey());
        push_event(BridgeEventDto::GroupUpdated(dto.clone()));
        Ok(dto)
    })
}

/// Adds a paired contact to a group (admin only) and rotates `epoch` + `GroupTopicKey`.
pub fn add_group_member(group_id_hex: String, node_id: String) -> Result<GroupDto, String> {
    let group_id = parse_hex_32(&group_id_hex)?;
    let member_id = parse_hex_32(&node_id)?;
    with_runtime(|s| {
        let state = s
            .runtime
            .block_on(s.node.add_member_to_group(&group_id, &member_id))
            .map_err(|e| format!("add_group_member failed: {e}"))?;
        let dto = group_to_dto(&state, &s.node.sign_pubkey());
        push_event(BridgeEventDto::GroupUpdated(dto.clone()));
        Ok(dto)
    })
}

/// Removes a member from a group (admin only) and rotates `epoch` + `GroupTopicKey`.
pub fn remove_group_member(group_id_hex: String, node_id: String) -> Result<GroupDto, String> {
    let group_id = parse_hex_32(&group_id_hex)?;
    let member_id = parse_hex_32(&node_id)?;
    with_runtime(|s| {
        let state = s
            .runtime
            .block_on(s.node.remove_member_from_group(&group_id, &member_id))
            .map_err(|e| format!("remove_group_member failed: {e}"))?;
        let dto = group_to_dto(&state, &s.node.sign_pubkey());
        push_event(BridgeEventDto::GroupUpdated(dto.clone()));
        Ok(dto)
    })
}

/// Lists all persisted groups.
pub fn list_groups() -> Result<Vec<GroupDto>, String> {
    with_runtime(|s| {
        let self_sign = s.node.sign_pubkey();
        let groups = s.runtime.block_on(s.node.list_groups());
        Ok(groups
            .iter()
            .map(|g| group_to_dto(g, &self_sign))
            .collect())
    })
}

/// Encrypts a local file into `.vaultblob` and sends a signed 1v1 offer to a paired contact.
pub fn send_file_1v1(
    file_path: String,
    contact_node_id: String,
    display_name: Option<String>,
    mime_type: Option<String>,
) -> Result<TransferItemDto, String> {
    let peer_id = parse_hex_32(&contact_node_id)?;
    let path = PathBuf::from(&file_path);
    let name = display_name.unwrap_or_else(|| {
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string()
    });
    let mime = mime_type.unwrap_or_else(|| "application/octet-stream".to_string());

    with_runtime(|s| {
        let file_id = s
            .runtime
            .block_on(s.node.send_file_offer(&peer_id, &path, name, mime, None))
            .map_err(|e| format!("send_file_1v1 failed: {e}"))?;
        let rec = s
            .runtime
            .block_on(s.node.get_vault_record(&file_id))
            .ok_or_else(|| "vault record missing after send".to_string())?;
        let mut dto =
            record_to_transfer_dto(&rec, Some(hex::encode(s.node.node_id())), false, 1);
        dto.status = TransferStatusDto::Standby;
        dto.progress_percent = 0;
        push_event(BridgeEventDto::TransferUpdated(dto.clone()));
        Ok(dto)
    })
}

/// Encrypts a local file into `.vaultblob` and broadcasts a topic-encrypted group offer.
pub fn send_file_to_group(
    file_path: String,
    group_id_hex: String,
    display_name: Option<String>,
    mime_type: Option<String>,
) -> Result<TransferItemDto, String> {
    let group_id = parse_hex_32(&group_id_hex)?;
    let path = PathBuf::from(&file_path);
    let name = display_name.unwrap_or_else(|| {
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string()
    });
    let mime = mime_type.unwrap_or_else(|| "application/octet-stream".to_string());

    with_runtime(|s| {
        let file_id = s
            .runtime
            .block_on(s.node.send_group_file_offer(&group_id, &path, name, mime))
            .map_err(|e| format!("send_file_to_group failed: {e}"))?;
        let rec = s
            .runtime
            .block_on(s.node.get_vault_record(&file_id))
            .ok_or_else(|| "vault record missing after group send".to_string())?;
        let mut dto =
            record_to_transfer_dto(&rec, Some(hex::encode(s.node.node_id())), false, 1);
        dto.status = TransferStatusDto::Standby;
        dto.progress_percent = 0;
        push_event(BridgeEventDto::TransferUpdated(dto.clone()));
        Ok(dto)
    })
}

/// Lists all tracked incoming and outgoing transfers.
pub fn list_transfers() -> Result<Vec<TransferItemDto>, String> {
    with_runtime(|s| {
        let transfers = s.runtime.block_on(s.node.list_transfers());
        let mut out = Vec::with_capacity(transfers.len());
        for t in transfers {
            let rec = s.runtime.block_on(s.node.get_vault_record(&t.file_id));
            let seeders = s.runtime.block_on(s.node.list_group_seeders(&t.file_id));
            out.push(transfer_summary_to_dto(
                &t,
                rec.as_ref(),
                seeders.len().max(usize::from(t.status == WireTransferStatus::Seeding)) as u32,
            ));
        }
        Ok(out)
    })
}

/// Accepts a `Standby` incoming offer (1v1 or group), downloads and verifies `.vaultblob`.
pub fn accept_transfer(file_id_hex: String) -> Result<TransferItemDto, String> {
    let file_id = validate_opaque_hex_id(&file_id_hex).map_err(|e| e.to_string())?;
    with_runtime(|s| {
        let is_group = s.runtime.block_on(s.node.is_incoming_group_offer(&file_id));
        let accepted = if is_group {
            s.runtime.block_on(s.node.accept_group_offer(&file_id))
        } else {
            s.runtime.block_on(s.node.accept_offer(&file_id))
        }
        .map_err(|e| format!("accept_transfer failed: {e}"))?;

        let rec = s.runtime.block_on(s.node.get_vault_record(&file_id));
        let seeders = s.runtime.block_on(s.node.list_group_seeders(&file_id));
        let category = FileCategory::from_mime_and_name(&accepted.mime_type, &accepted.display_name);
        let dto = TransferItemDto {
            file_id_hex: hex::encode(accepted.file_id),
            display_name: accepted.display_name,
            mime_type: accepted.mime_type,
            category: category_to_str(category).to_string(),
            plaintext_size: accepted.plaintext_size,
            blob_size: accepted.blob_size,
            blob_hash_hex: hex::encode(accepted.vaultblob_blake3),
            group_id_hex: rec.and_then(|r| r.group_id.map(hex::encode)),
            sender_node_id: None,
            is_incoming: true,
            status: TransferStatusDto::Seeding,
            seeder_count: seeders.len().max(1) as u32,
            progress_percent: 100,
            created_at: now_unix_s(),
        };
        push_event(BridgeEventDto::TransferUpdated(dto.clone()));
        Ok(dto)
    })
}

/// Pauses a pending or active transfer.
pub fn pause_transfer(file_id_hex: String) -> Result<TransferItemDto, String> {
    let file_id = validate_opaque_hex_id(&file_id_hex).map_err(|e| e.to_string())?;
    with_runtime(|s| {
        s.runtime
            .block_on(s.node.pause_transfer(&file_id))
            .map_err(|e| format!("pause_transfer failed: {e}"))?;
        let transfers = s.runtime.block_on(s.node.list_transfers());
        let item = transfers
            .iter()
            .find(|t| t.file_id == file_id)
            .ok_or_else(|| "transfer not found".to_string())?;
        let rec = s.runtime.block_on(s.node.get_vault_record(&file_id));
        let dto = transfer_summary_to_dto(item, rec.as_ref(), 0);
        push_event(BridgeEventDto::TransferUpdated(dto.clone()));
        Ok(dto)
    })
}

/// Resumes a paused transfer back to `Standby`.
pub fn resume_transfer(file_id_hex: String) -> Result<TransferItemDto, String> {
    let file_id = validate_opaque_hex_id(&file_id_hex).map_err(|e| e.to_string())?;
    with_runtime(|s| {
        s.runtime
            .block_on(s.node.resume_transfer(&file_id))
            .map_err(|e| format!("resume_transfer failed: {e}"))?;
        let transfers = s.runtime.block_on(s.node.list_transfers());
        let item = transfers
            .iter()
            .find(|t| t.file_id == file_id)
            .ok_or_else(|| "transfer not found".to_string())?;
        let rec = s.runtime.block_on(s.node.get_vault_record(&file_id));
        let dto = transfer_summary_to_dto(item, rec.as_ref(), 0);
        push_event(BridgeEventDto::TransferUpdated(dto.clone()));
        Ok(dto)
    })
}

/// Cancels/stops an active or pending transfer.
pub fn cancel_transfer(file_id_hex: String) -> Result<TransferItemDto, String> {
    let file_id = validate_opaque_hex_id(&file_id_hex).map_err(|e| e.to_string())?;
    with_runtime(|s| {
        s.runtime
            .block_on(s.node.cancel_transfer(&file_id))
            .map_err(|e| format!("cancel_transfer failed: {e}"))?;
        let transfers = s.runtime.block_on(s.node.list_transfers());
        let item = transfers
            .iter()
            .find(|t| t.file_id == file_id)
            .ok_or_else(|| "transfer not found".to_string())?;
        let rec = s.runtime.block_on(s.node.get_vault_record(&file_id));
        let dto = transfer_summary_to_dto(item, rec.as_ref(), 0);
        push_event(BridgeEventDto::TransferUpdated(dto.clone()));
        Ok(dto)
    })
}

/// Permanently deletes a stored `.vaultblob` file and its encrypted metadata entry.
pub fn delete_vault_file(file_id_hex: String) -> Result<(), String> {
    let file_id = validate_opaque_hex_id(&file_id_hex).map_err(|e| e.to_string())?;
    with_runtime(|s| {
        s.runtime
            .block_on(s.node.delete_vault_file(&file_id))
            .map_err(|e| format!("delete_vault_file failed: {e}"))
    })
}

/// Rejects a `Standby` incoming offer (1v1 or group) without downloading any bytes.
pub fn reject_transfer(file_id_hex: String) -> Result<TransferItemDto, String> {
    let file_id = validate_opaque_hex_id(&file_id_hex).map_err(|e| e.to_string())?;
    with_runtime(|s| {
        let is_group = s.runtime.block_on(s.node.is_incoming_group_offer(&file_id));
        if is_group {
            s.runtime.block_on(s.node.reject_group_offer(&file_id))
        } else {
            s.runtime.block_on(s.node.reject_offer(&file_id))
        }
        .map_err(|e| format!("reject_transfer failed: {e}"))?;

        let transfers = s.runtime.block_on(s.node.list_transfers());
        let item = transfers
            .iter()
            .find(|t| t.file_id == file_id)
            .ok_or_else(|| "transfer not found".to_string())?;
        let dto = transfer_summary_to_dto(item, None, 0);
        push_event(BridgeEventDto::TransferUpdated(dto.clone()));
        Ok(dto)
    })
}

/// Lists and filters files stored in the encrypted local vault metadata store.
pub fn list_vault_files(
    query: Option<String>,
    category: Option<String>,
    group_id_hex: Option<String>,
) -> Result<Vec<VaultFileDto>, String> {
    let parsed_cat = category.as_deref().and_then(parse_category);
    let parsed_group = match group_id_hex.as_deref() {
        Some(h) if !h.trim().is_empty() => Some(parse_hex_32(h)?),
        _ => None,
    };

    with_runtime(|s| {
        let records = s.runtime.block_on(s.node.list_vault_records(
            query.as_deref(),
            parsed_cat,
            parsed_group,
        ));
        Ok(records.iter().map(record_to_vault_file_dto).collect())
    })
}

/// Reads and Poly1305-authenticates a slice of plaintext bytes at `offset` in O(1) seek time.
pub fn read_vault_chunk(file_id_hex: String, offset: u64, len: u32) -> Result<Vec<u8>, String> {
    let file_id = validate_opaque_hex_id(&file_id_hex).map_err(|e| e.to_string())?;
    with_runtime(|s| {
        s.runtime
            .block_on(s.node.read_vault_chunk(&file_id, offset, len as usize))
            .map_err(|e| format!("read_vault_chunk failed: {e}"))
    })
}

/// Returns the authenticated plaintext byte size of a vault file.
pub fn get_vault_file_size(file_id_hex: String) -> Result<u64, String> {
    let file_id = validate_opaque_hex_id(&file_id_hex).map_err(|e| e.to_string())?;
    with_runtime(|s| {
        s.runtime
            .block_on(s.node.get_vault_file_size(&file_id))
            .map_err(|e| format!("get_vault_file_size failed: {e}"))
    })
}

/// Explicitly exports a decrypted vault file outside the vault.
///
/// **Security invariant**: ALWAYS rejects unless `user_confirmed_privacy_loss == true`.
pub fn export_vault_file(
    file_id_hex: String,
    dest_path: String,
    user_confirmed_privacy_loss: bool,
) -> Result<String, String> {
    if !user_confirmed_privacy_loss {
        return Err(
            "export blocked: explicit user confirmation of privacy loss is required".to_string(),
        );
    }
    let file_id = validate_opaque_hex_id(&file_id_hex).map_err(|e| e.to_string())?;
    let path = PathBuf::from(&dest_path);
    with_runtime(|s| {
        // Reject exporting decrypted plaintext inside the encrypted vault state_dir.
        if is_path_inside_dir(&path, &s.state_dir) {
            return Err("export blocked: destination must be outside vault state_dir".to_string());
        }
        s.runtime
            .block_on(s.node.decrypt_vault_file(&file_id, &path))
            .map_err(|e| format!("export failed: {e}"))?;
        Ok(dest_path)
    })
}

/// Decrypts an incoming fixed-size 256-byte `WakeUpPush` packet using this node's `NodeDhKey`.
pub fn decrypt_wakeup_push(packet_bytes: Vec<u8>) -> Result<WakeUpInfoDto, String> {
    with_runtime(|s| {
        let payload = s
            .node
            .decrypt_wakeup_packet(&packet_bytes)
            .map_err(|e| format!("invalid WakeUpPush: {e}"))?;
        Ok(WakeUpInfoDto {
            msg_kind: format!("{:?}", payload.kind),
            sender_id_hash_hex: hex::encode(payload.sender_id_hash),
            target_id_hex: hex::encode(payload.target_id),
            group_epoch: payload.group_epoch_or_zero,
            timestamp_unix_s: payload.timestamp_unix_s,
        })
    })
}

/// Builds a fixed-size 256-byte E2E-encrypted `WakeUpPush` packet addressed to a paired contact.
pub fn build_wakeup_push_for_contact(
    contact_node_id: String,
    msg_kind: u8,
    target_id_hex: String,
    group_epoch: u64,
) -> Result<Vec<u8>, String> {
    let peer_id = parse_hex_32(&contact_node_id)?;
    let target_id = validate_opaque_hex_id(&target_id_hex).map_err(|e| e.to_string())?;
    let kind = match msg_kind {
        1 => WakeUpKind::FileOffer,
        2 => WakeUpKind::GroupOffer,
        3 => WakeUpKind::GroupControl,
        4 => WakeUpKind::Ping,
        _ => return Err("invalid WakeUpPush message kind (expected 1..=4)".to_string()),
    };

    with_runtime(|s| {
        let contact = s
            .runtime
            .block_on(s.node.get_contact(&peer_id))
            .ok_or_else(|| "contact not found".to_string())?;
        let s_hash = sender_id_hash(&s.node.node_id());
        let pkt = build_wakeup_push(
            &contact.dh_pubkey,
            kind,
            s_hash,
            target_id,
            group_epoch,
            now_unix_s(),
        )
        .map_err(|e| format!("build_wakeup_push failed: {e}"))?;
        Ok(pkt.to_vec())
    })
}

/// Internal crate helper allowing `ffi.rs` to read authenticated vault file sizes without
/// duplicating runtime access logic.
pub(crate) fn internal_get_file_size(file_id: &[u8; 16]) -> Result<u64, String> {
    with_runtime(|s| {
        s.runtime
            .block_on(s.node.get_vault_file_size(file_id))
            .map_err(|_| "vault file unavailable or locked".to_string())
    })
}

/// Internal crate helper allowing `ffi.rs` to perform O(1) authenticated reads.
pub(crate) fn internal_read_at(
    file_id: &[u8; 16],
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    with_runtime(|s| {
        s.runtime
            .block_on(s.node.read_vault_chunk(file_id, offset, len))
            .map_err(|_| "vault read or authentication failed".to_string())
    })
}

/// Internal crate helper allowing `ffi.rs` to decrypt a 256-byte `WakeUpPush`.
pub(crate) fn internal_decrypt_wakeup(packet: &[u8]) -> Result<(u8, [u8; 16], u64), String> {
    with_runtime(|s| {
        let payload = s
            .node
            .decrypt_wakeup_packet(packet)
            .map_err(|_| "invalid wakeup packet".to_string())?;
        Ok((
            payload.kind as u8,
            payload.target_id,
            payload.group_epoch_or_zero,
        ))
    })
}

fn with_runtime<T>(f: impl FnOnce(&RuntimeState) -> Result<T, String>) -> Result<T, String> {
    let guard = RUNTIME
        .lock()
        .map_err(|_| "internal runtime lock poisoned".to_string())?;
    let state = guard
        .as_ref()
        .ok_or_else(|| "vault is locked".to_string())?;
    f(state)
}

fn contact_to_dto(c: ContactRecord) -> ContactDto {
    ContactDto {
        node_id: hex::encode(c.node_id),
        label: c.label,
        sign_pubkey_hex: hex::encode(c.sign_pubkey),
        dh_pubkey_hex: hex::encode(c.dh_pubkey),
        direct_addrs: c.direct_addrs,
        relay_url: c.relay_url,
        added_at: c.paired_at,
    }
}

fn group_to_dto(g: &GroupState, self_sign_pubkey: &[u8; 32]) -> GroupDto {
    GroupDto {
        group_id_hex: hex::encode(g.group_id),
        name: g.name.clone(),
        epoch: g.epoch,
        members: g
            .members
            .iter()
            .map(|m| GroupMemberDto {
                node_id: hex::encode(m.node_id),
                label: m.label.clone(),
                role: match m.role {
                    GroupRole::Admin => "Admin".to_string(),
                    GroupRole::Member => "Member".to_string(),
                },
            })
            .collect(),
        is_admin: &g.admin_pubkey == self_sign_pubkey,
    }
}

fn wire_status_to_dto(status: WireTransferStatus) -> TransferStatusDto {
    match status {
        WireTransferStatus::Standby => TransferStatusDto::Standby,
        WireTransferStatus::Accepted => TransferStatusDto::Accepted,
        WireTransferStatus::Downloading => TransferStatusDto::Downloading,
        WireTransferStatus::Paused => TransferStatusDto::Paused,
        WireTransferStatus::Seeding => TransferStatusDto::Seeding,
        WireTransferStatus::Rejected => TransferStatusDto::Rejected,
        WireTransferStatus::Cancelled => TransferStatusDto::Cancelled,
    }
}

fn vault_status_to_dto(status: TransferStatus) -> TransferStatusDto {
    match status {
        TransferStatus::Standby => TransferStatusDto::Standby,
        TransferStatus::Accepted => TransferStatusDto::Accepted,
        TransferStatus::Downloading => TransferStatusDto::Downloading,
        TransferStatus::Paused => TransferStatusDto::Paused,
        TransferStatus::Seeding | TransferStatus::Complete => TransferStatusDto::Seeding,
        TransferStatus::Rejected | TransferStatus::Failed => TransferStatusDto::Rejected,
        TransferStatus::Cancelled => TransferStatusDto::Cancelled,
    }
}

fn category_to_str(cat: FileCategory) -> &'static str {
    match cat {
        FileCategory::Image => "Image",
        FileCategory::Video => "Video",
        FileCategory::Document => "Document",
        FileCategory::Archive => "Archive",
        FileCategory::Other => "Other",
    }
}

fn parse_category(s: &str) -> Option<FileCategory> {
    match s.trim().to_ascii_lowercase().as_str() {
        "image" => Some(FileCategory::Image),
        "video" => Some(FileCategory::Video),
        "document" => Some(FileCategory::Document),
        "archive" => Some(FileCategory::Archive),
        "other" => Some(FileCategory::Other),
        _ => None,
    }
}

fn record_to_vault_file_dto(rec: &VaultRecord) -> VaultFileDto {
    VaultFileDto {
        file_id_hex: hex::encode(rec.file_id),
        display_name: rec.display_name.clone(),
        mime_type: rec.mime_type.clone(),
        category: category_to_str(rec.category()).to_string(),
        plaintext_size: rec.plaintext_size,
        blob_hash_hex: hex::encode(rec.blob_hash),
        group_id_hex: rec.group_id.map(hex::encode),
        status: vault_status_to_dto(rec.transfer_status),
        created_at: rec.created_at,
    }
}

fn record_to_transfer_dto(
    rec: &VaultRecord,
    sender_node_id: Option<String>,
    is_incoming: bool,
    seeder_count: u32,
) -> TransferItemDto {
    let status = vault_status_to_dto(rec.transfer_status);
    TransferItemDto {
        file_id_hex: hex::encode(rec.file_id),
        display_name: rec.display_name.clone(),
        mime_type: rec.mime_type.clone(),
        category: category_to_str(rec.category()).to_string(),
        plaintext_size: rec.plaintext_size,
        blob_size: rec.plaintext_size,
        blob_hash_hex: hex::encode(rec.blob_hash),
        group_id_hex: rec.group_id.map(hex::encode),
        sender_node_id,
        is_incoming,
        status,
        seeder_count,
        progress_percent: if status == TransferStatusDto::Seeding {
            100
        } else {
            0
        },
        created_at: rec.created_at,
    }
}

fn transfer_summary_to_dto(
    t: &TransferSummary,
    rec: Option<&VaultRecord>,
    seeder_count: u32,
) -> TransferItemDto {
    let (display_name, mime_type, category, created_at) = match rec {
        Some(r) => (
            r.display_name.clone(),
            r.mime_type.clone(),
            category_to_str(r.category()).to_string(),
            r.created_at,
        ),
        None => (
            "Encrypted offer".to_string(),
            "application/octet-stream".to_string(),
            "Other".to_string(),
            0,
        ),
    };
    let status = wire_status_to_dto(t.status);
    TransferItemDto {
        file_id_hex: hex::encode(t.file_id),
        display_name,
        mime_type,
        category,
        plaintext_size: t.plaintext_size,
        blob_size: t.blob_size,
        blob_hash_hex: hex::encode(t.vaultblob_blake3),
        group_id_hex: t.group_id.map(hex::encode),
        sender_node_id: Some(hex::encode(t.peer_node_id)),
        is_incoming: t.incoming,
        status,
        seeder_count,
        progress_percent: t.progress_percent,
        created_at,
    }
}

fn save_profile(path: &Path, db_key: &SymmetricKey, profile: &ProfilePayload) -> Result<(), String> {
    let mut plaintext = Zeroizing::new(Vec::new());
    ciborium::into_writer(profile, &mut *plaintext)
        .map_err(|e| format!("failed to serialize profile: {e}"))?;

    let mut header = [0u8; PROFILE_HEADER_LEN];
    header[0..4].copy_from_slice(PROFILE_MAGIC);
    header[4] = PROFILE_VERSION;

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
        .map_err(|_| "failed to encrypt profile".to_string())?;

    let mut out = Vec::with_capacity(PROFILE_HEADER_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    atomic_write(path, &out)
}

fn load_profile(path: &Path, db_key: &SymmetricKey) -> Result<ProfilePayload, String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read profile: {e}"))?;
    if raw.len() < PROFILE_HEADER_LEN + NONCE_LEN + TAG_SIZE {
        return Err("corrupted profile file".to_string());
    }
    let header = &raw[0..PROFILE_HEADER_LEN];
    if &header[0..4] != PROFILE_MAGIC
        || header[4] != PROFILE_VERSION
        || header[5..8].iter().any(|&b| b != 0)
    {
        return Err("invalid profile header".to_string());
    }
    let nonce = &raw[PROFILE_HEADER_LEN..PROFILE_HEADER_LEN + NONCE_LEN];
    let ciphertext = &raw[PROFILE_HEADER_LEN + NONCE_LEN..];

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
            .map_err(|_| "failed to decrypt profile".to_string())?,
    );
    ciborium::from_reader(plaintext.as_slice())
        .map_err(|e| format!("failed to decode profile: {e}"))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("failed to create directory: {e}"))?;
    let tmp = parent.join(format!(".p2pvault-{}.tmp", Uuid::new_v4()));
    let res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp).map_err(|e| format!("failed to create temp file: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("failed to write temp file: {e}"))?;
        f.flush()
            .map_err(|e| format!("failed to flush temp file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("failed to sync temp file: {e}"))?;
        Ok(())
    })();
    match res {
        Ok(()) => fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("failed to finalize file: {e}")
        }),
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            Err(err)
        }
    }
}

fn is_path_inside_dir(target: &Path, dir: &Path) -> bool {
    let norm_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if let Ok(canon_target) = fs::canonicalize(target) {
        return canon_target.starts_with(&norm_dir);
    }
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.starts_with(&norm_dir);
        }
    }
    let abs_target = if target.is_absolute() {
        target.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(target)
    } else {
        target.to_path_buf()
    };
    abs_target.starts_with(&norm_dir)
}

fn parse_hex_32(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected 32-byte (64 hex character) identifier".to_string());
    }
    let bytes = hex::decode(trimmed).map_err(|_| "invalid hex identifier".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "expected 32-byte identifier".to_string())
}
