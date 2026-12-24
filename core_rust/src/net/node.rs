use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_lite::StreamExt;
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{presets, Connection};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, TransportAddr};
use iroh_blobs::api::downloader::{DownloadOptions, SplitStrategy};
use iroh_blobs::api::Store;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::store::mem::MemStore;
use iroh_blobs::{BlobsProtocol, Hash as IrohHash};
use iroh_gossip::{Event as GossipEvent, Gossip, GossipSender, TopicId};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::crypto::{DerivedKeys, DeviceRootSeed, FileRootKey};
use crate::error::NetError;
use crate::net::contacts::{ContactRecord, ContactStore};
use crate::net::envelope::{
    ControlAckPayload, EncryptedFileMeta, EnvelopePayload, FileMetaPlain, FileOfferPayload,
    GroupSyncResponsePayload, OfferResponsePayload, ReplayGuard, SignedEnvelope,
    TransferStatusUpdatePayload, WireTransferStatus,
};
use crate::net::groups::{
    add_member_and_rotate, apply_signed_group_control, create_group as create_group_state,
    open_group_gossip, remove_member_and_rotate, seal_group_gossip, unwrap_group_offer_key,
    GroupFileOfferPayload, GroupGossipEnvelope, GroupGossipPayload, GroupMember, GroupRole,
    GroupSeederAnnounce, GroupState, GroupStore, SeederInfo, SignedGroupControl,
};
use crate::net::key_wrap::{unwrap_file_key_for_peer, wrap_file_key_for_peer};
use crate::net::pairing::{InviteTicket, DEFAULT_INVITE_TTL_SECS};
use crate::net::wakeup::{open_wakeup_push, WakeUpPayload};
use crate::vault::{
    decrypt_to_writer, encrypt_file, hash_blob, unwrap_file_key, validate_blob_path_rel,
    wrap_file_key, FileCategory, MetadataQuery, TransferStatus, VaultBlobReader,
    VaultMetadataStore, VaultRecord, FILE_ID_LEN,
};

/// Custom QUIC ALPN protocol identifier for authenticated P2PVault control envelopes.
pub const CTRL_ALPN: &[u8] = b"/p2pvault/ctrl/1";

/// Maximum permitted frame size on the control channel (1 MiB).
pub const MAX_CTRL_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum number of queued incoming 1v1 offers retained in memory.
pub const MAX_INCOMING_OFFERS: usize = 512;

/// Maximum number of encrypted gossip envelopes cached per `(group_id, epoch)`.
pub const MAX_GOSSIP_CACHE_PER_GROUP: usize = 256;

/// Blob store backing mode for `P2pNode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobStoreMode {
    /// In-memory store (ideal for hermetic local tests).
    Memory,
    /// Persistent on-disk `FsStore` under `<state_dir>/iroh-blobs`.
    Persistent,
}

/// Network transport mode for `P2pNode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    /// Offline / loopback-only endpoint (`presets::Minimal` + `MemoryLookup`, no relays/DNS).
    OfflineLoopback,
    /// Default internet-capable endpoint (`presets::N0` with relay support + `MemoryLookup`).
    DefaultRelay,
}

/// Configuration options for starting a `P2pNode`.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub state_dir: PathBuf,
    pub bind_addr: SocketAddr,
    pub blob_store_mode: BlobStoreMode,
    pub network_mode: NetworkMode,
}

impl NodeConfig {
    /// Builds an offline loopback configuration backed by an in-memory `iroh-blobs` store.
    pub fn offline_memory(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            blob_store_mode: BlobStoreMode::Memory,
            network_mode: NetworkMode::OfflineLoopback,
        }
    }

    /// Builds a persistent configuration with default Iroh relay discovery.
    pub fn persistent_default(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            blob_store_mode: BlobStoreMode::Persistent,
            network_mode: NetworkMode::DefaultRelay,
        }
    }
}

/// Public summary of a tracked incoming or outgoing transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferSummary {
    pub file_id: [u8; FILE_ID_LEN],
    pub peer_node_id: [u8; 32],
    pub group_id: Option<[u8; 32]>,
    pub incoming: bool,
    pub status: WireTransferStatus,
    pub progress_percent: u8,
    pub plaintext_size: u64,
    pub blob_size: u64,
    pub vaultblob_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
struct IncomingOffer {
    peer_node_id: [u8; 32],
    sender_sign_pubkey: [u8; 32],
    payload: FileOfferPayload,
    status: WireTransferStatus,
}

#[derive(Debug, Clone)]
struct IncomingGroupOffer {
    payload: GroupFileOfferPayload,
    status: WireTransferStatus,
}

#[derive(Debug, Clone)]
struct OutgoingOffer {
    peer_node_id: [u8; 32],
    group_id: Option<[u8; 32]>,
    blob_size: u64,
    plaintext_size: u64,
    vaultblob_blake3: [u8; 32],
    status: WireTransferStatus,
}

/// Result returned after accepting and verifying an incoming 1v1 or group file offer.
#[derive(Debug, Clone)]
pub struct AcceptedTransferInfo {
    pub file_id: [u8; FILE_ID_LEN],
    pub blob_path: PathBuf,
    pub plaintext_size: u64,
    pub blob_size: u64,
    pub vaultblob_blake3: [u8; 32],
    pub mime_type: String,
    pub display_name: String,
}

struct NodeState {
    replay_guard: ReplayGuard,
    incoming_offers: HashMap<[u8; FILE_ID_LEN], IncomingOffer>,
    incoming_group_offers: HashMap<[u8; FILE_ID_LEN], IncomingGroupOffer>,
    outgoing_offers: HashMap<[u8; FILE_ID_LEN], OutgoingOffer>,
    group_seeders: HashMap<[u8; FILE_ID_LEN], Vec<SeederInfo>>,
    group_gossip_cache: HashMap<([u8; 32], u64), Vec<Vec<u8>>>,
    transfer_progress: HashMap<[u8; FILE_ID_LEN], u8>,
    contacts: ContactStore,
    groups: GroupStore,
    metadata: VaultMetadataStore,
}

impl NodeState {
    fn record_seeder(&mut self, file_id: [u8; FILE_ID_LEN], seeder: SeederInfo) {
        let entry = self.group_seeders.entry(file_id).or_default();
        if let Some(existing) = entry.iter_mut().find(|s| s.node_id == seeder.node_id) {
            *existing = seeder;
        } else {
            entry.push(seeder);
        }
    }

    fn cache_gossip_envelope(&mut self, group_id: [u8; 32], epoch: u64, cbor: Vec<u8>) {
        let list = self.group_gossip_cache.entry((group_id, epoch)).or_default();
        if !list.iter().any(|existing| existing == &cbor) {
            if list.len() >= MAX_GOSSIP_CACHE_PER_GROUP {
                list.remove(0);
            }
            list.push(cbor);
        }
    }

    fn prune_obsolete_epochs(&mut self, group_id: &[u8; 32], current_epoch: u64) {
        self.group_gossip_cache
            .retain(|(gid, ep), _| gid != group_id || *ep >= current_epoch);
    }
}

/// Owned handle to either an in-memory or persistent `iroh-blobs` store.
enum StoreHolder {
    Mem(MemStore),
    Fs(FsStore),
}

impl StoreHolder {
    fn as_store(&self) -> &Store {
        match self {
            Self::Mem(m) => m,
            Self::Fs(f) => f,
        }
    }

    async fn shutdown(&self) {
        match self {
            Self::Mem(m) => {
                let _ = m.shutdown().await;
            }
            Self::Fs(f) => {
                let _ = f.shutdown().await;
            }
        }
    }
}

struct ControlContext {
    keys: Arc<DerivedKeys>,
    state: Arc<Mutex<NodeState>>,
    state_dirty: Arc<AtomicBool>,
}

impl fmt::Debug for ControlContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlContext").finish_non_exhaustive()
    }
}

impl ProtocolHandler for ControlContext {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote_id = *connection.remote_id().as_bytes();
        let (mut send, mut recv) = connection.accept_bi().await?;

        let frame = read_frame(&mut recv)
            .await
            .map_err(AcceptError::from_err)?;
        let envelope = SignedEnvelope::from_cbor(&frame).map_err(AcceptError::from_err)?;
        let now = now_unix_s();

        let response_payload = {
            let mut guard = self.state.lock().await;
            if guard.replay_guard.verify_and_accept(&envelope, now).is_err() {
                EnvelopePayload::ControlAck(ControlAckPayload {
                    acked_nonce: envelope.msg_nonce,
                    ok: false,
                })
            } else if let EnvelopePayload::GroupSyncRequest(req) = &envelope.payload {
                let envelopes_cbor = guard
                    .groups
                    .get(&req.group_id)
                    .filter(|g| {
                        g.epoch == req.epoch
                            && g.member_by_sign_pubkey(&envelope.sender_sign_pubkey)
                                .is_some()
                    })
                    .and_then(|_| guard.group_gossip_cache.get(&(req.group_id, req.epoch)))
                    .cloned()
                    .unwrap_or_default();
                EnvelopePayload::GroupSyncResponse(GroupSyncResponsePayload {
                    group_id: req.group_id,
                    epoch: req.epoch,
                    envelopes_cbor,
                })
            } else {
                let ack_ok =
                    handle_verified_envelope(&mut guard, &self.keys, remote_id, &envelope);
                if ack_ok {
                    self.state_dirty.store(true, Ordering::Release);
                }
                EnvelopePayload::ControlAck(ControlAckPayload {
                    acked_nonce: envelope.msg_nonce,
                    ok: ack_ok,
                })
            }
        };

        let resp_env = SignedEnvelope::sign(&self.keys.node_sign_key, response_payload, now)
            .map_err(AcceptError::from_err)?;
        let resp_bytes = resp_env.to_cbor().map_err(AcceptError::from_err)?;
        write_frame(&mut send, &resp_bytes)
            .await
            .map_err(AcceptError::from_err)?;
        let _ = send.finish();
        // Keep the connection alive until the peer reads the response or closes the connection.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), connection.closed()).await;

        Ok(())
    }
}

fn handle_verified_envelope(
    state: &mut NodeState,
    keys: &DerivedKeys,
    remote_node_id: [u8; 32],
    envelope: &SignedEnvelope,
) -> bool {
    // Strictly bind transport EndpointId to Ed25519 envelope sender key.
    if envelope.sender_sign_pubkey != remote_node_id {
        return false;
    }

    match &envelope.payload {
        EnvelopePayload::FileOffer(offer) => {
            let Some(contact) = state.contacts.get(&remote_node_id) else {
                return false;
            };
            if contact.sign_pubkey != envelope.sender_sign_pubkey {
                return false;
            }
            if state.incoming_offers.len() >= MAX_INCOMING_OFFERS {
                return false;
            }
            if state.incoming_offers.contains_key(&offer.file_id) {
                return false;
            }
            if offer.iroh_blob_hash != offer.vaultblob_blake3 {
                return false;
            }
            state.incoming_offers.insert(
                offer.file_id,
                IncomingOffer {
                    peer_node_id: remote_node_id,
                    sender_sign_pubkey: envelope.sender_sign_pubkey,
                    payload: offer.as_ref().clone(),
                    status: WireTransferStatus::Standby,
                },
            );
            true
        }
        EnvelopePayload::OfferResponse(resp) => {
            let Some(contact) = state.contacts.get(&remote_node_id) else {
                return false;
            };
            if contact.sign_pubkey != envelope.sender_sign_pubkey {
                return false;
            }
            if let Some(outgoing) = state.outgoing_offers.get_mut(&resp.file_id) {
                if outgoing.peer_node_id == remote_node_id {
                    outgoing.status = if resp.accepted {
                        WireTransferStatus::Accepted
                    } else {
                        WireTransferStatus::Rejected
                    };
                    return true;
                }
            }
            false
        }
        EnvelopePayload::TransferStatusUpdate(update) => {
            let Some(contact) = state.contacts.get(&remote_node_id) else {
                return false;
            };
            if contact.sign_pubkey != envelope.sender_sign_pubkey {
                return false;
            }
            if let Some(outgoing) = state.outgoing_offers.get_mut(&update.file_id) {
                if outgoing.peer_node_id == remote_node_id {
                    outgoing.status = update.status;
                    let pct = match update.status {
                        WireTransferStatus::Seeding => 100,
                        WireTransferStatus::Downloading => 40,
                        WireTransferStatus::Accepted => 15,
                        WireTransferStatus::Standby
                        | WireTransferStatus::Paused
                        | WireTransferStatus::Rejected
                        | WireTransferStatus::Cancelled => 0,
                    };
                    state.transfer_progress.insert(update.file_id, pct);
                    return true;
                }
            }
            if let Some(incoming) = state.incoming_offers.get_mut(&update.file_id) {
                if incoming.peer_node_id == remote_node_id
                    && matches!(
                        update.status,
                        WireTransferStatus::Paused
                            | WireTransferStatus::Cancelled
                            | WireTransferStatus::Standby
                    )
                {
                    incoming.status = update.status;
                    return true;
                }
            }
            false
        }
        EnvelopePayload::GroupControl(ctrl_cbor) => {
            let Ok(ctrl) = SignedGroupControl::from_cbor(ctrl_cbor) else {
                return false;
            };
            if ctrl.admin_sign_pubkey != envelope.sender_sign_pubkey {
                return false;
            }
            let gid = match &ctrl.action {
                crate::net::groups::GroupControlAction::CreateGroup { group_id, .. }
                | crate::net::groups::GroupControlAction::AddMember { group_id, .. }
                | crate::net::groups::GroupControlAction::RemoveMember { group_id, .. } => {
                    *group_id
                }
            };
            let Some(mut group) = state.groups.get(&gid).cloned() else {
                return false;
            };
            if apply_signed_group_control(&mut group, &ctrl, &keys.node_dh_key).is_err() {
                return false;
            }
            let new_epoch = group.epoch;
            state.prune_obsolete_epochs(&gid, new_epoch);
            state.groups.upsert(group);
            let _ = state.groups.save(&keys.vault_db_key);
            true
        }
        EnvelopePayload::ControlAck(_)
        | EnvelopePayload::GroupSyncRequest(_)
        | EnvelopePayload::GroupSyncResponse(_) => true,
    }
}

fn ingest_group_gossip_cbor(
    state: &mut NodeState,
    memory_lookup: &MemoryLookup,
    group_id: &[u8; 32],
    cbor: &[u8],
    now: u64,
) -> Result<bool, NetError> {
    let env = GroupGossipEnvelope::from_cbor(cbor)?;
    let group = state
        .groups
        .get(group_id)
        .ok_or(NetError::GroupNotFound)?
        .clone();

    let (payload, _sender_sign_pk) =
        open_group_gossip(&env, &group, &mut state.replay_guard, now)?;

    state.cache_gossip_envelope(*group_id, group.epoch, cbor.to_vec());

    match payload {
        GroupGossipPayload::Offer(offer) => {
            if offer.iroh_blob_hash != offer.vaultblob_blake3 {
                return Err(NetError::BlobHashMismatch);
            }
            for seeder in &offer.seeders {
                if let Ok(addr) = build_endpoint_addr(
                    seeder.node_id,
                    &seeder.direct_addrs,
                    seeder.relay_url.as_deref(),
                ) {
                    memory_lookup.add_endpoint_info(addr);
                }
                state.record_seeder(offer.file_id, seeder.clone());
            }
            let is_new = !state.incoming_group_offers.contains_key(&offer.file_id);
            if is_new {
                state.incoming_group_offers.insert(
                    offer.file_id,
                    IncomingGroupOffer {
                        payload: *offer,
                        status: WireTransferStatus::Standby,
                    },
                );
            }
            Ok(is_new)
        }
        GroupGossipPayload::SeederAnnounce(announce) => {
            if let Ok(addr) = build_endpoint_addr(
                announce.seeder.node_id,
                &announce.seeder.direct_addrs,
                announce.seeder.relay_url.as_deref(),
            ) {
                memory_lookup.add_endpoint_info(addr);
            }
            state.record_seeder(announce.file_id, announce.seeder);
            Ok(false)
        }
    }
}

type GroupSenderMap = Arc<Mutex<HashMap<([u8; 32], u64), GossipSender>>>;
type GroupTaskMap = Arc<Mutex<HashMap<([u8; 32], u64), JoinHandle<()>>>>;

/// Live P2PVault networking node combining `iroh::Endpoint`, `iroh-blobs`, `iroh-gossip`,
/// and the authenticated `CTRL_ALPN` envelope channel.
pub struct P2pNode {
    endpoint: Endpoint,
    router: Router,
    store: StoreHolder,
    gossip: Gossip,
    memory_lookup: MemoryLookup,
    keys: Arc<DerivedKeys>,
    state: Arc<Mutex<NodeState>>,
    group_senders: GroupSenderMap,
    gossip_tasks: GroupTaskMap,
    state_dirty: Arc<AtomicBool>,
    blobs_dir: PathBuf,
    network_mode: NetworkMode,
}

impl P2pNode {
    /// Starts a `P2pNode` derived deterministically from `seed` using `config`.
    pub async fn start(seed: &DeviceRootSeed, config: NodeConfig) -> Result<Self, NetError> {
        let keys = Arc::new(seed.derive_keys()?);
        let blobs_dir = config.state_dir.join("blobs");
        std::fs::create_dir_all(&blobs_dir)?;

        let contacts_path = config.state_dir.join("contacts.vaultdb");
        let groups_path = config.state_dir.join("groups.vaultdb");
        let metadata_path = config.state_dir.join("index.vaultdb");
        let contacts = ContactStore::open_or_create(&contacts_path, &keys.vault_db_key)?;
        let groups = GroupStore::open_or_create(&groups_path, &keys.vault_db_key)?;
        let metadata = VaultMetadataStore::open_or_create(&metadata_path, &keys.vault_db_key)?;

        let secret_key = SecretKey::from_bytes(keys.node_sign_key.as_bytes());
        let memory_lookup = MemoryLookup::new();

        let builder = match config.network_mode {
            NetworkMode::OfflineLoopback => Endpoint::builder(presets::Minimal),
            NetworkMode::DefaultRelay => Endpoint::builder(presets::N0),
        };
        let endpoint = builder
            .secret_key(secret_key)
            .address_lookup(memory_lookup.clone())
            .bind_addr(config.bind_addr)
            .map_err(|e| NetError::InvalidPeerAddress(e.to_string()))?
            .bind()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;

        // Wait briefly for relay registration + external address discovery in DefaultRelay mode
        // so QR/invite links and first outbound connections include live relay information.
        if config.network_mode == NetworkMode::DefaultRelay {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), endpoint.online()).await;
        }

        let store = match config.blob_store_mode {
            BlobStoreMode::Memory => StoreHolder::Mem(MemStore::new()),
            BlobStoreMode::Persistent => {
                let store_dir = config.state_dir.join("iroh-blobs");
                std::fs::create_dir_all(&store_dir)?;
                let fs_store = FsStore::load(&store_dir)
                    .await
                    .map_err(|e| NetError::Transport(e.to_string()))?;
                StoreHolder::Fs(fs_store)
            }
        };

        let gossip = Gossip::builder().spawn(endpoint.clone());

        let state = Arc::new(Mutex::new(NodeState {
            replay_guard: ReplayGuard::default(),
            incoming_offers: HashMap::new(),
            incoming_group_offers: HashMap::new(),
            outgoing_offers: HashMap::new(),
            group_seeders: HashMap::new(),
            group_gossip_cache: HashMap::new(),
            transfer_progress: HashMap::new(),
            contacts,
            groups,
            metadata,
        }));

        let state_dirty = Arc::new(AtomicBool::new(false));
        let blobs_proto = BlobsProtocol::new(store.as_store(), None);
        let ctrl_proto = ControlContext {
            keys: Arc::clone(&keys),
            state: Arc::clone(&state),
            state_dirty: Arc::clone(&state_dirty),
        };

        let router = Router::builder(endpoint.clone())
            .accept(iroh_blobs::ALPN, blobs_proto)
            .accept(iroh_gossip::ALPN, gossip.clone())
            .accept(CTRL_ALPN, ctrl_proto)
            .spawn();

        Ok(Self {
            endpoint,
            router,
            store,
            gossip,
            memory_lookup,
            keys,
            state,
            group_senders: Arc::new(Mutex::new(HashMap::new())),
            gossip_tasks: Arc::new(Mutex::new(HashMap::new())),
            state_dirty,
            blobs_dir,
            network_mode: config.network_mode,
        })
    }

    /// Waits briefly for the Iroh endpoint to register with its home relay in `DefaultRelay` mode.
    pub async fn ensure_online(&self) {
        if self.network_mode == NetworkMode::DefaultRelay {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(4),
                self.endpoint.online(),
            )
            .await;
        }
    }

    /// Returns `true` and clears the dirty flag if background network tasks
    /// mutated offers, transfer statuses, or group state since the last check.
    pub fn take_state_dirty(&self) -> bool {
        self.state_dirty.swap(false, Ordering::AcqRel)
    }

    /// Returns this node's 32-byte Iroh `EndpointId` (Ed25519 public key bytes).
    pub fn node_id(&self) -> [u8; 32] {
        *self.endpoint.id().as_bytes()
    }

    /// Returns this node's `NodeSignKey` Ed25519 public key bytes.
    pub fn sign_pubkey(&self) -> [u8; 32] {
        self.keys.node_sign_key.public_key().to_bytes()
    }

    /// Returns this node's `NodeDhKey` X25519 public key bytes.
    pub fn dh_pubkey(&self) -> [u8; 32] {
        *self.keys.node_dh_key.public_key().as_bytes()
    }

    /// Returns the currently bound socket addresses of this endpoint.
    pub fn direct_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint.addr().ip_addrs().copied().collect()
    }

    /// Returns the active `EndpointAddr` for this node.
    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Returns a `SeederInfo` describing how peers can reach this node.
    pub fn current_seeder_info(&self) -> SeederInfo {
        let addr = self.endpoint.addr();
        let direct_addrs = addr.ip_addrs().map(|s| s.to_string()).collect();
        let relay_url = if self.network_mode == NetworkMode::DefaultRelay {
            addr.relay_urls().next().map(|u| u.to_string())
        } else {
            None
        };
        SeederInfo {
            node_id: self.node_id(),
            direct_addrs,
            relay_url,
        }
    }

    /// Registers a peer's reachable address into `MemoryLookup`.
    pub fn register_peer_addr(
        &self,
        node_id: [u8; 32],
        direct_addrs: &[String],
        relay_url: Option<&str>,
    ) -> Result<(), NetError> {
        let addr = build_endpoint_addr(node_id, direct_addrs, relay_url)?;
        self.memory_lookup.add_endpoint_info(addr);
        Ok(())
    }

    /// Builds a fresh `InviteTicket` carrying this node's public keys and reachable addresses.
    pub fn create_invite_ticket(
        &self,
        ttl_secs: Option<u64>,
        group_id: Option<[u8; 32]>,
    ) -> InviteTicket {
        let info = self.current_seeder_info();
        InviteTicket::new(
            self.node_id(),
            self.sign_pubkey(),
            self.dh_pubkey(),
            info.direct_addrs,
            info.relay_url,
            now_unix_s(),
            ttl_secs.unwrap_or(DEFAULT_INVITE_TTL_SECS),
            group_id,
        )
    }

    /// Validates an `InviteTicket`, registers its address in `MemoryLookup`, and persists the peer
    /// inside the encrypted `ContactStore`.
    pub async fn pair_with_ticket(
        &self,
        ticket: &InviteTicket,
        label: impl Into<String>,
    ) -> Result<ContactRecord, NetError> {
        let now = now_unix_s();
        if ticket.is_expired(now) {
            return Err(NetError::InviteExpired);
        }

        self.register_peer_addr(
            ticket.node_id,
            &ticket.direct_addrs,
            ticket.relay_url.as_deref(),
        )?;

        let contact = ContactRecord {
            node_id: ticket.node_id,
            sign_pubkey: ticket.sign_pubkey,
            dh_pubkey: ticket.dh_pubkey,
            label: label.into(),
            direct_addrs: ticket.direct_addrs.clone(),
            relay_url: ticket.relay_url.clone(),
            paired_at: now,
        };

        let mut guard = self.state.lock().await;
        guard.contacts.upsert(contact.clone());
        guard.contacts.save(&self.keys.vault_db_key)?;
        Ok(contact)
    }

    /// Persists a `GroupState` inside the encrypted `GroupStore`.
    pub async fn register_group(&self, state: GroupState) -> Result<(), NetError> {
        let mut guard = self.state.lock().await;
        guard.groups.upsert(state);
        guard.groups.save(&self.keys.vault_db_key)?;
        Ok(())
    }

    /// Fetches a persisted `GroupState` by `group_id`.
    pub async fn get_group(&self, group_id: &[u8; 32]) -> Option<GroupState> {
        let guard = self.state.lock().await;
        guard.groups.get(group_id).cloned()
    }

    /// Lists all persisted groups.
    pub async fn list_groups(&self) -> Vec<GroupState> {
        let guard = self.state.lock().await;
        guard.groups.list_all().into_iter().cloned().collect()
    }

    /// Subscribes to the current epoch `iroh-gossip` topic for `group_id` and spawns a listener
    /// task that decrypts, verifies, caches, and ingests `Offer` and `SeederAnnounce` messages.
    pub async fn join_group_topic(
        &self,
        group_id: &[u8; 32],
        bootstrap_node_ids: Vec<[u8; 32]>,
    ) -> Result<(), NetError> {
        let group = self
            .get_group(group_id)
            .await
            .ok_or(NetError::GroupNotFound)?;
        let topic_key = (group.group_id, group.epoch);
        let topic_id = TopicId::from_bytes(group.current_topic_id());

        let mut bootstrap = Vec::with_capacity(bootstrap_node_ids.len());
        for id_bytes in bootstrap_node_ids {
            if id_bytes != self.node_id() {
                bootstrap.push(
                    EndpointId::from_bytes(&id_bytes).map_err(|_| NetError::InvalidSignature)?,
                );
            }
        }

        let topic = self
            .gossip
            .subscribe(topic_id, bootstrap)
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let (sender, mut receiver) = topic.split();

        {
            let mut senders = self.group_senders.lock().await;
            senders.insert(topic_key, sender);
        }

        let state = Arc::clone(&self.state);
        let lookup = self.memory_lookup.clone();
        let state_dirty = Arc::clone(&self.state_dirty);
        let gid = *group_id;
        let handle = tokio::spawn(async move {
            while let Some(event) = receiver.next().await {
                if let Ok(GossipEvent::Received(msg)) = event {
                    let mut guard = state.lock().await;
                    if let Ok(true) = ingest_group_gossip_cbor(
                        &mut guard,
                        &lookup,
                        &gid,
                        msg.content.as_ref(),
                        now_unix_s(),
                    ) {
                        state_dirty.store(true, Ordering::Release);
                    }
                }
            }
        });

        let mut tasks = self.gossip_tasks.lock().await;
        if let Some(prev) = tasks.insert(topic_key, handle) {
            prev.abort();
        }
        Ok(())
    }

    /// Encrypts `src_path` into a `.vaultblob`, imports it into `iroh-blobs` (zero re-encryption),
    /// wraps the `FileRootKey` individually for every group member, caches the encrypted envelope
    /// for offline→online catch-up sync, and broadcasts it over `iroh-gossip`.
    pub async fn send_group_file_offer(
        &self,
        group_id: &[u8; 32],
        src_path: &Path,
        display_name: impl Into<String>,
        mime_type: impl Into<String>,
    ) -> Result<[u8; FILE_ID_LEN], NetError> {
        let group = self
            .get_group(group_id)
            .await
            .ok_or(NetError::GroupNotFound)?;

        let mut file_id = [0u8; FILE_ID_LEN];
        OsRng.fill_bytes(&mut file_id);
        let file_key = FileRootKey::generate();
        let file_id_hex = hex::encode(file_id);
        let blob_rel = format!("blobs/{file_id_hex}.vaultblob");
        let blob_path = self.blobs_dir.join(format!("{file_id_hex}.vaultblob"));

        let (_, plaintext_size) = encrypt_file(src_path, &blob_path, &file_key, file_id)?;
        let blob_size = std::fs::metadata(&blob_path)?.len();
        let vaultblob_blake3 = hash_blob(&blob_path)?;

        let tag_info = self
            .store
            .as_store()
            .blobs()
            .add_path(&blob_path)
            .with_tag()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let iroh_blob_hash = *tag_info.hash.as_bytes();
        if iroh_blob_hash != vaultblob_blake3 {
            return Err(NetError::BlobHashMismatch);
        }

        let created_at = now_unix_s();
        let display_name = display_name.into();
        let mime_type = mime_type.into();
        let meta = FileMetaPlain {
            display_name: display_name.clone(),
            mime_type: mime_type.clone(),
            created_at,
        };
        let encrypted_meta =
            EncryptedFileMeta::seal(&file_key, &file_id, &vaultblob_blake3, &meta)?;

        let mut wrapped_keys = Vec::with_capacity(group.members.len());
        for member in &group.members {
            wrapped_keys.push(wrap_file_key_for_peer(
                &member.dh_pubkey,
                &vaultblob_blake3,
                &file_key,
            )?);
        }

        let self_seeder = self.current_seeder_info();
        let offer_payload = GroupFileOfferPayload {
            group_id: group.group_id,
            epoch: group.epoch,
            file_id,
            iroh_blob_hash,
            vaultblob_blake3,
            blob_size,
            plaintext_size,
            encrypted_meta,
            sender_node_id: self.node_id(),
            seeders: vec![self_seeder.clone()],
            wrapped_keys,
        };

        let gossip_env = seal_group_gossip(
            &group,
            &self.keys.node_sign_key,
            GroupGossipPayload::Offer(Box::new(offer_payload)),
            created_at,
        )?;
        let cbor = gossip_env.to_cbor()?;

        let local_wrapped = wrap_file_key(&self.keys.local_wrap_key, &file_id, &file_key)?;
        let record = VaultRecord {
            file_id,
            display_name,
            mime_type,
            plaintext_size,
            blob_path_rel: blob_rel,
            blob_hash: vaultblob_blake3,
            group_id: Some(group.group_id),
            transfer_status: TransferStatus::Seeding,
            created_at,
            wrapped_file_key: local_wrapped,
        };

        {
            let mut guard = self.state.lock().await;
            guard.metadata.upsert(record);
            guard.metadata.save(&self.keys.vault_db_key)?;
            guard.record_seeder(file_id, self_seeder);
            guard.cache_gossip_envelope(group.group_id, group.epoch, cbor.clone());
            guard.outgoing_offers.insert(
                file_id,
                OutgoingOffer {
                    peer_node_id: self.node_id(),
                    group_id: Some(group.group_id),
                    blob_size,
                    plaintext_size,
                    vaultblob_blake3,
                    status: WireTransferStatus::Standby,
                },
            );
            self.state_dirty.store(true, Ordering::Release);
        }

        if let Some(sender) = self
            .group_senders
            .lock()
            .await
            .get(&(group.group_id, group.epoch))
            .cloned()
        {
            sender
                .broadcast(cbor.into())
                .await
                .map_err(|e| NetError::Transport(e.to_string()))?;
        }

        Ok(file_id)
    }

    /// Requests cached topic-encrypted group offers and seeder announcements from an online group
    /// member via `CTRL_ALPN` (used for offline→online catch-up without any central server).
    pub async fn sync_group_from_peer(
        &self,
        group_id: &[u8; 32],
        peer_node_id: &[u8; 32],
    ) -> Result<usize, NetError> {
        let group = self
            .get_group(group_id)
            .await
            .ok_or(NetError::GroupNotFound)?;
        let peer_member = group
            .members
            .iter()
            .find(|m| &m.node_id == peer_node_id)
            .cloned()
            .ok_or(NetError::ContactNotFound)?;

        let (_, peer_addr) = self.resolve_peer_contact(peer_node_id).await?;
        let req_env = SignedEnvelope::sign(
            &self.keys.node_sign_key,
            EnvelopePayload::GroupSyncRequest(crate::net::envelope::GroupSyncRequestPayload {
                group_id: group.group_id,
                epoch: group.epoch,
            }),
            now_unix_s(),
        )?;

        let resp_env = self
            .send_control_request(peer_addr, &peer_member.sign_pubkey, &req_env)
            .await?;

        let envelopes_cbor = match resp_env.payload {
            EnvelopePayload::GroupSyncResponse(resp) => resp.envelopes_cbor,
            _ => {
                return Err(NetError::InvalidStateTransition(
                    "unexpected group sync response",
                ))
            }
        };

        let now = now_unix_s();
        let mut new_offers = 0usize;
        let mut guard = self.state.lock().await;
        for cbor in envelopes_cbor {
            if let Ok(is_new) =
                ingest_group_gossip_cbor(&mut guard, &self.memory_lookup, group_id, &cbor, now)
            {
                if is_new {
                    new_offers += 1;
                }
            }
        }
        if new_offers > 0 {
            self.state_dirty.store(true, Ordering::Release);
        }
        Ok(new_offers)
    }

    /// Accepts a `Standby` group offer, downloads the encrypted `.vaultblob` from all known
    /// seeders (multi-provider `SplitStrategy::Split` with automatic per-seeder fallback), verifies
    /// integrity (`verify_all` + BLAKE3), stores it locally, enters `Seeding`, and announces self
    /// as a seeder to the group.
    pub async fn accept_group_offer(
        &self,
        file_id: &[u8; FILE_ID_LEN],
    ) -> Result<AcceptedTransferInfo, NetError> {
        let (offer, mut seeders) = {
            let mut guard = self.state.lock().await;
            let entry = guard
                .incoming_group_offers
                .get_mut(file_id)
                .ok_or(NetError::OfferNotFound)?;
            if entry.status != WireTransferStatus::Standby {
                return Err(NetError::InvalidStateTransition(
                    "only Standby group offers can be accepted",
                ));
            }
            entry.status = WireTransferStatus::Accepted;
            let offer = entry.payload.clone();
            let mut list = guard
                .group_seeders
                .get(file_id)
                .cloned()
                .unwrap_or_default();
            for s in &offer.seeders {
                if !list.iter().any(|existing| existing.node_id == s.node_id) {
                    list.push(s.clone());
                }
            }
            (offer, list)
        };

        let self_id = self.node_id();
        seeders.retain(|s| s.node_id != self_id);
        if seeders.is_empty() {
            return Err(NetError::Transport("no seeders available for group offer".into()));
        }

        let file_key = unwrap_group_offer_key(&offer, &self.keys.node_dh_key)?;
        let meta = offer
            .encrypted_meta
            .open(&file_key, &offer.file_id, &offer.vaultblob_blake3)?;

        {
            let mut guard = self.state.lock().await;
            if let Some(entry) = guard.incoming_group_offers.get_mut(file_id) {
                entry.status = WireTransferStatus::Downloading;
            }
        }

        let mut provider_ids = Vec::with_capacity(seeders.len());
        for seeder in &seeders {
            if let Ok(addr) = build_endpoint_addr(
                seeder.node_id,
                &seeder.direct_addrs,
                seeder.relay_url.as_deref(),
            ) {
                self.memory_lookup.add_endpoint_info(addr);
            }
            if let Ok(id) = EndpointId::from_bytes(&seeder.node_id) {
                provider_ids.push(id);
            }
        }

        let iroh_hash = IrohHash::from_bytes(offer.iroh_blob_hash);
        self.download_from_seeders(iroh_hash, &provider_ids).await?;

        let file_id_hex = hex::encode(file_id);
        let blob_rel = format!("blobs/{file_id_hex}.vaultblob");
        let blob_path = self.blobs_dir.join(format!("{file_id_hex}.vaultblob"));

        self.store
            .as_store()
            .blobs()
            .export(iroh_hash, &blob_path)
            .finish()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;

        let disk_size = std::fs::metadata(&blob_path)?.len();
        let actual_hash = hash_blob(&blob_path)?;
        if disk_size != offer.blob_size || actual_hash != offer.vaultblob_blake3 {
            let _ = std::fs::remove_file(&blob_path);
            return Err(NetError::BlobHashMismatch);
        }

        let reader = VaultBlobReader::open(
            &blob_path,
            FileRootKey::from_bytes(*file_key.as_bytes()),
        )?;
        if reader.header().file_id != *file_id || reader.plaintext_size() != offer.plaintext_size {
            let _ = std::fs::remove_file(&blob_path);
            return Err(NetError::BlobHashMismatch);
        }
        if let Err(err) = reader.verify_all() {
            let _ = std::fs::remove_file(&blob_path);
            return Err(NetError::Vault(err));
        }

        let local_wrapped = wrap_file_key(&self.keys.local_wrap_key, file_id, &file_key)?;
        let record = VaultRecord {
            file_id: *file_id,
            display_name: meta.display_name.clone(),
            mime_type: meta.mime_type.clone(),
            plaintext_size: offer.plaintext_size,
            blob_path_rel: blob_rel,
            blob_hash: offer.vaultblob_blake3,
            group_id: Some(offer.group_id),
            transfer_status: TransferStatus::Seeding,
            created_at: meta.created_at,
            wrapped_file_key: local_wrapped,
        };

        let self_seeder = self.current_seeder_info();
        let announce_cbor = if let Some(group) = self.get_group(&offer.group_id).await {
            let announce = GroupSeederAnnounce {
                group_id: group.group_id,
                epoch: group.epoch,
                file_id: *file_id,
                vaultblob_blake3: offer.vaultblob_blake3,
                seeder: self_seeder.clone(),
            };
            let env = seal_group_gossip(
                &group,
                &self.keys.node_sign_key,
                GroupGossipPayload::SeederAnnounce(announce),
                now_unix_s(),
            )?;
            Some(((group.group_id, group.epoch), env.to_cbor()?))
        } else {
            None
        };

        {
            let mut guard = self.state.lock().await;
            guard.metadata.upsert(record);
            guard.metadata.save(&self.keys.vault_db_key)?;
            guard.record_seeder(*file_id, self_seeder);
            if let Some(entry) = guard.incoming_group_offers.get_mut(file_id) {
                entry.status = WireTransferStatus::Seeding;
            }
            if let Some(((gid, epoch), ref cbor)) = announce_cbor {
                guard.cache_gossip_envelope(gid, epoch, cbor.clone());
            }
        }

        if let Some((topic_key, cbor)) = announce_cbor {
            if let Some(sender) = self.group_senders.lock().await.get(&topic_key).cloned() {
                let _ = sender.broadcast(cbor.into()).await;
            }
        }

        Ok(AcceptedTransferInfo {
            file_id: *file_id,
            blob_path,
            plaintext_size: offer.plaintext_size,
            blob_size: offer.blob_size,
            vaultblob_blake3: offer.vaultblob_blake3,
            mime_type: meta.mime_type,
            display_name: meta.display_name,
        })
    }

    /// Rejects a `Standby` incoming group offer without downloading any bytes.
    pub async fn reject_group_offer(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<(), NetError> {
        let mut guard = self.state.lock().await;
        let entry = guard
            .incoming_group_offers
            .get_mut(file_id)
            .ok_or(NetError::OfferNotFound)?;
        if entry.status != WireTransferStatus::Standby {
            return Err(NetError::InvalidStateTransition(
                "only Standby group offers can be rejected",
            ));
        }
        entry.status = WireTransferStatus::Rejected;
        Ok(())
    }

    /// Returns all known seeders for a given group `file_id`.
    pub async fn list_group_seeders(&self, file_id: &[u8; FILE_ID_LEN]) -> Vec<SeederInfo> {
        let guard = self.state.lock().await;
        guard.group_seeders.get(file_id).cloned().unwrap_or_default()
    }

    /// Downloads a blob using multi-provider `SplitStrategy::Split` when multiple seeders are
    /// available, falling back sequentially across individual seeders if a provider is offline.
    async fn download_from_seeders(
        &self,
        hash: IrohHash,
        providers: &[EndpointId],
    ) -> Result<(), NetError> {
        let downloader = self.store.as_store().downloader(&self.endpoint);
        let mut last_err = String::from("no reachable seeders");

        if providers.len() > 1 {
            let opts = DownloadOptions {
                request: iroh_blobs::protocol::GetRequest::blob(hash).into(),
                providers: Arc::new(providers.to_vec()),
                strategy: SplitStrategy::Split,
            };
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                downloader.download_with_opts(opts),
            )
            .await
            {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => last_err = e.to_string(),
                Err(_) => last_err = "multi-seeder download timed out".to_string(),
            }
        }

        for provider in providers {
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                downloader.download(hash, vec![*provider]),
            )
            .await
            {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => last_err = e.to_string(),
                Err(_) => last_err = "single-seeder download timed out".to_string(),
            }
        }

        Err(NetError::Transport(last_err))
    }

    /// Registers a peer's reachable address into `MemoryLookup` from stored contact data.
    async fn resolve_peer_contact(
        &self,
        peer_node_id: &[u8; 32],
    ) -> Result<(Option<ContactRecord>, EndpointAddr), NetError> {
        let contact = {
            let guard = self.state.lock().await;
            guard.contacts.get(peer_node_id).cloned()
        };
        if let Some(c) = contact {
            let addr =
                build_endpoint_addr(c.node_id, &c.direct_addrs, c.relay_url.as_deref())?;
            if !c.direct_addrs.is_empty() || c.relay_url.is_some() {
                self.memory_lookup.add_endpoint_info(addr.clone());
            }
            return Ok((Some(c), addr));
        }

        // Fall back to direct EndpointId if already registered in MemoryLookup (e.g. via gossip).
        let id = EndpointId::from_bytes(peer_node_id).map_err(|_| NetError::InvalidSignature)?;
        if let Some(info) = self.memory_lookup.get_endpoint_info(id) {
            let addr = EndpointAddr::from_parts(id, info.addrs().cloned());
            return Ok((None, addr));
        }
        Err(NetError::ContactNotFound)
    }

    /// Encrypts `src_path` into a `.vaultblob`, imports it into `iroh-blobs` with zero
    /// re-encryption, sends an authenticated 1v1 `FileOffer` over `CTRL_ALPN`, and records it.
    pub async fn send_file_offer(
        &self,
        peer_node_id: &[u8; 32],
        src_path: &Path,
        display_name: impl Into<String>,
        mime_type: impl Into<String>,
        group_id: Option<[u8; 32]>,
    ) -> Result<[u8; FILE_ID_LEN], NetError> {
        let (contact_opt, peer_addr) = self.resolve_peer_contact(peer_node_id).await?;
        let contact = contact_opt.ok_or(NetError::ContactNotFound)?;

        let mut file_id = [0u8; FILE_ID_LEN];
        OsRng.fill_bytes(&mut file_id);
        let file_key = FileRootKey::generate();
        let file_id_hex = hex::encode(file_id);
        let blob_rel = format!("blobs/{file_id_hex}.vaultblob");
        let blob_path = self.blobs_dir.join(format!("{file_id_hex}.vaultblob"));

        let (_, plaintext_size) = encrypt_file(src_path, &blob_path, &file_key, file_id)?;
        let blob_size = std::fs::metadata(&blob_path)?.len();
        let vaultblob_blake3 = hash_blob(&blob_path)?;

        let tag_info = self
            .store
            .as_store()
            .blobs()
            .add_path(&blob_path)
            .with_tag()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let iroh_blob_hash = *tag_info.hash.as_bytes();
        if iroh_blob_hash != vaultblob_blake3 {
            return Err(NetError::BlobHashMismatch);
        }

        let created_at = now_unix_s();
        let display_name = display_name.into();
        let mime_type = mime_type.into();
        let meta = FileMetaPlain {
            display_name: display_name.clone(),
            mime_type: mime_type.clone(),
            created_at,
        };
        let encrypted_meta =
            EncryptedFileMeta::seal(&file_key, &file_id, &vaultblob_blake3, &meta)?;
        let wrapped_file_key =
            wrap_file_key_for_peer(&contact.dh_pubkey, &vaultblob_blake3, &file_key)?;

        let offer_payload = FileOfferPayload {
            file_id,
            iroh_blob_hash,
            vaultblob_blake3,
            blob_size,
            plaintext_size,
            wrapped_file_key,
            encrypted_meta,
            group_id,
        };

        let envelope = SignedEnvelope::sign(
            &self.keys.node_sign_key,
            EnvelopePayload::FileOffer(Box::new(offer_payload)),
            created_at,
        )?;
        let ack = self
            .send_control_envelope(peer_addr, &contact.sign_pubkey, &envelope)
            .await?;
        if !ack {
            return Err(NetError::Transport("peer rejected control envelope".into()));
        }

        let local_wrapped = wrap_file_key(&self.keys.local_wrap_key, &file_id, &file_key)?;
        let record = VaultRecord {
            file_id,
            display_name,
            mime_type,
            plaintext_size,
            blob_path_rel: blob_rel,
            blob_hash: vaultblob_blake3,
            group_id,
            transfer_status: TransferStatus::Seeding,
            created_at,
            wrapped_file_key: local_wrapped,
        };

        let mut guard = self.state.lock().await;
        guard.metadata.upsert(record);
        guard.metadata.save(&self.keys.vault_db_key)?;
        guard.outgoing_offers.insert(
            file_id,
            OutgoingOffer {
                peer_node_id: contact.node_id,
                group_id,
                blob_size,
                plaintext_size,
                vaultblob_blake3,
                status: WireTransferStatus::Standby,
            },
        );
        self.state_dirty.store(true, Ordering::Release);
        Ok(file_id)
    }

    /// Accepts a `Standby` incoming 1v1 offer, downloads the encrypted `.vaultblob` via
    /// `iroh-blobs`, verifies its BLAKE3 hash and Poly1305 chunks (`verify_all`), persists it in
    /// the encrypted vault metadata store, and transitions to `Seeding`.
    pub async fn accept_offer(
        &self,
        file_id: &[u8; FILE_ID_LEN],
    ) -> Result<AcceptedTransferInfo, NetError> {
        let (peer_node_id, sender_sign_pubkey, payload) = {
            let mut guard = self.state.lock().await;
            let offer = guard
                .incoming_offers
                .get_mut(file_id)
                .ok_or(NetError::OfferNotFound)?;
            if offer.status != WireTransferStatus::Standby {
                return Err(NetError::InvalidStateTransition(
                    "only Standby offers can be accepted",
                ));
            }
            offer.status = WireTransferStatus::Accepted;
            (
                offer.peer_node_id,
                offer.sender_sign_pubkey,
                offer.payload.clone(),
            )
        };

        let file_key = unwrap_file_key_for_peer(
            &self.keys.node_dh_key,
            &payload.vaultblob_blake3,
            &payload.wrapped_file_key,
        )?;
        let meta = payload
            .encrypted_meta
            .open(&file_key, &payload.file_id, &payload.vaultblob_blake3)?;

        let peer_addr_opt = self.resolve_peer_contact(&peer_node_id).await.ok();
        if let Some((_, ref addr)) = peer_addr_opt {
            let _ = self
                .send_best_effort_status(
                    addr.clone(),
                    &sender_sign_pubkey,
                    *file_id,
                    EnvelopePayload::OfferResponse(OfferResponsePayload {
                        file_id: *file_id,
                        accepted: true,
                    }),
                )
                .await;
            let _ = self
                .send_best_effort_status(
                    addr.clone(),
                    &sender_sign_pubkey,
                    *file_id,
                    EnvelopePayload::TransferStatusUpdate(TransferStatusUpdatePayload {
                        file_id: *file_id,
                        status: WireTransferStatus::Downloading,
                    }),
                )
                .await;
        }

        {
            let mut guard = self.state.lock().await;
            if let Some(offer) = guard.incoming_offers.get_mut(file_id) {
                offer.status = WireTransferStatus::Downloading;
            }
            guard.transfer_progress.insert(*file_id, 25);
        }
        self.state_dirty.store(true, Ordering::Release);

        let iroh_hash = IrohHash::from_bytes(payload.iroh_blob_hash);
        let peer_id =
            EndpointId::from_bytes(&peer_node_id).map_err(|_| NetError::InvalidSignature)?;
        let downloader = self.store.as_store().downloader(&self.endpoint);
        downloader
            .download(iroh_hash, vec![peer_id])
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;

        {
            let mut guard = self.state.lock().await;
            if let Some(offer) = guard.incoming_offers.get(file_id) {
                if offer.status == WireTransferStatus::Cancelled {
                    return Err(NetError::InvalidStateTransition("transfer cancelled"));
                }
                if offer.status == WireTransferStatus::Paused {
                    return Err(NetError::InvalidStateTransition("transfer paused"));
                }
            }
            guard.transfer_progress.insert(*file_id, 80);
        }
        self.state_dirty.store(true, Ordering::Release);

        let file_id_hex = hex::encode(file_id);
        let blob_rel = format!("blobs/{file_id_hex}.vaultblob");
        let blob_path = self.blobs_dir.join(format!("{file_id_hex}.vaultblob"));

        self.store
            .as_store()
            .blobs()
            .export(iroh_hash, &blob_path)
            .finish()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;

        let disk_size = std::fs::metadata(&blob_path)?.len();
        let actual_hash = hash_blob(&blob_path)?;
        if disk_size != payload.blob_size || actual_hash != payload.vaultblob_blake3 {
            let _ = std::fs::remove_file(&blob_path);
            return Err(NetError::BlobHashMismatch);
        }

        let reader = VaultBlobReader::open(
            &blob_path,
            FileRootKey::from_bytes(*file_key.as_bytes()),
        )?;
        if reader.header().file_id != *file_id || reader.plaintext_size() != payload.plaintext_size {
            let _ = std::fs::remove_file(&blob_path);
            return Err(NetError::BlobHashMismatch);
        }
        if let Err(err) = reader.verify_all() {
            let _ = std::fs::remove_file(&blob_path);
            return Err(NetError::Vault(err));
        }

        let local_wrapped = wrap_file_key(&self.keys.local_wrap_key, file_id, &file_key)?;
        let record = VaultRecord {
            file_id: *file_id,
            display_name: meta.display_name.clone(),
            mime_type: meta.mime_type.clone(),
            plaintext_size: payload.plaintext_size,
            blob_path_rel: blob_rel,
            blob_hash: payload.vaultblob_blake3,
            group_id: payload.group_id,
            transfer_status: TransferStatus::Seeding,
            created_at: meta.created_at,
            wrapped_file_key: local_wrapped,
        };

        {
            let mut guard = self.state.lock().await;
            guard.metadata.upsert(record);
            guard.metadata.save(&self.keys.vault_db_key)?;
            if let Some(offer) = guard.incoming_offers.get_mut(file_id) {
                offer.status = WireTransferStatus::Seeding;
            }
            guard.transfer_progress.insert(*file_id, 100);
        }
        self.state_dirty.store(true, Ordering::Release);

        if let Some((_, addr)) = peer_addr_opt {
            let _ = self
                .send_best_effort_status(
                    addr,
                    &sender_sign_pubkey,
                    *file_id,
                    EnvelopePayload::TransferStatusUpdate(TransferStatusUpdatePayload {
                        file_id: *file_id,
                        status: WireTransferStatus::Seeding,
                    }),
                )
                .await;
        }

        Ok(AcceptedTransferInfo {
            file_id: *file_id,
            blob_path,
            plaintext_size: payload.plaintext_size,
            blob_size: payload.blob_size,
            vaultblob_blake3: payload.vaultblob_blake3,
            mime_type: meta.mime_type,
            display_name: meta.display_name,
        })
    }

    /// Rejects a `Standby` incoming 1v1 offer without downloading any bytes.
    pub async fn reject_offer(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<(), NetError> {
        let (peer_node_id, sender_sign_pubkey) = {
            let mut guard = self.state.lock().await;
            let offer = guard
                .incoming_offers
                .get_mut(file_id)
                .ok_or(NetError::OfferNotFound)?;
            if offer.status != WireTransferStatus::Standby {
                return Err(NetError::InvalidStateTransition(
                    "only Standby offers can be rejected",
                ));
            }
            offer.status = WireTransferStatus::Rejected;
            (offer.peer_node_id, offer.sender_sign_pubkey)
        };

        if let Ok((_, addr)) = self.resolve_peer_contact(&peer_node_id).await {
            let _ = self
                .send_best_effort_status(
                    addr,
                    &sender_sign_pubkey,
                    *file_id,
                    EnvelopePayload::OfferResponse(OfferResponsePayload {
                        file_id: *file_id,
                        accepted: false,
                    }),
                )
                .await;
        }
        Ok(())
    }

    /// Explicitly decrypts a vault file to `output_path` (for CLI `--output` or explicit export).
    pub async fn decrypt_vault_file(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        output_path: &Path,
    ) -> Result<u64, NetError> {
        let (blob_rel, wrapped_key) = {
            let guard = self.state.lock().await;
            let record = guard
                .metadata
                .get(file_id)
                .ok_or(NetError::OfferNotFound)?;
            (record.blob_path_rel.clone(), record.wrapped_file_key.clone())
        };

        let file_key = unwrap_file_key(&self.keys.local_wrap_key, file_id, &wrapped_key)?;
        let safe_rel = validate_blob_path_rel(&blob_rel)?;
        let state_dir = self.blobs_dir.parent().unwrap_or_else(|| Path::new("."));
        let blob_path = state_dir.join(safe_rel);
        let reader = VaultBlobReader::open(
            &blob_path,
            FileRootKey::from_bytes(*file_key.as_bytes()),
        )?;
        if reader.header().file_id != *file_id {
            return Err(NetError::BlobHashMismatch);
        }

        if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut out_file = std::fs::File::create(output_path)?;
        let written = decrypt_to_writer(&blob_path, file_key, &mut out_file)?;
        Ok(written)
    }

    /// Pauses an active or pending outgoing/incoming transfer and notifies the peer best-effort.
    pub async fn pause_transfer(
        &self,
        file_id: &[u8; FILE_ID_LEN],
    ) -> Result<WireTransferStatus, NetError> {
        let notify_target = {
            let mut guard = self.state.lock().await;
            let mut notify_peer: Option<[u8; 32]> = None;
            let mut found = false;
            if let Some(o) = guard.outgoing_offers.get_mut(file_id) {
                if matches!(
                    o.status,
                    WireTransferStatus::Standby
                        | WireTransferStatus::Accepted
                        | WireTransferStatus::Downloading
                ) {
                    o.status = WireTransferStatus::Paused;
                    notify_peer = Some(o.peer_node_id);
                    found = true;
                }
            }
            if !found {
                if let Some(o) = guard.incoming_offers.get_mut(file_id) {
                    if matches!(
                        o.status,
                        WireTransferStatus::Standby
                            | WireTransferStatus::Accepted
                            | WireTransferStatus::Downloading
                    ) {
                        o.status = WireTransferStatus::Paused;
                        notify_peer = Some(o.peer_node_id);
                        found = true;
                    }
                }
            }
            if !found {
                if let Some(o) = guard.incoming_group_offers.get_mut(file_id) {
                    if matches!(
                        o.status,
                        WireTransferStatus::Standby
                            | WireTransferStatus::Accepted
                            | WireTransferStatus::Downloading
                    ) {
                        o.status = WireTransferStatus::Paused;
                        found = true;
                    }
                }
            }
            if !found {
                return Err(NetError::OfferNotFound);
            }
            notify_peer.map(|pid| (pid, guard.contacts.get(&pid).cloned()))
        };
        self.state_dirty.store(true, Ordering::Release);
        if let Some((_, Some(contact))) = notify_target {
            if let Ok(addr) =
                build_endpoint_addr(contact.node_id, &contact.direct_addrs, contact.relay_url.as_deref())
            {
                let _ = self
                    .send_best_effort_status(
                        addr,
                        &contact.sign_pubkey,
                        *file_id,
                        EnvelopePayload::TransferStatusUpdate(TransferStatusUpdatePayload {
                            file_id: *file_id,
                            status: WireTransferStatus::Paused,
                        }),
                    )
                    .await;
            }
        }
        Ok(WireTransferStatus::Paused)
    }

    /// Resumes a paused outgoing or incoming transfer back to `Standby` and notifies the peer best-effort.
    pub async fn resume_transfer(
        &self,
        file_id: &[u8; FILE_ID_LEN],
    ) -> Result<WireTransferStatus, NetError> {
        let notify_target = {
            let mut guard = self.state.lock().await;
            let mut notify_peer: Option<[u8; 32]> = None;
            let mut found = false;
            if let Some(o) = guard.outgoing_offers.get_mut(file_id) {
                if o.status == WireTransferStatus::Paused {
                    o.status = WireTransferStatus::Standby;
                    notify_peer = Some(o.peer_node_id);
                    found = true;
                }
            }
            if !found {
                if let Some(o) = guard.incoming_offers.get_mut(file_id) {
                    if o.status == WireTransferStatus::Paused {
                        o.status = WireTransferStatus::Standby;
                        notify_peer = Some(o.peer_node_id);
                        found = true;
                    }
                }
            }
            if !found {
                if let Some(o) = guard.incoming_group_offers.get_mut(file_id) {
                    if o.status == WireTransferStatus::Paused {
                        o.status = WireTransferStatus::Standby;
                        found = true;
                    }
                }
            }
            if !found {
                return Err(NetError::OfferNotFound);
            }
            notify_peer.map(|pid| (pid, guard.contacts.get(&pid).cloned()))
        };
        self.state_dirty.store(true, Ordering::Release);
        if let Some((_, Some(contact))) = notify_target {
            if let Ok(addr) =
                build_endpoint_addr(contact.node_id, &contact.direct_addrs, contact.relay_url.as_deref())
            {
                let _ = self
                    .send_best_effort_status(
                        addr,
                        &contact.sign_pubkey,
                        *file_id,
                        EnvelopePayload::TransferStatusUpdate(TransferStatusUpdatePayload {
                            file_id: *file_id,
                            status: WireTransferStatus::Standby,
                        }),
                    )
                    .await;
            }
        }
        Ok(WireTransferStatus::Standby)
    }

    /// Cancels/stops an outgoing or incoming transfer and notifies the peer best-effort.
    pub async fn cancel_transfer(
        &self,
        file_id: &[u8; FILE_ID_LEN],
    ) -> Result<WireTransferStatus, NetError> {
        let notify_target = {
            let mut guard = self.state.lock().await;
            let mut notify_peer: Option<[u8; 32]> = None;
            let mut found = false;
            if let Some(o) = guard.outgoing_offers.get_mut(file_id) {
                if !matches!(
                    o.status,
                    WireTransferStatus::Seeding
                        | WireTransferStatus::Rejected
                        | WireTransferStatus::Cancelled
                ) {
                    o.status = WireTransferStatus::Cancelled;
                    notify_peer = Some(o.peer_node_id);
                    found = true;
                }
            }
            if !found {
                if let Some(o) = guard.incoming_offers.get_mut(file_id) {
                    if !matches!(
                        o.status,
                        WireTransferStatus::Seeding
                            | WireTransferStatus::Rejected
                            | WireTransferStatus::Cancelled
                    ) {
                        o.status = WireTransferStatus::Cancelled;
                        notify_peer = Some(o.peer_node_id);
                        found = true;
                    }
                }
            }
            if !found {
                if let Some(o) = guard.incoming_group_offers.get_mut(file_id) {
                    if !matches!(
                        o.status,
                        WireTransferStatus::Seeding
                            | WireTransferStatus::Rejected
                            | WireTransferStatus::Cancelled
                    ) {
                        o.status = WireTransferStatus::Cancelled;
                        found = true;
                    }
                }
            }
            if !found {
                return Err(NetError::OfferNotFound);
            }
            guard.transfer_progress.insert(*file_id, 0);
            notify_peer.map(|pid| (pid, guard.contacts.get(&pid).cloned()))
        };
        self.state_dirty.store(true, Ordering::Release);
        if let Some((_, Some(contact))) = notify_target {
            if let Ok(addr) =
                build_endpoint_addr(contact.node_id, &contact.direct_addrs, contact.relay_url.as_deref())
            {
                let _ = self
                    .send_best_effort_status(
                        addr,
                        &contact.sign_pubkey,
                        *file_id,
                        EnvelopePayload::TransferStatusUpdate(TransferStatusUpdatePayload {
                            file_id: *file_id,
                            status: WireTransferStatus::Cancelled,
                        }),
                    )
                    .await;
            }
        }
        Ok(WireTransferStatus::Cancelled)
    }

    /// Permanently deletes a stored `.vaultblob` file and its encrypted metadata entry.
    pub async fn delete_vault_file(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<(), NetError> {
        let blob_rel = {
            let mut guard = self.state.lock().await;
            let rec = guard
                .metadata
                .remove(file_id)
                .ok_or(NetError::OfferNotFound)?;
            guard.metadata.save(&self.keys.vault_db_key)?;
            guard.incoming_offers.remove(file_id);
            guard.incoming_group_offers.remove(file_id);
            guard.outgoing_offers.remove(file_id);
            guard.group_seeders.remove(file_id);
            guard.transfer_progress.remove(file_id);
            rec.blob_path_rel
        };
        let safe_rel = validate_blob_path_rel(&blob_rel)?;
        let state_dir = self.blobs_dir.parent().unwrap_or_else(|| Path::new("."));
        let full_path = state_dir.join(safe_rel);
        if full_path.exists() {
            let _ = std::fs::remove_file(&full_path);
        }
        self.state_dirty.store(true, Ordering::Release);
        Ok(())
    }

    /// Lists all tracked incoming (1v1 + group) and outgoing transfers.
    pub async fn list_transfers(&self) -> Vec<TransferSummary> {
        let guard = self.state.lock().await;
        let mut out = Vec::with_capacity(
            guard.incoming_offers.len()
                + guard.incoming_group_offers.len()
                + guard.outgoing_offers.len(),
        );
        let progress_for = |file_id: &[u8; FILE_ID_LEN], status: WireTransferStatus| -> u8 {
            if let Some(&p) = guard.transfer_progress.get(file_id) {
                p
            } else if status == WireTransferStatus::Seeding {
                100
            } else if status == WireTransferStatus::Downloading {
                40
            } else if status == WireTransferStatus::Accepted {
                15
            } else {
                0
            }
        };
        for (&file_id, offer) in &guard.incoming_offers {
            out.push(TransferSummary {
                file_id,
                peer_node_id: offer.peer_node_id,
                group_id: offer.payload.group_id,
                incoming: true,
                status: offer.status,
                progress_percent: progress_for(&file_id, offer.status),
                plaintext_size: offer.payload.plaintext_size,
                blob_size: offer.payload.blob_size,
                vaultblob_blake3: offer.payload.vaultblob_blake3,
            });
        }
        for (&file_id, offer) in &guard.incoming_group_offers {
            out.push(TransferSummary {
                file_id,
                peer_node_id: offer.payload.sender_node_id,
                group_id: Some(offer.payload.group_id),
                incoming: true,
                status: offer.status,
                progress_percent: progress_for(&file_id, offer.status),
                plaintext_size: offer.payload.plaintext_size,
                blob_size: offer.payload.blob_size,
                vaultblob_blake3: offer.payload.vaultblob_blake3,
            });
        }
        for (&file_id, offer) in &guard.outgoing_offers {
            out.push(TransferSummary {
                file_id,
                peer_node_id: offer.peer_node_id,
                group_id: offer.group_id,
                incoming: false,
                status: offer.status,
                progress_percent: progress_for(&file_id, offer.status),
                plaintext_size: offer.plaintext_size,
                blob_size: offer.blob_size,
                vaultblob_blake3: offer.vaultblob_blake3,
            });
        }
        out
    }

    /// Lists all paired contacts currently stored.
    pub async fn list_contacts(&self) -> Vec<ContactRecord> {
        let guard = self.state.lock().await;
        guard.contacts.list_all().into_iter().cloned().collect()
    }

    /// Returns a single paired contact by `node_id`.
    pub async fn get_contact(&self, node_id: &[u8; 32]) -> Option<ContactRecord> {
        let guard = self.state.lock().await;
        guard.contacts.get(node_id).cloned()
    }

    /// Adds or updates a paired contact (e.g. after SPAKE2 verification) and persists it.
    pub async fn upsert_contact(&self, contact: ContactRecord) -> Result<(), NetError> {
        self.register_peer_addr(
            contact.node_id,
            &contact.direct_addrs,
            contact.relay_url.as_deref(),
        )?;
        let mut guard = self.state.lock().await;
        guard.contacts.upsert(contact);
        guard.contacts.save(&self.keys.vault_db_key)?;
        Ok(())
    }

    /// Removes a paired contact and persists the updated `ContactStore`.
    pub async fn remove_contact(&self, node_id: &[u8; 32]) -> Result<(), NetError> {
        let mut guard = self.state.lock().await;
        guard.contacts.remove(node_id).ok_or(NetError::ContactNotFound)?;
        guard.contacts.save(&self.keys.vault_db_key)?;
        Ok(())
    }

    /// Creates a new epoch-1 group from paired contacts and persists it in `GroupStore`.
    pub async fn create_group_from_contacts(
        &self,
        name: impl Into<String>,
        member_node_ids: &[[u8; 32]],
    ) -> Result<GroupState, NetError> {
        let admin_member = GroupMember {
            node_id: self.node_id(),
            sign_pubkey: self.sign_pubkey(),
            dh_pubkey: self.dh_pubkey(),
            label: "Me".to_string(),
            role: GroupRole::Admin,
        };
        let initial_members = {
            let guard = self.state.lock().await;
            let mut out = Vec::with_capacity(member_node_ids.len());
            for id in member_node_ids {
                if id == &self.node_id() {
                    continue;
                }
                let c = guard.contacts.get(id).ok_or(NetError::ContactNotFound)?;
                out.push(GroupMember {
                    node_id: c.node_id,
                    sign_pubkey: c.sign_pubkey,
                    dh_pubkey: c.dh_pubkey,
                    label: c.label.clone(),
                    role: GroupRole::Member,
                });
            }
            out
        };

        let (state, _ctrl) = create_group_state(
            &self.keys.node_sign_key,
            admin_member,
            name,
            initial_members,
            now_unix_s(),
        )?;
        self.register_group(state.clone()).await?;
        Ok(state)
    }

    /// Adds a paired contact to an existing group (admin only), rotating epoch and `GroupTopicKey`,
    /// retiring the old gossip epoch handles, pruning obsolete cache entries, and sending the
    /// signed `GroupControl` update best-effort to authorized online members.
    pub async fn add_member_to_group(
        &self,
        group_id: &[u8; 32],
        node_id: &[u8; 32],
    ) -> Result<GroupState, NetError> {
        let (old_epoch, updated, ctrl_cbor, recipients) = {
            let mut guard = self.state.lock().await;
            let contact = guard
                .contacts
                .get(node_id)
                .cloned()
                .ok_or(NetError::ContactNotFound)?;
            let mut updated = guard
                .groups
                .get(group_id)
                .cloned()
                .ok_or(NetError::GroupNotFound)?;
            let old_epoch = updated.epoch;
            let new_member = GroupMember {
                node_id: contact.node_id,
                sign_pubkey: contact.sign_pubkey,
                dh_pubkey: contact.dh_pubkey,
                label: contact.label,
                role: GroupRole::Member,
            };
            let ctrl = add_member_and_rotate(
                &mut updated,
                &self.keys.node_sign_key,
                new_member,
                now_unix_s(),
            )?;
            let ctrl_cbor = ctrl.to_cbor()?;
            guard.prune_obsolete_epochs(group_id, updated.epoch);
            guard.groups.upsert(updated.clone());
            guard.groups.save(&self.keys.vault_db_key)?;
            let recipients: Vec<([u8; 32], [u8; 32])> = updated
                .members
                .iter()
                .filter(|m| m.node_id != self.node_id())
                .map(|m| (m.node_id, m.sign_pubkey))
                .collect();
            (old_epoch, updated, ctrl_cbor, recipients)
        };

        self.retire_group_epoch_handles(group_id, old_epoch).await;
        self.broadcast_group_control_best_effort(&recipients, ctrl_cbor)
            .await;
        Ok(updated)
    }

    /// Removes a member from an existing group (admin only), mandatorily rotating epoch and
    /// `GroupTopicKey`, immediately retiring/aborting the old epoch gossip sender and listener
    /// task, pruning obsolete cache entries, and notifying remaining online members best-effort.
    pub async fn remove_member_from_group(
        &self,
        group_id: &[u8; 32],
        node_id: &[u8; 32],
    ) -> Result<GroupState, NetError> {
        let (old_epoch, updated, ctrl_cbor, recipients) = {
            let mut guard = self.state.lock().await;
            let mut updated = guard
                .groups
                .get(group_id)
                .cloned()
                .ok_or(NetError::GroupNotFound)?;
            let old_epoch = updated.epoch;
            let ctrl = remove_member_and_rotate(
                &mut updated,
                &self.keys.node_sign_key,
                node_id,
                now_unix_s(),
            )?;
            let ctrl_cbor = ctrl.to_cbor()?;
            guard.prune_obsolete_epochs(group_id, updated.epoch);
            guard.groups.upsert(updated.clone());
            guard.groups.save(&self.keys.vault_db_key)?;
            let recipients: Vec<([u8; 32], [u8; 32])> = updated
                .members
                .iter()
                .filter(|m| m.node_id != self.node_id())
                .map(|m| (m.node_id, m.sign_pubkey))
                .collect();
            (old_epoch, updated, ctrl_cbor, recipients)
        };

        self.retire_group_epoch_handles(group_id, old_epoch).await;
        self.broadcast_group_control_best_effort(&recipients, ctrl_cbor)
            .await;
        Ok(updated)
    }

    async fn retire_group_epoch_handles(&self, group_id: &[u8; 32], max_old_epoch: u64) {
        self.group_senders
            .lock()
            .await
            .retain(|(gid, ep), _| gid != group_id || *ep > max_old_epoch);
        let mut tasks = self.gossip_tasks.lock().await;
        let stale_keys: Vec<([u8; 32], u64)> = tasks
            .keys()
            .copied()
            .filter(|(gid, ep)| gid == group_id && *ep <= max_old_epoch)
            .collect();
        for key in stale_keys {
            if let Some(handle) = tasks.remove(&key) {
                handle.abort();
            }
        }
    }

    async fn broadcast_group_control_best_effort(
        &self,
        recipients: &[([u8; 32], [u8; 32])],
        ctrl_cbor: Vec<u8>,
    ) {
        for (peer_node_id, peer_sign_pk) in recipients {
            if let Ok((_, addr)) = self.resolve_peer_contact(peer_node_id).await {
                if let Ok(env) = SignedEnvelope::sign(
                    &self.keys.node_sign_key,
                    EnvelopePayload::GroupControl(ctrl_cbor.clone()),
                    now_unix_s(),
                ) {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        self.send_control_envelope(addr, peer_sign_pk, &env),
                    )
                    .await;
                }
            }
        }
    }

    /// Returns `true` if `file_id` corresponds to a tracked incoming group offer.
    pub async fn is_incoming_group_offer(&self, file_id: &[u8; FILE_ID_LEN]) -> bool {
        let guard = self.state.lock().await;
        guard.incoming_group_offers.contains_key(file_id)
    }

    /// Queries encrypted vault metadata records using optional text, category, and group filters.
    pub async fn list_vault_records(
        &self,
        text: Option<&str>,
        category: Option<FileCategory>,
        group_id: Option<[u8; 32]>,
    ) -> Vec<VaultRecord> {
        let guard = self.state.lock().await;
        let query = MetadataQuery {
            text,
            category,
            group_id,
            ..MetadataQuery::default()
        };
        guard.metadata.search(&query).into_iter().cloned().collect()
    }

    /// Looks up a single encrypted vault metadata record by `file_id`.
    pub async fn get_vault_record(&self, file_id: &[u8; FILE_ID_LEN]) -> Option<VaultRecord> {
        let guard = self.state.lock().await;
        guard.metadata.get(file_id).cloned()
    }

    /// Opens an authenticated random-access `.vaultblob` reader for `file_id`.
    pub async fn open_vault_reader(
        &self,
        file_id: &[u8; FILE_ID_LEN],
    ) -> Result<VaultBlobReader, NetError> {
        let (blob_rel, wrapped_key) = {
            let guard = self.state.lock().await;
            let rec = guard.metadata.get(file_id).ok_or(NetError::OfferNotFound)?;
            (rec.blob_path_rel.clone(), rec.wrapped_file_key.clone())
        };
        let file_key = unwrap_file_key(&self.keys.local_wrap_key, file_id, &wrapped_key)?;
        let safe_rel = validate_blob_path_rel(&blob_rel)?;
        let state_dir = self.blobs_dir.parent().unwrap_or_else(|| Path::new("."));
        let blob_path = state_dir.join(safe_rel);
        let reader = VaultBlobReader::open(&blob_path, file_key)?;
        if reader.header().file_id != *file_id {
            return Err(NetError::BlobHashMismatch);
        }
        Ok(reader)
    }

    /// Reads and Poly1305-authenticates up to `len` plaintext bytes from `file_id` at `offset` (O(1)).
    pub async fn read_vault_chunk(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, NetError> {
        let reader = self.open_vault_reader(file_id).await?;
        Ok(reader.read_at(offset, len)?)
    }

    /// Returns the authenticated plaintext size of a stored vault file.
    pub async fn get_vault_file_size(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<u64, NetError> {
        let reader = self.open_vault_reader(file_id).await?;
        Ok(reader.plaintext_size())
    }

    /// Decrypts a received 256-byte `WakeUpPush` packet using this node's `NodeDhKey`.
    pub fn decrypt_wakeup_packet(&self, packet: &[u8]) -> Result<WakeUpPayload, NetError> {
        open_wakeup_push(packet, &self.keys.node_dh_key)
    }

    /// Returns the symmetric `VaultDbKey` reference for encrypting local profile state.
    pub fn vault_db_key(&self) -> &crate::crypto::SymmetricKey {
        &self.keys.vault_db_key
    }

    /// Returns the filesystem path of the local `.vaultblob` for a stored `file_id`, if any.
    pub async fn blob_path_for(&self, file_id: &[u8; FILE_ID_LEN]) -> Option<PathBuf> {
        let guard = self.state.lock().await;
        let rec = guard.metadata.get(file_id)?;
        let safe_rel = validate_blob_path_rel(&rec.blob_path_rel).ok()?;
        let state_dir = self.blobs_dir.parent().unwrap_or_else(|| Path::new("."));
        Some(state_dir.join(safe_rel))
    }

    /// Cleanly shuts down gossip tasks, router, blob store, and endpoint.
    pub async fn shutdown(self) {
        {
            let mut tasks = self.gossip_tasks.lock().await;
            for (_, handle) in tasks.drain() {
                handle.abort();
            }
        }
        let _ = self.gossip.shutdown().await;
        let _ = self.router.shutdown().await;
        self.store.shutdown().await;
        self.endpoint.close().await;
    }

    async fn send_control_request(
        &self,
        peer_addr: EndpointAddr,
        expected_peer_sign_pubkey: &[u8; 32],
        envelope: &SignedEnvelope,
    ) -> Result<SignedEnvelope, NetError> {
        self.ensure_online().await;

        let peer_id = peer_addr.id;
        let has_hints = peer_addr.ip_addrs().next().is_some()
            || peer_addr.relay_urls().next().is_some();

        let conn = if self.network_mode == NetworkMode::DefaultRelay && has_hints {
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                self.endpoint.connect(peer_addr, CTRL_ALPN),
            )
            .await
            {
                Ok(Ok(c)) => c,
                Ok(Err(_)) | Err(_) => {
                    // Fall back to pure EndpointId discovery (Iroh N0 relay/DNS lookup)
                    // in case stored LAN IPs went stale or relay_url was missing.
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(15),
                        self.endpoint.connect(EndpointAddr::new(peer_id), CTRL_ALPN),
                    )
                    .await
                    {
                        Ok(Ok(c)) => c,
                        Ok(Err(e)) => return Err(NetError::Transport(e.to_string())),
                        Err(_) => {
                            return Err(NetError::Transport(
                                "Destinatario irraggiungibile (timeout). Verifica che l'altro dispositivo abbia P2PVault aperto e connesso alla rete.".to_string(),
                            ));
                        }
                    }
                }
            }
        } else {
            match tokio::time::timeout(
                std::time::Duration::from_secs(15),
                self.endpoint.connect(peer_addr, CTRL_ALPN),
            )
            .await
            {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => return Err(NetError::Transport(e.to_string())),
                Err(_) => {
                    return Err(NetError::Transport(
                        "Destinatario irraggiungibile (timeout). Verifica che l'altro dispositivo abbia P2PVault aperto e connesso alla rete.".to_string(),
                    ));
                }
            }
        };
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;

        let frame = envelope.to_cbor()?;
        write_frame(&mut send, &frame).await?;
        send.finish()
            .map_err(|e| NetError::Transport(e.to_string()))?;

        let resp_bytes = read_frame(&mut recv).await?;
        let resp_env = SignedEnvelope::from_cbor(&resp_bytes)?;
        let now = now_unix_s();
        {
            let mut guard = self.state.lock().await;
            guard
                .replay_guard
                .verify_and_accept_from(&resp_env, expected_peer_sign_pubkey, now)?;
        }
        Ok(resp_env)
    }

    async fn send_control_envelope(
        &self,
        peer_addr: EndpointAddr,
        expected_peer_sign_pubkey: &[u8; 32],
        envelope: &SignedEnvelope,
    ) -> Result<bool, NetError> {
        let resp_env = self
            .send_control_request(peer_addr, expected_peer_sign_pubkey, envelope)
            .await?;
        match resp_env.payload {
            EnvelopePayload::ControlAck(ack) if ack.acked_nonce == envelope.msg_nonce => {
                Ok(ack.ok)
            }
            _ => Err(NetError::InvalidStateTransition("unexpected control ack")),
        }
    }

    async fn send_best_effort_status(
        &self,
        peer_addr: EndpointAddr,
        expected_peer_sign_pubkey: &[u8; 32],
        _file_id: [u8; FILE_ID_LEN],
        payload: EnvelopePayload,
    ) -> Result<bool, NetError> {
        let env = SignedEnvelope::sign(&self.keys.node_sign_key, payload, now_unix_s())?;
        self.send_control_envelope(peer_addr, expected_peer_sign_pubkey, &env)
            .await
    }
}

fn build_endpoint_addr(
    node_id: [u8; 32],
    direct_addrs: &[String],
    relay_url: Option<&str>,
) -> Result<EndpointAddr, NetError> {
    let id = EndpointId::from_bytes(&node_id).map_err(|_| NetError::InvalidSignature)?;
    let mut addrs = Vec::new();
    for s in direct_addrs {
        let sock: SocketAddr = s
            .parse()
            .map_err(|e: std::net::AddrParseError| NetError::InvalidPeerAddress(e.to_string()))?;
        addrs.push(TransportAddr::Ip(sock));
    }
    if let Some(relay_str) = relay_url {
        let url: iroh::RelayUrl = relay_str
            .parse()
            .map_err(|e| NetError::InvalidPeerAddress(format!("invalid relay url: {e}")))?;
        addrs.push(TransportAddr::Relay(url));
    }
    Ok(EndpointAddr::from_parts(id, addrs))
}

async fn write_frame(send: &mut iroh::endpoint::SendStream, payload: &[u8]) -> Result<(), NetError> {
    if payload.len() > MAX_CTRL_FRAME_BYTES {
        return Err(NetError::FrameTooLarge);
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    send.write_all(&len_be)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    send.write_all(payload)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    Ok(())
}

async fn read_frame(recv: &mut iroh::endpoint::RecvStream) -> Result<Vec<u8>, NetError> {
    let mut len_be = [0u8; 4];
    recv.read_exact(&mut len_be)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    let len = u32::from_be_bytes(len_be) as usize;
    if len > MAX_CTRL_FRAME_BYTES {
        return Err(NetError::FrameTooLarge);
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| NetError::Transport(e.to_string()))?;
    Ok(buf)
}

/// Returns the current Unix epoch timestamp in seconds (never panics).
pub fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
