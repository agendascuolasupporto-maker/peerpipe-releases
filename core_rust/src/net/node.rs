use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{presets, Connection};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, TransportAddr};
use iroh_blobs::api::Store;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::store::mem::MemStore;
use iroh_blobs::{BlobsProtocol, Hash as IrohHash};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::sync::Mutex;

use crate::crypto::{DerivedKeys, DeviceRootSeed, FileRootKey};
use crate::error::NetError;
use crate::net::contacts::{ContactRecord, ContactStore};
use crate::net::envelope::{
    ControlAckPayload, EncryptedFileMeta, EnvelopePayload, FileMetaPlain, FileOfferPayload,
    OfferResponsePayload, ReplayGuard, SignedEnvelope, TransferStatusUpdatePayload,
    WireTransferStatus,
};
use crate::net::key_wrap::{unwrap_file_key_for_peer, wrap_file_key_for_peer};
use crate::net::pairing::{InviteTicket, DEFAULT_INVITE_TTL_SECS};
use crate::vault::{
    decrypt_to_writer, encrypt_file, hash_blob, unwrap_file_key, wrap_file_key, TransferStatus,
    VaultBlobReader, VaultMetadataStore, VaultRecord, FILE_ID_LEN,
};

/// Custom QUIC ALPN protocol identifier for authenticated P2PVault control envelopes.
pub const CTRL_ALPN: &[u8] = b"/p2pvault/ctrl/1";

/// Maximum permitted frame size on the control channel (1 MiB).
pub const MAX_CTRL_FRAME_BYTES: usize = 1024 * 1024;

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
    pub incoming: bool,
    pub status: WireTransferStatus,
    pub plaintext_size: u64,
    pub blob_size: u64,
    pub vaultblob_blake3: [u8; 32],
}

/// Snapshot of an incoming offer received via `SignedEnvelope`.
#[derive(Debug, Clone)]
struct IncomingOffer {
    peer_node_id: [u8; 32],
    sender_sign_pubkey: [u8; 32],
    payload: FileOfferPayload,
    status: WireTransferStatus,
}

#[derive(Debug, Clone)]
struct OutgoingOffer {
    peer_node_id: [u8; 32],
    blob_size: u64,
    plaintext_size: u64,
    vaultblob_blake3: [u8; 32],
    status: WireTransferStatus,
}

/// Result returned after accepting and verifying an incoming 1v1 file offer.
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
    outgoing_offers: HashMap<[u8; FILE_ID_LEN], OutgoingOffer>,
    contacts: ContactStore,
    metadata: VaultMetadataStore,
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

        let ack_ok = {
            let mut guard = self.state.lock().await;
            if guard.replay_guard.verify_and_accept(&envelope, now).is_err() {
                false
            } else {
                handle_verified_envelope(&mut guard, remote_id, &envelope)
            }
        };

        let ack = SignedEnvelope::sign(
            &self.keys.node_sign_key,
            EnvelopePayload::ControlAck(ControlAckPayload {
                acked_nonce: envelope.msg_nonce,
                ok: ack_ok,
            }),
            now,
        )
        .map_err(AcceptError::from_err)?;
        let ack_bytes = ack.to_cbor().map_err(AcceptError::from_err)?;
        write_frame(&mut send, &ack_bytes)
            .await
            .map_err(AcceptError::from_err)?;
        let _ = send.finish();
        // Keep the connection alive until the peer reads the ACK or closes the connection,
        // otherwise returning from `accept()` immediately drops the QUIC connection.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), connection.closed()).await;

        Ok(())
    }
}

fn handle_verified_envelope(
    state: &mut NodeState,
    remote_node_id: [u8; 32],
    envelope: &SignedEnvelope,
) -> bool {
    // Enforce contact pinning when sender is already paired.
    if let Some(contact) = state.contacts.get(&remote_node_id) {
        if contact.sign_pubkey != envelope.sender_sign_pubkey {
            return false;
        }
    }

    match &envelope.payload {
        EnvelopePayload::FileOffer(offer) => {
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
            if let Some(outgoing) = state.outgoing_offers.get_mut(&update.file_id) {
                if outgoing.peer_node_id == remote_node_id {
                    outgoing.status = update.status;
                    return true;
                }
            }
            false
        }
        EnvelopePayload::ControlAck(_) => true,
    }
}

/// Live P2PVault networking node combining `iroh::Endpoint`, `iroh-blobs`, and the
/// authenticated `CTRL_ALPN` envelope channel.
pub struct P2pNode {
    endpoint: Endpoint,
    router: Router,
    store: StoreHolder,
    memory_lookup: MemoryLookup,
    keys: Arc<DerivedKeys>,
    state: Arc<Mutex<NodeState>>,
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
        let metadata_path = config.state_dir.join("index.vaultdb");
        let contacts = ContactStore::open_or_create(&contacts_path, &keys.vault_db_key)?;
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

        let state = Arc::new(Mutex::new(NodeState {
            replay_guard: ReplayGuard::default(),
            incoming_offers: HashMap::new(),
            outgoing_offers: HashMap::new(),
            contacts,
            metadata,
        }));

        let blobs_proto = BlobsProtocol::new(store.as_store(), None);
        let ctrl_proto = ControlContext {
            keys: Arc::clone(&keys),
            state: Arc::clone(&state),
        };

        let router = Router::builder(endpoint.clone())
            .accept(iroh_blobs::ALPN, blobs_proto)
            .accept(CTRL_ALPN, ctrl_proto)
            .spawn();

        Ok(Self {
            endpoint,
            router,
            store,
            memory_lookup,
            keys,
            state,
            blobs_dir,
            network_mode: config.network_mode,
        })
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

    /// Builds a fresh `InviteTicket` carrying this node's public keys and reachable addresses.
    pub fn create_invite_ticket(
        &self,
        ttl_secs: Option<u64>,
        group_id: Option<[u8; 32]>,
    ) -> InviteTicket {
        let addr = self.endpoint.addr();
        let direct_addrs: Vec<String> = addr.ip_addrs().map(|s| s.to_string()).collect();
        let relay_url = if self.network_mode == NetworkMode::DefaultRelay {
            addr.relay_urls().next().map(|u| u.to_string())
        } else {
            None
        };
        InviteTicket::new(
            self.node_id(),
            self.sign_pubkey(),
            self.dh_pubkey(),
            direct_addrs,
            relay_url,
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

        let endpoint_addr = build_endpoint_addr(
            ticket.node_id,
            &ticket.direct_addrs,
            ticket.relay_url.as_deref(),
        )?;
        self.memory_lookup.add_endpoint_info(endpoint_addr);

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

    /// Registers a peer's reachable address into `MemoryLookup` from stored contact data.
    async fn resolve_peer_contact(
        &self,
        peer_node_id: &[u8; 32],
    ) -> Result<(ContactRecord, EndpointAddr), NetError> {
        let contact = {
            let guard = self.state.lock().await;
            guard
                .contacts
                .get(peer_node_id)
                .cloned()
                .ok_or(NetError::ContactNotFound)?
        };
        let addr = build_endpoint_addr(
            contact.node_id,
            &contact.direct_addrs,
            contact.relay_url.as_deref(),
        )?;
        self.memory_lookup.add_endpoint_info(addr.clone());
        Ok((contact, addr))
    }

    /// Encrypts `src_path` into a `.vaultblob`, imports it into `iroh-blobs` with zero
    /// re-encryption, sends an authenticated `FileOffer` over `CTRL_ALPN`, and records it locally.
    pub async fn send_file_offer(
        &self,
        peer_node_id: &[u8; 32],
        src_path: &Path,
        display_name: impl Into<String>,
        mime_type: impl Into<String>,
        group_id: Option<[u8; 32]>,
    ) -> Result<[u8; FILE_ID_LEN], NetError> {
        let (contact, peer_addr) = self.resolve_peer_contact(peer_node_id).await?;

        let mut file_id = [0u8; FILE_ID_LEN];
        OsRng.fill_bytes(&mut file_id);
        let file_key = FileRootKey::generate();
        let file_id_hex = hex::encode(file_id);
        let blob_rel = format!("blobs/{file_id_hex}.vaultblob");
        let blob_path = self.blobs_dir.join(format!("{file_id_hex}.vaultblob"));

        let (_, plaintext_size) = encrypt_file(src_path, &blob_path, &file_key, file_id)?;
        let blob_size = std::fs::metadata(&blob_path)?.len();
        let vaultblob_blake3 = hash_blob(&blob_path)?;

        // Import the encrypted `.vaultblob` as-is into `iroh-blobs` (zero re-encryption).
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
                blob_size,
                plaintext_size,
                vaultblob_blake3,
                status: WireTransferStatus::Standby,
            },
        );
        Ok(file_id)
    }

    /// Accepts a `Standby` incoming offer, downloads the encrypted `.vaultblob` via `iroh-blobs`,
    /// verifies its BLAKE3 hash and Poly1305 chunks (`verify_all`), persists it in the encrypted
    /// vault metadata store, and transitions to `Seeding`.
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

        // Unwrap file key & decrypt metadata strictly from authenticated fields.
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
        }

        let iroh_hash = IrohHash::from_bytes(payload.iroh_blob_hash);
        let peer_id =
            EndpointId::from_bytes(&peer_node_id).map_err(|_| NetError::InvalidSignature)?;
        let downloader = self.store.as_store().downloader(&self.endpoint);
        downloader
            .download(iroh_hash, vec![peer_id])
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;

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

        // Verify disk size, BLAKE3 digest, and every `.vaultblob` Poly1305 chunk tag.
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
        if reader.plaintext_size() != payload.plaintext_size {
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
        }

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

    /// Rejects a `Standby` incoming offer without downloading any bytes.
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
        let state_dir = self
            .blobs_dir
            .parent()
            .unwrap_or_else(|| Path::new("."));
        let blob_path = state_dir.join(blob_rel);

        if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut out_file = std::fs::File::create(output_path)?;
        let written = decrypt_to_writer(&blob_path, file_key, &mut out_file)?;
        Ok(written)
    }

    /// Lists all tracked incoming and outgoing transfers.
    pub async fn list_transfers(&self) -> Vec<TransferSummary> {
        let guard = self.state.lock().await;
        let mut out = Vec::with_capacity(guard.incoming_offers.len() + guard.outgoing_offers.len());
        for (&file_id, offer) in &guard.incoming_offers {
            out.push(TransferSummary {
                file_id,
                peer_node_id: offer.peer_node_id,
                incoming: true,
                status: offer.status,
                plaintext_size: offer.payload.plaintext_size,
                blob_size: offer.payload.blob_size,
                vaultblob_blake3: offer.payload.vaultblob_blake3,
            });
        }
        for (&file_id, offer) in &guard.outgoing_offers {
            out.push(TransferSummary {
                file_id,
                peer_node_id: offer.peer_node_id,
                incoming: false,
                status: offer.status,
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

    /// Returns the filesystem path of the local `.vaultblob` for a stored `file_id`, if any.
    pub async fn blob_path_for(&self, file_id: &[u8; FILE_ID_LEN]) -> Option<PathBuf> {
        let guard = self.state.lock().await;
        let rec = guard.metadata.get(file_id)?;
        let state_dir = self.blobs_dir.parent().unwrap_or_else(|| Path::new("."));
        Some(state_dir.join(&rec.blob_path_rel))
    }

    /// Cleanly shuts down the router, blob store, and endpoint.
    pub async fn shutdown(self) {
        let _ = self.router.shutdown().await;
        self.store.shutdown().await;
        self.endpoint.close().await;
    }

    async fn send_control_envelope(
        &self,
        peer_addr: EndpointAddr,
        expected_peer_sign_pubkey: &[u8; 32],
        envelope: &SignedEnvelope,
    ) -> Result<bool, NetError> {
        let conn = self
            .endpoint
            .connect(peer_addr, CTRL_ALPN)
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;

        let frame = envelope.to_cbor()?;
        write_frame(&mut send, &frame).await?;
        send.finish()
            .map_err(|e| NetError::Transport(e.to_string()))?;

        let ack_bytes = read_frame(&mut recv).await?;
        let ack_env = SignedEnvelope::from_cbor(&ack_bytes)?;
        let now = now_unix_s();
        {
            let mut guard = self.state.lock().await;
            guard
                .replay_guard
                .verify_and_accept_from(&ack_env, expected_peer_sign_pubkey, now)?;
        }

        match ack_env.payload {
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
