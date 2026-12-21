pub mod contacts;
pub mod envelope;
pub mod groups;
pub mod key_wrap;
pub mod node;
pub mod pairing;
pub mod wakeup;

pub use contacts::{ContactRecord, ContactStore, CONTACTS_MAGIC, CONTACTS_VERSION};
pub use envelope::{
    ControlAckPayload, EncryptedFileMeta, EnvelopePayload, FileMetaPlain, FileOfferPayload,
    GroupSyncRequestPayload, GroupSyncResponsePayload, OfferResponsePayload, ReplayGuard,
    SignedEnvelope, TransferStatusUpdatePayload, WireTransferStatus, DEFAULT_REPLAY_MAX_ENTRIES,
    DEFAULT_REPLAY_WINDOW_SECS, ENVELOPE_VERSION,
};
pub use groups::{
    add_member_and_rotate, apply_signed_group_control, create_group, open_group_gossip,
    remove_member_and_rotate, seal_group_gossip, unwrap_group_offer_key, GroupControlAction,
    GroupFileOfferPayload, GroupGossipEnvelope, GroupGossipPayload, GroupMember,
    GroupMemberPublic, GroupRole, GroupSeederAnnounce, GroupState, GroupStore, GroupTopicKey,
    SeederInfo, SignedGroupControl, GROUP_CONTROL_VERSION, GROUP_ENVELOPE_VERSION,
    GROUP_STORE_MAGIC, GROUP_STORE_VERSION,
};
pub use key_wrap::{
    matches_recipient_hint, unwrap_file_key_for_peer, wrap_file_key_for_peer, WrappedKeyEnvelope,
    RECIPIENT_HINT_LEN,
};
pub use node::{
    now_unix_s, AcceptedTransferInfo, BlobStoreMode, NetworkMode, NodeConfig, P2pNode,
    TransferSummary, CTRL_ALPN, MAX_CTRL_FRAME_BYTES,
};
pub use pairing::{
    canonical_identity_bundle, normalize_passphrase, InviteTicket, Spake2Role, Spake2Session,
    DEFAULT_INVITE_TTL_SECS, INVITE_TICKET_VERSION, INVITE_URI_PREFIX, SPAKE2_EXPIRY_SECS,
};
pub use wakeup::{
    build_wakeup_push, open_wakeup_push, sender_id_hash, WakeUpKind, WakeUpPayload,
    WAKEUP_HINT_LEN, WAKEUP_PADDING_SIZE, WAKEUP_PLAINTEXT_SIZE, WAKEUP_PUSH_SIZE,
    WAKEUP_PUSH_VERSION,
};
