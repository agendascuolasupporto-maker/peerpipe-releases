use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::{Parser, Subcommand, ValueEnum};
use core_rust::crypto::{DeviceRootSeed, ProtectedSeed};
use core_rust::net::{
    now_unix_s, ContactStore, InviteTicket, NetworkMode, NodeConfig, P2pNode, Spake2Session,
};
use core_rust::vault::VaultMetadataStore;

const SEED_FILE_NAME: &str = "seed.vaultkey";
const PLAIN_SEED_FILE_NAME: &str = "seed.raw";

#[derive(Parser)]
#[command(name = "p2pvault-cli", about = "P2PVault Phase 2 CLI test harness")]
struct Cli {
    /// Directory storing encrypted node identity, metadata, contacts, and `.vaultblob` files.
    #[arg(long, default_value = "./p2pvault_state")]
    state_dir: PathBuf,

    /// Optional passphrase protecting `seed.vaultkey` (Argon2id 64 MiB / t=3 / p=4).
    #[arg(long)]
    passphrase: Option<String>,

    /// Run offline/loopback only (disable external relays and DNS discovery).
    #[arg(long)]
    offline: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new DeviceRootSeed and initialize encrypted metadata & contact stores.
    Init,

    /// Print a QR-ready `#fragment` invite URI, or import a peer URI with `--import`.
    PairQr {
        /// Peer invite URI (`p2pvault://pair#<base64url>` or `https://...#<base64url>`).
        #[arg(long = "import")]
        import_uri: Option<String>,

        /// Local label saved inside the encrypted contact store when importing.
        #[arg(long, default_value = "Peer")]
        label: String,

        /// Ticket TTL in seconds (default 600s).
        #[arg(long, default_value_t = 600)]
        ttl: u64,
    },

    /// Interactive step-by-step SPAKE2 pairing over stdin/stdout (Base64URL messages).
    PairPass {
        #[arg(long, value_enum)]
        role: CliSpakeRole,

        /// Shared short pairing code (normalized + hardened with Argon2id).
        #[arg(long)]
        code: String,
    },

    /// Encrypt a file to `.vaultblob`, serve it via `iroh-blobs`, and send a signed FileOffer.
    Send {
        /// Hex-encoded 32-byte peer node_id (from `status` or `pair-qr`).
        #[arg(long)]
        peer: String,

        /// Path to the local plaintext file to encrypt and offer.
        #[arg(long)]
        file: PathBuf,

        /// Display name encrypted inside the offer (never logged in clear).
        #[arg(long)]
        name: Option<String>,

        /// MIME type encrypted inside the offer.
        #[arg(long, default_value = "application/octet-stream")]
        mime: String,

        /// Optional direct socket address override (e.g. `127.0.0.1:4433`) for offline testing.
        #[arg(long)]
        direct_addr: Option<String>,
    },

    /// Listen for and accept an incoming FileOffer, verify it, and optionally decrypt to `--output`.
    Accept {
        /// Optional hex-encoded 16-byte `file_id` (if omitted, accepts the first Standby offer).
        #[arg(long)]
        file_id: Option<String>,

        /// Explicit output path for decryption (only written when requested).
        #[arg(long)]
        output: Option<PathBuf>,

        /// Seconds to wait for an incoming offer on the control channel.
        #[arg(long, default_value_t = 30)]
        wait_secs: u64,
    },

    /// Show contacts, vault records, and active transfers (read from encrypted stores).
    Status,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliSpakeRole {
    Initiator,
    Responder,
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init => cmd_init(&cli.state_dir, cli.passphrase.as_deref())?,
        Commands::PairQr {
            import_uri,
            label,
            ttl,
        } => {
            let seed = load_seed(&cli.state_dir, cli.passphrase.as_deref())?;
            let node = start_node(&seed, &cli.state_dir, cli.offline).await?;
            if let Some(uri) = import_uri {
                let ticket = InviteTicket::from_uri(&uri)?;
                let contact = node.pair_with_ticket(&ticket, label).await?;
                println!("Paired contact node_id: {}", hex::encode(contact.node_id));
            } else {
                let ticket = node.create_invite_ticket(Some(ttl), None);
                let uri = ticket.to_uri()?;
                println!("node_id: {}", hex::encode(node.node_id()));
                println!("invite_uri: {uri}");
            }
            node.shutdown().await;
        }
        Commands::PairPass { role, code } => {
            cmd_pair_pass(role, &code)?;
        }
        Commands::Send {
            peer,
            file,
            name,
            mime,
            direct_addr,
        } => {
            let seed = load_seed(&cli.state_dir, cli.passphrase.as_deref())?;
            let keys = seed.derive_keys()?;
            let peer_id = parse_hex_32(&peer)?;

            if let Some(addr) = direct_addr {
                let contacts_path = cli.state_dir.join("contacts.vaultdb");
                let mut contacts = ContactStore::open_or_create(&contacts_path, &keys.vault_db_key)?;
                if let Some(mut existing) = contacts.get(&peer_id).cloned() {
                    existing.direct_addrs = vec![addr];
                    contacts.upsert(existing);
                    contacts.save(&keys.vault_db_key)?;
                }
            }

            let display_name = name.unwrap_or_else(|| {
                file.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file.bin")
                    .to_string()
            });

            let node = start_node(&seed, &cli.state_dir, cli.offline).await?;
            let file_id = node
                .send_file_offer(&peer_id, &file, display_name, mime, None)
                .await?;
            println!("Offer sent. file_id: {}", hex::encode(file_id));
            println!("Serving blob until Ctrl+C...");
            let _ = tokio::signal::ctrl_c().await;
            node.shutdown().await;
        }
        Commands::Accept {
            file_id,
            output,
            wait_secs,
        } => {
            let seed = load_seed(&cli.state_dir, cli.passphrase.as_deref())?;
            let node = start_node(&seed, &cli.state_dir, cli.offline).await?;
            println!(
                "Listening on node_id {} addrs {:?} for up to {wait_secs}s...",
                hex::encode(node.node_id()),
                node.direct_addrs()
            );

            let target_id = if let Some(hex_id) = file_id {
                Some(parse_hex_16(&hex_id)?)
            } else {
                None
            };

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
            let chosen = loop {
                let transfers = node.list_transfers().await;
                if let Some(t) = transfers.into_iter().find(|t| {
                    t.incoming
                        && t.status == core_rust::WireTransferStatus::Standby
                        && target_id.is_none_or(|id| id == t.file_id)
                }) {
                    break t.file_id;
                }
                if tokio::time::Instant::now() >= deadline {
                    node.shutdown().await;
                    return Err("timed out waiting for incoming Standby offer".into());
                }
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            };

            let accepted = node.accept_offer(&chosen).await?;
            println!(
                "Transfer verified and Seeding. file_id: {} size: {}B",
                hex::encode(accepted.file_id),
                accepted.plaintext_size
            );
            if let Some(out_path) = output {
                let written = node.decrypt_vault_file(&chosen, &out_path).await?;
                println!("Explicitly exported {written} bytes to requested output path.");
            }
            node.shutdown().await;
        }
        Commands::Status => {
            let seed = load_seed(&cli.state_dir, cli.passphrase.as_deref())?;
            let keys = seed.derive_keys()?;
            let contacts_path = cli.state_dir.join("contacts.vaultdb");
            let meta_path = cli.state_dir.join("index.vaultdb");
            let contacts = ContactStore::open_or_create(&contacts_path, &keys.vault_db_key)?;
            let meta = VaultMetadataStore::open_or_create(&meta_path, &keys.vault_db_key)?;

            println!(
                "Node Ed25519 pubkey: {}",
                hex::encode(keys.node_sign_key.public_key().as_bytes())
            );
            println!(
                "Node X25519  pubkey: {}",
                hex::encode(keys.node_dh_key.public_key().as_bytes())
            );
            println!("Contacts: {}", contacts.len());
            for c in contacts.list_all() {
                println!(
                    "  - node_id={} addrs={:?}",
                    hex::encode(c.node_id),
                    c.direct_addrs
                );
            }
            println!("Vault records: {}", meta.len());
            for r in meta.list_all() {
                println!(
                    "  - file_id={} size={}B status={:?} mime={}",
                    hex::encode(r.file_id),
                    r.plaintext_size,
                    r.transfer_status,
                    r.mime_type
                );
            }
        }
    }
    Ok(())
}

fn cmd_init(state_dir: &Path, passphrase: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(state_dir)?;
    let seed = DeviceRootSeed::generate();
    if let Some(pass) = passphrase {
        let protected = ProtectedSeed::protect(&seed, pass)?;
        fs::write(state_dir.join(SEED_FILE_NAME), protected.to_cbor()?)?;
    } else {
        // Test-only unencrypted local seed file when no passphrase is supplied.
        fs::write(state_dir.join(PLAIN_SEED_FILE_NAME), seed.as_bytes())?;
    }

    let keys = seed.derive_keys()?;
    let _ = ContactStore::open_or_create(state_dir.join("contacts.vaultdb"), &keys.vault_db_key)?;
    let _ =
        VaultMetadataStore::open_or_create(state_dir.join("index.vaultdb"), &keys.vault_db_key)?;

    println!("Initialized P2PVault state at {}", state_dir.display());
    println!(
        "Node Ed25519 pubkey: {}",
        hex::encode(keys.node_sign_key.public_key().as_bytes())
    );
    println!(
        "Node X25519  pubkey: {}",
        hex::encode(keys.node_dh_key.public_key().as_bytes())
    );
    Ok(())
}

fn cmd_pair_pass(role: CliSpakeRole, code: &str) -> Result<(), Box<dyn std::error::Error>> {
    let now = now_unix_s();
    let (mut session, outbound) = match role {
        CliSpakeRole::Initiator => Spake2Session::start_initiator(code, now)?,
        CliSpakeRole::Responder => Spake2Session::start_responder(code, now)?,
    };

    println!("SPAKE2_MSG_OUT: {}", URL_SAFE_NO_PAD.encode(&outbound));
    print!("Enter peer SPAKE2_MSG_OUT: ");
    io::stdout().flush()?;
    let peer_msg_b64 = read_line_trimmed()?;
    let peer_msg = URL_SAFE_NO_PAD.decode(peer_msg_b64.trim())?;

    let own_mac = session.finish_exchange(&peer_msg, now_unix_s())?;
    println!("SPAKE2_MAC_OUT: {}", URL_SAFE_NO_PAD.encode(own_mac));
    print!("Enter peer SPAKE2_MAC_OUT: ");
    io::stdout().flush()?;
    let peer_mac_b64 = read_line_trimmed()?;
    let peer_mac_vec = URL_SAFE_NO_PAD.decode(peer_mac_b64.trim())?;
    let peer_mac: [u8; 32] = peer_mac_vec
        .try_into()
        .map_err(|_| "invalid MAC length (expected 32 bytes)")?;

    let _session_key = session.verify_peer_mac(&peer_mac, now_unix_s())?;
    println!("SPAKE2 confirmation verified successfully (channel closed, keys zeroized on exit).");
    Ok(())
}

fn load_seed(
    state_dir: &Path,
    passphrase: Option<&str>,
) -> Result<DeviceRootSeed, Box<dyn std::error::Error>> {
    let protected_path = state_dir.join(SEED_FILE_NAME);
    if protected_path.exists() {
        let pass = passphrase.ok_or("state uses protected seed.vaultkey; pass --passphrase")?;
        let bytes = fs::read(&protected_path)?;
        let protected = ProtectedSeed::from_cbor(&bytes)?;
        return Ok(protected.unprotect(pass)?);
    }

    let raw_path = state_dir.join(PLAIN_SEED_FILE_NAME);
    if raw_path.exists() {
        let bytes = fs::read(&raw_path)?;
        let raw: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "invalid seed.raw length (expected 32 bytes)")?;
        return Ok(DeviceRootSeed::from_bytes(raw));
    }

    Err("no initialized seed found; run `init` first".into())
}

async fn start_node(
    seed: &DeviceRootSeed,
    state_dir: &Path,
    offline: bool,
) -> Result<P2pNode, Box<dyn std::error::Error>> {
    let mut cfg = NodeConfig::persistent_default(state_dir);
    if offline {
        cfg.network_mode = NetworkMode::OfflineLoopback;
        cfg.bind_addr = "127.0.0.1:0".parse()?;
    }
    Ok(P2pNode::start(seed, cfg).await?)
}

fn read_line_trimmed() -> Result<String, io::Error> {
    let stdin = io::stdin();
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn parse_hex_32(input: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = hex::decode(input.trim())?;
    bytes
        .try_into()
        .map_err(|_| "expected 32-byte (64 hex char) identifier".into())
}

fn parse_hex_16(input: &str) -> Result<[u8; 16], Box<dyn std::error::Error>> {
    let bytes = hex::decode(input.trim())?;
    bytes
        .try_into()
        .map_err(|_| "expected 16-byte (32 hex char) file_id".into())
}
