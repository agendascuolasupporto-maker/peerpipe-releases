use core_rust::vault::{FORMAT_VERSION, HEADER_SIZE};
use core_rust::DeviceRootSeed;

fn main() {
    let seed = DeviceRootSeed::generate();
    let keys = match seed.derive_keys() {
        Ok(k) => k,
        Err(err) => {
            eprintln!("Failed to derive device keys: {err}");
            std::process::exit(1);
        }
    };

    let sign_pub = hex::encode(keys.node_sign_key.public_key().as_bytes());
    let dh_pub = hex::encode(keys.node_dh_key.public_key().as_bytes());

    println!("P2PVault CLI (Phase 1 bootstrap)");
    println!("VaultBlob format: v{FORMAT_VERSION} (header {HEADER_SIZE} bytes)");
    println!("Ephemeral Node Ed25519 pubkey: {sign_pub}");
    println!("Ephemeral Node X25519  pubkey: {dh_pub}");
}
