# P2PVault - Specifiche Architetturali e Vincoli Assoluti

## Obiettivo
App cross-platform (Android + Windows) di condivisione file P2P pura (1v1 e gruppi 1vTanti con distribuzione a sciame), zero-account, cifrata End-to-End, con vault cifrato locale, esplora file interno, apertura sicura con app di sistema ed esportazione con avviso privacy.

## Architettura Monorepo
- `core_rust/`: libreria Rust condivisa (`iroh`, `iroh-blobs`, `iroh-gossip`, `chacha20poly1305`, `ed25519-dalek`, `x25519-dalek`, `spake2`, `argon2`, `blake3`, `hkdf`, `zeroize`, `ciborium`).
- `cli_test/`: binary CLI per testare 1v1, gruppi e swarm tra due terminali prima/durante la UI.
- `app_flutter/`: UI unica Android + Windows collegata a `core_rust` tramite `flutter_rust_bridge`.
  - `android/`: Kotlin `ContentProvider` con `StorageManager.openProxyFileDescriptor()` + connettore UnifiedPush/FCM.
  - `windows/`: System Tray, Toast notifications, mount WinFsp in sola lettura (con fallback file temporaneo ACL + avviso esplicito).

## Vincoli di Sicurezza NON Negoziabili
1. Zero server di storage file: i file risiedono esclusivamente sui dispositivi. I server push ricevono solo buste `WakeUpPush` cifrate E2E a dimensione fissa (256 byte), mai nomi file o dimensioni.
2. Formato `.vaultblob` seekable (STREAM): Header 64 byte (`magic="P2PV"`, `version=1`, `cipher_id=1`, `chunk_exp=16`, `base_nonce` 16B, `file_id` 16B, reserved 24B) + chunk da 65.536 byte plaintext cifrati con `XChaCha20-Poly1305` (tag 16B = 65.552B su disco). Nonce = `base_nonce(16B) || chunk_index(7B BE) || last_flag(1B)`. AAD = Header completo.
3. Link di invito: il payload Base64URL deve stare SEMPRE nel fragment URI dopo `#`, mai in query string.
4. SPAKE2: normalizzazione + Argon2id, scadenza 5 minuti, invalidazione al primo fallimento del MAC di conferma.
5. Apertura file Android: vietato scrivere file decifrati in chiaro in storage temporaneo; usare `ContentProvider` (`android:exported="false"`) + `openProxyFileDescriptor` con URI opachi (anti path-traversal).
6. Esportazione: ogni export fuori dal vault deve richiedere conferma esplicita tramite dialogo che avvisa della perdita di privacy del file.
7. Memoria: azzerare tutte le chiavi sensibili in RAM con `zeroize`. Non loggare mai chiavi, segreti, token di invito o nomi file in chiaro.
8. Qualita: ogni fase e considerata completata solo dopo compilazione pulita e test automatizzati superati.
