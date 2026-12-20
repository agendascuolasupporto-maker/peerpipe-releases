---
name: verify-e2e
description: Esegue suite test unitari, crittografici, integrazione P2P (1v1 e swarm) e analisi statica Flutter/Rust.
---

# Verifica End-to-End
1. Esegui `cargo clippy --workspace --all-targets -- -D warnings`.
2. Esegui `cargo test --workspace` (chunk corrotti/troncati, `read_at` seek, pairing QR/Link/SPAKE2, trasferimento locale 2 e 3 nodi Iroh).
3. Esegui `flutter analyze` e `flutter test` in `app_flutter/`.
4. Sintetizza esito e copertura dei casi critici.
