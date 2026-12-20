---
trigger: glob
globs: "*.rs, Cargo.toml"
description: Standard di sicurezza crittografica, zeroize e gestione errori per core_rust e cli_test.
---

- Usa solo crate standard verificati (RustCrypto, Dalek, Iroh); mai implementare primitive crittografiche artigianali.
- Ogni struct che contiene chiavi segrete o seed deve derivare `Zeroize` e `ZeroizeOnDrop`.
- Vietato usare `.unwrap()` o `.expect()` nel codice di libreria (`core_rust/src/`); propaga sempre errori tipizzati (`thiserror`).
- Prima di dichiarare completata una modifica Rust, esegui sempre `cargo clippy --all-targets -- -D warnings` e `cargo test`.
