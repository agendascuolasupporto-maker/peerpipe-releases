---
name: sync-bridge
description: Rigenera i binding Dart/Rust con flutter_rust_bridge_codegen e ricompila core_rust per Windows e Android.
---

# Sync Bridge Rust - Flutter
1. Esegui `flutter_rust_bridge_codegen generate` dalla root.
2. Esegui `cargo build --manifest-path core_rust/Cargo.toml`.
3. Esegui `cargo ndk -t arm64-v8a -o app_flutter/android/app/src/main/jniLibs build --manifest-path core_rust/Cargo.toml`.
4. Esegui `flutter analyze` in `app_flutter/` e riporta eventuali mismatch.
