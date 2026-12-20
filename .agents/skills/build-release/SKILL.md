---
name: build-release
description: Prepara i pacchetti release pronti alla prova per Android (APK) e Windows (bundle desktop).
---

# Build Release (Android + Windows)
Prima di compilare, invoca `security-qa-auditor` per confermare zero issue CRITICAL/HIGH.
1. `cargo ndk -t arm64-v8a -t armeabi-v7a -o app_flutter/android/app/src/main/jniLibs build --release --manifest-path core_rust/Cargo.toml`
2. `cd app_flutter && flutter build apk --release`
3. `cargo build --release --manifest-path core_rust/Cargo.toml` e `cd app_flutter && flutter build windows --release`
4. Verifica presenza di `core_rust.dll` accanto al binario in `app_flutter/build/windows/x64/runner/Release/`.
5. Riporta percorsi finali, hash SHA-256 e guida di prova in 5 punti.
