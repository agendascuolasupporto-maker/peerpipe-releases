# PeerPipe

Trasferimento file **P2P zero-knowledge** dispositivo-a-dispositivo per **Windows (Portable `.exe`)** e **Android (`.apk`)**.
Nessun server di archiviazione, nessun account, nessuna installazione richiesta su Windows.

- **Sito ufficiale e download:** https://peerpipe.pages.dev/
- **Ultima release:** https://github.com/agendascuolasupporto-maker/peerpipe-releases/releases/latest

## Caratteristiche principali
- **Zero cloud, zero account:** i file viaggiano direttamente da dispositivo a dispositivo tramite tunnel P2P cifrato.
- **Crittografia locale:** derivazione chiavi con `Argon2id` e cifratura autenticata `XChaCha20-Poly1305`.
- **Windows Portable:** nessun permesso amministratore e nessuna voce nel registro; cancelli la cartella e sparisce tutto.
- **Interfaccia immediata:** invio e ricezione file in stile chat con verifica integrita locale.

## Architettura del repository
- `core_rust/` — Motore P2P e crittografia nativa in **Rust** (con bridge `flutter_rust_bridge`).
- `app_flutter/` — Interfaccia utente cross-platform in **Flutter / Dart** (Android e Windows).
- `cli_test/` — Utility da riga di comando per test del motore P2P.

## Download e verifica integrita
1. Scarica l'eseguibile Windows `.exe` o il pacchetto Android `.apk` dalla sezione [Releases](https://github.com/agendascuolasupporto-maker/peerpipe-releases/releases) o da [peerpipe.pages.dev](https://peerpipe.pages.dev/).
2. Su Windows verifica l'impronta `SHA-256` prima dell'avvio:
```powershell
Get-FileHash .\PeerPipe.exe -Algorithm SHA256
```

## Sostieni il progetto
PeerPipe e gratuito e senza pubblicita o tracker. Se ti e utile, puoi supportare lo sviluppo tramite il pulsante **Sponsor** in alto in questo repository.