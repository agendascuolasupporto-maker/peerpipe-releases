# Manutenzione PeerPipe

## Comandi rapidi (da PowerShell)
- Stato repo, manifest e disco: `.\scripts\peerpipe.ps1 -Action status`
- Test Flutter + build sito: `.\scripts\peerpipe.ps1 -Action test`
- Build APK Android release: `.\scripts\peerpipe.ps1 -Action build-android`
- Build Windows + launcher portatile: `.\scripts\peerpipe.ps1 -Action build-windows`
- Build sito Astro: `.\scripts\peerpipe.ps1 -Action build-web`
- Deploy Cloudflare Pages: `.\scripts\peerpipe.ps1 -Action deploy-web` (usa `-PagesBranch main` dopo il cambio in dashboard)
- Verifica live sito vs GitHub Releases: `.\scripts\peerpipe.ps1 -Action verify`
- Pulizia file temporanei: `.\scripts\peerpipe.ps1 -Action clean` (aggiungi `-DeepClean` per rimuovere `target\debug` e `app_flutter\build`)

## Procedura rilascio nuova versione
1. Aggiorna la versione in `app_flutter\pubspec.yaml` e `public\releases.json` (`version`, `releasedAt`).
2. Esegui `-Action build-android -Version <X.Y.Z>` e `-Action build-windows -Version <X.Y.Z>`.
3. Carica i file da `%TEMP%` con `gh release upload v<X.Y.Z> <file> --repo agendascuolasupporto-maker/peerpipe-releases --clobber` (oppure `gh release create`).
4. Aggiorna `size` e `sha256` in `public\releases.json`, poi esegui `-Action build-web`, `-Action deploy-web` e `-Action verify`.
5. Esegui `git commit` e `git push origin main`.

## Clone pulito e file esclusi da Git
- Firma Android: `app_flutter\android\key.properties` e il file `.jks`/`.keystore` restano solo in locale.
- `portable_launcher\payload.zip` non viene tracciato: viene rigenerato da `-Action build-windows`.
- Note locali (`deploy.md`, `replica/`) restano solo sul PC e sono elencate in `.gitignore`.

## Identificatori interni mantenuti per compatibilità
Restano intenzionalmente `p2pvault` per non rompere binding nativi, link o dati salvati: `name: p2pvault_app` (`pubspec.yaml`), `namespace` (`com.p2pvault.p2pvault_app`), `p2pvault_jni`, canale `com.p2pvault/native`, schema `p2pvault://`, `p2pvault.exe` interno, `P2PVault_Runtime` e `%LOCALAPPDATA%\P2PVault`.

## Cloudflare Pages
Dalla dashboard del progetto `peerpipe`, imposta il branch di produzione su `main` al posto di `master`, poi aggiorna il default di `$PagesBranch` in `scripts\peerpipe.ps1`.
