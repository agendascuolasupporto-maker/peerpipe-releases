# PeerPipe

Sito ufficiale di presentazione e download per **PeerPipe**, app P2P zero-knowledge per il trasferimento file diretto dispositivo-a-dispositivo (Windows Portable `.exe` e Android `.apk`).

- **Sito live:** https://peerpipe.pages.dev/
- **Architettura:** sito statico zero-backend, zero database, zero cookie di profilazione.

## Caratteristiche principali
- **Zero cloud, zero installazione:** trasferimento diretto protetto da `Argon2id` + `XChaCha20-Poly1305`.
- **Hero Canvas 2D (60 FPS):** cap `devicePixelRatio <= 2`, pausa fuori viewport e supporto `prefers-reduced-motion`.
- **Simulatore chat P2P (S02):** 100% locale in memoria, nessuna lettura del contenuto dei file (zero `FileReader`) e zero chiamate di rete.
- **Verifica integrita (S04):** manifest `public/releases.json` validato con Zod, copia rapida `SHA-256` e comando PowerShell `Get-FileHash`.

## Stack tecnico
- Astro 5 + TypeScript
- Tailwind CSS (tokenizzato da `replica/design/tokens.json`)
- Preact (isole interattive) + Font self-hosted (`Space Grotesk`, `JetBrains Mono`)
- Cloudflare Pages (hosting statico) + GitHub Releases (binari)

## Comandi locali
```bash
npm install
npm run dev
npm run build
npx playwright test e2e/peerpipe.spec.ts
```

## Aggiornamento release
Modifica `public/releases.json` inserendo versione, URL dei binari `.exe` / `.apk` e relative impronte `SHA-256`, quindi esegui `npm run build` e pusha su `main`.