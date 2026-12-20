---
trigger: glob
globs: "*.kt, *.xml, *.cpp, *.h"
description: Standard di sicurezza per Android ContentProvider, notifiche push e Windows WinFsp/Tray.
---

- Su Android il `ContentProvider` deve avere `android:exported="false"` e `android:grantUriPermissions="true"`. Gli URI devono usare solo ID esadecimali/UUID opachi, rifiutando qualsiasi percorso contenente `..` o separatori.
- Su Windows il mount WinFsp deve essere montato in sola lettura; se il driver WinFsp non e installato, attiva il fallback controllato su directory temporanea protetta da ACL utente, mostrando un avviso obbligatorio prima di aprire il file e rimuovendo il file alla chiusura.
