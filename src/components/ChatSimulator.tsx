import { useEffect, useRef, useState } from 'preact/hooks';

type TransferState = 'empty' | 'sending' | 'completed' | 'error';

interface SimulatedFile {
  name: string;
  sizeBytes: number;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  return `${mb.toFixed(2)} MB`;
}

export default function ChatSimulator() {
  const [status, setStatus] = useState<TransferState>('empty');
  const [selectedFile, setSelectedFile] = useState<SimulatedFile | null>(null);
  const [progress, setProgress] = useState<number>(0);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [announce, setAnnounce] = useState<string>('');
  const fileInputRef = useRef<HTMLInputElement>(null);
  const timerRef = useRef<number | null>(null);

  const clearTimer = () => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
  };

  useEffect(() => {
    return () => clearTimer();
  }, []);

  const startSimulatedTransfer = (fileMeta: SimulatedFile, forceError = false) => {
    clearTimer();
    setSelectedFile(fileMeta);
    setProgress(0);
    setStatus('sending');
    setAnnounce(`Avvio trasferimento cifrato simulato per ${fileMeta.name}.`);
    let current = 0;
    timerRef.current = window.setInterval(() => {
      current += 18;
      if (forceError && current >= 48) {
        clearTimer();
        setProgress(48);
        setStatus('error');
        setAnnounce('Tunnel diretto non raggiungibile. Controlla che entrambi i dispositivi siano online o sulla stessa rete.');
        return;
      }
      if (current >= 100) {
        clearTimer();
        setProgress(100);
        setStatus('completed');
        setAnnounce('File consegnato e verificato. Nessuna copia lasciata su server esterni.');
        return;
      }
      setProgress(current);
    }, 180);
  };

  const handleLocalFile = (file: File | null | undefined) => {
    if (!file) return;
    startSimulatedTransfer({ name: file.name, sizeBytes: file.size });
  };

  const handleReset = () => {
    clearTimer();
    setSelectedFile(null);
    setProgress(0);
    setStatus('empty');
    setAnnounce('Canale ripristinato e pronto.');
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleSampleFile = () => {
    startSimulatedTransfer({ name: 'Archivio_Documenti_Lavoro_2026_Versione_Definitiva_Verifica.zip', sizeBytes: 24_850_432 });
  };

  const handleSimulateError = () => {
    const target = selectedFile ?? { name: 'backup_chiavi_locale.tar.zst', sizeBytes: 6_410_240 };
    startSimulatedTransfer(target, true);
  };

  return (
    <div class="rounded-lg border border-border bg-surface p-4 shadow-card sm:p-6">
      <div class="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
        <div>
          <p class="font-mono text-xs text-accent">CANALE DIRETTO SIMULATO · SOLO MEMORIA LOCALE</p>
          <p class="mt-1 text-sm text-text-muted">
            Sessione cifrata tra <span class="font-mono text-text">PC-Ufficio</span> e <span class="font-mono text-text">Telefono-Personale</span>
          </p>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" onClick={handleSampleFile} class="rounded-md border border-border-input bg-bg px-3 py-2 font-mono text-xs font-semibold text-text transition-colors duration-fast ease-standard hover:border-accent hover:text-accent">Prova file di esempio</button>
          <button type="button" onClick={handleSimulateError} class="rounded-md border border-border bg-bg px-3 py-2 font-mono text-xs font-semibold text-danger transition-colors duration-fast ease-standard hover:border-danger">Simula errore rete</button>
          {status !== 'empty' && (<button type="button" onClick={handleReset} class="rounded-md border border-border bg-bg px-3 py-2 font-mono text-xs text-text-muted transition-colors duration-fast ease-standard hover:border-border-input hover:text-text">Azzera</button>)}
        </div>
      </div>
      <div class="mt-4 min-h-[180px] rounded-md border border-border bg-bg p-4">
        {status === 'empty' && (
          <div class="flex h-full min-h-[148px] flex-col items-center justify-center text-center">
            <p class="max-w-md text-sm text-text-muted">Canale pronto. Trascina un file o selezionalo per avviare l'invio diretto.</p>
            <p class="mt-2 font-mono text-xs text-text-muted">Privacy simulatore: vengono letti solo nome e dimensione nel browser, mai il contenuto.</p>
          </div>
        )}
        {selectedFile && status !== 'empty' && (
          <div class="space-y-3">
            <div class="ml-auto max-w-full rounded-lg border border-border-input bg-surface p-4 sm:max-w-lg">
              <div class="flex items-start justify-between gap-3">
                <div class="min-w-0">
                  <p class="font-mono text-xs text-accent">TU → DISPOSITIVO ASSOCIATO</p>
                  <p class="mt-1 break-words font-mono text-sm font-semibold text-text">{selectedFile.name}</p>
                  <p class="mt-1 font-mono text-xs text-text-muted">{formatBytes(selectedFile.sizeBytes)} · XChaCha20-Poly1305</p>
                </div>
                <span class={`shrink-0 rounded-pill px-2 py-1 font-mono text-xs font-bold ${status === 'completed' ? 'bg-accent text-on-accent' : status === 'error' ? 'border border-danger text-danger' : 'border border-border-input text-accent'}`}>
                  {status === 'sending' && `${progress}%`}
                  {status === 'completed' && 'VERIFICATO'}
                  {status === 'error' && 'INTERROTTO'}
                </span>
              </div>
              <div class="mt-3 h-2 w-full overflow-hidden rounded-pill bg-bg" role="progressbar" aria-label="Avanzamento trasferimento simulato" aria-valuemin={0} aria-valuemax={100} aria-valuenow={progress}>
                <div class={`h-full transition-all duration-fast ease-standard ${status === 'error' ? 'bg-danger' : 'bg-accent'}`} style={{ width: `${progress}%` }} />
              </div>
              {status === 'sending' && (<p class="mt-2 font-mono text-xs text-text-muted">Cifratura a blocchi in corso e invio diretto sul tunnel peer-to-peer...</p>)}
              {status === 'completed' && (<p class="mt-2 text-xs font-medium text-success">File consegnato e verificato. Nessuna copia lasciata su server esterni.</p>)}
              {status === 'error' && (
                <div class="mt-3 rounded-md border border-danger bg-bg p-3">
                  <p class="text-xs font-medium text-danger">Tunnel diretto non raggiungibile. Controlla che entrambi i dispositivi siano online o sulla stessa rete.</p>
                  <button type="button" onClick={() => startSimulatedTransfer(selectedFile, false)} class="mt-2 rounded-sm bg-accent px-3 py-1 font-mono text-xs font-bold text-on-accent">Riprova invio</button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
      <div onDragOver={(e) => { e.preventDefault(); setIsDragging(true); }} onDragLeave={() => setIsDragging(false)} onDrop={(e) => { e.preventDefault(); setIsDragging(false); handleLocalFile(e.dataTransfer?.files?.[0]); }} class={`mt-4 flex flex-col items-center justify-between gap-3 rounded-md border border-dashed p-4 transition-colors duration-fast ease-standard sm:flex-row ${isDragging ? 'border-accent bg-bg' : 'border-border-input bg-bg/60'}`}>
        <div class="text-center sm:text-left">
          <label htmlFor="peerpipe-sim-file" class="block text-sm font-semibold text-text">Trascina un file qui oppure selezionalo dal dispositivo</label>
          <p class="mt-1 font-mono text-xs text-text-muted">Simulazione offline: nessun byte viene letto o caricato in rete.</p>
        </div>
        <div class="shrink-0">
          <input ref={fileInputRef} id="peerpipe-sim-file" type="file" class="sr-only-focusable" onChange={(e) => { handleLocalFile(e.currentTarget.files?.[0]); }} />
          <button type="button" onClick={() => fileInputRef.current?.click()} class="rounded-md bg-accent px-4 py-2 text-sm font-bold text-on-accent transition-transform duration-fast ease-standard hover:-translate-y-0.5">Seleziona file</button>
        </div>
      </div>
      <p class="sr-only-focusable" aria-live="polite">{announce}</p>
    </div>
  );
}
