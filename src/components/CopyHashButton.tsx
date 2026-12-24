import { useState } from 'preact/hooks';

interface Props {
  value: string;
  label: string;
  copiedLabel?: string;
}

export default function CopyHashButton({ value, label, copiedLabel = 'Copiato negli appunti' }: Props) {
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setError(false);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2400);
    } catch {
      setError(true);
    }
  };

  return (
    <div class="inline-flex items-center gap-2">
      <button type="button" onClick={handleCopy} class="rounded-sm border border-border-input bg-bg px-3 py-1 font-mono text-xs font-semibold text-accent transition-colors duration-fast ease-standard hover:bg-accent hover:text-on-accent">
        {copied ? 'Copiato' : label}
      </button>
      <span class="sr-only-focusable" aria-live="polite">
        {copied ? copiedLabel : error ? 'Impossibile copiare automaticamente.' : ''}
      </span>
    </div>
  );
}
