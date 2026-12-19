import { useEffect, useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { useToast } from './ToastContext';

async function writeClipboard(text) {
  if (navigator?.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  document.execCommand('copy');
  ta.remove();
}

export function CopyButton({ value, label = 'Copier', toastMessage, className = '' }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef(null);
  const toast = useToast();

  useEffect(() => () => clearTimeout(timerRef.current), []);

  async function handleCopy(e) {
    e.stopPropagation();
    if (!value) return;
    try {
      await writeClipboard(String(value));
      setCopied(true);
      toast.success(toastMessage || `Copié : ${String(value).slice(0, 48)}`, 2200);
      clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error('Impossible de copier dans le presse-papiers.');
    }
  }

  return (
    <button
      type="button"
      className={`ui-copy-btn ${copied ? 'is-copied' : ''} ${className}`}
      onClick={handleCopy}
      title={label}
      aria-label={copied ? 'Copié' : label}
    >
      {copied ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
    </button>
  );
}