import { ApiError } from '../api';

async function dsFetch(url, options = {}) {
  const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
  let res;
  try {
    res = await fetch(url, {
      credentials: 'same-origin',
      ...options,
      headers: {
        Accept: 'application/json',
        ...(options.body ? { 'Content-Type': 'application/json; charset=utf-8' } : {}),
        ...(options.headers || {}),
      },
    });
  } catch (err) {
    if (err?.name === 'AbortError') throw err;
    throw new ApiError('Impossible de joindre le serveur API sur https://localhost:7263.', {
      status: 0,
    });
  }

  const elapsedMs = Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started);
  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    let fieldMsg = '';
    if (data?.errors && typeof data.errors === 'object') {
      const first = Object.values(data.errors)[0];
      fieldMsg = Array.isArray(first) ? first.join(' ') : String(first || '');
    }
    const msg =
      data?.message ||
      data?.detail ||
      fieldMsg ||
      data?.title ||
      (res.status === 401
        ? 'Session expirée ou non authentifiée (401).'
        : res.status === 403
          ? 'Accès refusé pour votre rôle ou organisation (403).'
          : `Erreur HTTP ${res.status}`);
    throw new ApiError(msg, { status: res.status, rawBody: data ?? text, elapsedMs });
  }

  return data;
}

export const devApi = {
  dashboard: (signal) => dsFetch('/api/dev/dashboard', { method: 'GET', signal }),
  projets: (signal) => dsFetch('/api/dev/projets', { method: 'GET', signal }),
  vulnerabilites: ({ projetId, statutId, statutCode } = {}, signal) => {
    const qs = new URLSearchParams();
    if (projetId) qs.set('projetId', String(projetId));
    if (statutId) qs.set('statutId', String(statutId));
    if (statutCode) qs.set('statutCode', String(statutCode));
    const query = qs.toString();
    return dsFetch(`/api/dev/vulnerabilites${query ? `?${query}` : ''}`, { method: 'GET', signal });
  },
  passerEnCours: (vulnerabiliteId) =>
    dsFetch(`/api/dev/vulnerabilites/${encodeURIComponent(vulnerabiliteId)}/passer-en-cours`, {
      method: 'POST',
    }),
};

export const socApi = {
  dashboard: (signal) => dsFetch('/api/soc/dashboard', { method: 'GET', signal }),
  alertes: ({ statutAlerteId, statutCode } = {}, signal) => {
    const qs = new URLSearchParams();
    if (statutAlerteId) qs.set('statutAlerteId', String(statutAlerteId));
    if (statutCode) qs.set('statutCode', String(statutCode));
    const query = qs.toString();
    return dsFetch(`/api/soc/alertes${query ? `?${query}` : ''}`, { method: 'GET', signal });
  },
  prendreEnCharge: (alerteId, commentaire) =>
    dsFetch(`/api/soc/alertes/${encodeURIComponent(alerteId)}/prendre-en-charge`, {
      method: 'POST',
      body: JSON.stringify({ commentaire: commentaire?.trim() || null }),
    }),
  cloturer: (alerteId, nouveauStatutAlerteId, commentaire) =>
    dsFetch(`/api/soc/alertes/${encodeURIComponent(alerteId)}/cloturer`, {
      method: 'POST',
      body: JSON.stringify({
        nouveauStatutAlerteId: Number(nouveauStatutAlerteId),
        commentaire: commentaire?.trim() || null,
      }),
    }),
  bulkAction: (alerteIds, action, commentaire) =>
    dsFetch('/api/soc/alertes/bulk-action', {
      method: 'POST',
      body: JSON.stringify({
        alerteIds: alerteIds.map(Number),
        action,
        commentaire: commentaire?.trim() || null,
      }),
    }),
};

export function formatDateFr(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' });
}

export function formatScore(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n.toFixed(2) : '0.00';
}

export function safeHttpUrl(url) {
  if (typeof url !== 'string') return null;
  const trimmed = url.trim();
  return /^https?:\/\//i.test(trimmed) ? trimmed : null;
}

export function getSlaInfo(dateCreation, isClosed) {
  if (isClosed) return { label: 'Clôturée', tone: 'neutral', hours: null };
  const created = new Date(dateCreation);
  if (Number.isNaN(created.getTime())) return { label: '—', tone: 'neutral', hours: null };
  const hours = Math.max(0, (Date.now() - created.getTime()) / 3600000);
  const dur =
    hours < 1
      ? '< 1 h'
      : hours < 48
        ? `${Math.floor(hours)} h`
        : `${Math.floor(hours / 24)} j`;
  if (hours >= 24) return { label: `SLA dépassé · ${dur}`, tone: 'danger', hours };
  if (hours >= 4) return { label: `À suivre · ${dur}`, tone: 'warn', hours };
  return { label: `SLA OK · ${dur}`, tone: 'ok', hours };
}

function escapeCsvCell(raw) {
  let str = raw === null || raw === undefined ? '' : String(raw);
  if (/^[=+\-@\t\r]/.test(str)) str = `'${str}`;
  return `"${str.replace(/"/g, '""')}"`;
}

export function downloadCsv(filename, headers, rows) {
  const lines = [
    headers.map(escapeCsvCell).join(';'),
    ...rows.map((r) => r.map(escapeCsvCell).join(';')),
  ];
  const blob = new Blob(['\uFEFF' + lines.join('\r\n')], {
    type: 'text/csv;charset=utf-8;',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}