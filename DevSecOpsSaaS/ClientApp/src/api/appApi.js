import { ApiError, getOwnerKey } from '../api';

async function apiRequest(url, options = {}) {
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
  } catch {
    throw new ApiError('Impossible de joindre le backend via /api.', { status: 0 });
  }

  const text = await res.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = null; }
  }

  if (!res.ok) {
    let firstValidation = '';
    if (data?.errors && typeof data.errors === 'object') {
      const first = Object.values(data.errors)[0];
      firstValidation = Array.isArray(first) ? first[0] : String(first);
    }
    const msg =
      data?.message ||
      data?.detail ||
      firstValidation ||
      data?.title ||
      (res.status === 401 ? 'Session expiree ou non authentifiee.' : `Erreur HTTP ${res.status}`);
    throw new ApiError(msg, { status: res.status, rawBody: data ?? text });
  }

  return data;
}

function ownerHeaders() {
  const key = getOwnerKey();
  return key ? { 'X-Owner-Key': key } : {};
}

function buildQuery(params) {
  const sp = new URLSearchParams();
  Object.entries(params || {}).forEach(([k, v]) => {
    if (v !== undefined && v !== null && String(v).trim() !== '') sp.set(k, String(v).trim());
  });
  const q = sp.toString();
  return q ? `?${q}` : '';
}

export const invitationApi = {
  verify: (jeton) => apiRequest(`/api/invitations/${encodeURIComponent(jeton)}`),
  accept: (payload) =>
    apiRequest('/api/invitations/accept', { method: 'POST', body: JSON.stringify(payload) }),
};

export const profilApi = {
  get: () => apiRequest('/api/profil'),
  update: (payload) =>
    apiRequest('/api/profil', { method: 'PUT', body: JSON.stringify(payload) }),
  changePassword: (payload) =>
    apiRequest('/api/profil/mot-de-passe', { method: 'POST', body: JSON.stringify(payload) }),
};

export const ownerHistoriqueApi = {
  list: (filters) =>
    apiRequest(`/api/owner/historique${buildQuery(filters)}`, { headers: ownerHeaders() }),
};

export const adminApi = {
  dashboard: () => apiRequest('/api/admin/dashboard'),
  dashboardCsvUrl: '/api/admin/dashboard/export-csv',

  projets: () => apiRequest('/api/admin/projets'),
  createProjet: (payload) =>
    apiRequest('/api/admin/projets', { method: 'POST', body: JSON.stringify(payload) }),
  updateProjet: (id, payload) =>
    apiRequest(`/api/admin/projets/${id}`, { method: 'PUT', body: JSON.stringify(payload) }),

  clesApi: () => apiRequest('/api/admin/cles-api'),
  createCleApi: (payload) =>
    apiRequest('/api/admin/cles-api', { method: 'POST', body: JSON.stringify(payload) }),
  revokeCleApi: (id) =>
    apiRequest(`/api/admin/cles-api/${id}/revoquer`, { method: 'POST' }),

  utilisateurs: () => apiRequest('/api/admin/utilisateurs'),
  inviteUtilisateur: (payload) =>
    apiRequest('/api/admin/utilisateurs/inviter', { method: 'POST', body: JSON.stringify(payload) }),
  toggleUtilisateur: (id) =>
    apiRequest(`/api/admin/utilisateurs/${id}/basculer-actif`, { method: 'POST' }),

  parametres: () => apiRequest('/api/admin/parametres'),
  saveParametres: (payload) =>
    apiRequest('/api/admin/parametres', { method: 'PUT', body: JSON.stringify(payload) }),
  recalculerScores: () =>
    apiRequest('/api/admin/parametres/recalculer', { method: 'POST' }),

  historique: (filters) =>
    apiRequest(`/api/admin/historique${buildQuery(filters)}`),
  historiqueCsvUrl: '/api/admin/historique/export-csv',
};

export function formatDateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' });
}