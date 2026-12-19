import { ApiError } from '../api';

async function sessionFetch(url, options = {}) {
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
  } catch {
    throw new ApiError('Impossible de joindre https://localhost:7263 via le proxy Vite /api.', {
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
    const msg =
      data?.message ||
      data?.detail ||
      data?.title ||
      (res.status === 401 ? 'Authentification requise ou identifiants invalides.' : `Erreur HTTP ${res.status}`);
    throw new ApiError(msg, { status: res.status, rawBody: data ?? text, elapsedMs });
  }

  return data;
}

export const authApi = {
  me: () => sessionFetch('/api/auth/me', { method: 'GET' }),
  login: (email, motDePasse) =>
    sessionFetch('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, motDePasse }),
    }),
  logout: () => sessionFetch('/api/auth/logout', { method: 'POST' }),
};

export const ownerAuthApi = {
  status: () => sessionFetch('/api/owner/auth/status', { method: 'GET' }),
  login: (masterKey) =>
    sessionFetch('/api/owner/auth/login', {
      method: 'POST',
      body: JSON.stringify({ masterKey }),
    }),
  logout: () => sessionFetch('/api/owner/auth/logout', { method: 'POST' }),
};

export function roleHomePath(role) {
  switch (role) {
    case 'Admin':
      return '/admin/dashboard';
    case 'Developpeur':
      return '/dev/dashboard';
    case 'AnalysteSOC':
      return '/soc/dashboard';
    default:
      return '/login';
  }
}