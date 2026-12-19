const PROTECTED_API_PREFIXES = [
  '/api/admin',
  '/api/dev',
  '/api/soc',
  '/api/profil',
  '/api/organisations',
  '/api/owner/historique',
];

const PUBLIC_PAGES = ['/auth-required', '/login', '/owner/login'];

function isProtectedApi(pathname) {
  return PROTECTED_API_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`)
  );
}

function hasOwnerKeyHeader(input, init) {
  const sources = [init?.headers, typeof input === 'object' ? input?.headers : null];
  for (const h of sources) {
    if (!h) continue;
    if (typeof h.has === 'function' && h.has('X-Owner-Key')) return true;
    if (typeof h === 'object' && !Array.isArray(h)) {
      if (Object.keys(h).some((k) => k.toLowerCase() === 'x-owner-key')) return true;
    }
    if (Array.isArray(h)) {
      if (h.some(([k]) => String(k).toLowerCase() === 'x-owner-key')) return true;
    }
  }
  return false;
}

export function installAuthRedirect() {
  if (typeof window === 'undefined' || window.__devsecAuthRedirectInstalled) return;
  window.__devsecAuthRedirectInstalled = true;

  const originalFetch = window.fetch.bind(window);
  let redirecting = false;

  window.fetch = async (input, init) => {
    const response = await originalFetch(input, init);

    if (response.status === 401 && !redirecting && !hasOwnerKeyHeader(input, init)) {
      let pathname = '';
      try {
        const rawUrl = typeof input === 'string' ? input : input?.url || '';
        pathname = new URL(rawUrl, window.location.origin).pathname;
      } catch {
        pathname = '';
      }

      const currentPath = window.location.pathname;
      const alreadyOnAuthPage = PUBLIC_PAGES.some(
        (p) => currentPath === p || currentPath.startsWith(`${p}/`)
      );

      if (!alreadyOnAuthPage && isProtectedApi(pathname)) {
        redirecting = true;
        const isOwnerApi =
          pathname.startsWith('/api/organisations') ||
          pathname.startsWith('/api/owner/historique');
        const reason = isOwnerApi ? 'owner' : 'expired';
        const ret = encodeURIComponent(window.location.pathname + window.location.search);
        window.location.replace(`/auth-required?reason=${reason}&returnUrl=${ret}`);
      }
    }

    return response;
  };
}

installAuthRedirect();