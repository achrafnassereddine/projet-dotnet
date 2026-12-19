export const API_ROUTES = {
  organisations: '/api/organisations',
  rapports: '/api/rapports',
};

const OWNER_KEY_STORAGE = 'saas_owner_master_key';

// Matches SaasOwnerController.cs defaults.
// Store local dev secrets in ClientApp/.env.local (never commit them):
//   VITE_TELEGRAM_BOT_TOKEN=...
//   VITE_TELEGRAM_CHAT_ID=...
//   VITE_PIPELINE_API_KEY=dso_live_...
export const SMART_DEFAULTS = {
  telegramBotToken: import.meta.env.VITE_TELEGRAM_BOT_TOKEN || '',
  telegramChatId: import.meta.env.VITE_TELEGRAM_CHAT_ID || '',
  seuilAlerte: '8.00',
  scoring: {
    facteurCritique: '2.50',
    facteurHaute: '2.00',
    facteurMoyenne: '1.50',
    facteurFaible: '1.00',
    facteurInternet: '1.50',
    facteurInterne: '1.00',
  },
  apiKey: import.meta.env.VITE_PIPELINE_API_KEY || '',
};

export function getOwnerKey() {
  try {
    return window.sessionStorage.getItem(OWNER_KEY_STORAGE) || '';
  } catch {
    return '';
  }
}

export function setOwnerKey(key) {
  try {
    const trimmed = String(key || '').trim();
    if (trimmed) window.sessionStorage.setItem(OWNER_KEY_STORAGE, trimmed);
    else window.sessionStorage.removeItem(OWNER_KEY_STORAGE);
  } catch {
    // Ignore storage restriction errors.
  }
}

export class ApiError extends Error {
  constructor(message, { status = 0, fieldErrors = {}, rawBody = null, elapsedMs = 0 } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.fieldErrors = fieldErrors;
    this.rawBody = rawBody;
    this.elapsedMs = elapsedMs;
    this.isRouteMissing = status === 404 || status === 405 || status === 501;
  }
}

function nowMs() {
  return typeof performance !== 'undefined' ? performance.now() : Date.now();
}

function normalizeErrorKey(key) {
  return key.charAt(0).toLowerCase() + key.slice(1);
}

async function parseErrorResponse(response, elapsedMs) {
  const status = response.status;
  let text = '';
  try {
    text = await response.text();
  } catch {
    text = '';
  }

  let parsed = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  const fieldErrors = {};

  // Handles both ValidationProblemDetails ({ errors: { ... } })
  // and raw BadRequest(ModelState) ({ "Field": ["msg"] }) from RapportsController.
  const errorBag =
    parsed && typeof parsed.errors === 'object' && parsed.errors !== null
      ? parsed.errors
      : parsed && typeof parsed === 'object' && !parsed.message && !parsed.detail && !parsed.title
        ? parsed
        : null;

  if (errorBag) {
    for (const [key, value] of Object.entries(errorBag)) {
      if (Array.isArray(value) || typeof value === 'string') {
        fieldErrors[normalizeErrorKey(key)] = Array.isArray(value) ? value.join(' ') : value;
      }
    }
  }

  const firstFieldMsg = Object.values(fieldErrors)[0];
  let message =
    parsed?.detail ||
    parsed?.message ||
    parsed?.error ||
    firstFieldMsg ||
    parsed?.title ||
    (text && text.length < 240 ? text.trim() : '');

  if (!message) {
    if (status === 401) {
      message = 'Unauthorized (401). Check your Bearer pipeline API key (for /api/rapports) or SaaS Owner MasterKey / session cookie (for /api/organisations).';
    } else if (status === 403) {
      message = 'Forbidden (403). Your credentials do not have permission for this action.';
    } else if (status === 404 || status === 405) {
      message = `Endpoint not found on backend (HTTP ${status}). Add OrganisationsApiController for /api/organisations.`;
    } else if (status === 409) {
      message = 'Conflict (409). A duplicate record or foreign-key dependency prevented this operation.';
    } else {
      message = `Request failed with HTTP ${status} (${response.statusText || 'Error'}).`;
    }
  }

  return new ApiError(message, { status, fieldErrors, rawBody: parsed ?? text, elapsedMs });
}

async function requestJson(url, options = {}) {
  const started = nowMs();
  let response;
  try {
    response = await fetch(url, {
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
    const elapsedMs = Math.round(nowMs() - started);
    throw new ApiError(
      'Unable to reach https://localhost:7263 through the Vite /api proxy. Confirm DevSecOpsSaaS is running.',
      { status: 0, elapsedMs }
    );
  }

  const elapsedMs = Math.round(nowMs() - started);
  if (!response.ok) throw await parseErrorResponse(response, elapsedMs);
  if (response.status === 204) return { data: null, status: 204, elapsedMs };

  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return { data: await response.json(), status: response.status, elapsedMs };
  }
  return { data: (await response.text()) || null, status: response.status, elapsedMs };
}

function ownerHeaders() {
  const key = getOwnerKey();
  return key ? { 'X-Owner-Key': key } : {};
}

function toFixedDecimal(val, fallback) {
  const n = Number(val);
  return Number.isFinite(n) ? n.toFixed(2) : fallback;
}

// Maps OrganisationsApiController / TenantSummaryItem JSON -> App.jsx shape.
export function normalizeOrganisation(raw) {
  const scoring = {
    facteurFaible: toFixedDecimal(raw?.facteurFaible, SMART_DEFAULTS.scoring.facteurFaible),
    facteurMoyenne: toFixedDecimal(raw?.facteurMoyenne, SMART_DEFAULTS.scoring.facteurMoyenne),
    facteurHaute: toFixedDecimal(raw?.facteurHaute, SMART_DEFAULTS.scoring.facteurHaute),
    facteurCritique: toFixedDecimal(raw?.facteurCritique, SMART_DEFAULTS.scoring.facteurCritique),
    facteurInternet: toFixedDecimal(raw?.facteurInternet, SMART_DEFAULTS.scoring.facteurInternet),
    facteurInterne: toFixedDecimal(raw?.facteurInterne, SMART_DEFAULTS.scoring.facteurInterne),
  };

  return {
    id: raw?.organisationId ?? raw?.id,
    name: String(raw?.nom ?? ''),
    adminEmail: String(raw?.emailAdmin ?? ''),
    telegramChatId: String(raw?.telegramChatId ?? ''),
    telegramBotTokenConfigured: Boolean(raw?.telegramBotTokenConfigured),
    telegramConfigure: Boolean(raw?.telegramConfigure ?? raw?.telegramChatId),
    seuilAlerte:
      raw?.seuilAlerte !== undefined && raw?.seuilAlerte !== null
        ? toFixedDecimal(raw.seuilAlerte, SMART_DEFAULTS.seuilAlerte)
        : '',
    scoring,
    activationUrl: String(raw?.lienActivation ?? ''),
    pendingInvitationToken: raw?.invitationAdminEnAttente ?? null,
    createdAt: raw?.dateCreation ?? null,
    stats: {
      nbUtilisateurs: Number(raw?.nbUtilisateurs ?? 0),
      nbProjets: Number(raw?.nbProjets ?? 0),
      nbClesActives: Number(raw?.nbClesActives ?? 0),
      nbVulnerabilitesOuvertes: Number(raw?.nbVulnerabilitesOuvertes ?? 0),
    },
    raw,
  };
}

// Maps App.jsx form state -> OrganisationsApiController French DTO names.
export function buildOrganisationPayload(form, { includeEmptyToken = false } = {}) {
  const payload = {
    nomOrganisation: form.name.trim(),
    emailAdmin: (form.adminEmail ?? '').trim(),
    telegramChatId: (form.telegramChatId ?? '').trim() || null,
    seuilAlerte: Number(form.seuilAlerte),
    facteurFaible: Number(form.scoring?.facteurFaible ?? SMART_DEFAULTS.scoring.facteurFaible),
    facteurMoyenne: Number(form.scoring?.facteurMoyenne ?? SMART_DEFAULTS.scoring.facteurMoyenne),
    facteurHaute: Number(form.scoring?.facteurHaute ?? SMART_DEFAULTS.scoring.facteurHaute),
    facteurCritique: Number(form.scoring?.facteurCritique ?? SMART_DEFAULTS.scoring.facteurCritique),
    facteurInternet: Number(form.scoring?.facteurInternet ?? SMART_DEFAULTS.scoring.facteurInternet),
    facteurInterne: Number(form.scoring?.facteurInterne ?? SMART_DEFAULTS.scoring.facteurInterne),
  };

  const trimmedToken = (form.telegramBotToken ?? '').trim();
  if (trimmedToken || includeEmptyToken) {
    payload.telegramBotToken = trimmedToken || null;
  }

  return payload;
}

// Sanitizes payload to match DevSecOpsSaaS.DTOs.RapportDto & VulnerabiliteItemDto.
export function buildRapportPayload(input = {}) {
  const list = Array.isArray(input.vulnerabilites) ? input.vulnerabilites : [];
  return {
    outil: String(input.outil ?? '').trim(),
    commitSha: String(input.commitSha ?? '').trim(),
    branche: String(input.branche ?? '').trim(),
    numeroBuild: String(input.numeroBuild ?? '').trim(),
    vulnerabilites: list.map((v) => {
      const parsedLigne = Number(v.ligne);
      return {
        cveId: String(v.cveId ?? '').trim(),
        titre: String(v.titre ?? '').trim(),
        description: String(v.description ?? '').trim(),
        fichier: v.fichier ? String(v.fichier).trim() : null,
        ligne: Number.isInteger(parsedLigne) && parsedLigne >= 1 ? parsedLigne : null,
        package: String(v.package ?? '').trim(),
        recommandation: v.recommandation ? String(v.recommandation).trim() : null,
        scoreBrut: Number(v.scoreBrut),
        gravite: String(v.gravite ?? '').trim(),
      };
    }),
  };
}

export function computeWeightedScore({
  scoreBrut,
  gravite,
  exposeInternet = true,
  scoring = SMART_DEFAULTS.scoring,
}) {
  const base = Number(scoreBrut);
  if (!Number.isFinite(base)) return { weighted: 0, severityFactor: 0, exposureFactor: 0 };
  const s = String(gravite || '').toLowerCase();
  let severityFactor = Number(scoring.facteurFaible || 1);
  if (s.startsWith('crit')) severityFactor = Number(scoring.facteurCritique || 2.5);
  else if (s.startsWith('haut') || s.startsWith('high')) severityFactor = Number(scoring.facteurHaute || 2.0);
  else if (s.startsWith('moy') || s.startsWith('med')) severityFactor = Number(scoring.facteurMoyenne || 1.5);
  const exposureFactor = exposeInternet
    ? Number(scoring.facteurInternet || 1.5)
    : Number(scoring.facteurInterne || 1.0);
  return {
    weighted: Number((base * severityFactor * exposureFactor).toFixed(2)),
    severityFactor,
    exposureFactor,
  };
}

export async function listOrganisations({ signal } = {}) {
  const { data, status, elapsedMs } = await requestJson(API_ROUTES.organisations, {
    method: 'GET',
    headers: ownerHeaders(),
    signal,
  });
  const rows = Array.isArray(data) ? data : Array.isArray(data?.items) ? data.items : [];
  return { items: rows.map(normalizeOrganisation), status, elapsedMs };
}

export async function createOrganisation(form, { signal } = {}) {
  const payload = buildOrganisationPayload(form, { includeEmptyToken: true });
  const { data, status, elapsedMs } = await requestJson(API_ROUTES.organisations, {
    method: 'POST',
    headers: ownerHeaders(),
    body: JSON.stringify(payload),
    signal,
  });
  return {
    organisation: data && typeof data === 'object' ? normalizeOrganisation(data) : null,
    raw: data,
    status,
    elapsedMs,
  };
}

export async function updateOrganisation(id, form, { signal } = {}) {
  const payload = buildOrganisationPayload(form, { includeEmptyToken: false });
  const { data, status, elapsedMs } = await requestJson(
    `${API_ROUTES.organisations}/${encodeURIComponent(id)}`,
    {
      method: 'PUT',
      headers: ownerHeaders(),
      body: JSON.stringify(payload),
      signal,
    }
  );
  return {
    organisation: data && typeof data === 'object' ? normalizeOrganisation(data) : null,
    raw: data,
    status,
    elapsedMs,
  };
}

export async function deleteOrganisation(id, { signal } = {}) {
  const { data, status, elapsedMs } = await requestJson(
    `${API_ROUTES.organisations}/${encodeURIComponent(id)}`,
    {
      method: 'DELETE',
      headers: ownerHeaders(),
      signal,
    }
  );
  return { data, status, elapsedMs };
}

export async function sendRapport({ apiKey, payload, signal }) {
  const trimmedKey = String(apiKey || '').trim();
  if (!trimmedKey) {
    throw new ApiError('Pipeline API key is required before calling POST /api/rapports.', { status: 0 });
  }
  const body = buildRapportPayload(payload);
  const { data, status, elapsedMs } = await requestJson(API_ROUTES.rapports, {
    method: 'POST',
    headers: { Authorization: `Bearer ${trimmedKey}` },
    body: JSON.stringify(body),
    signal,
  });
  return { data, status, elapsedMs };
}