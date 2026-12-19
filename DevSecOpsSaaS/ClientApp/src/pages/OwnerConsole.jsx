import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle, ArrowLeft, ArrowRight, Building2, Check, CheckCircle2, ChevronDown, ChevronRight,
  Copy, Eye, EyeOff, FileCode2, KeyRound, Loader2, Mail, MessageSquare, Plus, RefreshCw, RotateCcw,
  Search, Send, Shield, ShieldAlert, ShieldCheck, SlidersHorizontal, Trash2, X,
} from 'lucide-react';
import {
  API_ROUTES, SMART_DEFAULTS, computeWeightedScore, createOrganisation,
  deleteOrganisation, listOrganisations, sendRapport, updateOrganisation,
} from '../api';

const THRESHOLD_PRESETS = [
  { label: 'Strict', value: '6.00' },
  { label: 'Balanced', value: '8.00' },
  { label: 'Critical only', value: '15.00' },
];

const INITIAL_PROVISION_FORM = {
  name: '',
  adminEmail: '',
  telegramBotToken: SMART_DEFAULTS.telegramBotToken,
  telegramChatId: SMART_DEFAULTS.telegramChatId,
  seuilAlerte: SMART_DEFAULTS.seuilAlerte,
  scoring: { ...SMART_DEFAULTS.scoring },
};

function makeStamp() {
  const d = new Date();
  return `${String(d.getHours()).padStart(2, '0')}${String(d.getMinutes()).padStart(2, '0')}${String(d.getSeconds()).padStart(2, '0')}`;
}

function makeInitialVerifyForm() {
  const stamp = makeStamp();
  return {
    apiKey: SMART_DEFAULTS.apiKey,
    scenario: 'critical',
    cveId: `CVE-2026-${stamp}`,
    titre: 'Exécution de code à distance via désérialisation JWT non sécurisée',
    description: 'Contournement de validation de signature détecté sur le point d’entrée API.',
    fichier: 'src/Gateway/Security/JwtValidator.cs',
    ligne: '58',
    pkg: 'System.IdentityModel.Tokens.Jwt',
    recommandation: 'Mettre à niveau vers la version 8.3.1 ou supérieure',
    scoreBrut: '9.80',
    gravite: 'Critique',
    branche: 'main',
    commitSha: `9f8e7d6c${stamp}`,
    numeroBuild: `ui-verify-${stamp}`,
  };
}

function normalizeText(value) {
  return String(value || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
}

function levenshtein(a, b, maxDistance = 2) {
  if (Math.abs(a.length - b.length) > maxDistance) return maxDistance + 1;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    const curr = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j += 1) {
      const val = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      curr.push(val);
      if (val < rowMin) rowMin = val;
    }
    if (rowMin > maxDistance) return maxDistance + 1;
    for (let j = 0; j < curr.length; j += 1) prev[j] = curr[j];
  }
  return prev[b.length];
}

function isSubsequence(needle, haystack) {
  let i = 0;
  for (let j = 0; j < haystack.length && i < needle.length; j += 1) if (haystack[j] === needle[i]) i += 1;
  return i === needle.length;
}

function fuzzyMatchOrganisation(org, rawQuery) {
  const query = normalizeText(rawQuery);
  if (!query) return true;
  const haystack = normalizeText(`${org.name} ${org.adminEmail} ${org.telegramChatId} ${org.id ?? ''}`);
  if (haystack.includes(query)) return true;
  const compactHaystack = haystack.replace(/\s+/g, '');
  const words = haystack.split(/[^a-z0-9-]+/).filter(Boolean);
  return query.split(/\s+/).filter(Boolean).every((term) => {
    if (haystack.includes(term)) return true;
    if (term.length >= 3 && isSubsequence(term, compactHaystack)) return true;
    if (term.length >= 4) {
      const allowed = term.length >= 7 ? 2 : 1;
      return words.some((word) => levenshtein(term, word, allowed) <= allowed);
    }
    return false;
  });
}

function getSetupStatus(org) {
  const missing = [];
  if (!org.telegramBotTokenConfigured) missing.push('Bot token');
  if (!org.telegramChatId.trim()) missing.push('Chat ID');
  if (!org.seuilAlerte || Number(org.seuilAlerte) <= 0) missing.push('Threshold');
  return { complete: missing.length === 0, missing, completedCount: 3 - missing.length, totalCount: 3 };
}

function validateOrgName(value) {
  const trimmed = value.trim();
  if (!trimmed) return 'Enter the organisation name (for example, Nexus CyberTech).';
  if (trimmed.length < 2) return 'Use at least 2 characters so the tenant is identifiable.';
  return '';
}

function validateAdminEmail(value) {
  const trimmed = value.trim();
  if (!trimmed) return 'Enter the initial administrator email address.';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(trimmed)) return 'Use a full email address such as admin@company.com.';
  return '';
}

function validateBotToken(value, { optional = false } = {}) {
  const trimmed = value.trim();
  if (!trimmed) return optional ? '' : 'Paste the token issued by @BotFather (format: 123456789:AA...).';
  if (!/^\d{6,15}:[A-Za-z0-9_-]{25,}$/.test(trimmed)) return 'Token must look like 123456789:AA... (digits, colon, then at least 25 characters).';
  return '';
}

function validateChatId(value) {
  const trimmed = value.trim();
  if (!trimmed) return 'Enter the target Telegram Chat ID (use -100... or -5306... for groups).';
  if (!/^-?\d{5,20}$/.test(trimmed) && !/^@[A-Za-z][A-Za-z0-9_]{4,}$/.test(trimmed)) return 'Enter a numeric chat ID (including leading minus for groups) or @channel_handle.';
  return '';
}

function validateThreshold(value) {
  const num = Number(value);
  if (value === '' || !Number.isFinite(num)) return 'Enter a numeric threshold such as 8.00.';
  if (num <= 0 || num > 100) return 'Choose a threshold between 0.01 and 100.00.';
  return '';
}

function validateScoring(scoring) {
  const errors = {};
  for (const [key, val] of Object.entries(scoring)) {
    const num = Number(val);
    if (val === '' || !Number.isFinite(num) || num <= 0 || num > 10) errors[key] = 'Use a multiplier between 0.10 and 10.00.';
  }
  return errors;
}

function extractBotId(token) {
  const match = String(token || '').trim().match(/^(\d+):/);
  return match ? match[1] : 'unset';
}

function IconSwap({ active, activeIcon, idleIcon }) {
  return (
    <span className="icon-swap" aria-hidden="true">
      <span className={active ? 'is-visible' : 'is-hidden'}>{activeIcon}</span>
      <span className={active ? 'is-hidden' : 'is-visible'}>{idleIcon}</span>
    </span>
  );
}

function TelegramPreviewCard({
  organisationName, chatId, botToken, threshold, scoring, scenario = 'critical',
  cveId = 'CVE-2026-094218', titre = 'Exécution de code à distance via désérialisation JWT non sécurisée',
  pkg = 'System.IdentityModel.Tokens.Jwt', fichier = 'src/Gateway/Security/JwtValidator.cs', ligne = '58',
  recommandation = 'Mettre à niveau vers la version 8.3.1 ou supérieure', scoreBrut = 9.8, gravite = 'Critique',
}) {
  const isClean = scenario === 'clean';
  const parsedThreshold = Number(threshold);
  const { weighted, severityFactor, exposureFactor } = computeWeightedScore({ scoreBrut: isClean ? 0 : scoreBrut, gravite, exposeInternet: true, scoring });
  const triggersAlert = !isClean && Number.isFinite(parsedThreshold) && weighted >= parsedThreshold;
  return (
    <div className="surface-panel side-sticky">
      <div className="preview-head">
        <h2><MessageSquare size={17} aria-hidden="true" /> Live Telegram Preview</h2>
        <span className={`badge ${triggersAlert ? 'is-crimson' : 'is-ok'}`}>
          {isClean ? <><CheckCircle2 size={14} aria-hidden="true" /> No alert sent</> : triggersAlert ? <><ShieldAlert size={14} aria-hidden="true" /> Triggers alert</> : <><ShieldCheck size={14} aria-hidden="true" /> Below threshold</>}
        </span>
      </div>
      <div className={`tg-card ${isClean || !triggersAlert ? 'is-clean' : ''}`}>
        <div className="tg-meta">
          <span className="mono">Bot #{extractBotId(botToken)}</span>
          <span className="mono">Chat {chatId.trim() || 'unset'}</span>
        </div>
        {isClean ? (
          <>
            <p className="tg-heading"><CheckCircle2 size={16} aria-hidden="true" style={{ color: 'var(--status-ok)' }} /> Clean scan — pipeline unblocked</p>
            <p className="field-hint">A report with <span className="mono">vulnerabilites: []</span> returns <span className="mono">bloquant = false</span> and emits zero Telegram SOC messages.</p>
          </>
        ) : (
          <>
            <p className="tg-heading"><ShieldAlert size={16} aria-hidden="true" style={{ color: 'var(--accent-text)' }} /> ALERTE SÉCURITÉ SOC — {organisationName.trim() || 'Target Organisation'}</p>
            <dl className="tg-rows">
              <div className="tg-row"><dt>Actif applicatif</dt><dd>Core Banking Gateway (Exposé Internet)</dd></div>
              <div className="tg-row"><dt>Vulnérabilité</dt><dd className="mono">{cveId || 'CVE-2026-XXXXXX'}</dd></div>
              <div className="tg-row"><dt>Intitulé</dt><dd>{titre}</dd></div>
              <div className="tg-row"><dt>Composant</dt><dd className="mono">{pkg || 'Non spécifié'}</dd></div>
              <div className="tg-row"><dt>Localisation</dt><dd className="mono">{fichier || 'src/Program.cs'}{ligne ? `:${ligne}` : ''}</dd></div>
              <div className="tg-row"><dt>Remédiation</dt><dd>{recommandation || 'Consultez la console DevSecOpsSaaS'}</dd></div>
              <div className="tg-row"><dt>Score pondéré</dt><dd className="mono"><strong>{weighted.toFixed(2)}</strong> <span style={{ color: 'var(--text-muted)' }}>(CVSS {Number(scoreBrut || 0).toFixed(2)} × {severityFactor.toFixed(2)} × {exposureFactor.toFixed(2)})</span></dd></div>
              <div className="tg-row"><dt>Décision CI/CD</dt><dd>{triggersAlert ? 'Pipeline bloqué — Remédiation requise' : `Non bloquant (< seuil ${Number.isFinite(parsedThreshold) ? parsedThreshold.toFixed(2) : '—'})`}</dd></div>
            </dl>
          </>
        )}
        <div className="tg-footer">
          <span>Threshold</span>
          <span className="mono">SeuilAlerte = {Number.isFinite(parsedThreshold) ? parsedThreshold.toFixed(2) : '—'}</span>
        </div>
      </div>
      <p className="field-hint" style={{ marginTop: 12 }}>Mirrors <span className="mono">TelegramNotifier.cs</span> formatting live as you edit inputs.</p>
    </div>
  );
}

export default function App() {
  const [activeTab, setActiveTab] = useState('provision');
  const [step, setStep] = useState(1);
  const [form, setForm] = useState(INITIAL_PROVISION_FORM);
  const [touched, setTouched] = useState({});
  const [showBotToken, setShowBotToken] = useState(false);
  const [showAdvancedScoring, setShowAdvancedScoring] = useState(false);
  const [isProvisioning, setIsProvisioning] = useState(false);
  const [provisionError, setProvisionError] = useState(null);
  const [provisionResult, setProvisionResult] = useState(null);
  const [provisionPulse, setProvisionPulse] = useState(0);
  const stepScrollRef = useRef({ 1: 0, 2: 0 });

  const [organisations, setOrganisations] = useState([]);
  const [orgLoading, setOrgLoading] = useState(false);
  const [orgError, setOrgError] = useState(null);
  const [orgElapsedMs, setOrgElapsedMs] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [orgFilter, setOrgFilter] = useState('all');
  const [expandedOrgId, setExpandedOrgId] = useState(null);
  const [editDraft, setEditDraft] = useState(null);
  const [editTouched, setEditTouched] = useState({});
  const [showEditToken, setShowEditToken] = useState(false);
  const [savingOrgId, setSavingOrgId] = useState(null);
  const [savedOrgBanner, setSavedOrgBanner] = useState(null);
  const [savedOrgPulse, setSavedOrgPulse] = useState(0);
  const [editError, setEditError] = useState(null);

  const [deleteTarget, setDeleteTarget] = useState(null);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState(null);

  const [verifyForm, setVerifyForm] = useState(() => makeInitialVerifyForm());
  const [showApiKey, setShowApiKey] = useState(false);
  const [showPayloadEditor, setShowPayloadEditor] = useState(false);
  const [isSendingReport, setIsSendingReport] = useState(false);
  const [verifyError, setVerifyError] = useState(null);
  const [verifyResult, setVerifyResult] = useState(null);
  const [verifyPulse, setVerifyPulse] = useState(0);

  const [copiedKey, setCopiedKey] = useState(null);
  const [copyError, setCopyError] = useState('');
  const copyTimerRef = useRef(null);
  const loadAbortRef = useRef(null);

  async function refreshOrganisations() {
    if (loadAbortRef.current) loadAbortRef.current.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;
    setOrgLoading(true);
    setOrgError(null);
    try {
      const result = await listOrganisations({ signal: controller.signal });
      setOrganisations(result.items);
      setOrgElapsedMs(result.elapsedMs);
    } catch (err) {
      if (err?.name !== 'AbortError') setOrgError(err);
    } finally {
      if (loadAbortRef.current === controller) setOrgLoading(false);
    }
  }

  useEffect(() => {
    refreshOrganisations();
    return () => {
      if (loadAbortRef.current) loadAbortRef.current.abort();
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!deleteTarget) return undefined;
    function onKeyDown(e) {
      if (e.key === 'Escape' && !isDeleting) { setDeleteTarget(null); setDeleteError(null); }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [deleteTarget, isDeleting]);

  async function handleCopy(text, key) {
    setCopyError('');
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard API unavailable');
      await navigator.clipboard.writeText(String(text));
      setCopiedKey(key);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      setCopyError('Clipboard access blocked by browser. Select the text and press Ctrl+C.');
    }
  }

  function goToStep(targetStep) {
    stepScrollRef.current[step] = window.scrollY;
    setStep(targetStep);
    setProvisionError(null);
    requestAnimationFrame(() => window.scrollTo({ top: stepScrollRef.current[targetStep] ?? 0, behavior: 'auto' }));
  }

  const step1Errors = useMemo(() => ({ name: validateOrgName(form.name), adminEmail: validateAdminEmail(form.adminEmail) }), [form.name, form.adminEmail]);
  const scoringErrors = useMemo(() => validateScoring(form.scoring), [form.scoring]);
  const step2Errors = useMemo(() => ({
    telegramBotToken: validateBotToken(form.telegramBotToken, { optional: false }),
    telegramChatId: validateChatId(form.telegramChatId),
    seuilAlerte: validateThreshold(form.seuilAlerte),
    scoring: scoringErrors,
  }), [form.telegramBotToken, form.telegramChatId, form.seuilAlerte, scoringErrors]);

  const step1Valid = !step1Errors.name && !step1Errors.adminEmail;
  const step2Valid = !step2Errors.telegramBotToken && !step2Errors.telegramChatId && !step2Errors.seuilAlerte && Object.keys(scoringErrors).length === 0;
  const step1CompletedCount = [step1Errors.name, step1Errors.adminEmail].filter((e) => !e).length;
  const step2CompletedCount = [step2Errors.telegramBotToken, step2Errors.telegramChatId, step2Errors.seuilAlerte].filter((e) => !e).length;
  const step1DisabledReason = step1Errors.name || step1Errors.adminEmail || '';
  const step2DisabledReason = step2Errors.telegramBotToken || step2Errors.telegramChatId || step2Errors.seuilAlerte || Object.values(scoringErrors)[0] || '';
  const completionRatio = step === 1 ? Math.max(0.18, (step1CompletedCount / 5) * 0.9 + 0.1) : Math.max(0.55, (2 + step2CompletedCount) / 5);
  const sampleScore = useMemo(() => computeWeightedScore({ scoreBrut: 9.8, gravite: 'Critique', exposeInternet: true, scoring: form.scoring }), [form.scoring]);

  async function handleProvisionSubmit(e) {
    e.preventDefault();
    if (step === 1) {
      setTouched((prev) => ({ ...prev, name: true, adminEmail: true }));
      if (step1Valid) goToStep(2);
      return;
    }
    setTouched({ name: true, adminEmail: true, telegramBotToken: true, telegramChatId: true, seuilAlerte: true, scoring: true });
    if (!step1Valid) { goToStep(1); return; }
    if (!step2Valid) return;
    setIsProvisioning(true);
    setProvisionError(null);
    try {
      const result = await createOrganisation(form);
      setProvisionResult(result);
      setProvisionPulse((p) => p + 1);
      refreshOrganisations();
    } catch (err) {
      if (err?.name !== 'AbortError') setProvisionError(err);
    } finally {
      setIsProvisioning(false);
    }
  }

  function handleResetWizard() {
    setForm(INITIAL_PROVISION_FORM);
    setTouched({});
    setProvisionError(null);
    setProvisionResult(null);
    setShowAdvancedScoring(false);
    setStep(1);
    stepScrollRef.current = { 1: 0, 2: 0 };
  }

  const incompleteCount = useMemo(() => organisations.filter((o) => !getSetupStatus(o).complete).length, [organisations]);
  const filteredOrganisations = useMemo(() => organisations.filter((org) => {
    if (orgFilter === 'incomplete' && getSetupStatus(org).complete) return false;
    if (orgFilter === 'configured' && !getSetupStatus(org).complete) return false;
    return fuzzyMatchOrganisation(org, searchQuery);
  }), [organisations, orgFilter, searchQuery]);

  function handleToggleExpand(org) {
    if (expandedOrgId === org.id) {
      setExpandedOrgId(null); setEditDraft(null); setEditTouched({}); setEditError(null); setShowEditToken(false);
      return;
    }
    setExpandedOrgId(org.id);
    setEditDraft({
      id: org.id, name: org.name, adminEmail: org.adminEmail, telegramBotToken: '',
      telegramChatId: org.telegramChatId, seuilAlerte: org.seuilAlerte || SMART_DEFAULTS.seuilAlerte,
      tokenAlreadyConfigured: org.telegramBotTokenConfigured, scoring: org.scoring ? { ...org.scoring } : { ...SMART_DEFAULTS.scoring },
    });
    setEditTouched({}); setEditError(null); setSavedOrgBanner(null); setShowEditToken(false);
  }

  const editErrors = useMemo(() => editDraft ? ({
    name: validateOrgName(editDraft.name),
    adminEmail: editDraft.adminEmail ? validateAdminEmail(editDraft.adminEmail) : '',
    telegramBotToken: validateBotToken(editDraft.telegramBotToken, { optional: editDraft.tokenAlreadyConfigured }),
    telegramChatId: validateChatId(editDraft.telegramChatId),
    seuilAlerte: validateThreshold(editDraft.seuilAlerte),
  }) : {}, [editDraft]);
  const editValid = Boolean(editDraft) && !editErrors.name && !editErrors.adminEmail && !editErrors.telegramBotToken && !editErrors.telegramChatId && !editErrors.seuilAlerte;
  const editDisabledReason = editErrors.name || editErrors.adminEmail || editErrors.telegramBotToken || editErrors.telegramChatId || editErrors.seuilAlerte || '';

  async function handleSaveOrg(e) {
    e.preventDefault();
    if (!editDraft) return;
    setEditTouched({ name: true, adminEmail: true, telegramBotToken: true, telegramChatId: true, seuilAlerte: true });
    if (!editValid) return;
    setSavingOrgId(editDraft.id); setEditError(null); setSavedOrgBanner(null);
    try {
      const res = await updateOrganisation(editDraft.id, editDraft);
      setSavedOrgBanner({ id: editDraft.id, name: editDraft.name.trim(), elapsedMs: res.elapsedMs });
      setSavedOrgPulse((p) => p + 1);
      await refreshOrganisations();
    } catch (err) {
      if (err?.name !== 'AbortError') setEditError(err);
    } finally {
      setSavingOrgId(null);
    }
  }

  async function handleConfirmDelete() {
    if (!deleteTarget) return;
    setIsDeleting(true); setDeleteError(null);
    try {
      await deleteOrganisation(deleteTarget.id);
      if (expandedOrgId === deleteTarget.id) { setExpandedOrgId(null); setEditDraft(null); }
      setDeleteTarget(null);
      await refreshOrganisations();
    } catch (err) {
      if (err?.name !== 'AbortError') setDeleteError(err);
    } finally {
      setIsDeleting(false);
    }
  }

  const verifyPayload = useMemo(() => {
    const base = { outil: 'Trivy', numeroBuild: verifyForm.numeroBuild.trim() || `ui-verify-${makeStamp()}`, branche: verifyForm.branche.trim() || 'main', commitSha: verifyForm.commitSha.trim() || '9f8e7d6c0001' };
    if (verifyForm.scenario === 'clean') return { ...base, vulnerabilites: [] };
    return {
      ...base,
      vulnerabilites: [{
        cveId: verifyForm.cveId.trim(), titre: verifyForm.titre.trim(), description: verifyForm.description.trim(),
        fichier: verifyForm.fichier.trim(), ligne: Number(verifyForm.ligne) || 1, package: verifyForm.pkg.trim(),
        recommandation: verifyForm.recommandation.trim(), scoreBrut: Number(verifyForm.scoreBrut), gravite: verifyForm.gravite,
      }],
    };
  }, [verifyForm]);

  const verifyApiKeyError = verifyForm.apiKey.trim() ? '' : 'Enter a project pipeline Bearer key (dso_live_...) from /Admin/ClesApi.';
  const verifyScoreError = verifyForm.scenario === 'critical' && (!Number.isFinite(Number(verifyForm.scoreBrut)) || Number(verifyForm.scoreBrut) <= 0 || Number(verifyForm.scoreBrut) > 10) ? 'Enter a CVSS base score between 0.1 and 10.0.' : '';
  const verifyCveError = verifyForm.scenario === 'critical' && !verifyForm.cveId.trim() ? 'Provide a CVE identifier (for example, CVE-2026-120415).' : '';
  const verifyValid = !verifyApiKeyError && !verifyScoreError && !verifyCveError;
  const verifyDisabledReason = verifyApiKeyError || verifyScoreError || verifyCveError || '';

  async function handleSendTestReport(e) {
    e.preventDefault();
    if (!verifyValid) return;
    setIsSendingReport(true); setVerifyError(null); setVerifyResult(null);
    try {
      const res = await sendRapport({ apiKey: verifyForm.apiKey, payload: verifyPayload });
      setVerifyResult(res);
      setVerifyPulse((p) => p + 1);
    } catch (err) {
      if (err?.name !== 'AbortError') setVerifyError(err);
    } finally {
      setIsSendingReport(false);
    }
  }

  function handleRegenerateIds() {
    const stamp = makeStamp();
    setVerifyForm((prev) => ({ ...prev, cveId: `CVE-2026-${stamp}`, numeroBuild: `ui-verify-${stamp}`, commitSha: `${prev.scenario === 'clean' ? 'a1b2c3d4' : '9f8e7d6c'}${stamp}` }));
  }

  const orgNameForPreview = form.name || 'Nexus CyberTech';

  return (
    <>
      <div className={`app-shell ${deleteTarget ? 'is-staged' : ''}`}>
        <header className="topbar">
          <div className="topbar-inner">

            <nav className="nav-tabs" aria-label="Primary sections">
              <button type="button" className={`nav-tab ${activeTab === 'provision' ? 'is-active' : ''}`} onClick={() => setActiveTab('provision')}>
                <Plus size={15} aria-hidden="true" /> Provision
              </button>
              <button type="button" className={`nav-tab ${activeTab === 'organisations' ? 'is-active' : ''}`} onClick={() => setActiveTab('organisations')}>
                <Building2 size={15} aria-hidden="true" /> Organisations
                {incompleteCount > 0 && <span className="badge is-crimson mono" style={{ padding: '2px 7px' }}>{incompleteCount}</span>}
              </button>
              <button type="button" className={`nav-tab ${activeTab === 'verify' ? 'is-active' : ''}`} onClick={() => setActiveTab('verify')}>
                <Send size={15} aria-hidden="true" /> Verify Alert
              </button>
            </nav>

            <div className="proxy-pill">
              <span className={`status-dot ${orgError?.status === 0 ? 'is-warn' : ''}`} aria-hidden="true" />
              <span className="mono">/api → localhost:7263</span>
            </div>
          </div>
        </header>

        <main className="workspace">
          {copyError && (
            <div className="notice-banner is-error" role="alert" style={{ marginBottom: 18 }}>
              <div className="notice-body">
                <AlertTriangle size={17} aria-hidden="true" style={{ color: 'var(--accent-text)', marginTop: 2 }} />
                <p className="notice-text" style={{ marginTop: 0 }}>{copyError}</p>
              </div>
              <button type="button" className="btn btn-ghost btn-compact" onClick={() => setCopyError('')}><X size={14} aria-hidden="true" /> Dismiss</button>
            </div>
          )}

          {activeTab === 'provision' && (
            <form onSubmit={handleProvisionSubmit} noValidate>
              <div className="page-header">
                <div className="readable">
                  <h1>Provision organisation</h1>
                  <p>Create an isolated tenant, attach Telegram SOC routing with smart defaults, and verify alerts against <span className="mono">POST /api/rapports</span>.</p>
                </div>
                <span className="badge mono">{API_ROUTES.organisations}</span>
              </div>

              {provisionResult ? (
                <section key={`confirm-${provisionPulse}`} className="surface-panel clip-reveal pulse-confirm" aria-live="polite">
                  <div className="notice-banner is-ok" style={{ marginBottom: 20 }}>
                    <div className="notice-body">
                      <CheckCircle2 size={20} aria-hidden="true" style={{ color: 'var(--status-ok)', marginTop: 1 }} />
                      <div>
                        <p className="notice-title">Organisation provisioned &amp; activated</p>
                        <p className="notice-text">Saved via <span className="mono">POST {API_ROUTES.organisations}</span> (HTTP <span className="mono">{provisionResult.status}</span>) in <span className="mono">{provisionResult.elapsedMs} ms</span>.</p>
                      </div>
                    </div>
                  </div>
                  <div className="kv-grid" style={{ marginBottom: 20 }}>
                    {[
                      { key: 'name', label: 'Organisation', value: provisionResult.organisation?.name || form.name },
                      { key: 'id', label: 'Tenant ID', value: provisionResult.organisation?.id !== undefined ? String(provisionResult.organisation.id) : 'Assigned by server' },
                      { key: 'email', label: 'Admin email', value: provisionResult.organisation?.adminEmail || form.adminEmail },
                      { key: 'chat', label: 'Telegram Chat ID', value: provisionResult.organisation?.telegramChatId || form.telegramChatId },
                      { key: 'threshold', label: 'Alert threshold', value: provisionResult.organisation?.seuilAlerte || Number(form.seuilAlerte).toFixed(2) },
                      ...(provisionResult.organisation?.activationUrl ? [{ key: 'activation', label: 'Activation link', value: provisionResult.organisation.activationUrl }] : []),
                    ].map((item) => (
                      <div key={item.key} className="kv-card">
                        <div className="kv-copy">
                          <div className="kv-label">{item.label}</div>
                          <div className="kv-value mono" title={item.value}>{item.value}</div>
                        </div>
                        <button type="button" className="btn btn-ghost btn-compact" onClick={() => handleCopy(item.value, `prov-${item.key}`)}>
                          <IconSwap active={copiedKey === `prov-${item.key}`} activeIcon={<Check size={15} style={{ color: 'var(--status-ok)' }} />} idleIcon={<Copy size={15} />} />
                          {copiedKey === `prov-${item.key}` ? 'Copied' : 'Copy'}
                        </button>
                      </div>
                    ))}
                  </div>
                  <div className="org-editor-actions">
                    <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                      <button type="button" className="btn btn-secondary" onClick={handleResetWizard}><Plus size={16} aria-hidden="true" /> Provision another</button>
                      <button type="button" className="btn btn-ghost" onClick={() => setActiveTab('organisations')}><Building2 size={16} aria-hidden="true" /> View organisations</button>
                    </div>
                    <button type="button" className="btn btn-primary" onClick={() => setActiveTab('verify')}><Send size={16} aria-hidden="true" /> Verify Telegram alert</button>
                  </div>
                </section>
              ) : (
                <>
                  <div className="workbench-grid">
                    <section className={`surface-panel group-fade ${isProvisioning ? 'is-muted' : ''}`}>
                      <div className="stepper">
                        <div className="stepper-list" role="tablist" aria-label="Provisioning steps">
                          <button type="button" role="tab" aria-selected={step === 1} className={`step-chip ${step === 1 ? 'is-current' : step1Valid ? 'is-done' : ''}`} onClick={() => goToStep(1)}>
                            <span className="step-chip-index">{step1Valid && step !== 1 ? <Check size={12} /> : '1'}</span> Tenant &amp; Admin
                          </button>
                          <button type="button" role="tab" aria-selected={step === 2} className={`step-chip ${step === 2 ? 'is-current' : ''}`} disabled={!step1Valid} onClick={() => step1Valid && goToStep(2)}>
                            <span className="step-chip-index">2</span> Telegram &amp; Threshold
                          </button>
                        </div>
                        <div className="step-meta">
                          <span className="step-label">Step {step} of 2</span>
                          <div className="progress-track" aria-hidden="true"><div className="progress-fill" style={{ transform: `scaleX(${Math.min(1, completionRatio)})` }} /></div>
                        </div>
                      </div>

                      {provisionError && (
                        <div className="notice-banner is-error clip-reveal" role="alert" style={{ marginBottom: 18 }}>
                          <div className="notice-body">
                            <AlertTriangle size={18} aria-hidden="true" style={{ color: 'var(--accent-text)', marginTop: 2, flexShrink: 0 }} />
                            <div>
                              <p className="notice-title">{provisionError.isRouteMissing ? `Route ${API_ROUTES.organisations} is not exposed yet` : `Could not create organisation (HTTP ${provisionError.status || 'network'})`}</p>
                              <blockquote className="hanging-quote">“{provisionError.message}”</blockquote>
                              {provisionError.isRouteMissing && (
                                <p className="notice-text">Add a controller matching <span className="mono">POST {API_ROUTES.organisations}</span> or update <span className="mono">API_ROUTES.organisations</span> in <span className="mono">src/api.js</span>. Alert verification on <span className="mono">POST /api/rapports</span> works immediately.</p>
                              )}
                            </div>
                          </div>
                        </div>
                      )}

                      {step === 1 ? (
                        <div key="wizard-step-1" className="form-stack clip-reveal readable">
                          <div className="field">
                            <label htmlFor="org-name">Organisation name</label>
                            <div className="input-wrap">
                              <span className="input-leading-icon"><Building2 size={16} aria-hidden="true" /></span>
                              <input id="org-name" name="name" type="text" className={`input with-leading ${touched.name && step1Errors.name ? 'has-error' : ''}`} placeholder="Nexus CyberTech" autoComplete="organization" value={form.name} onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))} onBlur={() => setTouched((p) => ({ ...p, name: true }))} />
                            </div>
                            {touched.name && step1Errors.name ? <p className="field-error"><AlertTriangle size={14} aria-hidden="true" style={{ marginTop: 2, flexShrink: 0 }} /> {step1Errors.name}</p> : <p className="field-hint">Scopes all projects, pipeline API keys, and SOC alerts under this tenant.</p>}
                          </div>

                          <div className="field">
                            <label htmlFor="admin-email">Initial admin email</label>
                            <div className="input-wrap">
                              <span className="input-leading-icon"><Mail size={16} aria-hidden="true" /></span>
                              <input id="admin-email" name="adminEmail" type="email" className={`input with-leading ${touched.adminEmail && step1Errors.adminEmail ? 'has-error' : ''}`} placeholder="admin@nexus-cybertech.ma" autoComplete="email" value={form.adminEmail} onChange={(e) => setForm((p) => ({ ...p, adminEmail: e.target.value }))} onBlur={() => setTouched((p) => ({ ...p, adminEmail: true }))} />
                            </div>
                            {touched.adminEmail && step1Errors.adminEmail ? <p className="field-error"><AlertTriangle size={14} aria-hidden="true" style={{ marginTop: 2, flexShrink: 0 }} /> {step1Errors.adminEmail}</p> : <p className="field-hint">Receives the organisation administrator role and account activation link.</p>}
                          </div>

                          <div className="scope-box">
                            <p className="scope-title"><ShieldCheck size={15} aria-hidden="true" style={{ color: 'var(--accent-text)' }} /> What this setup will configure</p>
                            <ul className="scope-list">
                              <li><Check size={14} aria-hidden="true" style={{ color: 'var(--text-muted)', flexShrink: 0 }} /> Isolated tenant record enforcing EF Core Query Filter separation.</li>
                              <li><Check size={14} aria-hidden="true" style={{ color: 'var(--text-muted)', flexShrink: 0 }} /> Admin account invite ready for <span className="mono">/Admin/ClesApi</span> and project setup.</li>
                              <li><Check size={14} aria-hidden="true" style={{ color: 'var(--text-muted)', flexShrink: 0 }} /> Next step pre-fills Telegram bot token, group Chat ID, and alert threshold.</li>
                            </ul>
                          </div>
                        </div>
                      ) : (
                        <div key="wizard-step-2" className="form-stack clip-reveal readable">
                          <div className="field">
                            <div className="field-label-row">
                              <label htmlFor="tg-token">TelegramBotToken</label>
                              <span className="badge mono">Smart default</span>
                            </div>
                            <div className="input-wrap">
                              <input id="tg-token" name="telegramBotToken" type={showBotToken ? 'text' : 'password'} className={`input mono with-trailing ${touched.telegramBotToken && step2Errors.telegramBotToken ? 'has-error' : ''}`} autoComplete="off" spellCheck={false} value={form.telegramBotToken} onChange={(e) => setForm((p) => ({ ...p, telegramBotToken: e.target.value }))} onBlur={() => setTouched((p) => ({ ...p, telegramBotToken: true }))} />
                              <button type="button" className="input-trailing-btn" onClick={() => setShowBotToken((s) => !s)} aria-label={showBotToken ? 'Hide Telegram bot token' : 'Show Telegram bot token'}>
                                <IconSwap active={showBotToken} activeIcon={<EyeOff size={16} />} idleIcon={<Eye size={16} />} />
                              </button>
                            </div>
                            {touched.telegramBotToken && step2Errors.telegramBotToken ? <p className="field-error"><AlertTriangle size={14} aria-hidden="true" style={{ marginTop: 2, flexShrink: 0 }} /> {step2Errors.telegramBotToken}</p> : <p className="field-hint">Should be persisted encrypted at rest via ASP.NET Core Data Protection.</p>}
                          </div>

                          <div className="form-grid-2">
                            <div className="field">
                              <label htmlFor="tg-chat">TelegramChatId</label>
                              <input id="tg-chat" name="telegramChatId" type="text" className={`input mono ${touched.telegramChatId && step2Errors.telegramChatId ? 'has-error' : ''}`} autoComplete="off" spellCheck={false} value={form.telegramChatId} onChange={(e) => setForm((p) => ({ ...p, telegramChatId: e.target.value }))} onBlur={() => setTouched((p) => ({ ...p, telegramChatId: true }))} />
                              {touched.telegramChatId && step2Errors.telegramChatId ? <p className="field-error">{step2Errors.telegramChatId}</p> : <p className="field-hint">SOC group destination for this tenant only.</p>}
                            </div>
                            <div className="field">
                              <label htmlFor="seuil-alerte">SeuilAlerte</label>
                              <input id="seuil-alerte" name="seuilAlerte" type="number" step="0.25" min="0.01" max="100" className={`input mono ${touched.seuilAlerte && step2Errors.seuilAlerte ? 'has-error' : ''}`} value={form.seuilAlerte} onChange={(e) => setForm((p) => ({ ...p, seuilAlerte: e.target.value }))} onBlur={() => setTouched((p) => ({ ...p, seuilAlerte: true }))} />
                              {touched.seuilAlerte && step2Errors.seuilAlerte ? <p className="field-error">{step2Errors.seuilAlerte}</p> : <p className="field-hint">Findings at or above this score trigger SOC alerts &amp; block CI/CD.</p>}
                            </div>
                          </div>

                          <div className="preset-row" role="group" aria-label="Threshold presets">
                            {THRESHOLD_PRESETS.map((preset) => {
                              const selected = Number(form.seuilAlerte).toFixed(2) === preset.value;
                              return (
                                <button key={preset.value} type="button" className={`choice-pill ${selected ? 'is-selected' : ''}`} onClick={() => setForm((p) => ({ ...p, seuilAlerte: preset.value }))}>
                                  {selected && <Check size={13} aria-hidden="true" />} {preset.label} <span className="mono">{preset.value}</span>
                                </button>
                              );
                            })}
                          </div>

                          <div>
                            <button type="button" className="disclosure-trigger" onClick={() => setShowAdvancedScoring((s) => !s)} aria-expanded={showAdvancedScoring}>
                              <span className="disclosure-label"><SlidersHorizontal size={15} aria-hidden="true" /> Advanced scoring factors</span>
                              <IconSwap active={showAdvancedScoring} activeIcon={<ChevronDown size={16} />} idleIcon={<ChevronRight size={16} />} />
                            </button>
                            <div className={`expand-grid ${showAdvancedScoring ? 'is-open' : ''}`}>
                              <div className="expand-inner">
                                <div className="expand-content">
                                  <div className="surface-nested form-stack" style={{ gap: 12 }}>
                                    <div className="form-grid-3">
                                      {[['facteurCritique', 'Critique ×'], ['facteurHaute', 'Haute ×'], ['facteurMoyenne', 'Moyenne ×'], ['facteurFaible', 'Faible ×'], ['facteurInternet', 'Internet ×'], ['facteurInterne', 'Interne ×']].map(([key, label]) => (
                                        <div key={key} className="field">
                                          <label htmlFor={`factor-${key}`} style={{ fontSize: 13 }}>{label}</label>
                                          <input id={`factor-${key}`} type="number" step="0.1" min="0.1" max="10" className={`input mono ${scoringErrors[key] ? 'has-error' : ''}`} style={{ minHeight: 38 }} value={form.scoring[key]} onChange={(e) => setForm((p) => ({ ...p, scoring: { ...p.scoring, [key]: e.target.value } }))} />
                                          {scoringErrors[key] && <p className="field-error" style={{ fontSize: 12.5 }}>{scoringErrors[key]}</p>}
                                        </div>
                                      ))}
                                    </div>
                                    <p className="field-hint">Formula check: CVSS <span className="mono">9.80</span> × Critique <span className="mono">{form.scoring.facteurCritique}</span> × Internet <span className="mono">{form.scoring.facteurInternet}</span> = <strong className="mono" style={{ color: 'var(--text-primary)' }}>{sampleScore.weighted.toFixed(2)}</strong></p>
                                  </div>
                                </div>
                              </div>
                            </div>
                          </div>

                          <div className="scope-box">
                            <p className="scope-title"><Shield size={15} aria-hidden="true" style={{ color: 'var(--accent-text)' }} /> Ready to activate scope</p>
                            <ul className="scope-list">
                              <li><Check size={14} aria-hidden="true" style={{ color: 'var(--text-muted)', flexShrink: 0 }} /> Tenant <strong>{form.name}</strong> · Admin <span className="mono">{form.adminEmail}</span></li>
                              <li><Check size={14} aria-hidden="true" style={{ color: 'var(--text-muted)', flexShrink: 0 }} /> Telegram Chat <span className="mono">{form.telegramChatId}</span> · Threshold <span className="mono">{Number(form.seuilAlerte || 0).toFixed(2)}</span></li>
                            </ul>
                          </div>
                        </div>
                      )}
                    </section>

                    <TelegramPreviewCard organisationName={orgNameForPreview} chatId={form.telegramChatId} botToken={form.telegramBotToken} threshold={form.seuilAlerte} scoring={form.scoring} />
                  </div>

                  <div className="sticky-bar">
                    <div className="sticky-bar-inner">
                      <div className="sticky-bar-left">
                        {step === 2 ? (
                          <button type="button" className="btn btn-secondary" onClick={() => goToStep(1)}><ArrowLeft size={16} aria-hidden="true" /> Back to Step 1</button>
                        ) : (
                          <button type="button" className="btn btn-ghost" onClick={handleResetWizard}><RotateCcw size={15} aria-hidden="true" /> Reset defaults</button>
                        )}
                      </div>
                      <div className="sticky-bar-right">
                        {step === 1 && !step1Valid && <span className="disabled-reason"><AlertTriangle size={14} aria-hidden="true" /> {step1DisabledReason}</span>}
                        {step === 2 && !step2Valid && <span className="disabled-reason"><AlertTriangle size={14} aria-hidden="true" /> {step2DisabledReason}</span>}
                        {step === 1 ? (
                          <button type="submit" className="btn btn-primary" disabled={!step1Valid}>Continue to Telegram setup <ArrowRight size={16} aria-hidden="true" /></button>
                        ) : (
                          <button type="submit" className="btn btn-primary" disabled={!step2Valid || isProvisioning}>
                            {isProvisioning ? <><Loader2 size={16} className="spin" aria-hidden="true" /> Creating &amp; activating...</> : <><ShieldCheck size={16} aria-hidden="true" /> Create &amp; activate now</>}
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                </>
              )}
            </form>
          )}

          {activeTab === 'organisations' && (
            <section className="clip-reveal">
              <div className="page-header">
                <div className="readable">
                  <h1>Organisations</h1>
                  <p>Search tenants with typo tolerance, spot incomplete Telegram setups, and expand any row inline to edit or revoke it.</p>
                </div>
                <button type="button" className="btn btn-secondary" onClick={refreshOrganisations} disabled={orgLoading}>
                  {orgLoading ? <Loader2 size={15} className="spin" aria-hidden="true" /> : <RefreshCw size={15} aria-hidden="true" />} Refresh
                </button>
              </div>

              <div className="toolbar">
                <div className="search-box">
                  <label htmlFor="org-search" className="sr-only">Search organisations</label>
                  <div className="input-wrap">
                    <span className="input-leading-icon"><Search size={16} aria-hidden="true" /></span>
                    <input id="org-search" type="search" className="input with-leading" placeholder="Search by name, email, or Chat ID (typo-tolerant)" value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} />
                  </div>
                </div>
                <div className="filter-pills" role="group" aria-label="Filter organisations">
                  {[
                    { id: 'all', label: `All (${organisations.length})` },
                    { id: 'incomplete', label: `Incomplete (${incompleteCount})` },
                    { id: 'configured', label: `Configured (${organisations.length - incompleteCount})` },
                  ].map((item) => (
                    <button key={item.id} type="button" className={`choice-pill ${orgFilter === item.id ? 'is-selected' : ''}`} onClick={() => setOrgFilter(item.id)}>
                      {orgFilter === item.id && <Check size={13} aria-hidden="true" />} {item.label}
                    </button>
                  ))}
                </div>
              </div>

              {savedOrgBanner && (
                <div key={`saved-org-${savedOrgPulse}`} className="notice-banner is-ok pulse-confirm" role="status" style={{ marginBottom: 16 }}>
                  <div className="notice-body">
                    <CheckCircle2 size={18} aria-hidden="true" style={{ color: 'var(--status-ok)', marginTop: 1 }} />
                    <p className="notice-text" style={{ marginTop: 0 }}>Saved changes for <strong>{savedOrgBanner.name}</strong> in <span className="mono">{savedOrgBanner.elapsedMs} ms</span>.</p>
                  </div>
                  <button type="button" className="btn btn-ghost btn-compact" onClick={() => setSavedOrgBanner(null)}>Dismiss</button>
                </div>
              )}

              {orgError && (
                <div className="surface-panel" style={{ marginBottom: 18 }}>
                  <div className="notice-banner is-error">
                    <div className="notice-body">
                      <AlertTriangle size={18} aria-hidden="true" style={{ color: 'var(--accent-text)', marginTop: 2, flexShrink: 0 }} />
                      <div>
                        <p className="notice-title">{orgError.isRouteMissing ? `Connect ${API_ROUTES.organisations} on your backend` : `Failed to load organisations (HTTP ${orgError.status || 'network'})`}</p>
                        <p className="notice-text">{orgError.message}</p>
                        <p className="notice-text">Expected contract in <span className="mono">src/api.js</span>: <span className="mono">GET</span>, <span className="mono">POST</span>, <span className="mono">PUT /&#123;id&#125;</span>, <span className="mono">DELETE /&#123;id&#125;</span>.</p>
                      </div>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 10, marginTop: 16, flexWrap: 'wrap' }}>
                    <button type="button" className="btn btn-primary" onClick={() => setActiveTab('verify')}><Send size={15} aria-hidden="true" /> Test live POST /api/rapports</button>
                    <button type="button" className="btn btn-secondary" onClick={refreshOrganisations}><RefreshCw size={15} aria-hidden="true" /> Retry {API_ROUTES.organisations}</button>
                  </div>
                </div>
              )}

              {!orgError && orgLoading && organisations.length === 0 && (
                <div className="empty-state"><Loader2 size={24} className="spin" aria-hidden="true" style={{ color: 'var(--accent-text)' }} /><p>Loading organisations from {API_ROUTES.organisations}...</p></div>
              )}

              {!orgError && !orgLoading && organisations.length === 0 && (
                <div className="empty-state">
                  <Building2 size={28} aria-hidden="true" style={{ color: 'var(--text-muted)' }} />
                  <h2>No organisations yet</h2>
                  <p>Provision your first tenant to assign an administrator, configure Telegram SOC routing, and set an alert threshold.</p>
                  <button type="button" className="btn btn-primary" onClick={() => setActiveTab('provision')}><Plus size={16} aria-hidden="true" /> Provision first organisation</button>
                </div>
              )}

              {!orgError && organisations.length > 0 && filteredOrganisations.length === 0 && (
                <div className="empty-state">
                  <Search size={24} aria-hidden="true" style={{ color: 'var(--text-muted)' }} />
                  <h2>No matching organisations</h2>
                  <p>Clear your search query or switch filters to view all {organisations.length} tenants.</p>
                  <button type="button" className="btn btn-secondary" onClick={() => { setSearchQuery(''); setOrgFilter('all'); }}>Clear filters</button>
                </div>
              )}

              {filteredOrganisations.length > 0 && (
                <>
                  <div className="org-scroll-region">
                    {filteredOrganisations.map((org) => {
                      const status = getSetupStatus(org);
                      const isExpanded = expandedOrgId === org.id;
                      return (
                        <article key={org.id} className={`org-item ${isExpanded ? 'is-expanded' : ''}`}>
                          <button type="button" className="org-trigger" onClick={() => handleToggleExpand(org)} aria-expanded={isExpanded}>
                            <div className="org-main">
                              <span className="org-name">{org.name}</span>
                              <div className="org-meta-row">
                                {org.adminEmail && <span className="org-meta-item mono"><Mail size={13} aria-hidden="true" /> {org.adminEmail}</span>}
                                <span className="org-meta-item mono"><MessageSquare size={13} aria-hidden="true" /> {org.telegramChatId || 'Chat ID missing'}</span>
                                <span className="org-meta-item mono">Seuil {org.seuilAlerte || '—'}</span>
                              </div>
                            </div>
                            <div className="org-right">
                              <span className={`badge ${status.complete ? 'is-ok' : 'is-crimson'}`}>
                                {status.complete ? <><CheckCircle2 size={13} aria-hidden="true" /> 3/3 ready</> : <><AlertTriangle size={13} aria-hidden="true" /> {status.completedCount}/{status.totalCount} · Missing {status.missing[0]}</>}
                              </span>
                              <IconSwap active={isExpanded} activeIcon={<ChevronDown size={17} />} idleIcon={<ChevronRight size={17} />} />
                            </div>
                          </button>

                          <div className={`expand-grid ${isExpanded ? 'is-open' : ''}`}>
                            <div className="expand-inner">
                              {isExpanded && editDraft && (
                                <form className="org-editor-body" onSubmit={handleSaveOrg} noValidate>
                                  {editError && (
                                    <div className="notice-banner is-error" role="alert">
                                      <div className="notice-body">
                                        <AlertTriangle size={16} aria-hidden="true" style={{ color: 'var(--accent-text)', marginTop: 2 }} />
                                        <p className="notice-text" style={{ marginTop: 0 }}>{editError.message}</p>
                                      </div>
                                    </div>
                                  )}
                                  <div className="form-grid-2">
                                    <div className="field">
                                      <label htmlFor={`edit-name-${org.id}`}>Organisation name</label>
                                      <input id={`edit-name-${org.id}`} type="text" className={`input ${editTouched.name && editErrors.name ? 'has-error' : ''}`} value={editDraft.name} onChange={(e) => setEditDraft((p) => ({ ...p, name: e.target.value }))} onBlur={() => setEditTouched((p) => ({ ...p, name: true }))} />
                                      {editTouched.name && editErrors.name && <p className="field-error">{editErrors.name}</p>}
                                    </div>
                                    <div className="field">
                                      <label htmlFor={`edit-email-${org.id}`}>Admin email</label>
                                      <input id={`edit-email-${org.id}`} type="email" className={`input ${editTouched.adminEmail && editErrors.adminEmail ? 'has-error' : ''}`} value={editDraft.adminEmail} onChange={(e) => setEditDraft((p) => ({ ...p, adminEmail: e.target.value }))} onBlur={() => setEditTouched((p) => ({ ...p, adminEmail: true }))} />
                                      {editTouched.adminEmail && editErrors.adminEmail && <p className="field-error">{editErrors.adminEmail}</p>}
                                    </div>
                                  </div>
                                  <div className="form-grid-3">
                                    <div className="field">
                                      <label htmlFor={`edit-token-${org.id}`}>TelegramBotToken</label>
                                      <div className="input-wrap">
                                        <input id={`edit-token-${org.id}`} type={showEditToken ? 'text' : 'password'} className={`input mono with-trailing ${editTouched.telegramBotToken && editErrors.telegramBotToken ? 'has-error' : ''}`} placeholder={editDraft.tokenAlreadyConfigured ? 'Leave blank to keep saved token' : ''} value={editDraft.telegramBotToken} onChange={(e) => setEditDraft((p) => ({ ...p, telegramBotToken: e.target.value }))} onBlur={() => setEditTouched((p) => ({ ...p, telegramBotToken: true }))} />
                                        <button type="button" className="input-trailing-btn" onClick={() => setShowEditToken((s) => !s)} aria-label={showEditToken ? 'Hide token' : 'Show token'}>
                                          <IconSwap active={showEditToken} activeIcon={<EyeOff size={15} />} idleIcon={<Eye size={15} />} />
                                        </button>
                                      </div>
                                      {editTouched.telegramBotToken && editErrors.telegramBotToken && <p className="field-error">{editErrors.telegramBotToken}</p>}
                                    </div>
                                    <div className="field">
                                      <label htmlFor={`edit-chat-${org.id}`}>TelegramChatId</label>
                                      <input id={`edit-chat-${org.id}`} type="text" className={`input mono ${editTouched.telegramChatId && editErrors.telegramChatId ? 'has-error' : ''}`} value={editDraft.telegramChatId} onChange={(e) => setEditDraft((p) => ({ ...p, telegramChatId: e.target.value }))} onBlur={() => setEditTouched((p) => ({ ...p, telegramChatId: true }))} />
                                      {editTouched.telegramChatId && editErrors.telegramChatId && <p className="field-error">{editErrors.telegramChatId}</p>}
                                    </div>
                                    <div className="field">
                                      <label htmlFor={`edit-seuil-${org.id}`}>SeuilAlerte</label>
                                      <input id={`edit-seuil-${org.id}`} type="number" step="0.25" min="0.01" max="100" className={`input mono ${editTouched.seuilAlerte && editErrors.seuilAlerte ? 'has-error' : ''}`} value={editDraft.seuilAlerte} onChange={(e) => setEditDraft((p) => ({ ...p, seuilAlerte: e.target.value }))} onBlur={() => setEditTouched((p) => ({ ...p, seuilAlerte: true }))} />
                                      {editTouched.seuilAlerte && editErrors.seuilAlerte && <p className="field-error">{editErrors.seuilAlerte}</p>}
                                    </div>
                                  </div>
                                  <div className="org-editor-actions">
                                    <button type="button" className="btn btn-ghost" onClick={() => handleToggleExpand(org)}>Cancel</button>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                                      {!editValid && <span className="disabled-reason"><AlertTriangle size={14} aria-hidden="true" /> {editDisabledReason}</span>}
                                      <button type="submit" className="btn btn-primary" disabled={!editValid || savingOrgId === org.id}>
                                        {savingOrgId === org.id ? <><Loader2 size={15} className="spin" aria-hidden="true" /> Saving...</> : <><Check size={15} aria-hidden="true" /> Save changes</>}
                                      </button>
                                    </div>
                                  </div>
                                  <div className="danger-zone">
                                    <div className="danger-zone-copy">
                                      <span className="danger-zone-title">Revoke &amp; delete tenant</span>
                                      <span className="danger-zone-desc">Permanent action — separated from save controls and requires confirmation.</span>
                                    </div>
                                    <button type="button" className="btn btn-danger-outline" onClick={() => { setDeleteError(null); setDeleteTarget(org); }}>
                                      <Trash2 size={15} aria-hidden="true" /> Delete organisation
                                    </button>
                                  </div>
                                </form>
                              )}
                            </div>
                          </div>
                        </article>
                      );
                    })}
                  </div>
                  {orgElapsedMs !== null && <p className="field-hint mono" style={{ marginTop: 12 }}>Synced {organisations.length} organisation(s) in {orgElapsedMs} ms</p>}
                </>
              )}
            </section>
          )}

          {activeTab === 'verify' && (
            <form onSubmit={handleSendTestReport} noValidate>
              <div className="page-header">
                <div className="readable">
                  <h1>Verify alert pipeline</h1>
                  <p>Send a real Trivy-format report directly to <span className="mono">POST /api/rapports</span> using a project Bearer API key to verify risk scoring, CI/CD gating, and Telegram delivery.</p>
                </div>
                <span className="badge mono">Live endpoint</span>
              </div>

              <div className="workbench-grid">
                <section className={`surface-panel form-stack group-fade ${isSendingReport ? 'is-muted' : ''}`}>
                  <div className="field">
                    <div className="field-label-row">
                      <label htmlFor="pipeline-key">Pipeline API key (Bearer token)</label>
                      <button type="button" className="btn btn-ghost btn-compact" onClick={handleRegenerateIds}><RotateCcw size={13} aria-hidden="true" /> Fresh CVE / Build ID</button>
                    </div>
                    <div className="input-wrap">
                      <span className="input-leading-icon"><KeyRound size={16} aria-hidden="true" /></span>
                      <input id="pipeline-key" type={showApiKey ? 'text' : 'password'} className={`input mono with-leading with-trailing ${verifyApiKeyError ? 'has-error' : ''}`} autoComplete="off" spellCheck={false} value={verifyForm.apiKey} onChange={(e) => setVerifyForm((p) => ({ ...p, apiKey: e.target.value }))} />
                      <button type="button" className="input-trailing-btn" onClick={() => setShowApiKey((s) => !s)} aria-label={showApiKey ? 'Hide API key' : 'Show API key'}>
                        <IconSwap active={showApiKey} activeIcon={<EyeOff size={16} />} idleIcon={<Eye size={16} />} />
                      </button>
                    </div>
                    {verifyApiKeyError ? <p className="field-error">{verifyApiKeyError}</p> : <p className="field-hint">Default targets Nexus CyberTech Core Banking Gateway (<span className="mono">ProjetId 4</span>).</p>}
                  </div>

                  <div className="field">
                    <label>Verification scenario</label>
                    <div className="scenario-grid" role="radiogroup" aria-label="Verification scenario">
                      <button type="button" role="radio" aria-checked={verifyForm.scenario === 'critical'} className={`scenario-card ${verifyForm.scenario === 'critical' ? 'is-selected' : ''}`} onClick={() => setVerifyForm((p) => ({ ...p, scenario: 'critical' }))}>
                        <div className="scenario-card-top">
                          <span className="scenario-title"><ShieldAlert size={16} aria-hidden="true" style={{ color: 'var(--accent-text)' }} /> Critical breach</span>
                          {verifyForm.scenario === 'critical' && <Check size={16} aria-hidden="true" style={{ color: 'var(--accent-text)' }} />}
                        </div>
                        <p className="scenario-desc">CVSS 9.80 JWT flaw. Expects <span className="mono">bloquant = true</span> and a Telegram SOC card.</p>
                      </button>
                      <button type="button" role="radio" aria-checked={verifyForm.scenario === 'clean'} className={`scenario-card ${verifyForm.scenario === 'clean' ? 'is-selected' : ''}`} onClick={() => setVerifyForm((p) => ({ ...p, scenario: 'clean' }))}>
                        <div className="scenario-card-top">
                          <span className="scenario-title"><CheckCircle2 size={16} aria-hidden="true" style={{ color: 'var(--status-ok)' }} /> Clean patched build</span>
                          {verifyForm.scenario === 'clean' && <Check size={16} aria-hidden="true" style={{ color: 'var(--accent-text)' }} />}
                        </div>
                        <p className="scenario-desc">Zero vulnerabilities. Expects <span className="mono">bloquant = false</span> and auto-clears open flaws.</p>
                      </button>
                    </div>
                  </div>

                  <div>
                    <button type="button" className="disclosure-trigger" onClick={() => setShowPayloadEditor((s) => !s)} aria-expanded={showPayloadEditor}>
                      <span className="disclosure-label"><FileCode2 size={15} aria-hidden="true" /> Inspect &amp; customize scan payload</span>
                      <IconSwap active={showPayloadEditor} activeIcon={<ChevronDown size={16} />} idleIcon={<ChevronRight size={16} />} />
                    </button>
                    <div className={`expand-grid ${showPayloadEditor ? 'is-open' : ''}`}>
                      <div className="expand-inner">
                        <div className="expand-content form-stack" style={{ gap: 14 }}>
                          <div className="form-grid-3">
                            <div className="field"><label htmlFor="v-build" style={{ fontSize: 13 }}>numeroBuild</label><input id="v-build" type="text" className="input mono" style={{ minHeight: 38 }} value={verifyForm.numeroBuild} onChange={(e) => setVerifyForm((p) => ({ ...p, numeroBuild: e.target.value }))} /></div>
                            <div className="field"><label htmlFor="v-branch" style={{ fontSize: 13 }}>branche</label><input id="v-branch" type="text" className="input mono" style={{ minHeight: 38 }} value={verifyForm.branche} onChange={(e) => setVerifyForm((p) => ({ ...p, branche: e.target.value }))} /></div>
                            <div className="field"><label htmlFor="v-sha" style={{ fontSize: 13 }}>commitSha</label><input id="v-sha" type="text" className="input mono" style={{ minHeight: 38 }} value={verifyForm.commitSha} onChange={(e) => setVerifyForm((p) => ({ ...p, commitSha: e.target.value }))} /></div>
                          </div>
                          {verifyForm.scenario === 'critical' && (
                            <div className="form-grid-3">
                              <div className="field"><label htmlFor="v-cve" style={{ fontSize: 13 }}>cveId</label><input id="v-cve" type="text" className={`input mono ${verifyCveError ? 'has-error' : ''}`} style={{ minHeight: 38 }} value={verifyForm.cveId} onChange={(e) => setVerifyForm((p) => ({ ...p, cveId: e.target.value }))} /></div>
                              <div className="field"><label htmlFor="v-score" style={{ fontSize: 13 }}>scoreBrut</label><input id="v-score" type="number" step="0.1" min="0.1" max="10" className={`input mono ${verifyScoreError ? 'has-error' : ''}`} style={{ minHeight: 38 }} value={verifyForm.scoreBrut} onChange={(e) => setVerifyForm((p) => ({ ...p, scoreBrut: e.target.value }))} /></div>
                              <div className="field">
                                <label htmlFor="v-gravite" style={{ fontSize: 13 }}>gravite</label>
                                <select id="v-gravite" className="input" style={{ minHeight: 38, paddingBlock: 6 }} value={verifyForm.gravite} onChange={(e) => setVerifyForm((p) => ({ ...p, gravite: e.target.value }))}>
                                  <option value="Critique">Critique</option>
                                  <option value="Haute">Haute</option>
                                  <option value="Moyenne">Moyenne</option>
                                  <option value="Faible">Faible</option>
                                </select>
                              </div>
                            </div>
                          )}
                          <div className="field">
                            <div className="field-label-row">
                              <label style={{ fontSize: 13 }}>Request JSON</label>
                              <button type="button" className="btn btn-ghost btn-compact" onClick={() => handleCopy(JSON.stringify(verifyPayload, null, 2), 'verify-req')}>
                                <IconSwap active={copiedKey === 'verify-req'} activeIcon={<Check size={14} style={{ color: 'var(--status-ok)' }} />} idleIcon={<Copy size={14} />} />
                                {copiedKey === 'verify-req' ? 'Copied' : 'Copy JSON'}
                              </button>
                            </div>
                            <pre className="code-block">{JSON.stringify(verifyPayload, null, 2)}</pre>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>

                  {verifyError && (
                    <div className="notice-banner is-error clip-reveal" role="alert">
                      <div className="notice-body">
                        <AlertTriangle size={18} aria-hidden="true" style={{ color: 'var(--accent-text)', marginTop: 2, flexShrink: 0 }} />
                        <div>
                          <p className="notice-title">Request rejected (HTTP {verifyError.status || 'network'} · {verifyError.elapsedMs} ms)</p>
                          <blockquote className="hanging-quote">“{verifyError.message}”</blockquote>
                          {verifyError.status === 401 && <p className="notice-text">Check that this pipeline API key is active and not revoked in <span className="mono">/Admin/ClesApi</span>.</p>}
                        </div>
                      </div>
                    </div>
                  )}

                  {verifyResult && (
                    <div key={`verify-res-${verifyPulse}`} className="surface-nested clip-reveal pulse-confirm form-stack" style={{ gap: 14 }} aria-live="polite">
                      <div className="notice-banner is-ok" style={{ padding: '12px 14px' }}>
                        <div className="notice-body">
                          <CheckCircle2 size={18} aria-hidden="true" style={{ color: 'var(--status-ok)', marginTop: 1 }} />
                          <div>
                            <p className="notice-title">Report accepted (HTTP {verifyResult.status}) in <span className="mono">{verifyResult.elapsedMs} ms</span></p>
                            <p className="notice-text">{verifyResult.data?.bloquant ? 'Pipeline gate returned bloquant = true and routed the alert to Telegram.' : 'Pipeline gate returned bloquant = false with zero new SOC alerts.'}</p>
                          </div>
                        </div>
                      </div>
                      <div className="kv-grid">
                        <div className="kv-card" style={{ background: 'var(--bg-sunken)' }}><div className="kv-copy"><div className="kv-label">Project</div><div className="kv-value">{verifyResult.data?.projetNom ?? '—'}</div></div></div>
                        <div className="kv-card" style={{ background: 'var(--bg-sunken)' }}><div className="kv-copy"><div className="kv-label">Analyse ID</div><div className="kv-value mono">#{verifyResult.data?.analyseId ?? '—'}</div></div></div>
                        <div className="kv-card" style={{ background: 'var(--bg-sunken)' }}><div className="kv-copy"><div className="kv-label">Weighted scoreMax</div><div className="kv-value mono">{verifyResult.data?.scoreMax !== undefined ? Number(verifyResult.data.scoreMax).toFixed(2) : '—'}</div></div></div>
                        <div className="kv-card" style={{ background: 'var(--bg-sunken)' }}><div className="kv-copy"><div className="kv-label">CI/CD verdict</div><div className="kv-value mono">{verifyResult.data?.bloquant ? 'BLOCKED (true)' : 'PASSED (false)'}</div></div></div>
                      </div>
                      <div className="field">
                        <div className="field-label-row">
                          <label style={{ fontSize: 13 }}>Raw backend response</label>
                          <button type="button" className="btn btn-ghost btn-compact" onClick={() => handleCopy(JSON.stringify(verifyResult.data, null, 2), 'verify-res')}>
                            <IconSwap active={copiedKey === 'verify-res'} activeIcon={<Check size={14} style={{ color: 'var(--status-ok)' }} />} idleIcon={<Copy size={14} />} />
                            {copiedKey === 'verify-res' ? 'Copied' : 'Copy response'}
                          </button>
                        </div>
                        <pre className="code-block">{JSON.stringify(verifyResult.data, null, 2)}</pre>
                      </div>
                    </div>
                  )}
                </section>

                <TelegramPreviewCard
                  organisationName={orgNameForPreview} chatId={form.telegramChatId} botToken={form.telegramBotToken}
                  threshold={form.seuilAlerte} scoring={form.scoring} scenario={verifyForm.scenario}
                  cveId={verifyForm.cveId} titre={verifyForm.titre} pkg={verifyForm.pkg} fichier={verifyForm.fichier}
                  ligne={verifyForm.ligne} recommandation={verifyForm.recommandation} scoreBrut={verifyForm.scoreBrut} gravite={verifyForm.gravite}
                />
              </div>

              <div className="sticky-bar">
                <div className="sticky-bar-inner">
                  <div className="sticky-bar-left"><button type="button" className="btn btn-ghost" onClick={() => setActiveTab('provision')}><ArrowLeft size={15} aria-hidden="true" /> Back to Provision</button></div>
                  <div className="sticky-bar-right">
                    {!verifyValid && <span className="disabled-reason"><AlertTriangle size={14} aria-hidden="true" /> {verifyDisabledReason}</span>}
                    <button type="submit" className="btn btn-primary" disabled={!verifyValid || isSendingReport}>
                      {isSendingReport ? <><Loader2 size={16} className="spin" aria-hidden="true" /> Sending to /api/rapports...</> : verifyForm.scenario === 'clean' ? <><Send size={16} aria-hidden="true" /> Send clean build now</> : <><Send size={16} aria-hidden="true" /> Send live alert now</>}
                    </button>
                  </div>
                </div>
              </div>
            </form>
          )}
        </main>
      </div>

      {deleteTarget && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="delete-modal-title" onClick={(e) => { if (e.target === e.currentTarget && !isDeleting) { setDeleteTarget(null); setDeleteError(null); } }}>
          <div className="modal-card clip-reveal">
            <div className="modal-header">
              <h2 id="delete-modal-title"><AlertTriangle size={19} aria-hidden="true" style={{ color: 'var(--accent-text)' }} /> Delete {deleteTarget.name}?</h2>
              <button type="button" className="btn btn-ghost btn-compact" disabled={isDeleting} onClick={() => { setDeleteTarget(null); setDeleteError(null); }} aria-label="Close confirmation dialog"><X size={16} /></button>
            </div>
            <p className="notice-text" style={{ margin: 0 }}>This sends <span className="mono">DELETE {API_ROUTES.organisations}/{deleteTarget.id}</span> and stops Telegram routing for Chat ID <span className="mono">{deleteTarget.telegramChatId || '—'}</span>.</p>
            {deleteError && <div className="notice-banner is-error" role="alert"><p className="notice-text" style={{ marginTop: 0 }}>{deleteError.message}</p></div>}
            <div className="modal-actions">
              <button type="button" className="btn btn-secondary" disabled={isDeleting} onClick={() => { setDeleteTarget(null); setDeleteError(null); }}>Cancel</button>
              <button type="button" className="btn btn-danger-solid" disabled={isDeleting} onClick={handleConfirmDelete}>
                {isDeleting ? <><Loader2 size={15} className="spin" aria-hidden="true" /> Deleting...</> : <><Trash2 size={15} aria-hidden="true" /> Delete permanently</>}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
