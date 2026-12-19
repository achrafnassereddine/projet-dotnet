import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  Bell,
  Bug,
  CheckCircle2,
  FileCode,
  Folder,
  GitBranch,
  Globe,
  History,
  Lock,
  LogIn,
  Package,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { roleHomePath } from '../api/session';
import '../landing.css';

const THRESHOLD = 8.0;

const SCENARIOS = [
  {
    key: 'critical',
    label: 'Critique · Internet',
    org: 'Nexus CyberTech',
    actif: 'Core Banking Gateway (Exposé Internet)',
    cve: 'CVE-2026-094218',
    titre: 'Exécution de code à distance — désérialisation JWT',
    pkg: 'System.IdentityModel.Tokens.Jwt',
    loc: 'src/Gateway/Security/JwtValidator.cs:58',
    cvss: 9.8,
    graviteFactor: 2.5,
    expoFactor: 1.5,
    decision: 'Pipeline bloqué — Alerte Telegram & SOC',
  },
  {
    key: 'high',
    label: 'Haute · Interne',
    org: 'Atlas FinTech',
    actif: 'Batch Settlement Service (Réseau interne)',
    cve: 'CVE-2026-041892',
    titre: 'Élévation de privilèges sur parseur XML',
    pkg: 'System.Xml.XPath',
    loc: 'src/Settlement/Parsers/XmlImporter.cs:112',
    cvss: 7.4,
    graviteFactor: 2.0,
    expoFactor: 1.0,
    decision: 'Alerte SOC créée — Notification envoyée',
  },
  {
    key: 'medium',
    label: 'Moyenne · Contrôlée',
    org: 'Maghreb Cloud Lab',
    actif: 'Internal Docs Portal (Réseau interne)',
    cve: 'CVE-2026-011340',
    titre: 'Dépendance obsolète à faible surface d’attaque',
    pkg: 'Markdig 0.34.0',
    loc: 'src/Portal/Rendering/MarkdownPipe.cs:24',
    cvss: 4.3,
    graviteFactor: 1.5,
    expoFactor: 1.0,
    decision: 'Journalisée au backlog — Sous le seuil 8,00',
  },
];

const GRAVITES = [
  { label: 'Faible', factor: 1.0 },
  { label: 'Moyenne', factor: 1.5 },
  { label: 'Haute', factor: 2.0 },
  { label: 'Critique', factor: 2.5 },
];

const PIPELINE_STEPS = [
  {
    num: '01',
    icon: GitBranch,
    title: 'Ingestion CI/CD',
    desc: 'Vos pipelines soumettent chaque rapport JSON via une clé API dédiée, limitée au projet et révocable à tout instant.',
    tag: 'POST /api/rapports',
  },
  {
    num: '02',
    icon: Activity,
    title: 'Scoring contextuel',
    desc: 'Le score CVSS brut est pondéré selon la gravité et l’exposition réseau définies par la politique de chaque organisation.',
    tag: 'CVSS × Gravité × Expo',
  },
  {
    num: '03',
    icon: Bell,
    title: 'Escalade SOC & Telegram',
    desc: 'Au-delà de SeuilAlerte, une alerte SOC est créée et envoyée immédiatement vers le groupe Telegram de l’organisation.',
    tag: 'SeuilAlerte = 8.00',
  },
  {
    num: '04',
    icon: History,
    title: 'Remédiation & Audit',
    desc: 'Prise en charge développeur, clôture SOC justifiée et journal d’audit horodaté consultable à tout moment.',
    tag: 'JournalAudits',
  },
];

const WORKSPACES = [
  {
    title: 'SaaS Owner',
    badge: 'Clé maître',
    icon: Shield,
    featured: true,
    desc: 'Pilotage global de la plateforme, création d’organisations isolées et supervision de l’audit inter-tenants.',
    bullets: [
      'Provisionnement d’organisations et routage Telegram par défaut',
      'Réglage des facteurs de scoring et du seuil d’alerte',
      'Historique global d’audit sur l’ensemble des clients',
    ],
    cta: 'Ouvrir le portail Owner',
    to: '/owner/login',
  },
  {
    title: 'Administrateur',
    badge: 'Admin',
    icon: Folder,
    featured: false,
    desc: 'Gouvernance de l’organisation : actifs applicatifs, clés API CI/CD, équipe et exports CSV.',
    bullets: [
      'Gestion des projets, criticités et exposition Internet',
      'Émission et révocation des clés pipeline dso_live_…',
      'Invitations d’équipe, recalcul du scoring et export CSV',
    ],
    cta: 'Accéder en Administrateur',
    to: '/login',
  },
  {
    title: 'Développeur',
    badge: 'Developpeur',
    icon: Bug,
    featured: false,
    desc: 'Backlog priorisé par risque réel avec contexte technique complet pour corriger d’abord ce qui expose.',
    bullets: [
      'Classement décroissant par score pondéré réel',
      'Fichier, ligne, branche, commit et recommandation',
      'Transition contrôlée Ouverte → En cours de correction',
    ],
    cta: 'Accéder en Développeur',
    to: '/login',
  },
  {
    title: 'Analyste SOC',
    badge: 'AnalysteSOC',
    icon: ShieldAlert,
    featured: false,
    desc: 'Triage opérationnel des alertes dépassant le seuil avec suivi d’investigation et clôture auditée.',
    bullets: [
      'Indicateurs temps réel et score maximal actif',
      'Prise en charge nominative des alertes critiques',
      'Clôture encadrée (Résolue ou Faux Positif) justifiée',
    ],
    cta: 'Accéder en Analyste SOC',
    to: '/login',
  },
];

const PILLARS = [
  {
    icon: Lock,
    title: 'Double authentification native',
    desc: 'Cookies HttpOnly JWT pour les équipes, clé maître dédiée pour le SaaS Owner et schéma API Key séparé pour les pipelines CI/CD.',
  },
  {
    icon: ShieldCheck,
    title: 'Isolation multi-tenant stricte',
    desc: 'Filtres globaux EF Core appliqués par OrganisationId sur les projets, vulnérabilités, alertes et journaux d’audit.',
  },
  {
    icon: FileCode,
    title: 'Architecture single-origin',
    desc: 'Interface React compilée et servie par Kestrel avec API REST JSON et réponse 404 stricte sur toute route /api/* inconnue.',
  },
];

export default function LandingPage() {
  const { user, ownerAuthenticated, loading } = useAuth();
  const [scenarioIdx, setScenarioIdx] = useState(0);
  const [cvss, setCvss] = useState(9.8);
  const [graviteIdx, setGraviteIdx] = useState(3);
  const [exposedInternet, setExposedInternet] = useState(true);
  const tabRefs = useRef([]);

  const isOwner = !loading && ownerAuthenticated;
  const isUser = !loading && !ownerAuthenticated && Boolean(user);
  const isSignedIn = isOwner || isUser;
  const workspacePath = isOwner ? '/owner/console' : isUser ? roleHomePath(user.role) : '/login';
  const workspaceLabel = isOwner ? 'Console Owner' : isUser ? 'Ouvrir mon espace' : 'Se connecter';

  const scenario = SCENARIOS[scenarioIdx];
  const scenarioScore = scenario.cvss * scenario.graviteFactor * scenario.expoFactor;
  const scenarioAlerts = scenarioScore >= THRESHOLD;

  const simGravite = GRAVITES[graviteIdx];
  const simExpoFactor = exposedInternet ? 1.5 : 1.0;
  const simScore = cvss * simGravite.factor * simExpoFactor;
  const simAlerts = simScore >= THRESHOLD;
  const simMeterPct = Math.min(100, (simScore / 37.5) * 100);
  const thresholdPct = (THRESHOLD / 37.5) * 100;
  const rangePct = ((cvss - 0.1) / 9.9) * 100;

  function scrollToSection(id) {
    const el = document.getElementById(id);
    if (!el) return;
    const reduce =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    el.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
  }

  function handleScenarioKeyDown(e) {
    const last = SCENARIOS.length - 1;
    let next = null;
    if (e.key === 'ArrowRight') next = scenarioIdx === last ? 0 : scenarioIdx + 1;
    else if (e.key === 'ArrowLeft') next = scenarioIdx === 0 ? last : scenarioIdx - 1;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = last;

    if (next !== null) {
      e.preventDefault();
      setScenarioIdx(next);
      tabRefs.current[next]?.focus();
    }
  }

  return (
    <div className="lp-root">
      <a href="#main-content" className="lp-skip-link">
        Aller au contenu principal
      </a>

      <div className="lp-grid-bg" aria-hidden="true" />

      {/* Top Navigation */}
      <header className="lp-nav">
        <div className="lp-container lp-nav-inner">
          <Link to="/" className="lp-brand">
            <span className="lp-brand-mark" aria-hidden="true">
              <img src="/logo-icon-128.png" alt="" className="brand-logo-img" />
            </span>
            <span className="lp-brand-name">DevSecOpsSaaS</span>
            <span className="lp-brand-sep" aria-hidden="true" />
            <span className="lp-brand-tag">Multi-Tenant</span>
          </Link>

          <nav className="lp-nav-links" aria-label="Navigation principale">
            <button type="button" className="lp-nav-link" onClick={() => scrollToSection('architecture')}>
              Architecture
            </button>
            <button type="button" className="lp-nav-link" onClick={() => scrollToSection('scoring')}>
              Scoring
            </button>
            <button type="button" className="lp-nav-link" onClick={() => scrollToSection('espaces')}>
              Espaces
            </button>
            <button type="button" className="lp-nav-link" onClick={() => scrollToSection('securite')}>
              Sécurité
            </button>
          </nav>

          <div className="lp-nav-actions">
            {isSignedIn ? (
              <Link to={workspacePath} className="lp-btn lp-btn-primary">
                <span>{workspaceLabel}</span>
                <ArrowRight size={15} aria-hidden="true" />
              </Link>
            ) : (
              <>
                <Link to="/owner/login" className="lp-btn lp-btn-quiet">
                  Portail Owner
                </Link>
                <Link to="/login" className="lp-btn lp-btn-primary">
                  <LogIn size={15} aria-hidden="true" />
                  <span>Se connecter</span>
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      <main id="main-content">
        {/* Hero Section */}
        <section className="lp-hero">
          <div className="lp-container lp-hero-grid">
            <div className="lp-hero-copy">
              <div className="lp-status-pill">
                <span className="lp-live-dot" aria-hidden="true" />
                <span>ASP.NET Core · React SPA · Multi-Tenant</span>
              </div>

              {isSignedIn && (
                <div className="lp-session-note" role="status">
                  <CheckCircle2 size={14} aria-hidden="true" />
                  <span>
                    {isOwner
                      ? 'Session active : SaaS Owner'
                      : `Session active : ${user.email || user.role} (${user.role}${user.organisationNom ? ` · ${user.organisationNom}` : ''})`}
                  </span>
                </div>
              )}

              <h1 className="lp-hero-title">
                Du code au verdict SOC,
                <br />
                <span className="lp-hero-title-accent">en une seule cadence.</span>
              </h1>

              <p className="lp-hero-sub">
                Ingérez vos rapports de sécurité CI/CD, pondérez chaque vulnérabilité selon son
                exposition réelle et déclenchez immédiatement les alertes Telegram et SOC — dans
                des espaces cloisonnés par organisation.
              </p>

              <div className="lp-hero-ctas">
                {isSignedIn ? (
                  <>
                    <Link to={workspacePath} className="lp-btn lp-btn-primary lp-btn-lg">
                      <span>{workspaceLabel}</span>
                      <ArrowRight size={16} aria-hidden="true" />
                    </Link>
                    <button
                      type="button"
                      className="lp-btn lp-btn-secondary lp-btn-lg"
                      onClick={() => scrollToSection('scoring')}
                    >
                      <Activity size={16} aria-hidden="true" />
                      <span>Simulateur de scoring</span>
                    </button>
                  </>
                ) : (
                  <>
                    <Link to="/login" className="lp-btn lp-btn-primary lp-btn-lg">
                      <LogIn size={16} aria-hidden="true" />
                      <span>Se connecter</span>
                    </Link>
                    <Link to="/owner/login" className="lp-btn lp-btn-secondary lp-btn-lg">
                      <Shield size={16} aria-hidden="true" />
                      <span>Portail SaaS Owner</span>
                    </Link>
                  </>
                )}
              </div>

              <div className="lp-trust-row">
                <span className="lp-trust-item">
                  <Lock size={13} aria-hidden="true" /> Cookies HttpOnly JWT
                </span>
                <span className="lp-trust-item">
                  <ShieldCheck size={13} aria-hidden="true" /> Filtres EF Core
                </span>
                <span className="lp-trust-item">
                  <Bell size={13} aria-hidden="true" /> Routage Telegram par tenant
                </span>
              </div>
            </div>

            {/* Interactive Hardware Bezel Preview */}
            <div className="lp-bezel">
              <div className="lp-console">
                <div className="lp-console-top">
                  <span className="lp-console-label">
                    <Activity size={14} aria-hidden="true" />
                    Aperçu télémétrie SOC
                  </span>
                  <span className={`lp-console-badge ${scenarioAlerts ? 'is-alert' : 'is-ok'}`}>
                    {scenarioAlerts ? <ShieldAlert size={12} aria-hidden="true" /> : <CheckCircle2 size={12} aria-hidden="true" />}
                    <span>{scenarioAlerts ? 'Alerte déclenchée' : 'Sous seuil'}</span>
                  </span>
                </div>

                <div
                  className="lp-scenario-tabs"
                  role="tablist"
                  aria-label="Scénarios de sécurité"
                  onKeyDown={handleScenarioKeyDown}
                >
                  {SCENARIOS.map((s, idx) => {
                    const active = scenarioIdx === idx;
                    return (
                      <button
                        key={s.key}
                        ref={(el) => { tabRefs.current[idx] = el; }}
                        id={`lp-tab-${s.key}`}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        aria-controls={`lp-panel-${s.key}`}
                        tabIndex={active ? 0 : -1}
                        className={`lp-scenario-tab ${active ? 'is-active' : ''}`}
                        onClick={() => setScenarioIdx(idx)}
                      >
                        {s.label}
                      </button>
                    );
                  })}
                </div>

                <div
                  key={scenario.key}
                  id={`lp-panel-${scenario.key}`}
                  role="tabpanel"
                  aria-labelledby={`lp-tab-${scenario.key}`}
                  className={`lp-alert-frame ${scenarioAlerts ? '' : 'is-ok'}`}
                >
                  <div className="lp-alert-head">
                    <span className="lp-alert-title">
                      {scenarioAlerts ? <ShieldAlert size={14} aria-hidden="true" /> : <ShieldCheck size={14} aria-hidden="true" />}
                      <span>{scenarioAlerts ? 'ALERTE SÉCURITÉ SOC' : 'OBSERVATION JOURNALISÉE'}</span>
                    </span>
                    <span className="lp-alert-org">{scenario.org}</span>
                  </div>

                  <div className="lp-kv-grid">
                    <div className="lp-kv-row">
                      <span className="lp-kv-key">Actif applicatif</span>
                      <span className="lp-kv-val">{scenario.actif}</span>
                    </div>
                    <div className="lp-kv-row">
                      <span className="lp-kv-key">Vulnérabilité</span>
                      <span className="lp-kv-val lp-kv-mono">{scenario.cve}</span>
                    </div>
                    <div className="lp-kv-row">
                      <span className="lp-kv-key">Intitulé</span>
                      <span className="lp-kv-val">{scenario.titre}</span>
                    </div>
                    <div className="lp-kv-row">
                      <span className="lp-kv-key">Composant</span>
                      <span className="lp-kv-val lp-kv-mono">{scenario.pkg}</span>
                    </div>
                    <div className="lp-kv-row">
                      <span className="lp-kv-key">Localisation</span>
                      <span className="lp-kv-val lp-kv-mono">{scenario.loc}</span>
                    </div>
                    <div className="lp-kv-row">
                      <span className="lp-kv-key">Décision CI/CD</span>
                      <span className="lp-kv-val">{scenario.decision}</span>
                    </div>
                  </div>
                </div>

                <div className="lp-console-foot">
                  <span>
                    CVSS {scenario.cvss.toFixed(2)} × {scenario.graviteFactor.toFixed(2)} ×{' '}
                    {scenario.expoFactor.toFixed(2)} · Seuil {THRESHOLD.toFixed(2)}
                  </span>
                  <span className={`lp-score-display ${scenarioAlerts ? '' : 'is-ok'}`}>
                    {scenarioScore.toFixed(2)}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Key Metrics Strip */}
        <section className="lp-stats-band" aria-label="Indicateurs plateforme">
          <div className="lp-container lp-stats-grid">
            <div className="lp-stat-cell">
              <div className="lp-stat-value">35</div>
              <div className="lp-stat-label">Routes API REST documentées</div>
            </div>
            <div className="lp-stat-cell">
              <div className="lp-stat-value">4</div>
              <div className="lp-stat-label">Portails métiers cloisonnés</div>
            </div>
            <div className="lp-stat-cell">
              <div className="lp-stat-value">100&nbsp;%</div>
              <div className="lp-stat-label">Isolation tenant côté EF Core</div>
            </div>
            <div className="lp-stat-cell">
              <div className="lp-stat-value">Temps réel</div>
              <div className="lp-stat-label">Alerte Telegram dès dépassement</div>
            </div>
          </div>
        </section>

        {/* Architecture Pipeline */}
        <section id="architecture" className="lp-section">
          <div className="lp-container">
            <div className="lp-section-head">
              <span className="lp-eyebrow">Architecture</span>
              <h2 className="lp-section-title">Une chaîne de confiance maîtrisée de bout en bout.</h2>
              <p className="lp-section-sub">
                Chaque rapport CI/CD traverse un moteur déterministe avant d’atteindre vos
                équipes développement et SOC avec une traçabilité intégrale.
              </p>
            </div>

            <div className="lp-pipeline-grid">
              {PIPELINE_STEPS.map((step) => {
                const Icon = step.icon;
                return (
                  <article key={step.num} className="lp-step-card">
                    <div className="lp-step-top">
                      <span className="lp-step-num">ÉTAPE {step.num}</span>
                      <span className="lp-step-icon" aria-hidden="true">
                        <Icon size={17} />
                      </span>
                    </div>
                    <h3>{step.title}</h3>
                    <p>{step.desc}</p>
                    <span className="lp-step-tag">{step.tag}</span>
                  </article>
                );
              })}
            </div>
          </div>
        </section>

        {/* Interactive Scoring Simulator */}
        <section id="scoring" className="lp-section lp-section-alt">
          <div className="lp-container">
            <div className="lp-section-head">
              <span className="lp-eyebrow">Moteur de scoring</span>
              <h2 className="lp-section-title">Évaluez l’escalade en temps réel.</h2>
              <p className="lp-section-sub">
                Simulez la formule appliquée côté serveur avec les pondérations par défaut d’une
                organisation nouvellement créée (SeuilAlerte = 8,00).
              </p>
            </div>

            <div className="lp-sim-card">
              <div className="lp-sim-controls">
                <div>
                  <div className="lp-sim-group-head">
                    <label htmlFor="lp-cvss-slider">Score CVSS brut</label>
                    <strong>{cvss.toFixed(1)}</strong>
                  </div>
                  <input
                    id="lp-cvss-slider"
                    type="range"
                    min="0.1"
                    max="10"
                    step="0.1"
                    value={cvss}
                    aria-valuetext={`${cvss.toFixed(1)} sur 10`}
                    style={{ '--lp-range-pct': `${rangePct}%` }}
                    onChange={(e) => setCvss(parseFloat(e.target.value))}
                    className="lp-range"
                  />
                </div>

                <div>
                  <div className="lp-sim-group-head">
                    <span id="lp-gravite-label">Facteur de gravité</span>
                    <strong>×&nbsp;{simGravite.factor.toFixed(2)}</strong>
                  </div>
                  <div className="lp-seg-grid" role="group" aria-labelledby="lp-gravite-label">
                    {GRAVITES.map((g, idx) => (
                      <button
                        key={g.label}
                        type="button"
                        aria-pressed={graviteIdx === idx}
                        className={`lp-seg-btn ${graviteIdx === idx ? 'is-active' : ''}`}
                        onClick={() => setGraviteIdx(idx)}
                      >
                        {g.label}
                        <span>×{g.factor.toFixed(2)}</span>
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <div className="lp-sim-group-head">
                    <span id="lp-expo-label">Exposition réseau de l’actif</span>
                    <strong>×&nbsp;{simExpoFactor.toFixed(2)}</strong>
                  </div>
                  <div className="lp-seg-grid lp-seg-2" role="group" aria-labelledby="lp-expo-label">
                    <button
                      type="button"
                      aria-pressed={!exposedInternet}
                      className={`lp-seg-btn ${!exposedInternet ? 'is-active' : ''}`}
                      onClick={() => setExposedInternet(false)}
                    >
                      <Package size={14} aria-hidden="true" />
                      Interne
                      <span>×1.00</span>
                    </button>
                    <button
                      type="button"
                      aria-pressed={exposedInternet}
                      className={`lp-seg-btn ${exposedInternet ? 'is-active' : ''}`}
                      onClick={() => setExposedInternet(true)}
                    >
                      <Globe size={14} aria-hidden="true" />
                      Exposé Internet
                      <span>×1.50</span>
                    </button>
                  </div>
                </div>
              </div>

              <div className={`lp-sim-output ${simAlerts ? '' : 'is-ok'}`}>
                <div>
                  <div className="lp-sim-formula">
                    {cvss.toFixed(2)} × {simGravite.factor.toFixed(2)} × {simExpoFactor.toFixed(2)}
                  </div>
                  <div className="lp-sim-score-big">{simScore.toFixed(2)}</div>
                  <div className="lp-sim-formula">Score pondéré sur un maximum de 37,50</div>

                  <div className="lp-sim-meter" aria-hidden="true">
                    <div
                      className={`lp-sim-meter-fill ${simAlerts ? '' : 'is-ok'}`}
                      style={{ width: `${simMeterPct}%` }}
                    />
                    <div
                      className="lp-sim-threshold-mark"
                      style={{ left: `${thresholdPct}%` }}
                    />
                  </div>
                  <div className="lp-sim-meter-legend">
                    <span>0,00</span>
                    <span>Seuil {THRESHOLD.toFixed(2)}</span>
                    <span>37,50</span>
                  </div>
                </div>

                <div
                  role="status"
                  aria-live="polite"
                  className={`lp-sim-verdict ${simAlerts ? 'is-alert' : 'is-ok'}`}
                >
                  {simAlerts ? <ShieldAlert size={18} aria-hidden="true" /> : <CheckCircle2 size={18} aria-hidden="true" />}
                  <span>
                    {simAlerts
                      ? 'Seuil dépassé — Alerte SOC créée et Telegram notifié.'
                      : 'Sous le seuil — Vulnérabilité suivie sans escalade Telegram.'}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Role Workspaces Bento */}
        <section id="espaces" className="lp-section">
          <div className="lp-container">
            <div className="lp-section-head">
              <span className="lp-eyebrow">Espaces métiers</span>
              <h2 className="lp-section-title">Quatre portails, zéro compromis sur les permissions.</h2>
              <p className="lp-section-sub">
                Chaque rôle dispose d’une interface dédiée, protégée côté API par authentification
                et autorisation stricte.
              </p>
            </div>

            <div className="lp-bento">
              {WORKSPACES.map((ws) => {
                const Icon = ws.icon;
                return (
                  <article
                    key={ws.title}
                    className={`lp-role-card ${ws.featured ? 'is-featured' : ''}`}
                  >
                    <div>
                      <div className="lp-role-head">
                        <span className="lp-role-icon" aria-hidden="true">
                          <Icon size={19} />
                        </span>
                        <span className="lp-role-badge">{ws.badge}</span>
                      </div>
                      <h3>{ws.title}</h3>
                      <p>{ws.desc}</p>
                      <ul className="lp-role-list">
                        {ws.bullets.map((b) => (
                          <li key={b}>
                            <CheckCircle2 size={14} aria-hidden="true" />
                            <span>{b}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                    <Link to={ws.to} className="lp-role-link">
                      <span>{ws.cta}</span>
                      <ArrowRight size={14} aria-hidden="true" />
                    </Link>
                  </article>
                );
              })}
            </div>
          </div>
        </section>

        {/* Security Foundations */}
        <section id="securite" className="lp-section lp-section-alt">
          <div className="lp-container">
            <div className="lp-section-head">
              <span className="lp-eyebrow">Fondations</span>
              <h2 className="lp-section-title">Pensé pour la démonstration — structuré avec rigueur.</h2>
            </div>

            <div className="lp-pillars">
              {PILLARS.map((pillar) => {
                const Icon = pillar.icon;
                return (
                  <article key={pillar.title} className="lp-pillar">
                    <Icon size={20} aria-hidden="true" />
                    <h3>{pillar.title}</h3>
                    <p>{pillar.desc}</p>
                  </article>
                );
              })}
            </div>
          </div>
        </section>

        {/* Final Call to Action */}
        <section className="lp-section">
          <div className="lp-container">
            <div className="lp-cta-panel">
              <h2>Prêt pour la démonstration en direct.</h2>
              <p>
                Connectez-vous à un espace organisation pour explorer les tableaux de bord, ou
                ouvrez la console SaaS Owner pour créer un nouveau tenant.
              </p>
              <div className="lp-cta-actions">
                {isSignedIn ? (
                  <Link to={workspacePath} className="lp-btn lp-btn-primary lp-btn-lg">
                    <span>{workspaceLabel}</span>
                    <ArrowRight size={16} aria-hidden="true" />
                  </Link>
                ) : (
                  <>
                    <Link to="/login" className="lp-btn lp-btn-primary lp-btn-lg">
                      <LogIn size={16} aria-hidden="true" />
                      <span>Se connecter</span>
                    </Link>
                    <Link to="/owner/login" className="lp-btn lp-btn-secondary lp-btn-lg">
                      <Shield size={16} aria-hidden="true" />
                      <span>Portail SaaS Owner</span>
                    </Link>
                  </>
                )}
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="lp-footer">
        <div className="lp-container lp-footer-inner">
          <span>DevSecOpsSaaS — Plateforme multi-tenant de gouvernance AppSec &amp; SOC.</span>
          <div className="lp-footer-links">
            <Link to="/login">Connexion</Link>
            <Link to="/owner/login">SaaS Owner</Link>
            <Link to="/privacy">Confidentialité</Link>
          </div>
        </div>
      </footer>
    </div>
  );
}