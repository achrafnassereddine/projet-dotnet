import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Bell,
  Clock,
  Download,
  Folder,
  Globe,
  Key,
  Printer,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Users,
} from 'lucide-react';
import { adminApi, formatDateTime } from '../../api/appApi';

const SCANNER_COLORS = ['#ef4444', '#3b82f6', '#f59e0b', '#10b981', '#a855f7', '#06b6d4'];

function PostureGauge({ score }) {
  const clamped = Math.max(0, Math.min(100, Number(score || 0)));
  const r = 42;
  const circ = 2 * Math.PI * r;
  const dash = (clamped / 100) * circ;
  const color = clamped >= 75 ? '#22c55e' : clamped >= 45 ? '#f59e0b' : '#ef4444';

  return (
    <div className="p3-gauge" aria-label={`Score de posture ${clamped} sur 100`}>
      <svg viewBox="0 0 104 104" width="96" height="96" role="img" aria-hidden="true">
        <circle cx="52" cy="52" r={r} fill="none" stroke="rgba(255,255,255,0.08)" strokeWidth="9" />
        <circle
          cx="52"
          cy="52"
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={`${dash} ${circ}`}
          transform="rotate(-90 52 52)"
        />
      </svg>
      <div className="p3-gauge-center">
        <strong style={{ color }}>{clamped}</strong>
        <span>/100</span>
      </div>
    </div>
  );
}

function SvgDonut({ segments, centerLabel, centerValue }) {
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  const r = 46;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div className="p3-donut-wrap">
      <div className="p3-donut-svg-box">
        <svg viewBox="0 0 120 120" width="124" height="124" role="img" aria-label={centerLabel}>
          <circle cx="60" cy="60" r={r} fill="none" stroke="rgba(255,255,255,0.08)" strokeWidth="14" />
          {total > 0 &&
            segments.map((seg) => {
              if (seg.value <= 0) return null;
              const len = (seg.value / total) * circ;
              const el = (
                <circle
                  key={seg.label}
                  cx="60"
                  cy="60"
                  r={r}
                  fill="none"
                  stroke={seg.color}
                  strokeWidth="14"
                  strokeDasharray={`${len} ${circ}`}
                  strokeDashoffset={-offset}
                  transform="rotate(-90 60 60)"
                />
              );
              offset += len;
              return el;
            })}
        </svg>
        <div className="p3-donut-center">
          <strong>{centerValue}</strong>
          <span>{centerLabel}</span>
        </div>
      </div>

      <ul className="p3-donut-legend">
        {segments.map((seg) => {
          const pct = total > 0 ? Math.round((seg.value / total) * 100) : 0;
          return (
            <li key={seg.label}>
              <span className="p3-legend-dot" style={{ backgroundColor: seg.color }} />
              <span className="p3-legend-label">{seg.label}</span>
              <strong className="spa-mono">{seg.value}</strong>
              <span className="p3-legend-pct spa-mono">{pct}%</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export default function AdminDashboardPage() {
  const [searchParams] = useSearchParams();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [liveMode, setLiveMode] = useState(() => searchParams.get('live') === '1');
  const [lastUpdated, setLastUpdated] = useState(null);

  const load = useCallback(async ({ silent = false } = {}) => {
    if (!silent) setLoading(true);
    setError('');
    try {
      const d = await adminApi.dashboard();
      setData(d);
      setLastUpdated(new Date());
    } catch (err) {
      if (!silent) setError(err?.message || 'Erreur lors du chargement du tableau de bord.');
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!liveMode) return undefined;
    const timer = setInterval(() => {
      load({ silent: true });
    }, 5000);
    return () => clearInterval(timer);
  }, [liveMode, load]);

  const lifecycleSegments = useMemo(() => {
    if (!data) return [];
    return [
      { label: 'Ouvertes', value: data.nbVulnerabilitesOuvertes || 0, color: '#ef4444' },
      { label: 'En cours', value: data.nbVulnerabilitesEnCours || 0, color: '#f59e0b' },
      { label: 'Corrigées', value: data.nbVulnerabilitesCorrigees || 0, color: '#22c55e' },
    ];
  }, [data]);

  const scannerSegments = useMemo(() => {
    if (!data) return [];
    return Object.entries(data.repartitionParOutil || {}).map(([label, value], idx) => ({
      label,
      value,
      color: SCANNER_COLORS[idx % SCANNER_COLORS.length],
    }));
  }, [data]);

  if (loading && !data) return <p className="spa-muted">Calcul des indicateurs de sécurité…</p>;
  if (error) {
    return (
      <div className="spa-alert spa-alert-error">
        <AlertTriangle size={16} />
        <span>{error}</span>
      </div>
    );
  }
  if (!data) return null;

  const totalVulns =
    (data.nbVulnerabilitesOuvertes || 0) +
    (data.nbVulnerabilitesEnCours || 0) +
    (data.nbVulnerabilitesCorrigees || 0);
  const totalScanners = scannerSegments.reduce((acc, s) => acc + s.value, 0);

  const moyBrut = Number(data.moyenneScoreBrut || 0);
  const moyReel = Number(data.moyenneScoreReel || 0);
  const ampRatio = moyBrut > 0 ? (moyReel / moyBrut).toFixed(2) : null;
  const updatedTime = lastUpdated
    ? lastUpdated.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    : '—';

  return (
    <div className="spa-stack p3-report-root">
      <div className="p3-print-only">
        <h1>Rapport Exécutif de Posture Sécurité — DevSecOpsSaaS</h1>
        <p>
          Généré le {new Date().toLocaleString('fr-FR')} · Score Posture : {data.scorePostureSecurite}/100 ·
          Critiques Internet : {data.nbCritiquesExposeesInternet} · Scans CI/CD : {data.nbAnalysesTotal}
        </p>
      </div>

      <div className="spa-toolbar p3-no-print">
        <div className="spa-muted">
          Vue exécutive de posture sécurité, risque pondéré et journal d’audit
          {lastUpdated && <span className="spa-mono"> · MàJ {updatedTime}</span>}
        </div>
        <div className="spa-toolbar-group">
          <button
            type="button"
            className={`spa-btn ${liveMode ? 'p3-live-btn is-on' : 'spa-btn-ghost'}`}
            onClick={() => setLiveMode((prev) => !prev)}
            aria-pressed={liveMode}
            title="Actualisation automatique toutes les 5 secondes"
          >
            {liveMode ? <span className="p3-live-dot" aria-hidden="true" /> : <Radio size={14} />}
            <span>{liveMode ? 'Mode Live (5s)' : 'Activer Mode Live'}</span>
          </button>
          <button type="button" className="spa-btn spa-btn-ghost" onClick={() => load()} disabled={loading}>
            <RefreshCw size={14} />
            <span>{loading ? 'Actualisation…' : 'Actualiser'}</span>
          </button>
          <button type="button" className="spa-btn spa-btn-ghost" onClick={() => window.print()}>
            <Printer size={14} />
            <span>Rapport PDF</span>
          </button>
          <a href={adminApi.dashboardCsvUrl} className="spa-btn spa-btn-primary">
            <Download size={15} />
            <span>Exporter CSV</span>
          </a>
        </div>
      </div>

      <div className="spa-kpi-grid">
        <div className="spa-kpi p3-kpi-gauge-card">
          <div>
            <div className="spa-kpi-label"><ShieldCheck size={14} /> Score Posture</div>
            <div className="spa-muted" style={{ marginTop: 6 }}>
              {data.scorePostureSecurite >= 75
                ? 'Posture maîtrisée'
                : data.scorePostureSecurite >= 45
                ? 'Vigilance requise'
                : 'Risque élevé'}
            </div>
          </div>
          <PostureGauge score={data.scorePostureSecurite} />
        </div>

        <div className="spa-kpi">
          <div className="spa-kpi-label"><ShieldAlert size={14} /> Critiques Internet</div>
          <div className={`spa-kpi-value ${data.nbCritiquesExposeesInternet > 0 ? 'spa-tone-danger' : 'spa-tone-good'}`}>
            {data.nbCritiquesExposeesInternet}
          </div>
          <div className="spa-muted">
            {data.nbVulnerabilitesOuvertes} ouvertes · {data.nbVulnerabilitesEnCours} en cours
          </div>
        </div>

        <div className="spa-kpi">
          <div className="spa-kpi-label"><Clock size={14} /> MTTR moyen</div>
          <div className="spa-kpi-value">{data.mttrHeures != null ? `${data.mttrHeures} h` : '—'}</div>
          <div className="spa-muted">
            {data.nbVulnerabilitesCorrigees} corrigées · {data.nbAnalysesTotal} scans
          </div>
        </div>

        <div className="spa-kpi">
          <div className="spa-kpi-label"><Bell size={14} /> Alertes nouvelles</div>
          <div className="spa-kpi-value">{data.nbAlertesNouvelles}</div>
          <div className="spa-muted">
            <Folder size={12} /> {data.nbProjets} projets · <Key size={12} /> {data.nbClesActives} clés · <Users size={12} /> {data.nbUtilisateursActifs} actifs
          </div>
        </div>
      </div>

      <div className="spa-grid-2">
        <section className="spa-panel">
          <div className="spa-panel-head">
            <h2>Cycle de vie des vulnérabilités</h2>
            <span className="spa-badge spa-badge-slate">{totalVulns} total</span>
          </div>
          <SvgDonut segments={lifecycleSegments} centerValue={totalVulns} centerLabel="Total" />
        </section>

        <section className="spa-panel">
          <div className="spa-panel-head">
            <h2>Répartition par scanner CI/CD</h2>
            <Link to="/admin/cles-api" className="spa-link p3-no-print">Simuler un scan →</Link>
          </div>
          {scannerSegments.length === 0 ? (
            <p className="spa-muted">Aucune vulnérabilité ingérée pour le moment.</p>
          ) : (
            <SvgDonut segments={scannerSegments} centerValue={totalScanners} centerLabel="Détections" />
          )}
        </section>
      </div>

      <section className="spa-panel">
        <div className="spa-panel-head">
          <h2>Scoring CVSS brut vs risque pondéré</h2>
          <div className="spa-toolbar-group">
            {ampRatio && (
              <span className="spa-badge spa-badge-amber">Amplification moyenne ×{ampRatio}</span>
            )}
            <Link to="/admin/parametres" className="spa-link p3-no-print">
              <Sliders size={13} style={{ verticalAlign: '-2px', marginRight: 4 }} />
              Ajuster le scoring →
            </Link>
          </div>
        </div>
        <div className="spa-grid-2">
          {[
            ['Moyenne CVSS Brut (actives)', data.moyenneScoreBrut, 10, '#60a5fa'],
            ['Moyenne Score Réel (actives)', data.moyenneScoreReel, 40, '#f59e0b'],
            ['Score Réel — Exposé Internet', data.moyenneScoreReelInternet, 40, '#ef4444'],
            ['Score Réel — Réseau Interne', data.moyenneScoreReelInterne, 40, '#22c55e'],
          ].map(([label, val, max, color]) => {
            const num = Number(val || 0);
            const pct = Math.min(100, (num / max) * 100);
            return (
              <div key={label} className="spa-metric-row">
                <div className="spa-metric-top">
                  <span>{label}</span>
                  <strong className="spa-mono">{num.toFixed(2)}</strong>
                </div>
                <div className="spa-bar">
                  <div className="spa-bar-fill" style={{ width: `${pct}%`, background: color }} />
                </div>
              </div>
            );
          })}
        </div>
      </section>

      <section className="spa-panel">
        <div className="spa-panel-head">
          <h2>Top 5 projets à risque</h2>
          <Link to="/admin/projets" className="spa-link p3-no-print">Gérer les projets →</Link>
        </div>
        <div className="spa-table-wrap">
          <table className="spa-table">
            <thead>
              <tr>
                <th>Projet</th>
                <th>Exposition</th>
                <th>Ouvertes / En cours</th>
                <th>Score Réel Max</th>
                <th>Dernier scan</th>
              </tr>
            </thead>
            <tbody>
              {(data.topProjetsRisques || []).length === 0 ? (
                <tr><td colSpan={5} className="spa-muted">Aucun projet enregistré.</td></tr>
              ) : (
                data.topProjetsRisques.map((p) => (
                  <tr key={p.projetId}>
                    <td><strong>{p.nom}</strong></td>
                    <td>
                      {p.exposeInternet ? (
                        <span className="spa-badge spa-badge-red"><Globe size={12} /> Internet</span>
                      ) : (
                        <span className="spa-badge spa-badge-slate">Interne</span>
                      )}
                    </td>
                    <td className="spa-mono">{p.nbOuvertes}</td>
                    <td className="spa-mono"><strong>{Number(p.scoreReelMax).toFixed(2)}</strong></td>
                    <td className="spa-mono">{formatDateTime(p.dernierScan)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="spa-panel">
        <div className="spa-panel-head">
          <h2>Derniers événements d’audit</h2>
          <Link to="/admin/historique" className="spa-link p3-no-print">Voir tout l’historique →</Link>
        </div>
        <div className="spa-table-wrap">
          <table className="spa-table">
            <thead>
              <tr>
                <th>Date</th>
                <th>Catégorie</th>
                <th>Action</th>
                <th>Acteur</th>
                <th>Cible</th>
              </tr>
            </thead>
            <tbody>
              {(data.derniersEvenements || []).length === 0 ? (
                <tr><td colSpan={5} className="spa-muted">Aucun événement.</td></tr>
              ) : (
                data.derniersEvenements.map((e) => (
                  <tr key={e.journalAuditId}>
                    <td className="spa-mono">{formatDateTime(e.dateAction)}</td>
                    <td><span className="spa-badge spa-badge-blue">{e.categorie}</span></td>
                    <td className="spa-mono">{e.action}</td>
                    <td>{e.acteurNom}</td>
                    <td>{e.cible}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}