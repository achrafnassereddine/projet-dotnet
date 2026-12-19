import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  Bug,
  CheckCircle2,
  Clock,
  Command,
  Folder,
  RefreshCw,
} from 'lucide-react';
import { devApi } from '../../api/devSoc';
import { DonutChart, HorizontalBarChart } from '../../components/ui/Charts';
import { ChartSkeleton, KpiSkeleton } from '../../components/ui/Skeleton';

export default function DevDashboardPage() {
  const [data, setData] = useState(null);
  const [projets, setProjets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async (signal) => {
    setLoading(true);
    setError('');
    try {
      const [dash, projList] = await Promise.all([
        devApi.dashboard(signal),
        devApi.projets(signal).catch(() => []),
      ]);
      setData(dash);
      setProjets(Array.isArray(projList) ? projList : []);
    } catch (err) {
      if (err?.name !== 'AbortError') setError(err?.message || 'Erreur lors du chargement.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    load(ac.signal);
    return () => ac.abort();
  }, [load]);

  const cards = [
    {
      label: 'Projets affectés',
      value: data?.nbProjetsAffectes ?? 0,
      to: '/dev/projets',
      icon: Folder,
      tone: 'ds-tone-neutral',
    },
    {
      label: 'Vulnérabilités ouvertes',
      value: data?.nbVulnerabilitesOuvertes ?? 0,
      to: '/dev/vulnerabilites?statutCode=Ouverte',
      icon: Bug,
      tone: 'ds-tone-danger',
    },
    {
      label: 'En cours de correction',
      value: data?.nbVulnerabilitesEnCours ?? 0,
      to: '/dev/vulnerabilites?statutCode=EnCoursCorrection',
      icon: Clock,
      tone: 'ds-tone-warn',
    },
    {
      label: 'Corrigées',
      value: data?.nbVulnerabilitesCorrigees ?? 0,
      to: '/dev/vulnerabilites?statutCode=Corrigee',
      icon: CheckCircle2,
      tone: 'ds-tone-ok',
    },
  ];

  const statusSegments = useMemo(
    () => [
      { label: 'Ouvertes', value: data?.nbVulnerabilitesOuvertes ?? 0, color: '#e30613' },
      { label: 'En cours', value: data?.nbVulnerabilitesEnCours ?? 0, color: '#f59e0b' },
      { label: 'Corrigées', value: data?.nbVulnerabilitesCorrigees ?? 0, color: '#3fb978' },
    ],
    [data]
  );

  const projectBars = useMemo(
    () =>
      [...projets]
        .map((p) => ({
          label: p.nom,
          value: (p.nbOuvertes || 0) + (p.nbEnCours || 0),
          meta: `${p.nbOuvertes || 0} ouv. / ${p.nbEnCours || 0} en cours`,
          to: `/dev/vulnerabilites?projetId=${p.projetId}`,
          color: p.exposeInternet
            ? 'linear-gradient(90deg, #b80510, #ff5a63)'
            : 'linear-gradient(90deg, #9a6700, #fbbf24)',
        }))
        .sort((a, b) => b.value - a.value),
    [projets]
  );

  return (
    <div className="ds-page">
      <div className="ds-header-row">
        <div>
          <h2 className="ds-section-title">Vue d’ensemble Développeur</h2>
          <p className="spa-muted">Suivi des vulnérabilités détectées sur vos dépôts CI/CD.</p>
        </div>
        <div className="ds-actions-row ui-no-print">
          <button
            type="button"
            className="spa-btn spa-btn-ghost ds-btn-sm"
            onClick={() => window.dispatchEvent(new Event('devsec:open-palette'))}
          >
            <Command size={13} aria-hidden="true" />
            <span>Ctrl+K</span>
          </button>
          <button
            type="button"
            className="spa-btn spa-btn-ghost ds-btn-sm"
            onClick={() => load()}
            disabled={loading}
          >
            <RefreshCw size={14} className={loading ? 'ds-spin' : ''} aria-hidden="true" />
            <span>Actualiser</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="spa-alert spa-alert-error" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {loading && !data ? (
        <KpiSkeleton count={4} />
      ) : (
        <div className="ds-kpi-grid">
          {cards.map((c) => {
            const Icon = c.icon;
            return (
              <Link key={c.label} to={c.to} className={`ds-kpi-card ${c.tone}`}>
                <div className="ds-kpi-head">
                  <span>{c.label}</span>
                  <Icon size={17} aria-hidden="true" />
                </div>
                <div className="ds-kpi-value">{c.value}</div>
                <div className="ds-kpi-link">
                  <span>Ouvrir</span>
                  <ArrowRight size={13} aria-hidden="true" />
                </div>
              </Link>
            );
          })}
        </div>
      )}

      {loading && !data ? (
        <div className="ui-chart-grid">
          <ChartSkeleton />
          <ChartSkeleton />
        </div>
      ) : (
        <div className="ui-chart-grid">
          <DonutChart
            title="Répartition des vulnérabilités"
            subtitle="État global de remédiation sur votre périmètre"
            segments={statusSegments}
            centerLabel="Total"
            emptyText="Aucune vulnérabilité enregistrée"
          />
          <HorizontalBarChart
            title="Backlog actif par projet"
            subtitle="Rouge : exposé Internet · Ambre : interne"
            items={projectBars}
            valueSuffix=" actives"
            emptyText="Aucun projet affecté pour le moment"
          />
        </div>
      )}

      <div className="ds-panel ui-no-print">
        <h3 className="ds-panel-title">Actions rapides</h3>
        <div className="ds-actions-row">
          <Link to="/dev/vulnerabilites?statutCode=Ouverte" className="spa-btn spa-btn-primary ds-link-btn">
            <Bug size={15} aria-hidden="true" />
            <span>Traiter les vulnérabilités ouvertes</span>
          </Link>
          <Link to="/dev/projets" className="spa-btn spa-btn-ghost ds-link-btn">
            <Folder size={15} aria-hidden="true" />
            <span>Consulter mes projets</span>
          </Link>
        </div>
      </div>
    </div>
  );
}