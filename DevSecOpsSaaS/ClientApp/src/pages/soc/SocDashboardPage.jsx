import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  Clock,
  Command,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { formatScore, getSlaInfo, socApi } from '../../api/devSoc';
import { DonutChart, HorizontalBarChart } from '../../components/ui/Charts';
import { ChartSkeleton, KpiSkeleton } from '../../components/ui/Skeleton';

export default function SocDashboardPage() {
  const [data, setData] = useState(null);
  const [alertes, setAlertes] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async (signal) => {
    setLoading(true);
    setError('');
    try {
      const [dash, alRes] = await Promise.all([
        socApi.dashboard(signal),
        socApi.alertes({}, signal).catch(() => ({ alertes: [] })),
      ]);
      setData(dash);
      setAlertes(Array.isArray(alRes?.alertes) ? alRes.alertes : []);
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

  const slaBreaches = useMemo(
    () =>
      alertes.filter((a) => {
        const closed = a.statutCode === 'Resolue' || a.statutCode === 'FauxPositif';
        return getSlaInfo(a.dateCreation, closed).tone === 'danger';
      }).length,
    [alertes]
  );

  const cards = [
    {
      label: 'Alertes nouvelles',
      value: data?.nbAlertesNouvelles ?? 0,
      to: '/soc/alertes?statutCode=Nouvelle',
      icon: Bell,
      tone: 'ds-tone-danger',
    },
    {
      label: 'En cours d’analyse',
      value: data?.nbAlertesEnCours ?? 0,
      to: '/soc/alertes?statutCode=EnCours',
      icon: Clock,
      tone: 'ds-tone-warn',
    },
    {
      label: 'Résolues',
      value: data?.nbAlertesResolues ?? 0,
      to: '/soc/alertes?statutCode=Resolue',
      icon: ShieldCheck,
      tone: 'ds-tone-ok',
    },
    {
      label: 'Faux positifs',
      value: data?.nbFauxPositifs ?? 0,
      to: '/soc/alertes?statutCode=FauxPositif',
      icon: CheckCircle2,
      tone: 'ds-tone-neutral',
    },
    {
      label: 'Score max actif',
      value: formatScore(data?.scoreMaxActif ?? 0),
      to: '/soc/alertes',
      icon: Activity,
      tone: (data?.scoreMaxActif ?? 0) > 0 ? 'ds-tone-danger' : 'ds-tone-ok',
    },
  ];

  const lifecycleSegments = useMemo(
    () => [
      { label: 'Nouvelles', value: data?.nbAlertesNouvelles ?? 0, color: '#e30613' },
      { label: 'En cours', value: data?.nbAlertesEnCours ?? 0, color: '#f59e0b' },
      { label: 'Résolues', value: data?.nbAlertesResolues ?? 0, color: '#3fb978' },
      { label: 'Faux positifs', value: data?.nbFauxPositifs ?? 0, color: '#787882' },
    ],
    [data]
  );

  const projectBars = useMemo(() => {
    const map = new Map();
    for (const a of alertes) {
      const closed = a.statutCode === 'Resolue' || a.statutCode === 'FauxPositif';
      const entry = map.get(a.projetNom) || { label: a.projetNom, value: 0, maxScore: 0, exposed: a.projetExposeInternet };
      if (!closed) entry.value += 1;
      entry.maxScore = Math.max(entry.maxScore, Number(a.scoreReel) || 0);
      map.set(a.projetNom, entry);
    }
    return Array.from(map.values())
      .map((e) => ({
        label: e.label,
        value: e.value,
        meta: `max ${formatScore(e.maxScore)}`,
        to: '/soc/alertes',
        color: e.exposed
          ? 'linear-gradient(90deg, #b80510, #ff5a63)'
          : 'linear-gradient(90deg, #9a6700, #fbbf24)',
      }))
      .sort((a, b) => b.value - a.value);
  }, [alertes]);

  return (
    <div className="ds-page">
      <div className="ds-header-row">
        <div>
          <h2 className="ds-section-title">Centre SOC — Vue d’ensemble</h2>
          <p className="spa-muted">Suivi temps réel des alertes critiques et du respect des SLA.</p>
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

      {slaBreaches > 0 && (
        <div className="ui-sla-banner" role="alert">
          <Clock size={16} aria-hidden="true" />
          <span>
            <strong>{slaBreaches} alerte(s) active(s)</strong> dépassent 24 heures sans clôture.
          </span>
          <Link to="/soc/alertes" className="ui-sla-banner-link">
            Prioriser
          </Link>
        </div>
      )}

      {loading && !data ? (
        <KpiSkeleton count={5} />
      ) : (
        <div className="ds-kpi-grid ds-kpi-grid-5">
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
                  <span>Examiner</span>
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
            title="Cycle de vie des alertes"
            subtitle="Répartition par statut de traitement SOC"
            segments={lifecycleSegments}
            centerLabel="Alertes"
            emptyText="Aucune alerte SOC détectée"
          />
          <HorizontalBarChart
            title="Alertes actives par projet"
            subtitle="Rouge : exposé Internet · Ambre : interne"
            items={projectBars}
            valueSuffix=" active(s)"
            emptyText="Aucune alerte rattachée aux projets"
          />
        </div>
      )}

      <div className="ds-panel ui-no-print">
        <h3 className="ds-panel-title">Opérations SOC</h3>
        <div className="ds-actions-row">
          <Link to="/soc/alertes?statutCode=Nouvelle" className="spa-btn spa-btn-primary ds-link-btn">
            <ShieldAlert size={15} aria-hidden="true" />
            <span>Prendre en charge les nouvelles alertes</span>
          </Link>
          <Link to="/soc/alertes" className="spa-btn spa-btn-ghost ds-link-btn">
            <Bell size={15} aria-hidden="true" />
            <span>Voir toutes les alertes</span>
          </Link>
        </div>
      </div>
    </div>
  );
}