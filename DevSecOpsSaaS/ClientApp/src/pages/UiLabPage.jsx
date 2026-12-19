import { useState } from 'react';
import { Bug } from 'lucide-react';
import { DonutChart, HorizontalBarChart } from '../components/ui/Charts';
import { CopyButton } from '../components/ui/CopyButton';
import { EmptyState } from '../components/ui/EmptyState';
import { CardListSkeleton, KpiSkeleton, TableSkeleton } from '../components/ui/Skeleton';
import { useToast } from '../components/ui/ToastContext';

const STATES = ['charts', 'skeletons', 'empty', 'stress'];

export default function UiLabPage() {
  const [state, setState] = useState('charts');
  const toast = useToast();

  return (
    <div className="ds-page" style={{ padding: '32px', maxWidth: '1220px', margin: '0 auto' }}>
      <div className="ds-header-row">
        <div>
          <h1 className="ds-section-title">UI Lab (Dev Only)</h1>
          <p className="spa-muted">Test des états, graphiques, toasts et cas extrêmes.</p>
        </div>
        <div className="ds-actions-row">
          {STATES.map((s) => (
            <button
              key={s}
              type="button"
              className={`spa-btn ds-btn-sm ${state === s ? 'spa-btn-primary' : 'spa-btn-ghost'}`}
              onClick={() => setState(s)}
            >
              {s}
            </button>
          ))}
          <button type="button" className="spa-btn spa-btn-ghost ds-btn-sm" onClick={() => toast.success('Action validée.')}>
            Toast OK
          </button>
          <button type="button" className="spa-btn spa-btn-ghost ds-btn-sm" onClick={() => toast.error('Erreur HTTP 403 simulée.')}>
            Toast Erreur
          </button>
        </div>
      </div>

      {state === 'charts' && (
        <div className="ui-chart-grid">
          <DonutChart
            title="Statuts (mock)"
            segments={[
              { label: 'Ouvertes', value: 14, color: '#e30613' },
              { label: 'En cours', value: 7, color: '#f59e0b' },
              { label: 'Corrigées', value: 23, color: '#3fb978' },
            ]}
          />
          <HorizontalBarChart
            title="Projets (mock)"
            items={[
              { label: 'Core Banking Gateway', value: 9, meta: 'max 36.75' },
              { label: 'Identity SSO API', value: 4, meta: 'max 21.00' },
              { label: 'Internal Docs', value: 1, meta: 'max 4.20', color: '#3fb978' },
            ]}
          />
        </div>
      )}

      {state === 'skeletons' && (
        <>
          <KpiSkeleton count={4} />
          <TableSkeleton rows={4} cols={6} />
          <CardListSkeleton count={2} />
        </>
      )}

      {state === 'empty' && (
        <EmptyState
          icon={Bug}
          title="Aucune vulnérabilité affichée"
          description="Exemple d’état vide avec action de réinitialisation."
          actionLabel="Réinitialiser les filtres"
          onAction={() => setState('charts')}
        />
      )}

      {state === 'stress' && (
        <div className="ds-panel">
          <div className="ui-inline-copy">
            <span className="ds-mono-id">CVE-2026-9999999999999-EXTENDED-STRESS-TEST</span>
            <CopyButton value="CVE-2026-9999999999999-EXTENDED-STRESS-TEST" />
          </div>
          <p className="ds-rec-text" style={{ marginTop: 12, overflowWrap: 'anywhere' }}>
            {'https://git.internal.example.com/' + 'very-long-segment/'.repeat(12) + 'repo.git'}
          </p>
          <div className="spa-alert spa-alert-error" role="alert" style={{ marginTop: 12 }}>
            Erreur simulée 500 : Impossible de contacter le moteur de scoring après 30 secondes.
          </div>
        </div>
      )}
    </div>
  );
}