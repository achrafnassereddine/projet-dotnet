export function KpiSkeleton({ count = 4 }) {
  return (
    <div className={`ds-kpi-grid ${count === 5 ? 'ds-kpi-grid-5' : ''}`} aria-busy="true" aria-label="Chargement des indicateurs">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="ds-kpi-card ui-skel-card">
          <div className="ui-skel ui-skel-line" style={{ width: '62%' }} />
          <div className="ui-skel ui-skel-val" />
          <div className="ui-skel ui-skel-line" style={{ width: '34%' }} />
        </div>
      ))}
    </div>
  );
}

export function TableSkeleton({ rows = 6, cols = 6 }) {
  return (
    <div className="ds-table-wrap ui-skel-wrap" aria-busy="true" aria-label="Chargement du tableau">
      <div className="ui-skel-row ui-skel-head">
        {Array.from({ length: cols }).map((_, c) => (
          <div key={c} className="ui-skel ui-skel-line" />
        ))}
      </div>
      {Array.from({ length: rows }).map((_, r) => (
        <div key={r} className="ui-skel-row">
          {Array.from({ length: cols }).map((_, c) => (
            <div key={c} className="ui-skel ui-skel-line" style={{ width: c === 0 ? '85%' : '65%' }} />
          ))}
        </div>
      ))}
    </div>
  );
}

export function CardListSkeleton({ count = 3 }) {
  return (
    <div className="ds-alert-cards" aria-busy="true" aria-label="Chargement des alertes">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="ds-alert-card ui-skel-card">
          <div className="ui-skel ui-skel-line" style={{ width: '55%' }} />
          <div className="ui-skel ui-skel-line" style={{ width: '82%', height: '18px' }} />
          <div className="ui-skel ui-skel-line" style={{ width: '70%' }} />
        </div>
      ))}
    </div>
  );
}

export function ChartSkeleton() {
  return (
    <div className="ui-chart-card" aria-busy="true" aria-label="Chargement du graphique">
      <div className="ui-skel ui-skel-line" style={{ width: '48%' }} />
      <div className="ui-skel ui-skel-block" />
    </div>
  );
}