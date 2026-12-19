import { useState } from 'react';
import { Link } from 'react-router-dom';

export function DonutChart({
  title,
  subtitle,
  segments = [],
  centerLabel = 'Total',
  emptyText = 'Aucune donnée disponible',
}) {
  const [hovered, setHovered] = useState(null);
  const total = segments.reduce((acc, s) => acc + Math.max(0, Number(s.value) || 0), 0);
  const radius = 46;
  const circumference = 2 * Math.PI * radius;

  let cumulative = 0;
  const arcs = segments
    .filter((s) => Number(s.value) > 0)
    .map((s) => {
      const value = Number(s.value);
      const length = total > 0 ? (value / total) * circumference : 0;
      const arc = { ...s, value, length, offset: cumulative };
      cumulative += length;
      return arc;
    });

  const active = hovered !== null ? arcs.find((a) => a.label === hovered) : null;
  const ariaSummary =
    total === 0
      ? emptyText
      : `${title}: ${segments.map((s) => `${s.label} ${s.value}`).join(', ')}.`;

  return (
    <figure className="ui-chart-card">
      <div className="ui-chart-head">
        <div>
          <h3 className="ui-chart-title">{title}</h3>
          {subtitle && <p className="ui-chart-sub">{subtitle}</p>}
        </div>
      </div>

      <div className="ui-donut-layout">
        <div className="ui-donut-svg-wrap" role="img" aria-label={ariaSummary}>
          <svg viewBox="0 0 120 120" className="ui-donut-svg">
            <circle
              cx="60"
              cy="60"
              r={radius}
              fill="none"
              stroke="rgba(255,255,255,0.07)"
              strokeWidth="14"
            />
            <g transform="rotate(-90 60 60)">
              {arcs.map((a) => (
                <circle
                  key={a.label}
                  cx="60"
                  cy="60"
                  r={radius}
                  fill="none"
                  stroke={a.color}
                  strokeWidth={hovered === a.label ? 16 : 14}
                  strokeDasharray={`${a.length} ${circumference}`}
                  strokeDashoffset={-a.offset}
                  strokeLinecap="butt"
                  className="ui-donut-arc"
                  onMouseEnter={() => setHovered(a.label)}
                  onMouseLeave={() => setHovered(null)}
                />
              ))}
            </g>
          </svg>
          <div className="ui-donut-center">
            <strong>{active ? active.value : total}</strong>
            <span>{active ? active.label : centerLabel}</span>
          </div>
        </div>

        <ul className="ui-chart-legend">
          {total === 0 ? (
            <li className="spa-muted">{emptyText}</li>
          ) : (
            segments.map((s) => {
              const pct = total > 0 ? Math.round(((Number(s.value) || 0) / total) * 100) : 0;
              return (
                <li
                  key={s.label}
                  className={`ui-legend-row ${hovered === s.label ? 'is-active' : ''}`}
                  onMouseEnter={() => setHovered(s.label)}
                  onMouseLeave={() => setHovered(null)}
                >
                  <span className="ui-legend-dot" style={{ background: s.color }} aria-hidden="true" />
                  <span className="ui-legend-label">{s.label}</span>
                  <span className="ui-legend-val">{s.value}</span>
                  <span className="ui-legend-pct">{pct}%</span>
                </li>
              );
            })
          )}
        </ul>
      </div>
    </figure>
  );
}

export function HorizontalBarChart({
  title,
  subtitle,
  items = [],
  valueSuffix = '',
  maxItems = 6,
  emptyText = 'Aucune donnée disponible',
}) {
  const visible = items.slice(0, maxItems);
  const maxVal = Math.max(1, ...visible.map((i) => Number(i.value) || 0));

  return (
    <figure className="ui-chart-card">
      <div className="ui-chart-head">
        <div>
          <h3 className="ui-chart-title">{title}</h3>
          {subtitle && <p className="ui-chart-sub">{subtitle}</p>}
        </div>
      </div>

      {visible.length === 0 ? (
        <div className="ui-chart-empty spa-muted">{emptyText}</div>
      ) : (
        <div className="ui-bar-list">
          {visible.map((item) => {
            const val = Number(item.value) || 0;
            const pct = Math.min(100, (val / maxVal) * 100);
            const inner = (
              <>
                <div className="ui-bar-top">
                  <span className="ui-bar-label">{item.label}</span>
                  <span className="ui-bar-val">
                    {val}
                    {valueSuffix}
                    {item.meta ? <small> · {item.meta}</small> : null}
                  </span>
                </div>
                <div className="ui-bar-track" aria-hidden="true">
                  <div
                    className="ui-bar-fill"
                    style={{
                      width: `${val > 0 ? Math.max(4, pct) : 0}%`,
                      background: item.color || 'linear-gradient(90deg, #b80510, #ff5a63)',
                    }}
                  />
                </div>
              </>
            );
            return item.to ? (
              <Link key={item.label} to={item.to} className="ui-bar-item is-link">
                {inner}
              </Link>
            ) : (
              <div key={item.label} className="ui-bar-item">
                {inner}
              </div>
            );
          })}
        </div>
      )}
    </figure>
  );
}