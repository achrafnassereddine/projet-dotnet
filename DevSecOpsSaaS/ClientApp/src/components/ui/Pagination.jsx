import { ChevronLeft, ChevronRight } from 'lucide-react';

export function Pagination({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [10, 25, 50],
}) {
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const start = total === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const end = Math.min(total, safePage * pageSize);

  return (
    <div className="ui-pagination ui-no-print" aria-label="Pagination">
      <span className="ui-pagination-info">
        {start}–{end} sur <strong>{total}</strong>
      </span>

      <div className="ui-pagination-controls">
        {onPageSizeChange && (
          <label className="ui-pagination-size">
            <span>Par page</span>
            <select
              className="spa-input ui-page-select"
              value={pageSize}
              onChange={(e) => onPageSizeChange(Number(e.target.value))}
            >
              {pageSizeOptions.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
        )}

        <button
          type="button"
          className="spa-btn spa-btn-ghost ds-btn-sm"
          onClick={() => onPageChange(safePage - 1)}
          disabled={safePage <= 1}
          aria-label="Page précédente"
        >
          <ChevronLeft size={14} aria-hidden="true" />
        </button>

        <span className="ui-page-indicator">
          {safePage} / {totalPages}
        </span>

        <button
          type="button"
          className="spa-btn spa-btn-ghost ds-btn-sm"
          onClick={() => onPageChange(safePage + 1)}
          disabled={safePage >= totalPages}
          aria-label="Page suivante"
        >
          <ChevronRight size={14} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}