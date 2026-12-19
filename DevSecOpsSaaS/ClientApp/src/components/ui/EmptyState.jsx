import { FolderOpen } from 'lucide-react';

export function EmptyState({
  icon: Icon = FolderOpen,
  title = 'Aucun résultat',
  description = 'Aucun élément ne correspond aux critères sélectionnés.',
  actionLabel,
  onAction,
}) {
  return (
    <div className="ui-empty">
      <div className="ui-empty-icon" aria-hidden="true">
        <Icon size={24} />
      </div>
      <h3 className="ui-empty-title">{title}</h3>
      <p className="ui-empty-desc">{description}</p>
      {actionLabel && onAction && (
        <button type="button" className="spa-btn spa-btn-ghost ds-btn-sm" onClick={onAction}>
          {actionLabel}
        </button>
      )}
    </div>
  );
}