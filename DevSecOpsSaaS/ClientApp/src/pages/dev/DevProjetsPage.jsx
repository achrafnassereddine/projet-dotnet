import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  Download,
  ExternalLink,
  Folder,
  Globe,
  Lock,
  RefreshCw,
  Search,
} from 'lucide-react';
import { devApi, downloadCsv, formatDateFr, safeHttpUrl } from '../../api/devSoc';
import { CopyButton } from '../../components/ui/CopyButton';
import { EmptyState } from '../../components/ui/EmptyState';
import { TableSkeleton } from '../../components/ui/Skeleton';
import { useToast } from '../../components/ui/ToastContext';

function criticiteClass(libelle) {
  const s = String(libelle || '').toLowerCase();
  if (s.includes('crit')) return 'ds-badge-danger';
  if (s.includes('haut')) return 'ds-badge-high';
  if (s.includes('moy')) return 'ds-badge-warn';
  return 'ds-badge-neutral';
}

export default function DevProjetsPage() {
  const [projets, setProjets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('ouvertes');
  const toast = useToast();

  const load = useCallback(async (signal) => {
    setLoading(true);
    setError('');
    try {
      const res = await devApi.projets(signal);
      setProjets(Array.isArray(res) ? res : []);
    } catch (err) {
      if (err?.name !== 'AbortError') setError(err?.message || 'Erreur lors du chargement des projets.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    load(ac.signal);
    return () => ac.abort();
  }, [load]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? projets.filter(
          (p) =>
            String(p.nom || '').toLowerCase().includes(q) ||
            String(p.depotUrl || '').toLowerCase().includes(q) ||
            String(p.criticiteLibelle || '').toLowerCase().includes(q)
        )
      : projets;

    return [...list].sort((a, b) => {
      if (sortBy === 'ouvertes') return (b.nbOuvertes || 0) - (a.nbOuvertes || 0);
      if (sortBy === 'enCours') return (b.nbEnCours || 0) - (a.nbEnCours || 0);
      if (sortBy === 'analyse') return new Date(b.derniereAnalyseDate || 0) - new Date(a.derniereAnalyseDate || 0);
      return String(a.nom || '').localeCompare(String(b.nom || ''), 'fr');
    });
  }, [projets, search, sortBy]);

  function exportCsv() {
    downloadCsv(
      'dev-projets.csv',
      ['Projet', 'Dépôt', 'Criticité', 'Exposition', 'Ouvertes', 'En cours', 'Dernière analyse'],
      filtered.map((p) => [
        p.nom,
        p.depotUrl,
        p.criticiteLibelle,
        p.exposeInternet ? 'Exposé Internet' : 'Interne',
        p.nbOuvertes,
        p.nbEnCours,
        formatDateFr(p.derniereAnalyseDate),
      ])
    );
    toast.success(`${filtered.length} projet(s) exporté(s) en CSV.`);
  }

  return (
    <div className="ds-page">
      <div className="ds-header-row">
        <div>
          <h2 className="ds-section-title">Mes Projets ({filtered.length})</h2>
          <p className="spa-muted">Dépôts surveillés, exposition réseau et backlog de vulnérabilités.</p>
        </div>
        <div className="ds-actions-row ui-no-print">
          <button
            type="button"
            className="spa-btn spa-btn-ghost ds-btn-sm"
            onClick={exportCsv}
            disabled={filtered.length === 0}
          >
            <Download size={14} aria-hidden="true" />
            <span>CSV</span>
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

      <div className="ds-filter-bar ui-no-print">
        <div className="ui-search-wrap">
          <Search size={14} aria-hidden="true" />
          <input
            type="search"
            className="spa-input ui-search-input"
            placeholder="Rechercher un projet, dépôt ou criticité..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Rechercher un projet"
          />
        </div>
        <select
          className="spa-input ds-select"
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value)}
          aria-label="Trier les projets"
        >
          <option value="ouvertes">Tri : Plus d’ouvertes</option>
          <option value="enCours">Tri : Plus en cours</option>
          <option value="analyse">Tri : Analyse récente</option>
          <option value="nom">Tri : Nom (A–Z)</option>
        </select>
      </div>

      {error && (
        <div className="spa-alert spa-alert-error" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {loading && projets.length === 0 ? (
        <TableSkeleton rows={5} cols={7} />
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={Folder}
          title={projets.length === 0 ? 'Aucun projet affecté' : 'Aucun projet trouvé'}
          description={
            projets.length === 0
              ? 'Votre organisation n’a pas encore de dépôt enregistré.'
              : 'Modifiez votre recherche pour afficher vos projets.'
          }
          actionLabel={search ? 'Réinitialiser la recherche' : undefined}
          onAction={search ? () => setSearch('') : undefined}
        />
      ) : (
        <div className="ds-table-wrap">
          <table className="ds-table">
            <thead>
              <tr>
                <th>Projet</th>
                <th>Criticité</th>
                <th>Exposition</th>
                <th>Ouvertes</th>
                <th>En cours</th>
                <th>Dernière analyse</th>
                <th className="ds-col-right ui-no-print">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((p) => {
                const url = safeHttpUrl(p.depotUrl);
                return (
                  <tr key={p.projetId}>
                    <td>
                      <div className="ds-cell-title">
                        <Folder size={15} className="ds-muted-icon" aria-hidden="true" />
                        <strong>{p.nom}</strong>
                      </div>
                      <div className="ui-inline-copy">
                        {url ? (
                          <a href={url} target="_blank" rel="noreferrer" className="ds-sub-link">
                            <span>{url}</span>
                            <ExternalLink size={11} aria-hidden="true" />
                          </a>
                        ) : (
                          <span className="ds-cell-sub">{p.depotUrl || '—'}</span>
                        )}
                        {p.depotUrl && <CopyButton value={p.depotUrl} label={`Copier l'URL de ${p.nom}`} />}
                      </div>
                    </td>
                    <td>
                      <span className={`ds-badge ${criticiteClass(p.criticiteLibelle)}`}>
                        {p.criticiteLibelle}
                      </span>
                    </td>
                    <td>
                      <span className={`ds-badge ${p.exposeInternet ? 'ds-badge-danger' : 'ds-badge-neutral'}`}>
                        {p.exposeInternet ? <Globe size={11} aria-hidden="true" /> : <Lock size={11} aria-hidden="true" />}
                        <span>{p.exposeInternet ? 'Exposé Internet' : 'Interne'}</span>
                      </span>
                    </td>
                    <td>
                      <span className={p.nbOuvertes > 0 ? 'ds-count-danger' : 'ds-count-muted'}>
                        {p.nbOuvertes}
                      </span>
                    </td>
                    <td>
                      <span className={p.nbEnCours > 0 ? 'ds-count-warn' : 'ds-count-muted'}>
                        {p.nbEnCours}
                      </span>
                    </td>
                    <td className="ds-nowrap">{formatDateFr(p.derniereAnalyseDate)}</td>
                    <td className="ds-col-right ds-nowrap ui-no-print">
                      <Link
                        to={`/dev/vulnerabilites?projetId=${p.projetId}`}
                        className="spa-btn spa-btn-ghost ds-btn-sm ds-link-btn"
                      >
                        <span>Vulnérabilités</span>
                        <ArrowRight size={13} aria-hidden="true" />
                      </Link>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}