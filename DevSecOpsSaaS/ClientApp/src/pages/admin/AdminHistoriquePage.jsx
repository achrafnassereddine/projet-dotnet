import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Download, RefreshCw, Search } from 'lucide-react';
import { adminApi, formatDateTime } from '../../api/appApi';

const CATEGORIES = ['', 'AUTHENTIFICATION', 'ADMIN_SECURITE', 'PIPELINE', 'SOC', 'DEV'];

export default function AdminHistoriquePage() {
  const [categorie, setCategorie] = useState('');
  const [rechercheInput, setRechercheInput] = useState('');
  const [recherche, setRecherche] = useState('');
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const t = setTimeout(() => setRecherche(rechercheInput), 250);
    return () => clearTimeout(t);
  }, [rechercheInput]);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await adminApi.historique({ categorie, recherche });
      setItems(res.evenements || []);
    } catch (err) {
      setError(err?.message || 'Erreur chargement historique.');
    } finally {
      setLoading(false);
    }
  }, [categorie, recherche]);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="spa-stack">
      <div className="spa-toolbar">
        <div className="spa-toolbar-group">
          <select
            className="spa-input"
            aria-label="Catégorie d’audit"
            value={categorie}
            onChange={(e) => setCategorie(e.target.value)}
          >
            {CATEGORIES.map((c) => (
              <option key={c || 'all'} value={c}>{c || 'Toutes catégories'}</option>
            ))}
          </select>
          <div className="spa-search-wrap">
            <Search size={14} />
            <input
              className="spa-input"
              aria-label="Rechercher dans le journal d’audit"
              placeholder="Filtrer par acteur, cible, action…"
              value={rechercheInput}
              onChange={(e) => setRechercheInput(e.target.value)}
            />
          </div>
        </div>
        <div className="spa-toolbar-group">
          <button type="button" className="spa-btn spa-btn-ghost" onClick={load} disabled={loading}>
            <RefreshCw size={14} />
            <span>Actualiser</span>
          </button>
          <a href={adminApi.historiqueCsvUrl} className="spa-btn spa-btn-primary">
            <Download size={14} />
            <span>Exporter CSV</span>
          </a>
        </div>
      </div>

      {error && (
        <div className="spa-alert spa-alert-error">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      <section className="spa-panel">
        <div className="spa-table-wrap">
          <table className="spa-table">
            <thead>
              <tr>
                <th>Date</th>
                <th>Catégorie</th>
                <th>Action</th>
                <th>Acteur</th>
                <th>Cible</th>
                <th>Détails</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={6} className="spa-muted">Chargement…</td></tr>
              ) : items.length === 0 ? (
                <tr><td colSpan={6} className="spa-muted">Aucun événement.</td></tr>
              ) : (
                items.map((e) => (
                  <tr key={e.journalAuditId}>
                    <td className="spa-mono">{formatDateTime(e.dateAction)}</td>
                    <td><span className="spa-badge spa-badge-blue">{e.categorie}</span></td>
                    <td className="spa-mono">{e.action}</td>
                    <td>{e.acteurNom}</td>
                    <td>{e.cible}</td>
                    <td className="spa-muted">{e.details || '—'}</td>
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