import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, RefreshCw, Search } from 'lucide-react';
import { formatDateTime, ownerHistoriqueApi } from '../api/appApi';

const CATEGORIES = ['', 'AUTHENTIFICATION', 'ADMIN_SECURITE', 'PIPELINE', 'SOC', 'DEV'];

export default function OwnerHistoriquePage() {
  const [categorie, setCategorie] = useState('');
  const [recherche, setRecherche] = useState('');
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await ownerHistoriqueApi.list({ categorie, recherche });
      setItems(res.evenements || []);
    } catch (err) {
      setError(err?.message || 'Erreur lors du chargement du journal.');
    } finally {
      setLoading(false);
    }
  }, [categorie, recherche]);

  useEffect(() => { load(); }, [load]);

  return (
    <div className="spa-stack">
      <div className="spa-toolbar">
        <div className="spa-toolbar-group">
          <select className="spa-input" value={categorie} onChange={(e) => setCategorie(e.target.value)}>
            {CATEGORIES.map((c) => (
              <option key={c || 'all'} value={c}>{c || 'Toutes categories'}</option>
            ))}
          </select>
          <div className="spa-search-wrap">
            <Search size={14} />
            <input
              className="spa-input"
              placeholder="Rechercher acteur, cible, action..."
              value={recherche}
              onChange={(e) => setRecherche(e.target.value)}
            />
          </div>
        </div>
        <button type="button" className="spa-btn spa-btn-ghost" onClick={load} disabled={loading}>
          <RefreshCw size={14} /><span>Actualiser</span>
        </button>
      </div>

      {error && <div className="spa-alert spa-alert-error"><AlertTriangle size={16} /><span>{error}</span></div>}

      <div className="spa-panel">
        <div className="spa-table-wrap">
          <table className="spa-table">
            <thead>
              <tr>
                <th>Date</th>
                <th>Organisation</th>
                <th>Categorie</th>
                <th>Action</th>
                <th>Acteur</th>
                <th>Cible</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={7} className="spa-muted">Chargement...</td></tr>
              ) : items.length === 0 ? (
                <tr><td colSpan={7} className="spa-muted">Aucun evenement trouve.</td></tr>
              ) : (
                items.map((e) => (
                  <tr key={e.journalAuditId}>
                    <td className="spa-mono">{formatDateTime(e.dateAction)}</td>
                    <td>{e.organisationNom}</td>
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
      </div>
    </div>
  );
}