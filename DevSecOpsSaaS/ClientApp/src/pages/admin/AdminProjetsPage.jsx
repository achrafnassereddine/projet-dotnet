import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, Edit3, Globe, Plus, Save, Search, X } from 'lucide-react';
import { adminApi } from '../../api/appApi';

const EMPTY_FORM = {
  projetId: null,
  nom: '',
  depotUrl: '',
  criticiteId: '',
  exposeInternet: false,
  developpeursSelectionnesIds: [],
};

export default function AdminProjetsPage() {
  const [projets, setProjets] = useState([]);
  const [criticites, setCriticites] = useState([]);
  const [developpeurs, setDeveloppeurs] = useState([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const [editing, setEditing] = useState(false);
  const [form, setForm] = useState(EMPTY_FORM);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await adminApi.projets();
      setProjets(res.projets || []);
      setCriticites(res.criticites || []);
      setDeveloppeurs(res.developpeurs || []);
    } catch (err) {
      setError(err?.message || 'Erreur chargement projets.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const filteredProjets = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return projets;
    return projets.filter(
      (p) =>
        p.nom?.toLowerCase().includes(q) ||
        p.depotUrl?.toLowerCase().includes(q) ||
        p.criticiteLibelle?.toLowerCase().includes(q)
    );
  }, [projets, search]);

  function openCreate() {
    setSuccess('');
    setError('');
    setForm({
      ...EMPTY_FORM,
      criticiteId: criticites[0]?.id ? String(criticites[0].id) : '',
    });
    setEditing(true);
  }

  function openEdit(p) {
    setSuccess('');
    setError('');
    setForm({
      projetId: p.projetId,
      nom: p.nom,
      depotUrl: p.depotUrl,
      criticiteId: String(p.criticiteId),
      exposeInternet: Boolean(p.exposeInternet),
      developpeursSelectionnesIds: p.developpeursSelectionnesIds || [],
    });
    setEditing(true);
  }

  function toggleDev(id) {
    setForm((prev) => {
      const exists = prev.developpeursSelectionnesIds.includes(id);
      return {
        ...prev,
        developpeursSelectionnesIds: exists
          ? prev.developpeursSelectionnesIds.filter((x) => x !== id)
          : [...prev.developpeursSelectionnesIds, id],
      };
    });
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setSuccess('');
    setSaving(true);
    try {
      const payload = {
        nom: form.nom,
        depotUrl: form.depotUrl,
        criticiteId: Number(form.criticiteId),
        exposeInternet: form.exposeInternet,
        developpeursSelectionnesIds: form.developpeursSelectionnesIds,
      };
      const res = form.projetId
        ? await adminApi.updateProjet(form.projetId, payload)
        : await adminApi.createProjet(payload);
      setSuccess(res.message || 'Projet enregistré.');
      setEditing(false);
      await load();
    } catch (err) {
      setError(err?.message || 'Enregistrement impossible.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="spa-stack">
      <div className="spa-toolbar">
        <div className="spa-toolbar-group">
          <div className="spa-search-wrap">
            <Search size={14} />
            <input
              className="spa-input"
              aria-label="Filtrer les projets"
              placeholder="Rechercher un projet ou dépôt…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <span className="spa-muted">{filteredProjets.length} / {projets.length} projet(s)</span>
        </div>
        <button type="button" className="spa-btn spa-btn-primary" onClick={openCreate}>
          <Plus size={15} />
          <span>Nouveau projet</span>
        </button>
      </div>

      {error && (
        <div className="spa-alert spa-alert-error">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}
      {success && (
        <div className="spa-alert spa-alert-success">
          <CheckCircle2 size={16} />
          <span>{success}</span>
        </div>
      )}

      {editing && (
        <section className="spa-panel">
          <div className="spa-panel-head">
            <h2>{form.projetId ? `Modifier le projet #${form.projetId}` : 'Créer un projet'}</h2>
            <button type="button" className="spa-btn spa-btn-ghost" onClick={() => setEditing(false)}>
              <X size={14} />
              <span>Fermer</span>
            </button>
          </div>
          <form onSubmit={handleSubmit} className="spa-form">
            <div className="spa-grid-2">
              <label className="spa-field">
                <span>Nom du projet</span>
                <input
                  className="spa-input"
                  value={form.nom}
                  onChange={(e) => setForm({ ...form, nom: e.target.value })}
                  required
                />
              </label>
              <label className="spa-field">
                <span>Criticité métier</span>
                <select
                  className="spa-input"
                  value={form.criticiteId}
                  onChange={(e) => setForm({ ...form, criticiteId: e.target.value })}
                  required
                >
                  <option value="">-- Sélectionner --</option>
                  {criticites.map((c) => (
                    <option key={c.id} value={c.id}>{c.libelle}</option>
                  ))}
                </select>
              </label>
            </div>

            <label className="spa-field">
              <span>URL du dépôt Git</span>
              <input
                type="url"
                className="spa-input"
                placeholder="https://github.com/org/repo"
                value={form.depotUrl}
                onChange={(e) => setForm({ ...form, depotUrl: e.target.value })}
                required
              />
            </label>

            <label className="spa-checkbox">
              <input
                type="checkbox"
                checked={form.exposeInternet}
                onChange={(e) => setForm({ ...form, exposeInternet: e.target.checked })}
              />
              <span>Application exposée sur Internet (multiplicateur de risque)</span>
            </label>

            <div className="spa-field">
              <span>Développeurs affectés</span>
              {developpeurs.length === 0 ? (
                <span className="spa-muted">Aucun développeur actif disponible dans l’organisation.</span>
              ) : (
                <div className="spa-check-grid">
                  {developpeurs.map((d) => (
                    <label key={d.id} className="spa-checkbox">
                      <input
                        type="checkbox"
                        checked={form.developpeursSelectionnesIds.includes(d.id)}
                        onChange={() => toggleDev(d.id)}
                      />
                      <span>{d.label}</span>
                    </label>
                  ))}
                </div>
              )}
            </div>

            <div>
              <button type="submit" className="spa-btn spa-btn-primary" disabled={saving}>
                <Save size={15} />
                <span>{saving ? 'Enregistrement…' : 'Enregistrer le projet'}</span>
              </button>
            </div>
          </form>
        </section>
      )}

      <section className="spa-panel">
        <div className="spa-table-wrap">
          <table className="spa-table">
            <thead>
              <tr>
                <th>Nom</th>
                <th>Dépôt</th>
                <th>Criticité</th>
                <th>Exposition</th>
                <th>Devs</th>
                <th>Vulns ouvertes</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={7} className="spa-muted">Chargement…</td></tr>
              ) : filteredProjets.length === 0 ? (
                <tr><td colSpan={7} className="spa-muted">Aucun projet correspondant.</td></tr>
              ) : (
                filteredProjets.map((p) => (
                  <tr key={p.projetId}>
                    <td><strong>{p.nom}</strong></td>
                    <td className="spa-mono">{p.depotUrl}</td>
                    <td><span className="spa-badge spa-badge-amber">{p.criticiteLibelle}</span></td>
                    <td>
                      {p.exposeInternet ? (
                        <span className="spa-badge spa-badge-red"><Globe size={12} /> Internet</span>
                      ) : (
                        <span className="spa-badge spa-badge-slate">Interne</span>
                      )}
                    </td>
                    <td className="spa-mono">{p.nbDeveloppeurs}</td>
                    <td className="spa-mono">{p.nbVulnerabilitesOuvertes}</td>
                    <td>
                      <button type="button" className="spa-btn spa-btn-ghost spa-btn-sm" onClick={() => openEdit(p)}>
                        <Edit3 size={13} />
                        <span>Modifier</span>
                      </button>
                    </td>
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