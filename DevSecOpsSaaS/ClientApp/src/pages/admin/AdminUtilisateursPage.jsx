import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Check, CheckCircle2, Copy, Search, UserCheck, UserPlus, UserX } from 'lucide-react';
import { adminApi, formatDateTime } from '../../api/appApi';

export default function AdminUtilisateursPage() {
  const [currentUserId, setCurrentUserId] = useState(null);
  const [utilisateurs, setUtilisateurs] = useState([]);
  const [invitations, setInvitations] = useState([]);
  const [roles, setRoles] = useState([]);
  const [email, setEmail] = useState('');
  const [roleId, setRoleId] = useState('');
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [inviting, setInviting] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [copiedId, setCopiedId] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await adminApi.utilisateurs();
      setCurrentUserId(res.currentUtilisateurId ?? null);
      setUtilisateurs(res.utilisateurs || []);
      setInvitations(res.invitations || []);
      setRoles(res.roles || []);
      setRoleId((prev) => prev || (res.roles?.[0]?.id ? String(res.roles[0].id) : ''));
    } catch (err) {
      setError(err?.message || 'Erreur chargement utilisateurs.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const filteredUsers = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return utilisateurs;
    return utilisateurs.filter(
      (u) =>
        u.nomComplet?.toLowerCase().includes(q) ||
        u.email?.toLowerCase().includes(q) ||
        u.roleLibelle?.toLowerCase().includes(q)
    );
  }, [utilisateurs, filter]);

  async function handleInvite(e) {
    e.preventDefault();
    setError('');
    setSuccess('');
    setInviting(true);
    try {
      const res = await adminApi.inviteUtilisateur({ email, roleId: Number(roleId) });
      const link = `${window.location.origin}/invitation?jeton=${encodeURIComponent(res.jeton)}`;
      setSuccess(`${res.message} Lien : ${link}`);
      setEmail('');
      await load();
    } catch (err) {
      setError(err?.message || 'Impossible d’envoyer l’invitation.');
    } finally {
      setInviting(false);
    }
  }

  async function handleToggle(u) {
    setError('');
    setSuccess('');
    try {
      const res = await adminApi.toggleUtilisateur(u.utilisateurId);
      setSuccess(res.message || 'Statut mis à jour.');
      await load();
    } catch (err) {
      setError(err?.message || 'Action impossible.');
    }
  }

  async function copyInviteLink(inv) {
    const link = `${window.location.origin}/invitation?jeton=${encodeURIComponent(inv.jeton)}`;
    await navigator.clipboard.writeText(link);
    setCopiedId(inv.invitationId);
    setTimeout(() => setCopiedId(null), 1800);
  }

  return (
    <div className="spa-stack">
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

      <section className="spa-panel">
        <div className="spa-panel-head">
          <h2><UserPlus size={16} /> Inviter un collaborateur</h2>
        </div>
        <form onSubmit={handleInvite} className="spa-inline-form">
          <input
            type="email"
            className="spa-input"
            aria-label="Email du collaborateur"
            placeholder="collaborateur@organisation.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />
          <select
            className="spa-input"
            aria-label="Rôle"
            value={roleId}
            onChange={(e) => setRoleId(e.target.value)}
            required
          >
            {roles.map((r) => (
              <option key={r.id} value={r.id}>{r.libelle}</option>
            ))}
          </select>
          <button type="submit" className="spa-btn spa-btn-primary" disabled={inviting || !roleId}>
            <UserPlus size={15} />
            <span>{inviting ? 'Création…' : 'Créer invitation'}</span>
          </button>
        </form>
      </section>

      <section className="spa-panel">
        <div className="spa-panel-head">
          <h2>Membres ({filteredUsers.length})</h2>
          <div className="spa-search-wrap">
            <Search size={14} />
            <input
              className="spa-input"
              aria-label="Filtrer les membres"
              placeholder="Filtrer par nom, email ou rôle…"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          </div>
        </div>
        <div className="spa-table-wrap">
          <table className="spa-table">
            <thead>
              <tr>
                <th>Nom</th>
                <th>Email</th>
                <th>Rôle</th>
                <th>Statut</th>
                <th>Créé le</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={6} className="spa-muted">Chargement…</td></tr>
              ) : filteredUsers.length === 0 ? (
                <tr><td colSpan={6} className="spa-muted">Aucun membre correspondant.</td></tr>
              ) : (
                filteredUsers.map((u) => {
                  const isSelf = currentUserId === u.utilisateurId;
                  return (
                    <tr key={u.utilisateurId}>
                      <td><strong>{u.nomComplet}</strong></td>
                      <td className="spa-mono">{u.email}</td>
                      <td><span className="spa-badge spa-badge-blue">{u.roleLibelle}</span></td>
                      <td>
                        {u.estActif ? (
                          <span className="spa-badge spa-badge-green">Actif</span>
                        ) : (
                          <span className="spa-badge spa-badge-red">Inactif</span>
                        )}
                      </td>
                      <td className="spa-mono">{formatDateTime(u.dateCreation)}</td>
                      <td>
                        <button
                          type="button"
                          className={`spa-btn spa-btn-sm ${u.estActif ? 'spa-btn-danger' : 'spa-btn-ghost'}`}
                          disabled={isSelf && u.estActif}
                          onClick={() => handleToggle(u)}
                        >
                          {u.estActif ? <UserX size={13} /> : <UserCheck size={13} />}
                          <span>{u.estActif ? 'Désactiver' : 'Réactiver'}</span>
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="spa-panel">
        <div className="spa-panel-head">
          <h2>Invitations ({invitations.length})</h2>
        </div>
        <div className="spa-table-wrap">
          <table className="spa-table">
            <thead>
              <tr>
                <th>Email</th>
                <th>Rôle</th>
                <th>Expiration</th>
                <th>Statut</th>
                <th>Lien</th>
              </tr>
            </thead>
            <tbody>
              {invitations.length === 0 ? (
                <tr><td colSpan={5} className="spa-muted">Aucune invitation.</td></tr>
              ) : (
                invitations.map((inv) => {
                  const expired = new Date(inv.dateExpiration) < new Date();
                  return (
                    <tr key={inv.invitationId}>
                      <td className="spa-mono">{inv.email}</td>
                      <td>{inv.roleLibelle}</td>
                      <td className="spa-mono">{formatDateTime(inv.dateExpiration)}</td>
                      <td>
                        {inv.estUtilisee ? (
                          <span className="spa-badge spa-badge-green">Utilisée</span>
                        ) : expired ? (
                          <span className="spa-badge spa-badge-red">Expirée</span>
                        ) : (
                          <span className="spa-badge spa-badge-amber">En attente</span>
                        )}
                      </td>
                      <td>
                        {!inv.estUtilisee && !expired && (
                          <button type="button" className="spa-btn spa-btn-ghost spa-btn-sm" onClick={() => copyInviteLink(inv)}>
                            {copiedId === inv.invitationId ? <Check size={13} /> : <Copy size={13} />}
                            <span>{copiedId === inv.invitationId ? 'Copié' : 'Copier lien'}</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}