import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, Shield, UserCheck } from 'lucide-react';
import { invitationApi } from '../api/appApi';
import { roleHomePath } from '../api/session';
import { useAuth } from '../auth/AuthContext';

export default function AcceptInvitationPage() {
  const [searchParams] = useSearchParams();
  const jeton = searchParams.get('jeton') || '';
  const navigate = useNavigate();
  const { refreshSessions } = useAuth();

  const [loading, setLoading] = useState(true);
  const [invite, setInvite] = useState(null);
  const [loadError, setLoadError] = useState('');

  const [form, setForm] = useState({
    prenom: '',
    nom: '',
    telephone: '',
    motDePasse: '',
    confirmationMotDePasse: '',
  });
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState('');

  useEffect(() => {
    if (!jeton) {
      setLoadError("Jeton d'invitation manquant dans l'URL (?jeton=...).");
      setLoading(false);
      return;
    }
    let active = true;
    invitationApi
      .verify(jeton)
      .then((data) => { if (active) setInvite(data); })
      .catch((err) => { if (active) setLoadError(err?.message || 'Invitation invalide.'); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [jeton]);

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitError('');
    if (form.motDePasse.length < 10) {
      setSubmitError('Le mot de passe doit contenir au moins 10 caracteres.');
      return;
    }
    if (form.motDePasse !== form.confirmationMotDePasse) {
      setSubmitError('Les mots de passe ne correspondent pas.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await invitationApi.accept({ jeton, ...form });
      await refreshSessions();
      navigate(roleHomePath(res?.user?.role), { replace: true });
    } catch (err) {
      setSubmitError(err?.message || "Impossible d'activer le compte.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="spa-auth-page">
      <div className="spa-auth-card" style={{ maxWidth: 480 }}>
        <div className="spa-auth-brand">
          <div className="spa-brand-icon"><Shield size={20} /></div>
          <div>
            <h1>Activation du compte</h1>
            <p>Invitation DevSecOpsSaaS</p>
          </div>
        </div>

        {loading && <p className="spa-muted">Verification du lien d'invitation...</p>}

        {!loading && loadError && (
          <div className="spa-alert spa-alert-error">
            <AlertTriangle size={16} />
            <span>{loadError}</span>
          </div>
        )}

        {!loading && invite && (
          <>
            <div className="spa-alert spa-alert-info">
              <CheckCircle2 size={16} />
              <span>
                Organisation : <strong>{invite.nomOrganisation}</strong> · Role :{' '}
                <strong>{invite.libelleRole}</strong> ({invite.email})
              </span>
            </div>

            {submitError && (
              <div className="spa-alert spa-alert-error">
                <AlertTriangle size={16} />
                <span>{submitError}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="spa-form">
              <div className="spa-grid-2">
                <label className="spa-field">
                  <span>Prenom</span>
                  <input
                    className="spa-input"
                    value={form.prenom}
                    onChange={(e) => setForm({ ...form, prenom: e.target.value })}
                    required
                  />
                </label>
                <label className="spa-field">
                  <span>Nom</span>
                  <input
                    className="spa-input"
                    value={form.nom}
                    onChange={(e) => setForm({ ...form, nom: e.target.value })}
                    required
                  />
                </label>
              </div>

              <label className="spa-field">
                <span>Telephone (optionnel)</span>
                <input
                  className="spa-input"
                  value={form.telephone}
                  onChange={(e) => setForm({ ...form, telephone: e.target.value })}
                  placeholder="+212 6..."
                />
              </label>

              <label className="spa-field">
                <span>Mot de passe (minimum 10 caracteres)</span>
                <input
                  type="password"
                  className="spa-input"
                  value={form.motDePasse}
                  onChange={(e) => setForm({ ...form, motDePasse: e.target.value })}
                  minLength={10}
                  required
                />
              </label>

              <label className="spa-field">
                <span>Confirmer le mot de passe</span>
                <input
                  type="password"
                  className="spa-input"
                  value={form.confirmationMotDePasse}
                  onChange={(e) => setForm({ ...form, confirmationMotDePasse: e.target.value })}
                  minLength={10}
                  required
                />
              </label>

              <button type="submit" className="spa-btn spa-btn-primary" disabled={submitting}>
                <UserCheck size={15} />
                <span>{submitting ? 'Activation...' : 'Activer mon compte'}</span>
              </button>
            </form>
          </>
        )}

        <div className="spa-auth-links">
          <Link to="/login">← Retour a la connexion</Link>
        </div>
      </div>
    </div>
  );
}