import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Lock, Save, User } from 'lucide-react';
import { formatDateTime, profilApi } from '../api/appApi';
import { useAuth } from '../auth/AuthContext';

export default function ProfilPage() {
  const { refreshSessions } = useAuth();
  const [profil, setProfil] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const [infoForm, setInfoForm] = useState({ prenom: '', nom: '', telephone: '' });
  const [savingInfo, setSavingInfo] = useState(false);

  const [pwdForm, setPwdForm] = useState({
    motDePasseActuel: '',
    nouveauMotDePasse: '',
    confirmationNouveauMotDePasse: '',
  });
  const [savingPwd, setSavingPwd] = useState(false);

  useEffect(() => {
    let active = true;
    profilApi
      .get()
      .then((data) => {
        if (!active) return;
        setProfil(data);
        setInfoForm({
          prenom: data.prenom || '',
          nom: data.nom || '',
          telephone: data.telephone || '',
        });
      })
      .catch((err) => { if (active) setError(err?.message || 'Erreur de chargement.'); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);

  async function handleSaveInfo(e) {
    e.preventDefault();
    setError('');
    setSuccess('');
    setSavingInfo(true);
    try {
      const res = await profilApi.update(infoForm);
      setProfil(res.profil);
      setSuccess(res.message || 'Profil mis a jour.');
      await refreshSessions();
    } catch (err) {
      setError(err?.message || 'Mise a jour impossible.');
    } finally {
      setSavingInfo(false);
    }
  }

  async function handleChangePassword(e) {
    e.preventDefault();
    setError('');
    setSuccess('');
    if (pwdForm.nouveauMotDePasse.length < 10) {
      setError('Le nouveau mot de passe doit contenir au moins 10 caracteres.');
      return;
    }
    if (pwdForm.nouveauMotDePasse !== pwdForm.confirmationNouveauMotDePasse) {
      setError('Les mots de passe ne correspondent pas.');
      return;
    }
    setSavingPwd(true);
    try {
      const res = await profilApi.changePassword(pwdForm);
      setSuccess(res.message || 'Mot de passe modifie.');
      setPwdForm({ motDePasseActuel: '', nouveauMotDePasse: '', confirmationNouveauMotDePasse: '' });
    } catch (err) {
      setError(err?.message || 'Modification impossible.');
    } finally {
      setSavingPwd(false);
    }
  }

  if (loading) return <p className="spa-muted">Chargement du profil...</p>;

  return (
    <div className="spa-stack">
      {error && (
        <div className="spa-alert spa-alert-error"><AlertTriangle size={16} /><span>{error}</span></div>
      )}
      {success && (
        <div className="spa-alert spa-alert-success"><CheckCircle2 size={16} /><span>{success}</span></div>
      )}

      <div className="spa-grid-2">
        <section className="spa-panel">
          <div className="spa-panel-head">
            <h2><User size={16} /> Informations personnelles</h2>
          </div>
          {profil && (
            <div className="spa-meta-strip">
              <span><strong>Email :</strong> {profil.email}</span>
              <span><strong>Organisation :</strong> {profil.nomOrganisation}</span>
              <span><strong>Role :</strong> {profil.libelleRole}</span>
              <span><strong>Cree le :</strong> {formatDateTime(profil.dateCreation)}</span>
            </div>
          )}
          <form onSubmit={handleSaveInfo} className="spa-form">
            <label className="spa-field">
              <span>Prenom</span>
              <input className="spa-input" value={infoForm.prenom} onChange={(e) => setInfoForm({ ...infoForm, prenom: e.target.value })} required />
            </label>
            <label className="spa-field">
              <span>Nom</span>
              <input className="spa-input" value={infoForm.nom} onChange={(e) => setInfoForm({ ...infoForm, nom: e.target.value })} required />
            </label>
            <label className="spa-field">
              <span>Telephone</span>
              <input className="spa-input" value={infoForm.telephone} onChange={(e) => setInfoForm({ ...infoForm, telephone: e.target.value })} />
            </label>
            <button type="submit" className="spa-btn spa-btn-primary" disabled={savingInfo}>
              <Save size={15} />
              <span>{savingInfo ? 'Enregistrement...' : 'Enregistrer'}</span>
            </button>
          </form>
        </section>

        <section className="spa-panel">
          <div className="spa-panel-head">
            <h2><Lock size={16} /> Securite &amp; mot de passe</h2>
          </div>
          <form onSubmit={handleChangePassword} className="spa-form">
            <label className="spa-field">
              <span>Mot de passe actuel</span>
              <input type="password" className="spa-input" value={pwdForm.motDePasseActuel} onChange={(e) => setPwdForm({ ...pwdForm, motDePasseActuel: e.target.value })} required />
            </label>
            <label className="spa-field">
              <span>Nouveau mot de passe (min. 10 caracteres)</span>
              <input type="password" className="spa-input" value={pwdForm.nouveauMotDePasse} onChange={(e) => setPwdForm({ ...pwdForm, nouveauMotDePasse: e.target.value })} minLength={10} required />
            </label>
            <label className="spa-field">
              <span>Confirmer le nouveau mot de passe</span>
              <input type="password" className="spa-input" value={pwdForm.confirmationNouveauMotDePasse} onChange={(e) => setPwdForm({ ...pwdForm, confirmationNouveauMotDePasse: e.target.value })} minLength={10} required />
            </label>
            <button type="submit" className="spa-btn spa-btn-primary" disabled={savingPwd}>
              <Lock size={15} />
              <span>{savingPwd ? 'Modification...' : 'Changer le mot de passe'}</span>
            </button>
          </form>
        </section>
      </div>
    </div>
  );
}