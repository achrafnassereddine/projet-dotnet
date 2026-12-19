import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertTriangle, ArrowRight, Key } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';

export default function OwnerLoginPage() {
  const { loginOwner } = useAuth();
  const navigate = useNavigate();

  const [masterKey, setMasterKey] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await loginOwner(masterKey);
      navigate('/owner/console', { replace: true });
    } catch (err) {
      setError(err?.message || 'Cle maitre invalide.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="spa-auth-page">
      <div className="spa-auth-card">
        <div className="spa-auth-brand">
          <div className="spa-brand-icon spa-brand-icon-amber">
            <img src="/logo-icon-128.png" alt="" className="brand-logo-img" />
          </div>
          <div>
            <h1>Portail SaaS Owner</h1>
            <p>Authentification par MasterKey (cookie HttpOnly securise)</p>
          </div>
        </div>

        {error && (
          <div className="spa-alert spa-alert-error">
            <AlertTriangle size={16} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="spa-form">
          <label className="spa-field">
            <span>Cle maitre SaaS Owner</span>
            <input
              type="password"
              className="spa-input"
              value={masterKey}
              onChange={(e) => setMasterKey(e.target.value)}
              placeholder="SaasOwner:MasterKey"
              autoComplete="current-password"
              required
            />
          </label>

          <button type="submit" className="spa-btn spa-btn-primary" disabled={submitting}>
            <Key size={15} />
            <span>{submitting ? 'Authentification...' : 'Ouvrir le portail'}</span>
            <ArrowRight size={15} />
          </button>
        </form>

        <div className="spa-auth-links">
          <Link to="/login">← Connexion utilisateur</Link>
        </div>
      </div>
    </div>
  );
}