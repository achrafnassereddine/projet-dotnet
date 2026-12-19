import { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { AlertTriangle, ArrowRight, Lock } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { roleHomePath } from '../api/session';

export default function LoginPage() {
  const { loginUser } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const [email, setEmail] = useState('');
  const [motDePasse, setMotDePasse] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const user = await loginUser(email, motDePasse);
      const returnUrl = searchParams.get('returnUrl');
      if (returnUrl && returnUrl.startsWith('/') && !returnUrl.startsWith('//')) {
        navigate(returnUrl, { replace: true });
      } else {
        navigate(roleHomePath(user.role), { replace: true });
      }
    } catch (err) {
      setError(err?.message || 'Connexion impossible.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="spa-auth-page">
      <div className="spa-auth-card">
        <div className="spa-auth-brand">
          <div className="spa-brand-icon">
            <img src="/logo-icon-128.png" alt="" className="brand-logo-img" />
          </div>
          <div>
            <h1>DevSecOpsSaaS</h1>
            <p>Connexion espace organisation (Admin, Dev, SOC)</p>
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
            <span>Adresse email</span>
            <input
              type="email"
              className="spa-input"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@organisation.com"
              autoComplete="username"
              required
            />
          </label>

          <label className="spa-field">
            <span>Mot de passe</span>
            <input
              type="password"
              className="spa-input"
              value={motDePasse}
              onChange={(e) => setMotDePasse(e.target.value)}
              placeholder="••••••••"
              autoComplete="current-password"
              required
            />
          </label>

          <button type="submit" className="spa-btn spa-btn-primary" disabled={submitting}>
            <Lock size={15} />
            <span>{submitting ? 'Verification...' : 'Se connecter'}</span>
            <ArrowRight size={15} />
          </button>
        </form>

        <div className="spa-auth-links">
          <Link to="/owner/login">Portail SaaS Owner →</Link>
          <Link to="/privacy">Confidentialite</Link>
        </div>
      </div>
    </div>
  );
}