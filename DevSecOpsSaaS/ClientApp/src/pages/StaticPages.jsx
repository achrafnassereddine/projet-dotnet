import { Link } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, Shield } from 'lucide-react';

export function AccessDeniedPage() {
  return (
    <div className="spa-auth-page">
      <div className="spa-auth-card">
        <div className="spa-alert spa-alert-error">
          <AlertTriangle size={18} />
          <span>Acces refuse (403) — Votre role ne permet pas d'acceder a cette page.</span>
        </div>
        <div className="spa-auth-links">
          <Link to="/">← Retour a l'accueil</Link>
          <Link to="/login">Changer de compte</Link>
        </div>
      </div>
    </div>
  );
}

export function PrivacyPage() {
  return (
    <div className="spa-auth-page">
      <div className="spa-auth-card">
        <div className="spa-auth-brand">
          <div className="spa-brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <h1>Confidentialite &amp; Securite</h1>
            <p>DevSecOpsSaaS</p>
          </div>
        </div>
        <p className="spa-muted">
          Les sessions utilisateurs utilisent des cookies HttpOnly JWT signes (HMAC-SHA256), les tokens
          Telegram sont proteges via ASP.NET Core Data Protection, et les cles API CI/CD sont hachees en SHA-256.
        </p>
        <div className="spa-auth-links">
          <Link to="/login">← Connexion</Link>
        </div>
      </div>
    </div>
  );
}

export function MigrationPlaceholder({ title, mvcSource, phase }) {
  return (
    <div className="spa-card">
      <div className="spa-placeholder-head">
        <CheckCircle2 size={18} />
        <h2>{title}</h2>
      </div>
      <p className="spa-muted">
        Route React prete ({phase}). Source MVC a migrer : <code>{mvcSource}</code>
      </p>
    </div>
  );
}