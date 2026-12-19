import { Link, useSearchParams } from 'react-router-dom';
import { Lock, LogIn, Shield } from 'lucide-react';

function sanitizeReturnUrl(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//')) return '';
  if (
    trimmed.startsWith('/auth-required') ||
    trimmed.startsWith('/login') ||
    trimmed.startsWith('/owner/login')
  ) {
    return '';
  }
  return trimmed;
}

const COPY = {
  required: {
    badge: 'Authentification requise',
    title: 'Connexion requise',
    desc: 'Vous devez vous connecter pour accéder à cette page. Identifiez-vous pour reprendre votre navigation.',
  },
  expired: {
    badge: 'Session expirée',
    title: 'Veuillez vous reconnecter',
    desc: 'Votre session n’est plus valide ou a expiré. Reconnectez-vous pour accéder de nouveau à cette ressource.',
  },
  owner: {
    badge: 'Portail SaaS Owner',
    title: 'Authentification Owner requise',
    desc: 'Cette section d’administration globale nécessite une connexion avec la clé maître SaaS Owner.',
  },
};

export default function AuthRequiredPage() {
  const [searchParams] = useSearchParams();
  const returnUrl = sanitizeReturnUrl(searchParams.get('returnUrl') || '');
  const rawReason = (searchParams.get('reason') || '').toLowerCase();
  const isOwnerTarget = rawReason === 'owner' || returnUrl.startsWith('/owner');
  const reasonKey = COPY[rawReason] ? rawReason : isOwnerTarget ? 'owner' : 'required';
  const copy = COPY[reasonKey];

  const encoded = returnUrl ? encodeURIComponent(returnUrl) : '';
  const userLoginHref = encoded ? `/login?returnUrl=${encoded}` : '/login';
  const ownerLoginHref = encoded ? `/owner/login?returnUrl=${encoded}` : '/owner/login';

  return (
    <main className="ar-page">
      <div className="ar-card" role="alert">
        <div className="ar-icon-wrap" aria-hidden="true">
          {isOwnerTarget ? <Shield size={26} /> : <Lock size={26} />}
        </div>

        <span className="ar-badge">{copy.badge}</span>
        <h1 className="ar-title">{copy.title}</h1>
        <p className="ar-desc">{copy.desc}</p>

        {returnUrl && (
          <div className="ar-path-box">
            <span>Page demandée</span>
            <code>{returnUrl}</code>
          </div>
        )}

        <div className="ar-actions">
          {isOwnerTarget ? (
            <>
              <Link to={ownerLoginHref} className="spa-btn spa-btn-primary ar-btn-full">
                <Shield size={16} aria-hidden="true" />
                <span>Se connecter (SaaS Owner)</span>
              </Link>
              <Link to={userLoginHref} className="spa-btn spa-btn-ghost ar-btn-full">
                <LogIn size={16} aria-hidden="true" />
                <span>Espace Utilisateur (Admin / Dev / SOC)</span>
              </Link>
            </>
          ) : (
            <>
              <Link to={userLoginHref} className="spa-btn spa-btn-primary ar-btn-full">
                <LogIn size={16} aria-hidden="true" />
                <span>Se connecter</span>
              </Link>
              <Link to={ownerLoginHref} className="spa-btn spa-btn-ghost ar-btn-full">
                <Shield size={16} aria-hidden="true" />
                <span>Portail SaaS Owner</span>
              </Link>
            </>
          )}
        </div>

        <p className="ar-hint">
          Une fois connecté, vous serez redirigé vers la page demandée.
        </p>
      </div>
    </main>
  );
}