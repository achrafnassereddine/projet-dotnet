import { useEffect, useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  Bell,
  Bug,
  Building,
  Command,
  Folder,
  History,
  Key,
  LayoutDashboard,
  LogOut,
  Menu,
  Search,
  Settings,
  Terminal,
  User,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { useFocusTrap } from '../components/ui/useFocusTrap';

const MENUS = {
  Owner: [
    { to: '/owner/console', label: 'Console & Alertes', icon: Terminal },
    { to: '/owner/historique', label: 'Historique Global', icon: History },
  ],
  Admin: [
    { to: '/admin/dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/admin/projets', label: 'Projets', icon: Folder },
    { to: '/admin/cles-api', label: 'Clés API CI/CD', icon: Key },
    { to: '/admin/utilisateurs', label: 'Utilisateurs', icon: Users },
    { to: '/admin/parametres', label: 'Scoring & Alertes', icon: Settings },
    { to: '/admin/historique', label: 'Historique Audit', icon: History },
    { to: '/profil', label: 'Mon Profil', icon: User },
  ],
  Developpeur: [
    { to: '/dev/dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/dev/projets', label: 'Mes Projets', icon: Folder },
    { to: '/dev/vulnerabilites', label: 'Vulnérabilités', icon: Bug },
    { to: '/profil', label: 'Mon Profil', icon: User },
  ],
  AnalysteSOC: [
    { to: '/soc/dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/soc/alertes', label: 'Alertes SOC', icon: Bell },
    { to: '/profil', label: 'Mon Profil', icon: User },
  ],
};

export default function SpaLayout({ mode = 'user', title, fullBleed = false, children }) {
  const { user, logoutUser, logoutOwner } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);

  const drawerTrapRef = useFocusTrap(mobileOpen, () => setMobileOpen(false));

  const roleKey = mode === 'owner' ? 'Owner' : user?.role || 'Admin';
  const items = MENUS[roleKey] || [];
  const orgSub = mode === 'owner' ? 'SaaS Owner Portal' : user?.organisationNom || 'Workspace';

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname, location.search]);

  async function handleLogout() {
    setMobileOpen(false);
    if (mode === 'owner') {
      await logoutOwner();
      navigate('/owner/login');
    } else {
      await logoutUser();
      navigate('/login');
    }
  }

  function openPalette() {
    setMobileOpen(false);
    window.dispatchEvent(new Event('devsec:open-palette'));
  }

  return (
    <div className="spa-shell">
      <a href="#spa-main-content" className="spa-skip-link ui-no-print">
        Aller au contenu principal
      </a>

      {/* Mobile pinned header (<= 820px) */}
      <div className="spa-mobile-bar ui-no-print">
        <button
          type="button"
          className="ds-icon-btn spa-mobile-menu-btn"
          aria-label="Ouvrir le menu de navigation"
          aria-expanded={mobileOpen}
          aria-controls="spa-sidebar-nav"
          onClick={() => setMobileOpen(true)}
        >
          <Menu size={19} aria-hidden="true" />
        </button>

        <div className="spa-mobile-brand">
          <img src="/logo-icon-128.png" alt="" aria-hidden="true" className="brand-logo-img brand-logo-mobile" />
          <span>{title || orgSub}</span>
        </div>

        <button
          type="button"
          className="ds-icon-btn"
          aria-label="Ouvrir la palette de commandes"
          onClick={openPalette}
        >
          <Search size={17} aria-hidden="true" />
        </button>
      </div>

      {/* Backdrop for mobile drawer */}
      {mobileOpen && (
        <div
          className="spa-drawer-backdrop ui-no-print"
          aria-hidden="true"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <aside
        id="spa-sidebar-nav"
        ref={drawerTrapRef}
        className={`spa-sidebar ui-no-print ${mobileOpen ? 'is-mobile-open' : ''}`}
        aria-label="Barre latérale"
      >
        <div className="spa-brand-row">
          <div className="spa-brand">
            <div className="spa-brand-icon" aria-hidden="true">
              <img src="/logo-icon-128.png" alt="" className="brand-logo-img" />
            </div>
            <div>
              <div className="spa-brand-title">DevSecOpsSaaS</div>
              <div className="spa-brand-sub">{orgSub}</div>
            </div>
          </div>

          <button
            type="button"
            className="ds-icon-btn spa-drawer-close"
            aria-label="Fermer le menu"
            onClick={() => setMobileOpen(false)}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        <button
          type="button"
          className="spa-cmd-trigger"
          onClick={openPalette}
          aria-label="Ouvrir la recherche rapide (Ctrl+K)"
        >
          <span className="spa-cmd-trigger-left">
            <Search size={14} aria-hidden="true" />
            <span>Rechercher…</span>
          </span>
          <kbd className="spa-cmd-kbd">
            <Command size={11} aria-hidden="true" />K
          </kbd>
        </button>

        <nav className="spa-nav" aria-label="Navigation principale">
          {items.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                className={({ isActive }) =>
                  isActive ? 'spa-nav-link spa-nav-link-active' : 'spa-nav-link'
                }
              >
                <Icon size={16} aria-hidden="true" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="spa-sidebar-footer">
          {mode === 'owner' ? (
            <div className="spa-user-chip">
              <Building size={15} aria-hidden="true" />
              <span>SaaS Owner</span>
            </div>
          ) : user ? (
            <div className="spa-user-chip">
              <User size={15} aria-hidden="true" />
              <div className="spa-user-meta">
                <strong>
                  {user.prenom} {user.nom}
                </strong>
                <span>{user.roleLibelle || user.role}</span>
              </div>
            </div>
          ) : null}

          <button type="button" className="spa-btn spa-btn-ghost spa-logout-btn" onClick={handleLogout}>
            <LogOut size={15} aria-hidden="true" />
            <span>Déconnexion</span>
          </button>
        </div>
      </aside>

      <div className="spa-main">
        {!fullBleed && title && (
          <header className="spa-topbar ui-no-print">
            <h1>{title}</h1>
            <span className="spa-role-pill">{mode === 'owner' ? 'Owner' : user?.role}</span>
          </header>
        )}
        <main
          id="spa-main-content"
          tabIndex={-1}
          className={fullBleed ? 'spa-content spa-content-bleed' : 'spa-content'}
        >
          {children}
        </main>
      </div>
    </div>
  );
}