import { useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Bell,
  Bug,
  Command,
  Copy,
  ExternalLink,
  Folder,
  History,
  KeyRound,
  LayoutDashboard,
  Lock,
  Printer,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  User,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { roleHomePath } from '../../api/session';
import { useToast } from './ToastContext';
import { useFocusTrap } from './useFocusTrap';

export function CommandPalette() {
  const { user, ownerAuthenticated } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const toast = useToast();

  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef(null);
  const trapRef = useFocusTrap(open, () => setOpen(false));

  useEffect(() => {
    function onGlobalKey(e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setOpen((prev) => {
          if (!prev) {
            setQuery('');
            setActiveIdx(0);
          }
          return !prev;
        });
      }
    }
    function onCustomOpen() {
      setQuery('');
      setActiveIdx(0);
      setOpen(true);
    }
    window.addEventListener('keydown', onGlobalKey);
    window.addEventListener('devsec:open-palette', onCustomOpen);
    return () => {
      window.removeEventListener('keydown', onGlobalKey);
      window.removeEventListener('devsec:open-palette', onCustomOpen);
    };
  }, []);

  useEffect(() => {
    if (open) {
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  const commands = useMemo(() => {
    const list = [
      { id: 'home', label: 'Page d’accueil', group: 'Général', icon: Shield, to: '/' },
    ];

    if (ownerAuthenticated) {
      list.push(
        { id: 'ow-console', label: 'Console SaaS Owner', group: 'SaaS Owner', icon: Shield, to: '/owner/console' },
        { id: 'ow-hist', label: 'Historique global Owner', group: 'SaaS Owner', icon: History, to: '/owner/historique' }
      );
    }

    if (user?.role === 'Admin') {
      list.push(
        { id: 'ad-dash', label: 'Admin — Dashboard', group: 'Admin', icon: LayoutDashboard, to: '/admin/dashboard' },
        { id: 'ad-proj', label: 'Admin — Projets', group: 'Admin', icon: Folder, to: '/admin/projets' },
        { id: 'ad-keys', label: 'Admin — Clés API CI/CD', group: 'Admin', icon: KeyRound, to: '/admin/cles-api' },
        { id: 'ad-users', label: 'Admin — Utilisateurs', group: 'Admin', icon: Users, to: '/admin/utilisateurs' },
        { id: 'ad-set', label: 'Admin — Scoring & Telegram', group: 'Admin', icon: Settings, to: '/admin/parametres' },
        { id: 'ad-hist', label: 'Admin — Historique Audit', group: 'Admin', icon: History, to: '/admin/historique' }
      );
    }

    if (user?.role === 'Developpeur') {
      list.push(
        { id: 'dv-dash', label: 'Dev — Dashboard', group: 'Développeur', icon: LayoutDashboard, to: '/dev/dashboard' },
        { id: 'dv-proj', label: 'Dev — Mes Projets', group: 'Développeur', icon: Folder, to: '/dev/projets' },
        { id: 'dv-vuln', label: 'Dev — Vulnérabilités', group: 'Développeur', icon: Bug, to: '/dev/vulnerabilites' },
        { id: 'dv-open', label: 'Dev — Vulnérabilités ouvertes', group: 'Développeur', icon: Bug, to: '/dev/vulnerabilites?statutCode=Ouverte' }
      );
    }

    if (user?.role === 'AnalysteSOC') {
      list.push(
        { id: 'sc-dash', label: 'SOC — Dashboard', group: 'SOC', icon: LayoutDashboard, to: '/soc/dashboard' },
        { id: 'sc-al', label: 'SOC — Toutes les alertes', group: 'SOC', icon: Bell, to: '/soc/alertes' },
        { id: 'sc-new', label: 'SOC — Nouvelles alertes', group: 'SOC', icon: ShieldAlert, to: '/soc/alertes?statutCode=Nouvelle' }
      );
    }

    if (user) {
      list.push(
        { id: 'profile', label: 'Mon Profil', group: 'Compte', icon: User, to: '/profil' },
        { id: 'space', label: 'Aller à mon tableau de bord', group: 'Compte', icon: LayoutDashboard, to: roleHomePath(user.role) }
      );
    } else if (!ownerAuthenticated) {
      list.push(
        { id: 'login', label: 'Se connecter (Admin / Dev / SOC)', group: 'Accès', icon: Lock, to: '/login' },
        { id: 'ow-login', label: 'Portail SaaS Owner', group: 'Accès', icon: Shield, to: '/owner/login' }
      );
    }

    list.push(
      {
        id: 'act-print',
        label: 'Imprimer / Exporter en PDF',
        group: 'Actions',
        icon: Printer,
        action: () => window.print(),
      },
      {
        id: 'act-copy-url',
        label: 'Copier l’URL actuelle',
        group: 'Actions',
        icon: Copy,
        action: async () => {
          await navigator.clipboard?.writeText(window.location.href);
          toast.success('URL copiée dans le presse-papiers.', 2200);
        },
      },
      {
        id: 'act-swagger',
        label: 'Ouvrir Swagger API (/swagger)',
        group: 'Actions',
        icon: ExternalLink,
        action: () => window.open('/swagger', '_blank', 'noopener,noreferrer'),
      }
    );

    if (import.meta.env.DEV) {
      list.push({ id: 'ui-lab', label: 'UI Lab (états & stress-test)', group: 'Dev', icon: Command, to: '/ui-lab' });
    }

    return list;
  }, [user, ownerAuthenticated, toast]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(
      (c) => c.label.toLowerCase().includes(q) || c.group.toLowerCase().includes(q)
    );
  }, [commands, query]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  function execute(cmd) {
    setOpen(false);
    if (cmd.to) {
      if (cmd.to !== location.pathname + location.search) navigate(cmd.to);
    } else if (cmd.action) {
      cmd.action();
    }
  }

  function handleInputKey(e) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIdx((i) => (filtered.length === 0 ? 0 : (i + 1) % filtered.length));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIdx((i) => (filtered.length === 0 ? 0 : (i - 1 + filtered.length) % filtered.length));
    } else if (e.key === 'Enter' && filtered[activeIdx]) {
      e.preventDefault();
      execute(filtered[activeIdx]);
    }
  }

  if (!open) return null;

  return (
    <div
      className="ui-cmd-backdrop ui-no-print"
      role="dialog"
      aria-modal="true"
      aria-label="Palette de commandes"
      onClick={(e) => {
        if (e.target === e.currentTarget) setOpen(false);
      }}
    >
      <div className="ui-cmd-modal" ref={trapRef}>
        <div className="ui-cmd-input-row">
          <Search size={16} aria-hidden="true" className="ui-cmd-search-icon" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleInputKey}
            placeholder="Aller vers une page ou lancer une action..."
            className="ui-cmd-input"
            aria-label="Rechercher une commande"
          />
          <button
            type="button"
            className="ds-icon-btn"
            onClick={() => setOpen(false)}
            aria-label="Fermer la palette"
          >
            <X size={16} />
          </button>
        </div>

        <div className="ui-cmd-list" role="listbox">
          {filtered.length === 0 ? (
            <div className="ui-cmd-empty">Aucune commande trouvée pour « {query} ».</div>
          ) : (
            filtered.map((cmd, idx) => {
              const Icon = cmd.icon;
              const isSelected = idx === activeIdx;
              return (
                <button
                  key={cmd.id}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  className={`ui-cmd-item ${isSelected ? 'is-active' : ''}`}
                  onMouseEnter={() => setActiveIdx(idx)}
                  onClick={() => execute(cmd)}
                >
                  <span className="ui-cmd-item-left">
                    <Icon size={15} aria-hidden="true" />
                    <span>{cmd.label}</span>
                  </span>
                  <span className="ui-cmd-group">{cmd.group}</span>
                </button>
              );
            })
          )}
        </div>

        <div className="ui-cmd-foot">
          <span>↑↓ Naviguer</span>
          <span>↵ Ouvrir</span>
          <span>Échap Fermer</span>
        </div>
      </div>
    </div>
  );
}