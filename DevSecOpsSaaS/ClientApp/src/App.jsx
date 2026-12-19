import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth/AuthContext';
import { roleHomePath } from './api/session';
import SpaLayout from './components/SpaLayout';
import LoginPage from './pages/LoginPage';
import OwnerLoginPage from './pages/OwnerLoginPage';
import OwnerConsole from './pages/OwnerConsole';
import OwnerHistoriquePage from './pages/OwnerHistoriquePage';
import AcceptInvitationPage from './pages/AcceptInvitationPage';
import ProfilPage from './pages/ProfilPage';
import AdminDashboardPage from './pages/admin/AdminDashboardPage';
import AdminProjetsPage from './pages/admin/AdminProjetsPage';
import AdminClesApiPage from './pages/admin/AdminClesApiPage';
import AdminUtilisateursPage from './pages/admin/AdminUtilisateursPage';
import AdminParametresPage from './pages/admin/AdminParametresPage';
import AdminHistoriquePage from './pages/admin/AdminHistoriquePage';
import DevDashboardPage from './pages/dev/DevDashboardPage';
import DevProjetsPage from './pages/dev/DevProjetsPage';
import DevVulnerabilitesPage from './pages/dev/DevVulnerabilitesPage';
import SocDashboardPage from './pages/soc/SocDashboardPage';
import SocAlertesPage from './pages/soc/SocAlertesPage';
import * as ReactUp from 'react';
import { ToastProvider } from './components/ui/ToastContext';
import { CommandPalette } from './components/ui/CommandPalette';
const DevUiLab = import.meta.env.DEV ? ReactUp.lazy(() => import('./pages/UiLabPage')) : null;
import LandingPage from './pages/LandingPage';
import AuthRequiredPage from './pages/AuthRequiredPage';
import { AccessDeniedPage, MigrationPlaceholder, PrivacyPage } from './pages/StaticPages';
import'./spa.css';

function HomeRedirect() {
  const { user, loading } = useAuth();
  if (loading) return <div className="spa-loading">Verification de la session...</div>;
  return <Navigate to={user ? roleHomePath(user.role) : '/login'} replace />;
}

function RequireUser({ allowedRoles, children }) {
  const { user, loading } = useAuth();
  const location = useLocation();
  if (loading) return <div className="spa-loading">Chargement...</div>;
  if (!user) {
    const ret = encodeURIComponent(location.pathname + location.search);
    return <Navigate to={`/auth-required?returnUrl=${ret}&reason=required`} replace />;
  }
  if (allowedRoles && !allowedRoles.includes(user.role)) {
    return <Navigate to="/access-denied" replace />;
  }
  return children;
}

function RequireOwner({ children }) {
  const { ownerAuthenticated, loading } = useAuth();
  const location = useLocation();
  if (loading) return <div className="spa-loading">Chargement...</div>;
  if (!ownerAuthenticated) {
    const ret = encodeURIComponent(location.pathname + location.search);
    return <Navigate to={`/auth-required?returnUrl=${ret}&reason=owner`} replace />;
  }
  return children;
}

function PlaceholderRoute({ mode = 'user', allowedRoles, title, mvcSource, phase }) {
  const inner = (
    <SpaLayout mode={mode} title={title}>
      <MigrationPlaceholder title={title} mvcSource={mvcSource} phase={phase} />
    </SpaLayout>
  );
  return mode === 'owner' ? (
    <RequireOwner>{inner}</RequireOwner>
  ) : (
    <RequireUser allowedRoles={allowedRoles}>{inner}</RequireUser>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <ToastProvider>
        <CommandPalette />
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/owner/login" element={<OwnerLoginPage />} />
          <Route path="/auth-required" element={<AuthRequiredPage />} />
          <Route path="/access-denied" element={<AccessDeniedPage />} />
          <Route path="/privacy" element={<PrivacyPage />} />

          {/* Public Invitation (Phase 2) */}
          <Route path="/invitation" element={<AcceptInvitationPage />} />
          <Route path="/Compte/AccepterInvitation" element={<AcceptInvitationPage />} />

          {/* SaaS Owner */}
          <Route path="/owner" element={<Navigate to="/owner/console" replace />} />
          <Route
            path="/owner/console"
            element={
              <RequireOwner>
                <SpaLayout mode="owner" fullBleed>
                  <OwnerConsole />
                </SpaLayout>
              </RequireOwner>
            }
          />
          <Route
            path="/owner/historique"
            element={
              <RequireOwner>
                <SpaLayout mode="owner" title="Historique Global (Audit)">
                  <OwnerHistoriquePage />
                </SpaLayout>
              </RequireOwner>
            }
          />

          {/* Common Profile (Phase 2) */}
          <Route
            path="/profil"
            element={
              <RequireUser>
                <SpaLayout title="Mon Profil & Mot de passe">
                  <ProfilPage />
                </SpaLayout>
              </RequireUser>
            }
          />

          {/* Admin Area (Phase 3) */}
          <Route path="/admin" element={<Navigate to="/admin/dashboard" replace />} />
          <Route
            path="/admin/dashboard"
            element={
              <RequireUser allowedRoles={['Admin']}>
                <SpaLayout title="Admin Dashboard">
                  <AdminDashboardPage />
                </SpaLayout>
              </RequireUser>
            }
          />
          <Route
            path="/admin/projets"
            element={
              <RequireUser allowedRoles={['Admin']}>
                <SpaLayout title="Projets">
                  <AdminProjetsPage />
                </SpaLayout>
              </RequireUser>
            }
          />
          <Route
            path="/admin/cles-api"
            element={
              <RequireUser allowedRoles={['Admin']}>
                <SpaLayout title="Cles API Pipeline CI/CD">
                  <AdminClesApiPage />
                </SpaLayout>
              </RequireUser>
            }
          />
          <Route
            path="/admin/utilisateurs"
            element={
              <RequireUser allowedRoles={['Admin']}>
                <SpaLayout title="Utilisateurs & Invitations">
                  <AdminUtilisateursPage />
                </SpaLayout>
              </RequireUser>
            }
          />
          <Route
            path="/admin/parametres"
            element={
              <RequireUser allowedRoles={['Admin']}>
                <SpaLayout title="Parametres Scoring & Telegram">
                  <AdminParametresPage />
                </SpaLayout>
              </RequireUser>
            }
          />
          <Route
            path="/admin/historique"
            element={
              <RequireUser allowedRoles={['Admin']}>
                <SpaLayout title="Historique Audit">
                  <AdminHistoriquePage />
                </SpaLayout>
              </RequireUser>
            }
          />

          {/* Dev Area (Phase 4) */}
          <Route path="/dev" element={<Navigate to="/dev/dashboard" replace />} />
          <Route
            path="/dev/dashboard"
            element={
              <RequireUser allowedRoles={['Developpeur']}>
                <SpaLayout title="Dev Dashboard">
                  <DevDashboardPage />
                </SpaLayout>
              </RequireUser>
            }
          />
          <Route
            path="/dev/projets"
            element={
              <RequireUser allowedRoles={['Developpeur']}>
                <SpaLayout title="Mes Projets">
                  <DevProjetsPage />
                </SpaLayout>
              </RequireUser>
            }
          />
          <Route
            path="/dev/vulnerabilites"
            element={
              <RequireUser allowedRoles={['Developpeur']}>
                <SpaLayout title="Vulnerabilites">
                  <DevVulnerabilitesPage />
                </SpaLayout>
              </RequireUser>
            }
          />

          {/* SOC Area (Phase 5) */}
          <Route path="/soc" element={<Navigate to="/soc/dashboard" replace />} />
          <Route
            path="/soc/dashboard"
            element={
              <RequireUser allowedRoles={['AnalysteSOC']}>
                <SpaLayout title="SOC Dashboard">
                  <SocDashboardPage />
                </SpaLayout>
              </RequireUser>
            }
          />
          <Route
            path="/soc/alertes"
            element={
              <RequireUser allowedRoles={['AnalysteSOC']}>
                <SpaLayout title="Alertes SOC">
                  <SocAlertesPage />
                </SpaLayout>
              </RequireUser>
            }
          />

          <Route path="*" element={<Navigate to="/" replace />} />
                  {DevUiLab && <Route path="/ui-lab" element={<ReactUp.Suspense fallback={null}><DevUiLab /></ReactUp.Suspense>} />}
        </Routes>
      </ToastProvider>
      </BrowserRouter>
    </AuthProvider>
  );
}