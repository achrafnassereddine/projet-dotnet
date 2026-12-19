import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { authApi, ownerAuthApi } from '../api/session';
import { setOwnerKey } from '../api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [ownerAuthenticated, setOwnerAuthenticated] = useState(false);
  const [loading, setLoading] = useState(true);

  const refreshSessions = useCallback(async () => {
    setLoading(true);
    try {
      const [meRes, ownerRes] = await Promise.allSettled([
        authApi.me(),
        ownerAuthApi.status(),
      ]);

      if (meRes.status === 'fulfilled' && meRes.value?.authenticated) {
        setUser(meRes.value.user);
      } else {
        setUser(null);
      }

      if (ownerRes.status === 'fulfilled') {
        setOwnerAuthenticated(Boolean(ownerRes.value?.authenticated));
      } else {
        setOwnerAuthenticated(false);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshSessions();
  }, [refreshSessions]);

  const loginUser = useCallback(async (email, motDePasse) => {
    const res = await authApi.login(email, motDePasse);
    setUser(res.user);
    return res.user;
  }, []);

  const logoutUser = useCallback(async () => {
    await authApi.logout();
    setUser(null);
  }, []);

  const loginOwner = useCallback(async (masterKey) => {
    await ownerAuthApi.login(masterKey);
    // Clear any legacy sessionStorage key so auth uses the HttpOnly cookie.
    setOwnerKey('');
    setOwnerAuthenticated(true);
  }, []);

  const logoutOwner = useCallback(async () => {
    await ownerAuthApi.logout();
    setOwnerKey('');
    setOwnerAuthenticated(false);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        ownerAuthenticated,
        loading,
        refreshSessions,
        loginUser,
        logoutUser,
        loginOwner,
        logoutOwner,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>.');
  return ctx;
}