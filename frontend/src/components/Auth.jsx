import { createContext, useContext, useEffect, useState } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { api, token } from '../api/client.js';
import { Spinner } from './UI.jsx';

const AuthContext = createContext(null);
export const useAuth = () => useContext(AuthContext);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(Boolean(token.get()));

  useEffect(() => {
    if (!token.get()) return;
    api('/auth/me').then(setUser).catch(() => {}).finally(() => setLoading(false));
  }, []);

  const signIn = async (path, body) => {
    const session = await api(path, { method: 'POST', body });
    token.set(session.access_token);
    setUser(session.user);
  };
  const signOut = () => {
    token.clear();
    setUser(null);
  };

  return <AuthContext.Provider value={{ user, loading, signIn, signOut }}>{children}</AuthContext.Provider>;
}

export function Protected({ admin = false, children }) {
  const { user, loading } = useAuth();
  const location = useLocation();
  if (loading) return <Spinner />;
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  if (admin && user.role !== 'admin') return <Navigate to="/dashboard" replace />;
  return children;
}
