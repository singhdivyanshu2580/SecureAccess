import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import api, { setCsrfToken } from '../services/api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [newAlertsCount, setNewAlertsCount] = useState(0);
  const [newAlertsPreview, setNewAlertsPreview] = useState([]);

  const refreshNotifications = useCallback(async (activeUser) => {
    if (!activeUser || !['admin', 'analyst'].includes(activeUser.role)) {
      setNewAlertsCount(0);
      setNewAlertsPreview([]);
      return;
    }
    try {
      const res = await api.get('/dashboard/notifications');
      setNewAlertsCount(res.data.new_alerts_count || 0);
      setNewAlertsPreview(res.data.alerts || []);
    } catch {
      // Ignore transient polling failures
    }
  }, []);

  const checkSession = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.get('/auth/me');
      if (res.data.csrf_token) {
        setCsrfToken(res.data.csrf_token);
      }
      if (res.data.authenticated && res.data.user) {
        setUser(res.data.user);
        await refreshNotifications(res.data.user);
      } else {
        setUser(null);
      }
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, [refreshNotifications]);

  useEffect(() => {
    checkSession();
  }, [checkSession]);

  // Periodically refresh unread alert notifications for admin & analyst
  useEffect(() => {
    if (!user || !['admin', 'analyst'].includes(user.role)) return undefined;
    const timer = setInterval(() => {
      refreshNotifications(user);
    }, 30000);
    return () => clearInterval(timer);
  }, [user, refreshNotifications]);

  const login = async (identifier, password) => {
    const res = await api.post('/auth/login', { identifier, password });
    setUser(res.data.user);
    if (res.data.csrf_token) {
      setCsrfToken(res.data.csrf_token);
    }
    await refreshNotifications(res.data.user);
    return res.data.user;
  };

  const register = async (username, email, password) => {
    const res = await api.post('/auth/register', { username, email, password });
    return res.data;
  };

  const logout = async () => {
    try {
      const res = await api.post('/auth/logout');
      if (res.data?.csrf_token) {
        setCsrfToken(res.data.csrf_token);
      }
    } finally {
      setUser(null);
      setNewAlertsCount(0);
      setNewAlertsPreview([]);
    }
  };

  const updateLocalUser = (updatedUser) => {
    setUser(updatedUser);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        newAlertsCount,
        newAlertsPreview,
        login,
        register,
        logout,
        checkSession,
        updateLocalUser,
        refreshNotifications: (overrideUser) => refreshNotifications(overrideUser || user),
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside an AuthProvider');
  }
  return ctx;
}
