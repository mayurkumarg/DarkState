/** Authentication state, persisted across reloads via the stored JWT. */

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

import * as api from "../lib/api";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  // Restore the session on mount. A stored token may be expired, in which case
  // the API client clears it and we fall through to the signed-out state.
  useEffect(() => {
    let cancelled = false;

    async function restore() {
      if (!localStorage.getItem(api.TOKEN_KEY)) {
        setLoading(false);
        return;
      }
      try {
        const profile = await api.getProfile();
        if (!cancelled) setUser(profile);
      } catch {
        localStorage.removeItem(api.TOKEN_KEY);
      } finally {
        if (!cancelled) setLoading(false);
      }
    }

    restore();
    return () => {
      cancelled = true;
    };
  }, []);

  const signIn = useCallback(async (email, password) => {
    const { token, user: profile } = await api.login(email, password);
    localStorage.setItem(api.TOKEN_KEY, token);
    setUser(profile);
    return profile;
  }, []);

  const register = useCallback(async (email, password, name) => {
    const { token, user: profile } = await api.signup(email, password, name);
    localStorage.setItem(api.TOKEN_KEY, token);
    setUser(profile);
    return profile;
  }, []);

  const signOut = useCallback(() => {
    localStorage.removeItem(api.TOKEN_KEY);
    setUser(null);
  }, []);

  /** Re-read the profile after changing AWS connections. */
  const refresh = useCallback(async () => {
    try {
      setUser(await api.getProfile());
    } catch {
      /* a failed refresh should not sign the user out */
    }
  }, []);

  const value = useMemo(
    () => ({ user, loading, signIn, register, signOut, refresh }),
    [user, loading, signIn, register, signOut, refresh]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside an AuthProvider");
  return context;
}
