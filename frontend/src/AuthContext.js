import { createContext, useContext, useState, useEffect } from "react";
import axios from "axios";

const BASE = process.env.REACT_APP_API_URL || "http://localhost:8000";
const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser]       = useState(null);   // { email, name, tenant_id, aws_configured }
  const [token, setToken]     = useState(() => localStorage.getItem("ds_token") || null);
  const [loading, setLoading] = useState(true);

  // Restore session on mount
  useEffect(() => {
    if (!token) { setLoading(false); return; }
    axios.get(`${BASE}/auth/me`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => setUser(r.data))   // /auth/me now returns all aws_* fields
      .catch(() => { localStorage.removeItem("ds_token"); setToken(null); })
      .finally(() => setLoading(false));
  }, [token]);

  const login = async (email, password) => {
    const r = await axios.post(`${BASE}/auth/login`, { email, password });
    localStorage.setItem("ds_token", r.data.token);
    setToken(r.data.token);
    setUser({ email: r.data.email, name: r.data.name, tenant_id: r.data.tenant_id, aws_configured: r.data.aws_configured });
    return r.data;
  };

  const signup = async (email, password, name) => {
    const r = await axios.post(`${BASE}/auth/signup`, { email, password, name });
    localStorage.setItem("ds_token", r.data.token);
    setToken(r.data.token);
    setUser({ email: r.data.email, name: r.data.name, tenant_id: r.data.tenant_id, aws_configured: false });
    return r.data;
  };

  const logout = () => {
    localStorage.removeItem("ds_token");
    setToken(null);
    setUser(null);
  };

  const saveAWSCredentials = async (creds) => {
    const r = await axios.post(`${BASE}/auth/aws-credentials`, creds, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const profile = await axios.get(`${BASE}/auth/me`, { headers: { Authorization: `Bearer ${token}` } });
    setUser(profile.data);
    return r.data;
  };

  const listConnections = async () => {
    const r = await axios.get(`${BASE}/auth/aws-connections`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    return r.data;
  };

  const activateConnection = async (connectionId) => {
    const r = await axios.post(`${BASE}/auth/aws-connections/${connectionId}/activate`, {}, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const profile = await axios.get(`${BASE}/auth/me`, { headers: { Authorization: `Bearer ${token}` } });
    setUser(profile.data);
    return r.data;
  };

  const deleteConnection = async (connectionId) => {
    const r = await axios.delete(`${BASE}/auth/aws-connections/${connectionId}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const profile = await axios.get(`${BASE}/auth/me`, { headers: { Authorization: `Bearer ${token}` } });
    setUser(profile.data);
    return r.data;
  };

  return (
    <AuthContext.Provider value={{ user, token, loading, login, signup, logout, saveAWSCredentials, listConnections, activateConnection, deleteConnection }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
