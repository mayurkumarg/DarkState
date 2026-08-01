import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import AppShell from "./components/AppShell";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { ScenarioProvider } from "./context/ScenarioContext";
import AdvancedAnalysis from "./pages/AdvancedAnalysis";
import AttackPaths from "./pages/AttackPaths";
import BlastRadius from "./pages/BlastRadius";
import CloudSource from "./pages/CloudSource";
import Dashboard from "./pages/Dashboard";
import GraphView from "./pages/GraphView";
import Login from "./pages/Login";
import PolicyParser from "./pages/PolicyParser";
import Remediation from "./pages/Remediation";
import Signup from "./pages/Signup";
import "./styles/app.css";

function FullPageLoader() {
  return (
    <div className="auth-screen">
      <div className="loading-state">
        <span className="spinner" />
        <span>Loading DarkState...</span>
      </div>
    </div>
  );
}

function AuthenticatedRoutes() {
  return (
    <ScenarioProvider>
      <AppShell>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/graph" element={<GraphView />} />
          <Route path="/attack-paths" element={<AttackPaths />} />
          <Route path="/blast-radius" element={<BlastRadius />} />
          <Route path="/remediation" element={<Remediation />} />
          <Route path="/advanced" element={<AdvancedAnalysis />} />
          <Route path="/policy" element={<PolicyParser />} />
          <Route path="/aws-setup" element={<CloudSource />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </AppShell>
    </ScenarioProvider>
  );
}

function Router() {
  const { user, loading } = useAuth();

  if (loading) return <FullPageLoader />;

  return (
    <Routes>
      <Route path="/login" element={user ? <Navigate to="/" replace /> : <Login />} />
      <Route path="/signup" element={user ? <Navigate to="/" replace /> : <Signup />} />
      <Route
        path="*"
        element={user ? <AuthenticatedRoutes /> : <Navigate to="/login" replace />}
      />
    </Routes>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Router />
      </AuthProvider>
    </BrowserRouter>
  );
}
