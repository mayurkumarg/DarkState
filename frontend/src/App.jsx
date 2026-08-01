import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import AppShell from "./components/AppShell";
import CommandPalette from "./components/CommandPalette";
import { ToastProvider } from "./components/Toast";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { ScenarioProvider } from "./context/ScenarioContext";
import AdvancedAnalysis from "./pages/AdvancedAnalysis";
import AttackPaths from "./pages/AttackPaths";
import BlastRadius from "./pages/BlastRadius";
import CloudSource from "./pages/CloudSource";
import Compliance from "./pages/Compliance";
import Dashboard from "./pages/Dashboard";
import Findings from "./pages/Findings";
import GraphView from "./pages/GraphView";
import Login from "./pages/Login";
import PolicyParser from "./pages/PolicyParser";
import Remediation from "./pages/Remediation";
import Reports from "./pages/Reports";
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
      <CommandPalette />
      <AppShell>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/compliance" element={<Compliance />} />
          <Route path="/graph" element={<GraphView />} />
          <Route path="/attack-paths" element={<AttackPaths />} />
          <Route path="/blast-radius" element={<BlastRadius />} />
          <Route path="/remediation" element={<Remediation />} />
          <Route path="/advanced" element={<AdvancedAnalysis />} />
          <Route path="/policy" element={<PolicyParser />} />
          <Route path="/reports" element={<Reports />} />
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
      <ToastProvider>
        <AuthProvider>
          <Router />
        </AuthProvider>
      </ToastProvider>
    </BrowserRouter>
  );
}
