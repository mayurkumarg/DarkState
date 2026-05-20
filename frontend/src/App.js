import { BrowserRouter, Routes, Route, NavLink, Navigate, useNavigate } from "react-router-dom";
import "./App.css";
import { ScenarioProvider, useScenario } from "./ScenarioContext";
import { AuthProvider, useAuth } from "./AuthContext";
import Dashboard        from "./pages/Dashboard";
import AttackPaths      from "./pages/AttackPaths";
import BlastRadius      from "./pages/BlastRadius";
import MinCut           from "./pages/MinCut";
import GraphView        from "./pages/GraphView";
import PolicyParser     from "./pages/PolicyParser";
import AdvancedAnalysis from "./pages/AdvancedAnalysis";
import Login            from "./pages/Login";
import Signup           from "./pages/Signup";
import AWSSetup         from "./pages/AWSSetup";

const NAV = [
  { path: "/",             label: "Dashboard",     icon: "⊞" },
  { path: "/graph",        label: "Graph View",    icon: "◎" },
  { path: "/attack-paths", label: "Attack Paths",  icon: "⚡" },
  { path: "/blast-radius", label: "Blast Radius",  icon: "◉" },
  { path: "/min-cut",      label: "Min Cut",       icon: "✂" },
  { path: "/policy",       label: "Policy Parser", icon: "⧩" },
  { path: "/advanced",     label: "Advanced",      icon: "⬡" },
];

function ScenarioPicker() {
  const { scenarios, selected, setSelected, neo4jError } = useScenario();
  const { user } = useAuth();

  // Detect if the active scenario belongs to the connected AWS account
  const accountId     = user?.aws_account_id;
  const scenarioLinked = accountId && selected && selected.includes(accountId);

  return (
    <div style={{ padding: "12px 10px", borderTop: "1px solid #30363d" }}>
      <div style={{ fontSize: 10, color: "#8b949e", textTransform: "uppercase", letterSpacing: "0.6px", marginBottom: 6 }}>
        Active Scenario
      </div>

      {neo4jError ? (
        <div style={{ fontSize: 10, color: "#ff7b72", lineHeight: 1.4, padding: "4px 6px", background: "#2d1b1e", borderRadius: 4 }}>
          ⚠ Neo4j not connected.<br />
          Start Neo4j or set NEO4J_URI in .env
        </div>
      ) : (
        <>
          <select value={selected} onChange={(e) => setSelected(e.target.value)} style={{ width: "100%", fontSize: 12 }}>
            <option value="">— none —</option>
            {scenarios.map((s) => {
              const name = typeof s === "object" ? s.name : s[0];
              return <option key={name} value={name}>{name}</option>;
            })}
          </select>

          {selected && (
            <div style={{ fontSize: 10, color: "#3fb950", marginTop: 5 }}>
              ✓ active
            </div>
          )}

          {accountId && (
            <div style={{ fontSize: 10, marginTop: 4, lineHeight: 1.5 }}>
              <span style={{ color: "#8b949e" }}>AWS: </span>
              <span style={{ color: "#58a6ff", fontFamily: "monospace" }}>{accountId}</span>
              {user?.aws_profile_name && user.aws_profile_name !== accountId && (
                <span style={{ color: "#8b949e" }}> · {user.aws_profile_name}</span>
              )}
            </div>
          )}

          {selected && accountId && !scenarioLinked && (
            <div style={{ fontSize: 10, color: "#e3b341", marginTop: 2, lineHeight: 1.4 }}>
              ⚠ scenario not from this account
            </div>
          )}

          {scenarios.length === 0 && <div style={{ fontSize: 10, color: "#8b949e", marginTop: 5 }}>No scenarios yet</div>}
        </>
      )}
    </div>
  );
}

function UserPanel() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  if (!user) return null;
  return (
    <div style={{ padding: "10px", borderTop: "1px solid #30363d", fontSize: 11 }}>
      <div style={{ color: "#8b949e", marginBottom: 6, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
        {user.email}
      </div>
      {user.aws_configured ? (
        <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 6 }}>
          <span style={{ color: "#3fb950" }}>● AWS connected</span>
          <button
            onClick={() => navigate("/aws-setup")}
            style={{ marginLeft: "auto", background: "none", border: "1px solid #30363d", borderRadius: 4, color: "#8b949e", fontSize: 10, padding: "2px 8px", cursor: "pointer" }}
          >
            Change
          </button>
        </div>
      ) : (
        <button
          onClick={() => navigate("/aws-setup")}
          style={{ width: "100%", background: "#1c2a1e", border: "1px solid #3fb950", borderRadius: 4, color: "#3fb950", fontSize: 11, padding: "5px 8px", cursor: "pointer", marginBottom: 6, textAlign: "left" }}
        >
          ⚡ Connect AWS Account
        </button>
      )}
      <button
        onClick={logout}
        style={{ width: "100%", background: "none", border: "1px solid #30363d", borderRadius: 4, color: "#8b949e", fontSize: 10, padding: "3px 8px", cursor: "pointer" }}
      >
        Logout
      </button>
    </div>
  );
}

function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <h2>DARKSTATE</h2>
        <span>Security Engine</span>
      </div>
      <nav>
        {NAV.map(({ path, label, icon }) => (
          <NavLink key={path} to={path} end className={({ isActive }) => (isActive ? "active" : undefined)}>
            <span className="icon">{icon}</span>
            {label}
          </NavLink>
        ))}
      </nav>
      <ScenarioPicker />
      <UserPanel />
    </aside>
  );
}

function ProtectedApp() {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", background: "#0d1117", color: "#8b949e" }}>
        Loading…
      </div>
    );
  }

  if (!user) return <Navigate to="/login" replace />;

  return (
    <ScenarioProvider>
      <div className="layout">
        <Sidebar />
        <main className="main">
          <Routes>
            <Route path="/"             element={<Dashboard />} />
            <Route path="/graph"        element={<GraphView />} />
            <Route path="/attack-paths" element={<AttackPaths />} />
            <Route path="/blast-radius" element={<BlastRadius />} />
            <Route path="/min-cut"      element={<MinCut />} />
            <Route path="/policy"       element={<PolicyParser />} />
            <Route path="/advanced"     element={<AdvancedAnalysis />} />
            <Route path="/aws-setup"    element={<AWSSetup />} />
            <Route path="*"             element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
    </ScenarioProvider>
  );
}

function AppInner() {
  const { user, loading } = useAuth();

  if (loading) return null;

  return (
    <Routes>
      <Route path="/login"  element={user ? <Navigate to="/" replace /> : <Login />} />
      <Route path="/signup" element={user ? <Navigate to="/" replace /> : <Signup />} />
      <Route path="*"       element={<ProtectedApp />} />
    </Routes>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppInner />
      </AuthProvider>
    </BrowserRouter>
  );
}
