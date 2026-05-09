import { BrowserRouter, Routes, Route, NavLink } from "react-router-dom";
import "./App.css";
import { ScenarioProvider, useScenario } from "./ScenarioContext";
import Dashboard    from "./pages/Dashboard";
import AttackPaths  from "./pages/AttackPaths";
import BlastRadius  from "./pages/BlastRadius";
import MinCut       from "./pages/MinCut";
import GraphView    from "./pages/GraphView";
import PolicyParser from "./pages/PolicyParser";

const NAV = [
  { path: "/",             label: "Dashboard",     icon: "⊞" },
  { path: "/graph",        label: "Graph View",    icon: "◎" },
  { path: "/attack-paths", label: "Attack Paths",  icon: "⚡" },
  { path: "/blast-radius", label: "Blast Radius",  icon: "◉" },
  { path: "/min-cut",      label: "Min Cut",       icon: "✂" },
  { path: "/policy",       label: "Policy Parser", icon: "⧩" },
];

function ScenarioPicker() {
  const { scenarios, selected, setSelected } = useScenario();

  return (
    <div style={{ padding: "12px 10px", borderTop: "1px solid #30363d" }}>
      <div style={{ fontSize: 10, color: "#8b949e", textTransform: "uppercase", letterSpacing: "0.6px", marginBottom: 6 }}>
        Active Scenario
      </div>
      <select
        value={selected}
        onChange={(e) => setSelected(e.target.value)}
        style={{ width: "100%", fontSize: 12 }}
      >
        <option value="">— none —</option>
        {scenarios.map((s) => (
          <option key={s.name} value={s.name}>{s.name}</option>
        ))}
      </select>
      {selected && (
        <div style={{ fontSize: 10, color: "#3fb950", marginTop: 5 }}>
          ✓ active
        </div>
      )}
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
          <NavLink
            key={path}
            to={path}
            end
            className={({ isActive }) => (isActive ? "active" : undefined)}
          >
            <span className="icon">{icon}</span>
            {label}
          </NavLink>
        ))}
      </nav>
      <ScenarioPicker />
    </aside>
  );
}

function AppInner() {
  return (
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
        </Routes>
      </main>
    </div>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <ScenarioProvider>
        <AppInner />
      </ScenarioProvider>
    </BrowserRouter>
  );
}
