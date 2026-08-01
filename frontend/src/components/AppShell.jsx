/** Sidebar navigation, scenario picker, and account panel. */

import { NavLink, useNavigate } from "react-router-dom";

import { useAuth } from "../context/AuthContext";
import { useScenario } from "../context/ScenarioContext";

const NAV_SECTIONS = [
  {
    label: "Posture",
    items: [
      { to: "/", label: "Overview", icon: "▤", end: true },
      { to: "/findings", label: "Findings", icon: "⚠" },
      { to: "/compliance", label: "Compliance", icon: "✓" },
    ],
  },
  {
    label: "Analysis",
    items: [
      { to: "/graph", label: "Graph", icon: "◈" },
      { to: "/attack-paths", label: "Attack Paths", icon: "⇢" },
      { to: "/blast-radius", label: "Blast Radius", icon: "◉" },
      { to: "/remediation", label: "Remediation", icon: "✂" },
      { to: "/advanced", label: "Advanced", icon: "⬡" },
    ],
  },
  {
    label: "Tools",
    items: [
      { to: "/policy", label: "Policy Parser", icon: "⌗" },
      { to: "/reports", label: "Reports", icon: "▦" },
      { to: "/aws-setup", label: "Cloud Source", icon: "☁" },
    ],
  },
];

function ScenarioPicker() {
  const { scenarios, selected, setSelected, loading, error } = useScenario();

  return (
    <div style={{ padding: "var(--space-3)", borderTop: "1px solid var(--border-subtle)" }}>
      <label className="label" htmlFor="scenario-select" style={{ fontSize: "var(--text-xs)" }}>
        Active scenario
      </label>

      {error ? (
        <div className="alert alert-error" style={{ marginBottom: 0, fontSize: "var(--text-xs)" }}>
          <div className="alert-body">Cannot load scenarios. Is the backend running?</div>
        </div>
      ) : (
        <>
          <select
            id="scenario-select"
            className="select"
            value={selected}
            onChange={(event) => setSelected(event.target.value)}
            disabled={loading}
          >
            <option value="">— none —</option>
            {scenarios.map((scenario) => (
              <option key={scenario.name} value={scenario.name}>
                {scenario.name}
              </option>
            ))}
          </select>

          {selected ? (
            <div className="text-xs text-secondary" style={{ marginTop: 6 }}>
              {scenarios.find((s) => s.name === selected)?.nodes ?? 0} nodes ·{" "}
              {scenarios.find((s) => s.name === selected)?.relationships ?? 0} edges
            </div>
          ) : (
            !loading &&
            scenarios.length === 0 && (
              <div className="text-xs text-muted" style={{ marginTop: 6 }}>
                No scenarios yet — load the demo from the Dashboard.
              </div>
            )
          )}
        </>
      )}
    </div>
  );
}

function AccountPanel() {
  const { user, signOut } = useAuth();
  const navigate = useNavigate();

  if (!user) return null;

  return (
    <div className="sidebar-footer">
      <div className="text-sm truncate" title={user.email} style={{ marginBottom: 8 }}>
        {user.name || user.email}
      </div>

      <div className="flex items-center gap-2 text-xs" style={{ marginBottom: 10 }}>
        <span
          className="legend-swatch"
          style={{ background: user.aws_configured ? "var(--low)" : "var(--medium)" }}
        />
        <span className="text-secondary">
          {user.aws_configured ? `AWS ${user.aws_account_id}` : "LocalStack"}
        </span>
        <button
          className="btn btn-ghost btn-sm ml-auto"
          onClick={() => navigate("/aws-setup")}
        >
          Change
        </button>
      </div>

      <button className="btn btn-secondary btn-sm btn-block" onClick={signOut}>
        Sign out
      </button>
    </div>
  );
}

export default function AppShell({ children }) {
  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="sidebar-mark">D</div>
          <div>
            <h1>DARKSTATE</h1>
            <span>IAM attack path analysis</span>
          </div>
        </div>

        <nav className="sidebar-nav" aria-label="Main">
          {NAV_SECTIONS.map((section) => (
            <div key={section.label}>
              <div className="nav-section">{section.label}</div>
              {section.items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
                >
                  <span className="nav-icon" aria-hidden="true">
                    {item.icon}
                  </span>
                  {item.label}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>

        <button
          className="palette-hint"
          onClick={() =>
            window.dispatchEvent(
              new KeyboardEvent("keydown", { key: "k", ctrlKey: true, bubbles: true })
            )
          }
        >
          <span>Search everything</span>
          <span className="palette-hint-keys">
            <kbd>ctrl</kbd>
            <kbd>k</kbd>
          </span>
        </button>

        <ScenarioPicker />
        <AccountPanel />
      </aside>

      <main className="main">
        <div className="main-inner">{children}</div>
      </main>
    </div>
  );
}
