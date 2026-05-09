import { useState } from "react";
import { getAttackPaths } from "../api";
import { useScenario } from "../ScenarioContext";

const RISK_COLOR = { CRITICAL: "#ff7b72", HIGH: "#ffa657", MEDIUM: "#e3b341", LOW: "#3fb950" };
const RISK_BADGE = { CRITICAL: "badge-critical", HIGH: "badge-high", MEDIUM: "badge-medium", LOW: "badge-low" };

export default function AttackPaths() {
  const { selected: scenario, scenarioUsers } = useScenario();

  const [username, setUsername] = useState("");
  const [result, setResult]     = useState(null);
  const [loading, setLoading]   = useState(false);
  const [error, setError]       = useState(null);

  const run = async (user) => {
    const u = (user || username).trim();
    if (!u) return;
    setUsername(u);
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const r = await getAttackPaths(u, scenario || undefined);
      setResult(r.data);
    } catch (e) {
      setError(e?.response?.data?.detail || e.message || "Request failed");
    } finally {
      setLoading(false);
    }
  };

  const paths = result?.paths || [];

  return (
    <div>
      <h1>Attack Paths</h1>
      <p className="subtitle">All paths from an identity to AdminRole, sorted by attack effort.</p>

      {/* Scenario context banner */}
      {!scenario ? (
        <div className="card" style={{ color: "#e3b341", fontSize: 13, borderColor: "#3d2e00" }}>
          No scenario selected. Pick one from the sidebar to load available users.
        </div>
      ) : (
        <div className="card" style={{ paddingBottom: 16 }}>
          <div style={{ fontSize: 11, color: "#8b949e", marginBottom: 8, textTransform: "uppercase", letterSpacing: "0.5px" }}>
            Users in <strong style={{ color: "#58a6ff" }}>{scenario}</strong>
          </div>
          {scenarioUsers.length === 0 ? (
            <p style={{ color: "#8b949e", fontSize: 12 }}>No users found in this scenario.</p>
          ) : (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
              {scenarioUsers.map((u) => (
                <button
                  key={u}
                  className={username === u ? "btn-blue" : "btn-secondary"}
                  style={{ padding: "5px 12px", fontSize: 12 }}
                  onClick={() => run(u)}
                  disabled={loading}
                >
                  {u}
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Manual input fallback */}
      <div className="card">
        <div style={{ fontSize: 11, color: "#8b949e", marginBottom: 8 }}>Or enter any username manually</div>
        <div className="input-row">
          <input
            type="text"
            placeholder="IAM username  (e.g. DevUser)"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && run()}
          />
          <button className="btn-blue" onClick={() => run()} disabled={loading || !username.trim()}>
            {loading ? "Analyzing…" : "Find Paths"}
          </button>
        </div>
      </div>

      {error && <div className="error-box">{error}</div>}

      {result && (
        <>
          <div className="stat-grid">
            <div className="stat-card">
              <div className="stat-value">{result.total_paths ?? paths.length}</div>
              <div className="stat-label">Attack Paths</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: RISK_COLOR[(result.risk_level || "").toUpperCase()] || "#e6edf3", fontSize: 18 }}>
                {result.risk_level || "—"}
              </div>
              <div className="stat-label">Overall Risk</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: "#79c0ff", fontSize: 16 }}>{result.username}</div>
              <div className="stat-label">Identity</div>
            </div>
          </div>

          {paths.length === 0 ? (
            <div className="empty">No attack paths found to AdminRole for <strong>{result.username}</strong>.</div>
          ) : (
            paths.map((p, i) => (
              <div className="path-box" key={i}>
                <div className="path-chain">{p.path}</div>
                <div className="path-meta">
                  <span className="badge badge-info">Effort: {p.effort_score}</span>
                  <span className="badge badge-info">Hops: {p.hops}</span>
                  <span className={`badge ${RISK_BADGE[(p.risk || "").toUpperCase()] || "badge-info"}`}>{p.risk}</span>
                </div>
                {p.steps?.length > 0 && (
                  <div style={{ marginTop: 10 }}>
                    {p.steps.map((step, j) => (
                      <div key={j} style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 5, fontSize: 12 }}>
                        <span style={{ color: "#8b949e", minWidth: 18 }}>{j + 1}.</span>
                        <span style={{ fontWeight: 500 }}>{step.from}</span>
                        <span style={{ color: "#8b949e" }}>→</span>
                        <span style={{ fontWeight: 500 }}>{step.to}</span>
                        <span className={`badge ${step.edge_type === "CAN_ESCALATE" ? "badge-high" : "badge-info"}`}>
                          {step.edge_type}
                        </span>
                        {step.method_name && <span style={{ color: "#8b949e" }}>{step.method_name}</span>}
                        <span className="badge badge-info" style={{ marginLeft: "auto" }}>effort: {step.effort_score}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))
          )}
        </>
      )}
    </div>
  );
}
