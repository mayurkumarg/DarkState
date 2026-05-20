import { useState, useEffect } from "react";
import { getAttackPaths } from "../api";
import { useScenario } from "../ScenarioContext";

const RISK_COLOR = { CRITICAL: "#ff7b72", HIGH: "#ffa657", MEDIUM: "#e3b341", LOW: "#3fb950" };
const RISK_BADGE = { CRITICAL: "badge-critical", HIGH: "badge-high", MEDIUM: "badge-medium", LOW: "badge-low" };

export default function AttackPaths() {
  const { selected: scenario, scenarioUsers, scenarioRoles } = useScenario();

  const [username, setUsername]     = useState("");
  const [targetNode, setTargetNode] = useState("");
  const [result, setResult]         = useState(null);
  const [loading, setLoading]       = useState(false);
  const [error, setError]           = useState(null);
  const [page, setPage]             = useState(1);
  const PAGE_SIZE = 20;

  const run = async (user, pg = 1) => {
    const u = (user || username).trim();
    if (!u) return;
    setUsername(u);
    setPage(pg);
    setLoading(true);
    setError(null);
    if (pg === 1) setResult(null);
    try {
      const r = await getAttackPaths(
        u, scenario || undefined, targetNode || undefined, pg, PAGE_SIZE
      );
      setResult(r.data);
    } catch (e) {
      setError(e?.response?.data?.detail || e.message || "Request failed");
    } finally {
      setLoading(false);
    }
  };

  const paths = result?.paths || [];
  const totalPages = result?.total_pages || 1;

  return (
    <div>
      <h1>Attack Paths</h1>
      <p className="subtitle">All escalation paths from an identity to any reachable role, sorted by attack effort.</p>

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

      {/* Manual input + target */}
      <div className="card">
        <div style={{ fontSize: 11, color: "#8b949e", marginBottom: 8 }}>Or enter any username manually</div>
        <div className="input-row" style={{ flexWrap: "wrap", gap: 8 }}>
          <input
            type="text"
            placeholder="IAM username  (e.g. kerrigan)"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && run()}
          />
          <select
            value={targetNode}
            onChange={(e) => setTargetNode(e.target.value)}
            style={{
              background: "#161b22", border: "1px solid #30363d",
              color: "#e6edf3", borderRadius: 6, padding: "6px 10px",
              fontSize: 13, maxWidth: 360,
            }}
          >
            <option value="">All reachable roles (recommended)</option>
            {scenarioRoles.map(r => (
              <option key={r} value={r}>{r}</option>
            ))}
          </select>
          <button className="btn-blue" onClick={() => run()} disabled={loading || !username.trim()}>
            {loading ? "Analyzing…" : "Find Paths"}
          </button>
        </div>
        <div style={{ fontSize: 11, color: "#8b949e", marginTop: 6 }}>
          {targetNode
            ? <>Searching paths to <strong style={{ color: "#58a6ff" }}>{targetNode}</strong></>
            : <>Searching paths to <strong style={{ color: "#3fb950" }}>all reachable roles</strong> — every dangerous role surfaces automatically</>
          }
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
            <div className="empty">No attack paths found {targetNode ? <>to <strong>{targetNode}</strong></> : "to any role"} for <strong>{result.username}</strong>.</div>
          ) : (
            <>
              <div style={{ fontSize: 12, color: "#8b949e", marginBottom: 8 }}>
                Showing {((page - 1) * PAGE_SIZE) + 1}–{Math.min(page * PAGE_SIZE, result.total_paths)} of{" "}
                <strong style={{ color: "#e6edf3" }}>{result.total_paths}</strong> paths,
                sorted by <strong style={{ color: "#58a6ff" }}>effort score</strong> (easiest first)
              </div>

              {paths.map((p, i) => (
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
              ))}

              {/* Pagination */}
              {totalPages > 1 && (
                <div style={{ display: "flex", alignItems: "center", gap: 10, marginTop: 16, justifyContent: "center" }}>
                  <button
                    className="btn-secondary"
                    style={{ padding: "5px 14px", fontSize: 12 }}
                    disabled={page <= 1 || loading}
                    onClick={() => run(username, page - 1)}
                  >
                    ← Prev
                  </button>
                  <span style={{ fontSize: 12, color: "#8b949e" }}>
                    Page <strong style={{ color: "#e6edf3" }}>{page}</strong> of {totalPages}
                  </span>
                  <button
                    className="btn-secondary"
                    style={{ padding: "5px 14px", fontSize: 12 }}
                    disabled={page >= totalPages || loading}
                    onClick={() => run(username, page + 1)}
                  >
                    Next →
                  </button>
                </div>
              )}
            </>
          )}
        </>
      )}
    </div>
  );
}
